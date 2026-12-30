// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.RegularExpressions;
#if IYA_PEP
using IyaSec.IyaPep;
#endif

namespace IyaSec.Oidc;

/// <summary>A Shared Signals receiver: one poll stream of CAEP and RISC events (RFC 8936).</summary>
public sealed class SignalsReceiver
{
    const string PollMethod = "urn:ietf:rfc:8936";
    static readonly Regex RefreshKeys = new("publishes no|does not verify", RegexOptions.Compiled);

    readonly string transmitter;
    readonly Action<IReadOnlyList<string>, Dictionary<string, object?>> onEnd;
    readonly Dictionary<string, string> tls;
    readonly bool tlsGiven;
    readonly RelyingParty? party;
    readonly string partyScope;
    readonly Func<IReadOnlyDictionary<string, string>>? headers;
    readonly List<string> eventsRequested;
    readonly List<string> endOn;
    readonly string? description;
    readonly long pollIntervalMs;
    readonly int maxEvents;
    readonly Log log;
    readonly SessionIndex index;
    readonly bool addSubjects;
    readonly bool wantsEvents;
    readonly HashSet<string> added = new();
    readonly object addedGate = new();
#if IYA_PEP
    EventStream? pepStream;
#endif
    Dictionary<string, object?>? config;
    Dictionary<string, object?>? stream;
    List<Dictionary<string, object?>> keys = new();
    long keysAt;
    volatile bool running;
    readonly List<string> ack = new();
    readonly Dictionary<string, object?> errs = new();
    readonly Dictionary<string, List<Action<Dictionary<string, object?>>>> handlers = new();
    readonly object gate = new();
    readonly object wake = new();
    Task<bool>? inflight;
    Thread? loopThread;
    // Start and Stop are one state machine under this lock. Every Stop bumps
    // the epoch; a Start that sees the epoch move while it was discovering
    // the stream (a Stop during Start) does not start polling, and a poll
    // loop runs only while the epoch it was started in is current, so a
    // quick Stop and Start never leaves two loops.
    readonly object lifecycle = new();
    int epoch;
    bool starting;

    SignalsReceiver(Builder builder)
    {
        if (builder.OnEnd == null) throw new OidcError("config", "onEndSessions is required");
        if (string.IsNullOrEmpty(builder.Transmitter) || !Regex.IsMatch(builder.Transmitter, "^https?://.*"))
        {
            throw new OidcError("config", "transmitter must be an http(s) URL");
        }
        transmitter = builder.Transmitter.TrimEnd('/');
        onEnd = builder.OnEnd;
        party = builder.Party;
        partyScope = builder.PartyScope;
        tlsGiven = builder.Tls != null;
        tls = builder.Tls ?? party?.Tls() ?? new Dictionary<string, string>();
        headers = builder.Headers;
        eventsRequested = new List<string>(builder.EventsRequested ?? Events.DefaultEventsRequested);
        addSubjects = SubjectsOn(party);
#if IYA_PEP
        wantsEvents = PepWiring.WantsEvents(party?.Pep());
        if (wantsEvents && !eventsRequested.Contains(Pep.PoliciesChangedEvent)) eventsRequested.Add(Pep.PoliciesChangedEvent);
#else
        wantsEvents = false;
#endif
        endOn = new List<string>(builder.EndOn ?? Events.DefaultEndingEvents);
        description = builder.Description;
        pollIntervalMs = builder.PollIntervalMs;
        maxEvents = builder.MaxEvents;
        log = builder.Logger ?? new PrintLog();
        index = builder.Index ?? new SessionIndex();
#if IYA_PEP
        if (wantsEvents) On(Pep.PoliciesChangedEvent, PolicyEvent);
#endif
    }

    public static Builder New(string transmitter, Action<IReadOnlyList<string>, Dictionary<string, object?>> onEnd) => new(transmitter, onEnd);

    public Dictionary<string, object?>? Stream => stream;

    public void Track(IReadOnlyDictionary<string, object?> session)
    {
        var previous = index.Add(session);
        try
        {
            if (previous != null) SubjectGone(previous);
            SubjectAdded(session);
        }
        catch (Exception err)
        {
            log.Warn("ssf: Add Subject failed: " + err.Message);
        }
    }

    /// <summary>Stops tracking a local session (sign-out), and forgets its tokens in the relying party given to <see cref="Builder.WithRelyingParty"/>.</summary>
    public void Untrack(string localId)
    {
        var gone = index.Remove(localId);
        if (gone != null)
        {
            try
            {
                SubjectGone(gone);
            }
            catch (Exception err)
            {
                log.Warn("ssf: Remove Subject failed: " + err.Message);
            }
        }
        party?.RemoveSession(localId);
    }

    /// <summary>
    /// Adds a handler for an event type (<c>*</c> for every type). Safe to call
    /// from any thread, before or after <see cref="Start"/>; a handler added
    /// while an event is being handled sees the next one.
    /// </summary>
    public SignalsReceiver On(string eventType, Action<Dictionary<string, object?>> handler)
    {
        lock (handlers)
        {
            if (!handlers.TryGetValue(eventType, out var list))
            {
                list = new List<Action<Dictionary<string, object?>>>();
                handlers[eventType] = list;
            }
            list.Add(handler);
        }
        return this;
    }

    /// <summary>
    /// Discovers the transmitter, creates or finds the stream, and starts the
    /// poll thread. Safe to call from several threads: one starts, the others
    /// return at once. A <see cref="Stop"/> that arrives while this runs wins,
    /// and no poll thread is left running.
    /// </summary>
    public void Start()
    {
        int mine;
        lock (lifecycle)
        {
            if (running || starting) return;
            starting = true;
            mine = epoch;
        }
        try
        {
            var discovered = Discover();
            lock (lifecycle)
            {
                if (epoch != mine) return;
                config = discovered;
            }
            Jwks(true);
            var created = EnsureStream();
            var delivery = Map(created.GetValueOrDefault("delivery"));
            if (delivery == null || delivery.GetValueOrDefault("endpoint_url") is not string)
            {
                throw new OidcError("ssf", "the stream has no poll endpoint_url");
            }
            lock (lifecycle)
            {
                if (epoch != mine) return;
                stream = created;
                running = true;
            }
            RememberPepStream(created);
            ReportPepStream();
            ApplicationAdded();
            foreach (var live in index.Live()) SubjectAdded(live);
            var delivered = Jsons.List(created.GetValueOrDefault("events_delivered")) ?? new List<object?>();
            lock (lifecycle)
            {
                if (epoch != mine || !running) return;
                log.Info("ssf: polling stream " + created.GetValueOrDefault("stream_id") + " at " + delivery["endpoint_url"] + ", delivering " + delivered.Count + " event type(s)");
                var thread = new Thread(() => Loop(mine)) { IsBackground = true, Name = "ssf-poll" };
                loopThread = thread;
                thread.Start();
            }
        }
        finally
        {
            lock (lifecycle) starting = false;
        }
    }

    /// <summary>Stops polling and waits until the background poll has finished. Safe at any time, during <see cref="Start"/> included.</summary>
    public void Stop()
    {
        Thread? thread;
        lock (lifecycle)
        {
            epoch++;
            running = false;
            thread = loopThread;
            loopThread = null;
        }
        ReportPepDown();
        lock (wake) Monitor.PulseAll(wake);
        if (thread != null && thread != Thread.CurrentThread)
        {
            thread.Join(TimeSpan.FromSeconds(20));
        }
    }

    /// <summary>Whether the poll thread is running.</summary>
    public bool Running => running;

    bool Current(int mine) => running && Volatile.Read(ref epoch) == mine;

    public bool PollOnce()
    {
        Task<bool> current;
        lock (gate)
        {
            if (inflight == null || inflight.IsCompleted)
            {
                inflight = Task.Run(PollNow);
            }
            current = inflight;
        }
        try
        {
            var more = current.GetAwaiter().GetResult();
            ReportPepStream();
            return more;
        }
        catch (Exception err)
        {
            ReportPepDown();
            if (err is OidcError) throw;
            var cause = err is AggregateException aggregate && aggregate.InnerException != null ? aggregate.InnerException : err;
            if (cause is OidcError oidc) throw oidc;
            throw new OidcError("ssf", Convert.ToString(cause) ?? "", cause);
        }
    }

    void Loop(int mine)
    {
        while (Current(mine))
        {
            var delay = pollIntervalMs;
            try
            {
                if (PollOnce()) delay = 0;
            }
            catch (Exception err)
            {
                log.Warn("ssf: poll failed: " + err.Message);
                delay = Math.Min(pollIntervalMs * 4, 60_000);
            }
            if (!Current(mine)) return;
            if (delay <= 0) continue;
            lock (wake)
            {
                if (Current(mine)) Monitor.Wait(wake, TimeSpan.FromMilliseconds(delay));
            }
        }
    }

    bool PollNow()
    {
        var url = Convert.ToString(Map(stream!.GetValueOrDefault("delivery"))!["endpoint_url"])!;
        List<string> pendingAck;
        Dictionary<string, object?> pendingErrs;
        lock (ack)
        {
            pendingAck = new List<string>(ack);
            ack.Clear();
            pendingErrs = new Dictionary<string, object?>(errs);
            errs.Clear();
        }
        var body = new Dictionary<string, object?>
        {
            ["maxEvents"] = maxEvents,
            ["returnImmediately"] = true,
        };
        RetryRemovals();
        if (pendingAck.Count > 0) body["ack"] = pendingAck;
        if (pendingErrs.Count > 0) body["setErrs"] = pendingErrs;
        var answer = Call("POST", url, body);
        if (answer.Status != 200)
        {
            lock (ack)
            {
                var newer = new List<string>(pendingAck);
                newer.AddRange(ack);
                ack.Clear();
                ack.AddRange(newer);
                foreach (var entry in pendingErrs) errs.TryAdd(entry.Key, entry.Value);
            }
            throw new OidcError("ssf", "the poll answered " + answer.Status + ": " + Clip(answer.Json));
        }
        var payload = Map(answer.Json) ?? new Dictionary<string, object?>();
        var sets = Map(payload.GetValueOrDefault("sets")) ?? new Dictionary<string, object?>();
        foreach (var entry in sets)
        {
            var jti = entry.Key;
            try
            {
                Handle(jti, Convert.ToString(entry.Value) ?? "");
                Settled(jti);
                lock (ack) ack.Add(jti);
            }
            catch (NotHandledYet err)
            {
                var now = DateTime.UtcNow;
                var within = WithinWindow(jti, now, out var first);
                // Also past it when the SET itself is older than the window, so
                // a jti forgotten by both bounded maps gets no fresh window.
                if (err.Iat is { } iat && now - iat > RedeliveryWindow) within = false;
                if (within)
                {
                    log.Warn("ssf: SET " + jti + " not handled yet, left for the next poll: " + err.Message);
                    continue;
                }
                // Past its window: refused, and its removals retried here.
                Settled(jti);
                var deadline = first + RetryDeadline;
                KeepForRetry(err.Retries.Select(item => item with { Cutoff = (item.Issued < first ? item.Issued : first) + RetrySkew, Deadline = deadline }));
                log.Error("ssf: SET " + jti + " refused after its removal kept failing; the removal is retried locally: " + err.Message);
                lock (ack) errs[jti] = new Dictionary<string, object?>
                {
                    ["err"] = "invalid_request",
                    ["description"] = "the receiver could not process this event",
                };
            }
            catch (Exception err)
            {
                log.Warn("ssf: SET " + jti + " refused: " + err.Message);
                var code = err is OidcError oidc && oidc.Code == "signature" ? "invalid_key" : "invalid_request";
                var problem = new Dictionary<string, object?>
                {
                    ["err"] = code,
                    ["description"] = err.Message ?? Convert.ToString(err),
                };
                lock (ack) errs[jti] = problem;
            }
        }
        return payload.GetValueOrDefault("moreAvailable") is true;
    }

    void Handle(string jti, string token)
    {
        Dictionary<string, object?> verified;
        try
        {
            verified = SecEvent.VerifyCompactJws(token, Jwks(false));
        }
        catch (OidcError err)
        {
            if (err.Code != "signature" || err.Message == null || !RefreshKeys.IsMatch(err.Message)) throw;
            verified = SecEvent.VerifyCompactJws(token, Jwks(true));
        }
        var header = (Dictionary<string, object?>)verified["header"]!;
        var payload = (Dictionary<string, object?>)verified["payload"]!;
        if (header.GetValueOrDefault("typ") != null && !"secevent+jwt".Equals(Convert.ToString(header["typ"]), StringComparison.OrdinalIgnoreCase))
        {
            throw new OidcError("validation", "the SET's typ is " + header["typ"]);
        }
        if (!Equals(config!.GetValueOrDefault("issuer"), payload.GetValueOrDefault("iss")))
        {
            throw new OidcError("validation", "the SET was issued by " + payload.GetValueOrDefault("iss") + ", not " + config["issuer"]);
        }
        var want = Strings(stream!.GetValueOrDefault("aud"));
        var aud = Strings(payload.GetValueOrDefault("aud"));
        if (want.Count > 0 && !aud.Any(want.Contains))
        {
            throw new OidcError("validation", "the SET is for " + string.Join(", ", aud) + ", not this stream");
        }
        if (payload.GetValueOrDefault("jti") != null && jti != Convert.ToString(payload["jti"]))
        {
            throw new OidcError("validation", "the SET's jti is not the one it was delivered under");
        }
        var events = Map(payload.GetValueOrDefault("events"));
        if (events == null || events.Count == 0) throw new OidcError("validation", "the SET carries no events");
        // The cut-off of a retried removal: the SET's iat, or its arrival.
        var issued = DateTime.UtcNow;
        DateTime? iatTime = null;
        if (payload.GetValueOrDefault("iat") is byte or short or int or long or float or double or decimal)
        {
            var seconds = Convert.ToDouble(payload["iat"], System.Globalization.CultureInfo.InvariantCulture);
            if (seconds > 0 && seconds < 253_402_300_799) issued = (iatTime = DateTimeOffset.FromUnixTimeMilliseconds((long)(seconds * 1000)).UtcDateTime).Value;
        }
        // Every token-removing event of the SET, so that when one fails all of
        // them are retried (removal is idempotent).
        var removals = new List<Retry>();
        foreach (var entry in events)
        {
            if (party == null || !RevokesTokens(entry.Key)) continue;
            var body = Map(entry.Value);
            var id = payload.GetValueOrDefault("sub_id") ?? body?.GetValueOrDefault("subject");
            removals.Add(new Retry(entry.Key, Events.SubjectOf(id, Convert.ToString(config["issuer"])!), endOn.Contains(entry.Key), issued) { Key = jti + "\u0000" + entry.Key });
        }
        foreach (var entry in events)
        {
            var eventType = entry.Key;
            var eventBody = Map(entry.Value);
            var subId = payload.GetValueOrDefault("sub_id") ?? eventBody?.GetValueOrDefault("subject");
            var subject = Events.SubjectOf(subId, Convert.ToString(config["issuer"])!);
            var sessions = SessionsFor(eventType, subject);
            var ends = endOn.Contains(eventType) && sessions.Count > 0;
            var signal = new Dictionary<string, object?>
            {
                ["type"] = eventType,
                ["payload"] = eventBody ?? new Dictionary<string, object?>(),
                ["subject"] = subject,
                ["jti"] = jti,
                ["sessions"] = sessions,
                ["ended"] = ends,
            };
            if (party != null && RevokesTokens(eventType))
            {
                try
                {
                    signal["cacheEntriesRemoved"] = RemoveCachedTokens(jti + "\u0000" + eventType, eventType, subject, endOn.Contains(eventType));
                }
                catch (Exception err)
                {
                    // Not handled: the SET is neither acknowledged nor refused,
                    // so the transmitter delivers it again and the removal is
                    // tried again. Removing is idempotent.
                    NoteLaterUnread(removals, jti + "\u0000" + eventType);
                    throw new NotHandledYet("removing the cached tokens for " + eventType + " failed: " + err.Message, err, removals, iatTime);
                }
            }
            if (payload.GetValueOrDefault("iat") is byte or short or int or long or float or double or decimal) signal["iat"] = payload["iat"];
            if (payload.GetValueOrDefault("txn") is string txn) signal["txn"] = txn;
            if (ends)
            {
                // The library's own removals first, so the sessions are ended
                // whatever the application's callback does; a callback that
                // throws is logged, and the SET is still acknowledged.
                var removed = new List<string>();
                foreach (var localId in sessions)
                {
                    // The store first: when it fails, the session is still
                    // tracked for the redelivery. The ones already removed
                    // have left the index, so a redelivery would never name
                    // them: the callback is told about them now.
                    try
                    {
                        party?.EndSession(localId);
                    }
                    catch (Exception err)
                    {
                        if (removed.Count > 0)
                        {
                            signal["sessions"] = removed;
                            try
                            {
                                onEnd(removed, signal);
                            }
                            catch (Exception thrown)
                            {
                                log.Error("ssf: onEndSessions threw for " + eventType + " (the sessions removed before a failure): " + thrown.Message);
                            }
                        }
                        NoteLaterUnread(removals, jti + "\u0000" + eventType);
                        throw new NotHandledYet("ending session " + localId + " failed: " + err.Message, err, removals, iatTime);
                    }
                    removed.Add(localId);
                    var gone = index.Remove(localId);
                    if (gone != null)
                    {
                        try
                        {
                            SubjectGone(gone);
                        }
                        catch (Exception err)
                        {
                            log.Warn("ssf: Remove Subject failed: " + err.Message);
                        }
                    }
                }
                try
                {
                    onEnd(sessions, signal);
                }
                catch (Exception err)
                {
                    log.Error("ssf: onEndSessions threw for " + eventType + " (the sessions are ended and SET " + jti + " is still acknowledged): " + err.Message);
                }
            }
            var called = new List<Action<Dictionary<string, object?>>>();
            lock (handlers)
            {
                if (handlers.TryGetValue(eventType, out var typed)) called.AddRange(typed);
                if (handlers.TryGetValue("*", out var star)) called.AddRange(star);
            }
            foreach (var handler in called)
            {
                try
                {
                    handler(signal);
                }
                catch (Exception err)
                {
                    log.Error("ssf: a handler for " + eventType + " threw (SET " + jti + " is still acknowledged): " + err.Message);
                }
            }
        }
    }

    /// <summary>
    /// The events that remove the relying party's cached tokens of the sessions they name, through
    /// its <see cref="RelyingParty.SessionStore"/>, so every process sharing that store sees it:
    /// CAEP <c>session-revoked</c>, <c>credential-change</c> and <c>token-claims-change</c> (the
    /// next request signs in again), and RISC <c>sessions-revoked</c>, <c>account-disabled</c>,
    /// <c>account-purged</c>, <c>credential-compromise</c> and <c>identifier-changed</c>. Only with
    /// <see cref="Builder.WithRelyingParty"/>. Whether the sessions end (their cache entries removed,
    /// and <see cref="RelyingParty.DecideSession"/> denying them) is still <see cref="Builder.WithEndOn"/>'s
    /// list; for an event not in it only the tokens go, and decisions are unchanged.
    /// </summary>
    public static readonly IReadOnlyList<string> TokenRemovingEvents = new[]
    {
        Events.Event["sessionRevoked"], Events.Event["credentialChange"], Events.Event["tokenClaimsChange"],
        Events.Event["sessionsRevoked"], Events.Event["accountDisabled"], Events.Event["accountPurged"],
        Events.Event["credentialCompromise"], Events.Event["identifierChanged"],
    };

    static bool RevokesTokens(string eventType) => TokenRemovingEvents.Contains(eventType);

    // A SET that was valid and could not be acted on yet: neither acknowledged
    // nor refused.
    sealed class NotHandledYet : Exception
    {
        public NotHandledYet(string message, Exception inner, List<Retry> retries, DateTime? iat) : base(message, inner)
        {
            Retries = retries;
            Iat = iat;
        }

        public List<Retry> Retries { get; }

        // The SET's iat, when it carries one.
        public DateTime? Iat { get; }
    }

    // A session-revoked that names the provider session removes that session
    // only; without one, and for every other event, every session of the
    // person (by subject, and by email when the event names one).
    // The sessions end (in every process sharing the store) only for an event
    // in the endOn list; for any other, only their tokens go.
    // The events after the one that failed never ran their passes: each is
    // given a capture with its lists unread, so past the window the first
    // readable listing is its capture, as for a list the failing event could
    // not read.
    void NoteLaterUnread(List<Retry> removals, string failedKey)
    {
        var at = removals.FindIndex(item => item.Key == failedKey);
        for (var i = at + 1; at >= 0 && i < removals.Count; i++)
        {
            var item = removals[i];
            if (item.Key == null) continue;
            var person = item.Subject.GetValueOrDefault("person") as string;
            var email = item.Subject.GetValueOrDefault("email") as string;
            if (Events.Event["sessionRevoked"] == item.EventType && item.Subject.GetValueOrDefault("idpSession") is string idp && idp.Length > 0)
            {
                party!.NoteRemovalUnread(item.Key, null, idp, null);
                continue;
            }
            party!.NoteRemovalUnread(item.Key, person, null, email);
        }
    }

    int RemoveCachedTokens(string? eventKey, string eventType, Dictionary<string, object?> subject, bool endSessions, DateTime? createdAtOrBefore = null)
    {
        var person = subject.GetValueOrDefault("person") as string;
        var email = subject.GetValueOrDefault("email") as string;
        if (Events.Event["sessionRevoked"] == eventType && subject.GetValueOrDefault("idpSession") is string idp && idp.Length > 0)
        {
            return party!.RemoveSessionsOf(eventKey, null, idp, null, endSessions, createdAtOrBefore);
        }
        if (string.IsNullOrEmpty(person) && string.IsNullOrEmpty(email)) return 0;
        return party!.RemoveSessionsOf(eventKey, person, null, email, endSessions, createdAtOrBefore);
    }

    // ---- When a removal keeps failing ------------------------------------
    //
    // A SET whose removal fails is left unacknowledged, so the transmitter
    // delivers it again, for RedeliveryWindow from its first failure. After
    // that it is refused (a transmitter would otherwise hold it forever), and
    // the removal moves to a bounded local list retried at every poll, within
    // a budget, in rotation. A retried removal ends only sessions created at
    // or before the SET's iat (or its arrival) plus RetrySkew, so a person who
    // signed in again after the event keeps that session.
    internal TimeSpan RedeliveryWindow { get; set; } = TimeSpan.FromMinutes(15);
    internal static readonly TimeSpan RetrySkew = TimeSpan.FromSeconds(60);
    internal int FailureBound { get; set; } = 10_000;
    internal const int RetryBound = 10_000;
    internal const int RetryBudgetEntries = 100;
    internal static readonly TimeSpan RetryBudgetTime = TimeSpan.FromSeconds(2);

    // Issued: the SET's iat, or its arrival when it has none. The cut-off is
    // min(Issued, the first failure's arrival) + RetrySkew.
    internal sealed record Retry(string EventType, Dictionary<string, object?> Subject, bool EndSessions, DateTime Issued)
    {
        // The SET's jti and the event type: what the token store keys this
        // event's captures by.
        public string? Key { get; init; }
        public DateTime Cutoff { get; init; } = Issued + RetrySkew;
        // Past it the retry is dropped, with one log line: an entry this
        // process still cannot open after so long is left to its lifetime.
        // Set when it joins the retry list.
        public DateTime Deadline { get; init; } = DateTime.MaxValue;
    }

    // How long after its first failure a removal is retried: the redelivery
    // window, plus the absolute lifetime of a cached session (30 days when it
    // is off), plus RetrySkew. A retry never outlives the tokens it covers.
    internal TimeSpan? RetryDeadlineOverride { get; set; }

    internal TimeSpan RetryDeadline
    {
        get
        {
            if (RetryDeadlineOverride is { } given) return given;
            var lifetime = party?.CacheAbsoluteLifetime ?? TimeSpan.Zero;
            if (lifetime <= TimeSpan.Zero) lifetime = TimeSpan.FromDays(30);
            return RedeliveryWindow + lifetime + RetrySkew;
        }
    }

    readonly object retryGate = new();
    // jti -> the first failure; its order, to drop the oldest at the bound;
    // and the jtis dropped that way (a failure of one is past the window).
    // Each order holds a node per jti, taken out when the jti settles, so
    // neither grows past its map nor evicts a jti still held.
    readonly Dictionary<string, (DateTime At, LinkedListNode<string> Node)> firstFailure = new(StringComparer.Ordinal);
    readonly LinkedList<string> failureOrder = new();
    readonly Dictionary<string, (DateTime At, LinkedListNode<string> Node)> evicted = new(StringComparer.Ordinal);
    readonly LinkedList<string> evictedOrder = new();
    readonly LinkedList<Retry> retries = new();
    // Logged once when a poll's budget runs out; again only after the list
    // has emptied.
    bool budgetLogged;

    internal List<Retry> RetrySnapshot()
    {
        lock (retryGate) return retries.ToList();
    }

    internal int RetryCount
    {
        get
        {
            lock (retryGate) return retries.Count;
        }
    }

    // True while the SET is still within its window (leave it unacknowledged).
    bool WithinWindow(string jti, DateTime now, out DateTime first)
    {
        lock (retryGate)
        {
            first = now;
            if (evicted.TryGetValue(jti, out var then))
            {
                first = then.At;
                return false;
            }
            if (!firstFailure.TryGetValue(jti, out var held))
            {
                first = now;
                firstFailure[jti] = (now, failureOrder.AddLast(jti));
                while (firstFailure.Count > FailureBound && failureOrder.First is { } oldest)
                {
                    failureOrder.RemoveFirst();
                    if (!firstFailure.Remove(oldest.Value, out var gone)) continue;
                    evicted[oldest.Value] = (gone.At, evictedOrder.AddLast(oldest.Value));
                    while (evicted.Count > 10_000 && evictedOrder.First is { } older)
                    {
                        evictedOrder.RemoveFirst();
                        evicted.Remove(older.Value);
                    }
                }
                return true;
            }
            first = held.At;
            return now - first < RedeliveryWindow;
        }
    }

    void Settled(string jti)
    {
        lock (retryGate)
        {
            if (firstFailure.Remove(jti, out var failed)) failureOrder.Remove(failed.Node);
            if (evicted.Remove(jti, out var gone)) evictedOrder.Remove(gone.Node);
        }
    }

    internal int FailureOrderCount
    {
        get
        {
            lock (retryGate) return failureOrder.Count + evictedOrder.Count;
        }
    }

    internal void KeepForRetry(IEnumerable<Retry> items)
    {
        var dropped = 0;
        var forget = new List<string>();
        lock (retryGate)
        {
            foreach (var item in items)
            {
                retries.AddLast(item.Deadline == DateTime.MaxValue ? item with { Deadline = DateTime.UtcNow + RetryDeadline } : item);
                while (retries.Count > RetryBound)
                {
                    if (retries.First!.Value.Key is { } key) forget.Add(key);
                    retries.RemoveFirst();
                    dropped++;
                }
            }
        }
        // A dropped retry's capture goes with it.
        foreach (var key in forget) party?.ForgetRemovalCapture(key);
        if (dropped > 0) log.Error("ssf: the local retry list is full; dropped the oldest " + dropped + " removal(s)");
    }

    // A retried removal that succeeded: the tracked sessions it names (created
    // at or before its cut-off; an unknown time is covered) end as they would
    // have, with Remove Subject, and the application is told.
    void EndRetried(Retry item)
    {
        var sessions = SessionsFor(item.EventType, item.Subject)
            .Where(localId => index.CreatedAt(localId) is not DateTime created || created <= item.Cutoff)
            .ToList();
        if (sessions.Count == 0) return;
        foreach (var localId in sessions)
        {
            party?.EndSession(localId);
            var gone = index.Remove(localId);
            if (gone == null) continue;
            try
            {
                SubjectGone(gone);
            }
            catch (Exception err)
            {
                log.Warn("ssf: Remove Subject failed: " + err.Message);
            }
        }
        var signal = new Dictionary<string, object?>
        {
            ["type"] = item.EventType,
            ["payload"] = new Dictionary<string, object?>(),
            ["subject"] = item.Subject,
            ["sessions"] = sessions,
            ["ended"] = true,
            ["retried"] = true,
        };
        try
        {
            onEnd(sessions, signal);
        }
        catch (Exception err)
        {
            log.Error("ssf: onEndSessions threw for a retried " + item.EventType + " (the sessions are ended): " + err.Message);
        }
    }

    // At each poll: at most RetryBudgetEntries removals or RetryBudgetTime,
    // from the front; a failure goes to the back, so every entry has its turn.
    void RetryRemovals()
    {
        if (party == null) return;
        var started = System.Diagnostics.Stopwatch.StartNew();
        for (var done = 0; ; done++)
        {
            if (done >= RetryBudgetEntries || started.Elapsed >= RetryBudgetTime)
            {
                bool first;
                lock (retryGate)
                {
                    first = retries.Count > 0 && !budgetLogged;
                    if (first) budgetLogged = true;
                }
                if (first) log.Warn("ssf: the retry budget of a poll ran out with removals still waiting; the rest are tried at the next polls");
                return;
            }
            Retry? item;
            lock (retryGate)
            {
                if (retries.First == null)
                {
                    budgetLogged = false;
                    return;
                }
                item = retries.First.Value;
                retries.RemoveFirst();
            }
            if (DateTime.UtcNow > item.Deadline)
            {
                log.Warn("ssf: a removal for a " + item.EventType + " event was dropped after " + RetryDeadline + " of retries; a session this process cannot read is left to its lifetime");
                if (item.Key != null) party.ForgetRemovalCapture(item.Key);
                continue;
            }
            try
            {
                RemoveCachedTokens(item.Key, item.EventType, item.Subject, item.EndSessions, item.Cutoff);
                if (item.EndSessions) EndRetried(item);
            }
            catch (Exception)
            {
                // Quiet: the refusal and the budget line already said so;
                // it goes to the back, so every entry has its turn.
                lock (retryGate) retries.AddLast(item);
            }
        }
    }

    List<string> SessionsFor(string eventType, Dictionary<string, object?> subject)
    {
        if (Events.Event["verification"] == eventType || Events.Event["streamUpdated"] == eventType) return new List<string>();
        // Only a session-revoked narrows to the session the subject names; an
        // account-wide event ends every session of the person, even when its
        // subject also names one session.
        var idp = subject.GetValueOrDefault("idpSession") as string;
        if (!string.IsNullOrEmpty(idp) && Events.Event["sessionRevoked"] == eventType) return index.ByIdpSession(idp);
        if (subject.GetValueOrDefault("person") is string person) return index.ByPerson(person);
        if (subject.GetValueOrDefault("email") is string email) return index.ByEmail(email);
        // Naming only a provider session, an account-wide event ends every
        // session of its owners.
        if (!string.IsNullOrEmpty(idp)) return index.ByOwnersOfIdpSession(idp);
        return new List<string>();
    }

    public void Verify(string? state)
    {
        var endpoint = config?.GetValueOrDefault("verification_endpoint");
        if (endpoint is not string url) throw new OidcError("ssf", "the transmitter publishes no verification_endpoint");
        var body = new Dictionary<string, object?> { ["stream_id"] = stream!.GetValueOrDefault("stream_id") };
        if (!string.IsNullOrEmpty(state)) body["state"] = state;
        var answer = Call("POST", url, body);
        if (answer.Status != 200 && answer.Status != 204) throw new OidcError("ssf", "verification answered " + answer.Status);
    }

    Dictionary<string, object?> Discover()
    {
        var urls = Discovery.WellKnownUrls(transmitter, "ssf-configuration");
        var last = new OidcError("ssf", "no transmitter configuration at " + string.Join(" or ", urls));
        for (var i = 0; i < urls.Count; i++)
        {
            var url = urls[i];
            var answer = Call("GET", url, null);
            var doc = Map(answer.Json);
            if (answer.Status == 404 && i < urls.Count - 1) continue;
            if (answer.Status != 200 || doc == null || !Text(doc.GetValueOrDefault("configuration_endpoint")) || !Text(doc.GetValueOrDefault("jwks_uri")))
            {
                last = new OidcError("ssf", url + " answered " + answer.Status + " without a usable transmitter configuration");
                continue;
            }
            if (Jsons.List(doc.GetValueOrDefault("delivery_methods_supported")) is { } methods && methods.Count > 0 && !methods.Contains(PollMethod))
            {
                throw new OidcError("ssf", "the transmitter does not offer poll delivery (RFC 8936)");
            }
            return doc;
        }
        throw last;
    }

    List<Dictionary<string, object?>> Jwks(bool force)
    {
        if (!force && keys.Count > 0 && (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0) - keysAt < 3600) return keys;
        var answer = Call("GET", Convert.ToString(config!.GetValueOrDefault("jwks_uri"))!, null);
        var raw = Map(answer.Json) == null ? null : Jsons.List(Map(answer.Json)!.GetValueOrDefault("keys"));
        if (answer.Status != 200 || raw == null) throw new OidcError("ssf", "the transmitter's JWKS answered " + answer.Status);
        var parsed = new List<Dictionary<string, object?>>();
        foreach (var item in raw)
        {
            var jwk = Map(item);
            if (jwk != null) parsed.Add(jwk);
        }
        keys = parsed;
        keysAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        return keys;
    }

    Dictionary<string, object?> EnsureStream()
    {
        var endpoint = Convert.ToString(config!.GetValueOrDefault("configuration_endpoint"))!;
        var listed = Call("GET", endpoint, null);
        if (listed.Status == 200)
        {
            var all = Jsons.List(listed.Json) ?? (listed.Json == null ? new List<object?>() : new List<object?> { listed.Json });
            foreach (var item in all)
            {
                var candidate = Map(item);
                var delivery = candidate == null ? null : Map(candidate.GetValueOrDefault("delivery"));
                if (candidate != null && delivery != null && PollMethod.Equals(delivery.GetValueOrDefault("method")) && Text(candidate.GetValueOrDefault("stream_id")))
                {
                    return WithRequestedEvents(candidate, endpoint);
                }
            }
        }
        else if (listed.Status != 404)
        {
            throw new OidcError("ssf", "listing the streams at " + endpoint + " answered " + listed.Status + ": " + Clip(listed.Json));
        }
        var body = new Dictionary<string, object?>
        {
            ["delivery"] = new Dictionary<string, object?> { ["method"] = PollMethod },
            ["events_requested"] = eventsRequested,
        };
        if (!string.IsNullOrEmpty(description)) body["description"] = description;
        var created = Call("POST", endpoint, body);
        var made = Map(created.Json);
        if ((created.Status != 200 && created.Status != 201) || made == null || !Text(made.GetValueOrDefault("stream_id")))
        {
            throw new OidcError("ssf", "creating a stream at " + endpoint + " answered " + created.Status + ": " + Clip(created.Json));
        }
        return made;
    }

    Answer Call(string method, string url, object? body)
    {
        var requestHeaders = new Dictionary<string, string> { ["accept"] = "application/json" };
        if (headers != null)
        {
            foreach (var entry in headers()) requestHeaders[entry.Key] = entry.Value;
        }
        byte[]? payload = null;
        if (body != null)
        {
            requestHeaders["content-type"] = "application/json";
            payload = Encoding.UTF8.GetBytes(Jsons.Write(body));
        }
        Http.Result answer;
        if (party != null)
        {
            // The relying party's client-credentials token, DPoP-bound when it uses DPoP: every call
            // to the transmitter then carries a proof (with ath), and a use_dpop_nonce 401 is
            // retried once with the nonce.
            var token = party.ClientCredentials(partyScope).AccessToken;
            answer = party.ResourceRequest(method, url, requestHeaders, payload, token, "ssf", tlsGiven ? tls : null);
        }
        else
        {
            answer = Http.Send(url, method, requestHeaders, payload, tls, "ssf");
        }
        object? parsed = null;
        if (!string.IsNullOrEmpty(answer.Body))
        {
            try
            {
                parsed = Jsons.Read(answer.Body);
            }
            catch (ArgumentException)
            {
                parsed = answer.Body;
            }
        }
        return new Answer(answer.Status, parsed);
    }

    static string Clip(object? value)
    {
        string text;
        try
        {
            text = Jsons.Write(value);
        }
        catch (Exception)
        {
            text = Convert.ToString(value) ?? "";
        }
        return text.Length > 300 ? text[..300] : text;
    }

    static Dictionary<string, object?>? Map(object? value) => Jsons.Map(value);

    static List<string> Strings(object? value)
    {
        if (Jsons.List(value) is { } items) return items.Select(item => Convert.ToString(item) ?? "").ToList();
        if (value == null) return new List<string>();
        return new List<string> { Convert.ToString(value)! };
    }

    static bool Text(object? value) => value is string text && text.Length > 0;

    readonly record struct Answer(int Status, object? Json);

    public interface Log
    {
        void Info(string message);
        void Warn(string message);
        void Error(string message);
    }

    sealed class PrintLog : Log
    {
        public void Info(string message) => Console.WriteLine(message);
        public void Warn(string message) => Console.WriteLine(message);
        public void Error(string message) => Console.WriteLine(message);
    }

    Dictionary<string, object?> WithRequestedEvents(Dictionary<string, object?> current, string endpoint)
    {
        if (!wantsEvents) return current;
        var requested = Jsons.List(current.GetValueOrDefault("events_requested"));
        var have = requested ?? Jsons.List(current.GetValueOrDefault("events_delivered"));
        if (have == null) return current;
        var names = have.Select(item => Convert.ToString(item) ?? "").ToList();
        var missing = eventsRequested.Where(item => !names.Contains(item)).ToList();
        if (missing.Count == 0) return current;
        var body = new Dictionary<string, object?>
        {
            ["stream_id"] = current.GetValueOrDefault("stream_id"),
            ["events_requested"] = names.Concat(missing).Cast<object?>().ToList(),
        };
        try
        {
            var updated = Call("PATCH", endpoint, body);
            var parsed = Map(updated.Json);
            if (updated.Status == 200 && parsed != null && Convert.ToString(parsed.GetValueOrDefault("stream_id")) == Convert.ToString(current.GetValueOrDefault("stream_id")))
            {
                if (parsed.GetValueOrDefault("delivery") == null && current.GetValueOrDefault("delivery") != null)
                {
                    parsed["delivery"] = current["delivery"];
                }
                return parsed;
            }
            log.Warn("ssf: adding " + string.Join(", ", missing) + " to stream " + current.GetValueOrDefault("stream_id") + " answered " + updated.Status + ": " + Clip(updated.Json));
        }
        catch (Exception err)
        {
            log.Warn("ssf: adding " + string.Join(", ", missing) + " to stream " + current.GetValueOrDefault("stream_id") + " failed: " + err.Message);
        }
        return current;
    }

#if IYA_PEP
    void PolicyEvent(Dictionary<string, object?> signal)
    {
        var target = party?.Pep();
        if (target == null) return;
        var payload = signal.GetValueOrDefault("payload");
        try
        {
            var node = payload == null ? JNode.Object() : JNode.Parse(Jsons.Write(payload)) ?? JNode.Object();
            target.OnPolicyEvent(node);
        }
        catch (Exception err)
        {
            log.Warn("ssf: handing pep-policies-changed to the PEP failed: " + err.Message);
        }
    }

    void RememberPepStream(Dictionary<string, object?> current)
    {
        if (!wantsEvents) return;
        var delivered = ContainsPolicy(current.GetValueOrDefault("events_delivered"));
        var requested = ContainsPolicy(current.GetValueOrDefault("events_requested"));
        var carried = delivered ?? requested is null or true;
        pepStream = carried ? EventStream.Requested : EventStream.Excluded;
    }

    void ReportPepDown() => ReportPep(EventStream.Down);

    void ReportPepStream() => ReportPep(pepStream);

    void ReportPep(EventStream? state)
    {
        if (!wantsEvents || state == null) return;
        var target = party?.Pep();
        if (target == null) return;
        try
        {
            target.SetEventStream(state);
        }
        catch (Exception err)
        {
            log.Warn("ssf: reporting the PEP's stream failed: " + err.Message);
        }
    }

    void ApplicationAdded()
    {
        if (!addSubjects || !wantsEvents) return;
        var application = PepWiring.ApplicationOf(party?.Pep());
        if (application.Length == 0) return;
        var where = SubjectEndpoint("add_subject_endpoint");
        if (where == null) return;
        SubjectCall(where.Value.Endpoint, new Dictionary<string, object?>
        {
            ["stream_id"] = where.Value.StreamId,
            ["subject"] = new Dictionary<string, object?> { ["format"] = "opaque", ["id"] = application },
            ["verified"] = true,
        }, "Add Subject (opaque) for the application on stream " + where.Value.StreamId);
    }
#else
    // Without the embedded PEP (-p:IyaPep=true) there is no PEP to tell
    // about the stream, and the application is not a subject of it.
    void RememberPepStream(Dictionary<string, object?> current)
    {
    }

    void ReportPepDown()
    {
    }

    void ReportPepStream()
    {
    }

    void ApplicationAdded()
    {
    }
#endif

    void SubjectAdded(IReadOnlyDictionary<string, object?> session)
    {
        if (!addSubjects) return;
        lock (addedGate) SubjectAddedHeld(session);
    }

    void SubjectAddedHeld(IReadOnlyDictionary<string, object?> session)
    {
        var where = SubjectEndpoint("add_subject_endpoint");
        if (where == null) return;
        var subject = SubjectOfSession(session);
        if (subject == null) return;
        var key = SubjectKey(subject);
        if (added.Contains(key)) return;
        if (SubjectCall(where.Value.Endpoint, new Dictionary<string, object?>
        {
            ["stream_id"] = where.Value.StreamId,
            ["subject"] = subject,
            ["verified"] = true,
        }, "Add Subject (" + subject.GetValueOrDefault("format") + ") for a signed-in person on stream " + where.Value.StreamId))
        {
            added.Add(key);
        }
    }

    void SubjectGone(IReadOnlyDictionary<string, object?> session)
    {
        if (!addSubjects) return;
        lock (addedGate) SubjectGoneHeld(session);
    }

    void SubjectGoneHeld(IReadOnlyDictionary<string, object?> session)
    {
        var subject = SubjectOfSession(session);
        if (subject == null) return;
        var key = SubjectKey(subject);
        if (!added.Contains(key)) return;
        foreach (var other in index.Live())
        {
            var still = SubjectOfSession(other);
            if (still != null && SubjectKey(still) == key) return;
        }
        var where = SubjectEndpoint("remove_subject_endpoint");
        if (where == null) return;
        added.Remove(key);
        SubjectCall(where.Value.Endpoint, new Dictionary<string, object?>
        {
            ["stream_id"] = where.Value.StreamId,
            ["subject"] = subject,
        }, "Remove Subject (" + subject.GetValueOrDefault("format") + ") for a signed-out person on stream " + where.Value.StreamId);
    }

    (string Endpoint, string StreamId)? SubjectEndpoint(string name)
    {
        if (!running || config == null || stream == null) return null;
        if (config.GetValueOrDefault(name) is not string endpoint || endpoint.Length == 0) return null;
        var streamId = Convert.ToString(stream.GetValueOrDefault("stream_id"));
        if (string.IsNullOrEmpty(streamId)) return null;
        return (endpoint, streamId);
    }

    Dictionary<string, object?>? SubjectOfSession(IReadOnlyDictionary<string, object?> session)
    {
        if (config == null) return null;
        var issuer = Convert.ToString(config.GetValueOrDefault("issuer")) ?? "";
        if (session.GetValueOrDefault("person") is string person && person.Length > 0)
        {
            if (issuer.Length == 0) return null;
            return new Dictionary<string, object?> { ["format"] = "iss_sub", ["iss"] = issuer, ["sub"] = person };
        }
        if (session.GetValueOrDefault("email") is string email && email.Length > 0)
        {
            return new Dictionary<string, object?> { ["email"] = email.ToLowerInvariant(), ["format"] = "email" };
        }
        return null;
    }

    bool SubjectCall(string endpoint, Dictionary<string, object?> body, string what)
    {
        try
        {
            var answer = Call("POST", endpoint, body);
            if (answer.Status is 200 or 201 or 204) return true;
            log.Warn("ssf: " + what + " answered " + answer.Status + ": " + Clip(answer.Json));
        }
        catch (Exception err)
        {
            log.Warn("ssf: " + what + " failed: " + err.Message);
        }
        return false;
    }

    static string SubjectKey(Dictionary<string, object?> subject)
    {
        var ordered = new Dictionary<string, object?>();
        foreach (var key in subject.Keys.OrderBy(item => item, StringComparer.Ordinal)) ordered[key] = subject[key];
        return Jsons.Write(ordered);
    }

#if IYA_PEP
    static bool? ContainsPolicy(object? items)
    {
        var list = Jsons.List(items);
        if (list == null) return null;
        return list.Any(item => Convert.ToString(item) == Pep.PoliciesChangedEvent);
    }
#endif

    static bool SubjectsOn(RelyingParty? relyingParty)
    {
        if (relyingParty == null) return true;
        var ssf = Jsons.Map(relyingParty.ConfigMap.GetValueOrDefault("ssf"));
        if (ssf == null) return true;
        return ssf.GetValueOrDefault("addSubjects") is not false;
    }

    public sealed class Builder
    {
        internal string Transmitter { get; }
        internal Action<IReadOnlyList<string>, Dictionary<string, object?>>? OnEnd { get; }
        internal Dictionary<string, string>? Tls { get; private set; }
        internal Func<IReadOnlyDictionary<string, string>>? Headers { get; private set; }
        internal IReadOnlyList<string>? EventsRequested { get; private set; }
        internal IReadOnlyList<string>? EndOn { get; private set; }
        internal SessionIndex? Index { get; private set; }
        internal string? Description { get; private set; }
        internal long PollIntervalMs { get; private set; } = 5000;
        internal int MaxEvents { get; private set; } = 50;
        internal Log? Logger { get; private set; }
        internal RelyingParty? Party { get; private set; }
        internal string PartyScope { get; private set; } = "ssf.manage";

        internal Builder(string transmitter, Action<IReadOnlyList<string>, Dictionary<string, object?>> onEnd)
        {
            Transmitter = transmitter;
            OnEnd = onEnd;
        }

        public Builder WithTls(Dictionary<string, string> value) { Tls = value; return this; }
        public Builder WithHeaders(Func<IReadOnlyDictionary<string, string>> value) { Headers = value; return this; }
        public Builder WithEventsRequested(IReadOnlyList<string> value) { EventsRequested = value; return this; }
        public Builder WithEndOn(IReadOnlyList<string> value) { EndOn = value; return this; }
        public Builder WithSessionIndex(SessionIndex value) { Index = value; return this; }
        public Builder WithDescription(string value) { Description = value; return this; }
        public Builder WithPollIntervalMs(long value) { PollIntervalMs = value <= 0 ? 5000 : value; return this; }
        public Builder WithMaxEvents(int value) { MaxEvents = value <= 0 ? 50 : value; return this; }
        public Builder WithLog(Log value) { Logger = value; return this; }

        /// <summary>
        /// Calls the transmitter with the relying party's client-credentials token for
        /// <paramref name="scope"/>, with a DPoP proof on every call when the relying party uses
        /// DPoP. The relying party's <c>tlsCa</c> is used unless <see cref="WithTls"/> sets
        /// another. A session the receiver ends, or <see cref="SignalsReceiver.Untrack"/> removes,
        /// is also removed from the relying party's session token cache.
        /// </summary>
        public Builder WithRelyingParty(RelyingParty value, string scope = "ssf.manage")
        {
            Party = value;
            PartyScope = string.IsNullOrEmpty(scope) ? "ssf.manage" : scope;
            return this;
        }
        public SignalsReceiver Build() => new(this);
    }
}
