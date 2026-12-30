// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace IyaSec.Oidc;

/// <summary>
/// The tokens of one completed sign-in, kept under the application's session identifier.
/// <see cref="ToString"/> names no token.
/// </summary>
[DebuggerDisplay("{ToString(),nq}")]
public sealed class SessionTokens
{
    /// <summary>The ID token's <c>sub</c>; a refreshed ID token must name the same subject.</summary>
    public string Subject { get; set; } = "";
    /// <summary>The access token.</summary>
    public string AccessToken { get; set; } = "";
    /// <summary><c>Bearer</c>, or <c>DPoP</c> when the access token is bound to this relying party's DPoP key.</summary>
    public string TokenType { get; set; } = "";
    /// <summary>The refresh token, when the provider issued one.</summary>
    public string? RefreshToken { get; set; }
    /// <summary>The latest ID token.</summary>
    public string IdToken { get; set; } = "";
    /// <summary>When the access token expires (UTC), when the provider said.</summary>
    public DateTime? ExpiresAt { get; set; }
    /// <summary>The granted scope, when the provider said.</summary>
    public string? Scope { get; set; }
    /// <summary>The provider's session id (the ID token's <c>sid</c>), which a CAEP <c>session-revoked</c> names.</summary>
    public string? Sid { get; set; }
    /// <summary>The ID token's <c>email</c>, which a RISC event may name the person by.</summary>
    public string? Email { get; set; }
    /// <summary>When the sign-in was first kept (UTC). The absolute lifetime counts from here.</summary>
    public DateTime CreatedAt { get; set; }
    /// <summary>When the session was last read (UTC, written back at most once a minute). The idle timeout counts from here.</summary>
    public DateTime LastUsedAt { get; set; }
    /// <summary>
    /// The entry's version: a fresh random number at every write of new tokens (never a counter,
    /// so a session signed out and signed in again under the same id never repeats a version a
    /// refresh in flight still holds); compare-and-set is against it.
    /// </summary>
    public long Version { get; set; }
    /// <summary>
    /// The sign-in marker: a random number set once, when the sign-in is first written, and kept
    /// by every later write of it (a touch, a refresh, a re-seal under a new key). The store keeps
    /// a copy beside the entry, readable without its key, so a removal can tell an entry it cannot
    /// open from a newer sign-in.
    /// </summary>
    public long Generation { get; set; }

    /// <summary>A copy.</summary>
    public SessionTokens Copy() => (SessionTokens)MemberwiseClone();

    /// <summary>
    /// A new random version: 53 bits (exact in a JSON number read as a double, as a store in
    /// another language may), never 0.
    /// </summary>
    public static long NewVersion()
    {
        Span<byte> bytes = stackalloc byte[8];
        while (true)
        {
            RandomNumberGenerator.Fill(bytes);
            var version = BitConverter.ToInt64(bytes) & ((1L << 53) - 1);
            if (version != 0) return version;
        }
    }

    /// <summary>Names the subject and the token type, never a token.</summary>
    public override string ToString() =>
        "SessionTokens(subject=" + Subject + ", tokenType=" + TokenType + ", accessToken=[redacted], refreshToken=" +
        (RefreshToken == null ? "none" : "[redacted]") + ", idToken=[redacted], version=" + Version + ")";

    internal byte[] ToJson()
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("sub", Subject);
            writer.WriteString("at", AccessToken);
            writer.WriteString("tt", TokenType);
            if (RefreshToken != null) writer.WriteString("rt", RefreshToken);
            writer.WriteString("it", IdToken);
            if (ExpiresAt != null) writer.WriteNumber("exp", Millis(ExpiresAt.Value));
            if (Scope != null) writer.WriteString("scope", Scope);
            if (Sid != null) writer.WriteString("sid", Sid);
            if (Email != null) writer.WriteString("email", Email);
            writer.WriteNumber("createdAt", Millis(CreatedAt));
            writer.WriteNumber("lastUsedAt", Millis(LastUsedAt));
            writer.WriteNumber("ver", Version);
            if (Generation != 0) writer.WriteNumber("gen", Generation);
            writer.WriteEndObject();
        }
        // The stream's own buffer is wiped; the caller wipes the copy.
        var output = buffer.ToArray();
        CryptographicOperations.ZeroMemory(buffer.GetBuffer());
        return output;
    }

    internal static SessionTokens? FromJson(ReadOnlySpan<byte> json)
    {
        try
        {
            var reader = new Utf8JsonReader(json);
            using var document = JsonDocument.ParseValue(ref reader);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            var tokens = new SessionTokens
            {
                Subject = Str(root, "sub") ?? "",
                AccessToken = Str(root, "at") ?? "",
                TokenType = Str(root, "tt") ?? "",
                RefreshToken = Str(root, "rt"),
                IdToken = Str(root, "it") ?? "",
                Scope = Str(root, "scope"),
                Sid = Str(root, "sid"),
                Email = Str(root, "email"),
            };
            if (Num(root, "exp") is long exp) tokens.ExpiresAt = DateTimeOffset.FromUnixTimeMilliseconds(exp).UtcDateTime;
            if (Num(root, "createdAt") is long created && created > 0) tokens.CreatedAt = DateTimeOffset.FromUnixTimeMilliseconds(created).UtcDateTime;
            if (Num(root, "lastUsedAt") is long used && used > 0) tokens.LastUsedAt = DateTimeOffset.FromUnixTimeMilliseconds(used).UtcDateTime;
            if (Num(root, "ver") is long ver) tokens.Version = ver;
            if (Num(root, "gen") is long gen) tokens.Generation = gen;
            return tokens;
        }
        catch (JsonException)
        {
            return null;
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    static string? Str(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    static long? Num(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var n) ? n : null;

    static long Millis(DateTime value)
    {
        if (value == default) return 0;
        var utc = value.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(value, DateTimeKind.Utc) : value.ToUniversalTime();
        return new DateTimeOffset(utc).ToUnixTimeMilliseconds();
    }
}

/// <summary>
/// Where a relying party keeps sign-in tokens per session. The default is
/// <see cref="MemorySessionTokenStore"/>; an application that runs several processes gives the
/// relying party a <see cref="ProtectedSessionTokenStore"/> over its own
/// <see cref="ITokenCacheStore"/> (docs/token-cache.md). A store of the application's own that
/// implements only this interface still works: the relying party keys it by the SHA-256 of the
/// session id, keeps its entries as they are (unencrypted, with one warning), checks their
/// lifetimes at read, and compares-and-sets with a get-check-set that is not atomic.
/// </summary>
public interface ISessionTokenStore
{
    /// <summary>The tokens kept for a session, or null.</summary>
    SessionTokens? Get(string sessionId);

    /// <summary>Keeps (or replaces) the tokens for a session.</summary>
    void Set(string sessionId, SessionTokens tokens);

    /// <summary>Forgets a session's tokens. Removing an unknown session does nothing.</summary>
    void Remove(string sessionId);

    /// <summary>
    /// Replaces a session's tokens only when the entry is still at
    /// <paramref name="expectedVersion"/>; <paramref name="next"/> null removes it. True when the
    /// swap happened. The default is a get-check-set, which is NOT atomic; the library's stores
    /// override it.
    /// </summary>
    bool CompareAndSet(string sessionId, long expectedVersion, SessionTokens? next)
    {
        var current = Get(sessionId);
        if (current == null || current.Version != expectedVersion) return false;
        if (next == null) Remove(sessionId);
        else Set(sessionId, next);
        return true;
    }

    /// <summary>
    /// Every session of a subject, of a provider session, or of an email address, in every
    /// process sharing the store: removed when <paramref name="endSessions"/>, otherwise kept with
    /// its tokens taken out (so the next request for a token signs in again); the number found.
    /// The default cannot find sessions that way and finds none.
    /// </summary>
    int RemoveMatching(string? subject, string? providerSession, string? email, bool endSessions = true) => 0;

    /// <summary>
    /// As <see cref="RemoveMatching(string?, string?, string?, bool)"/>, but only sessions created at
    /// or before <paramref name="createdAtOrBefore"/> (a session whose creation time is unknown
    /// counts as covered): what a retried removal uses, so a sign-in after the event survives it.
    /// The default ignores the time, which removes more, never less.
    /// </summary>
    int RemoveMatching(string? subject, string? providerSession, string? email, bool endSessions, DateTime? createdAtOrBefore) =>
        RemoveMatching(subject, providerSession, email, endSessions);
}

/// <summary>
/// A session token store whose entries are AES-256-GCM envelopes (<see cref="TokenCacheEnvelope"/>)
/// in an <see cref="ITokenCacheStore"/>, under HMAC-SHA-256 slot keys, with secondary indexes (by
/// subject, provider session and email, themselves hashed and sealed) so a Shared Signals event
/// removes the right entries in every process sharing the store. Idle and absolute lifetimes are
/// checked at every read; an entry that has expired, does not decrypt or does not authenticate is
/// deleted and read as no session.
/// <para>
/// Without a key provider: over the library's <see cref="MemoryTokenCacheStore"/> a random
/// in-memory key is generated (<see cref="MemoryCacheKeyProvider"/>); over any other store the
/// entries are kept unencrypted (JSON) and one warning is written, naming the key provider option.
/// </para>
/// </summary>
public class ProtectedSessionTokenStore : ISessionTokenStore
{
    const string SessionSpace = "oidc-session";
    const string IndexSpace = "oidc-index";
    const int Attempts = 64;
    static int warned;

    readonly ITokenCacheStore backend;
    readonly ITokenCacheStore indexes;
    readonly ICacheKeyProvider? keys;
    readonly ICacheKeyProvider? indexSeal;
    readonly TokenCacheOptions options;

    /// <summary>
    /// A protected store over <paramref name="store"/>. <paramref name="keys"/> is the key provider
    /// (needed for an encrypted shared store; off unless given); <paramref name="options"/> the
    /// lifetimes; <paramref name="warn"/> where the one warning goes (standard error by default);
    /// <paramref name="indexStore"/> where the secondary indexes go (the same store by default).
    /// An index store must not drop entries on its own: an index entry that goes while its
    /// sessions live hides them from a Shared Signals event. Over a <see cref="MemoryTokenCacheStore"/>
    /// the bound never drops an index entry, and a session it drops is taken out of the indexes.
    /// </summary>
    public ProtectedSessionTokenStore(ITokenCacheStore store, ICacheKeyProvider? keys = null, TokenCacheOptions? options = null,
        Action<string>? warn = null, ITokenCacheStore? indexStore = null)
    {
        backend = store ?? throw new ArgumentNullException(nameof(store));
        warnLog = warn;
        indexes = indexStore ?? store;
        this.options = options ?? new TokenCacheOptions();
        if (keys == null && store is MemoryTokenCacheStore) keys = new MemoryCacheKeyProvider();
        this.keys = keys;
        indexSeal = keys == null ? null : new IndexSealKeys(keys);
        if (store is MemoryTokenCacheStore memory)
        {
            memory.Keep ??= IsIndexSlot;
            memory.Evicted ??= Evicted;
        }
        if (indexes is MemoryTokenCacheStore memoryIndexes) memoryIndexes.Keep ??= IsIndexSlot;
        if (keys == null) Warn(warn, "token cache: the session store is not encrypted; give ProtectedSessionTokenStore a key provider (StaticCacheKeyProvider or DelegateCacheKeyProvider), see docs/token-cache.md");
    }

    /// <summary>True when entries are encrypted.</summary>
    public bool Encrypted => keys != null;

    /// <summary>The lifetimes this store checks.</summary>
    public TokenCacheOptions Options => options;

    static bool IsIndexSlot(string slot) => slot.StartsWith("idx.", StringComparison.Ordinal);

    /// <summary>Writes a warning once per process (or to <paramref name="warn"/> every time).</summary>
    internal static void Warn(Action<string>? warn, string message)
    {
        if (warn != null)
        {
            warn(message);
            return;
        }
        if (Interlocked.Exchange(ref warned, 1) == 0) Console.Error.WriteLine(message);
    }

    /// <inheritdoc />
    public SessionTokens? Get(string sessionId)
    {
        var slot = TokenCacheSlots.Session(keys, sessionId);
        var raw = backend.Get(slot);
        if (raw == null) return null;
        var opened = Decode(slot, raw, out var tokens);
        if (opened == TokenCacheOpen.NoKey)
        {
            // Sealed under a key this process does not hold (yet), or the
            // provider failed: no session here, and the entry is left for
            // the process that can read it.
            return null;
        }
        if (tokens == null)
        {
            // Not authentic under a key that is held, or a legacy plaintext
            // entry under a key: no session, and the entry goes.
            backend.CompareAndSet(slot, raw, null);
            return null;
        }
        var now = DateTime.UtcNow;
        if (options.Expired(tokens.CreatedAt, tokens.LastUsedAt, now))
        {
            if (backend.CompareAndSet(slot, raw, null)) Unindex(slot, tokens);
            return null;
        }
        if (now - tokens.LastUsedAt >= options.TouchInterval)
        {
            // Written back by compare-and-set against what was read, so a
            // touch never overwrites a refresh or brings back a removal.
            tokens.LastUsedAt = now;
            backend.CompareAndSet(slot, raw, Encode(slot, tokens), Expiry(tokens));
        }
        return tokens;
    }

    /// <inheritdoc />
    public void Set(string sessionId, SessionTokens tokens)
    {
        var slot = TokenCacheSlots.Session(keys, sessionId);
        var stored = Stamp(tokens, null);
        var encoded = Encode(slot, stored);
        // Listed first, written second: a session is never in the store
        // without being findable by an event. A listing whose write then fails
        // is a stale one, which a removal skips.
        Index(slot, stored);
        WriteMarker(slot, stored.Generation);
        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            var raw = backend.Get(slot);
            if (!backend.CompareAndSet(slot, raw, encoded, Expiry(stored))) continue;
            // What it replaced leaves the indexes it no longer belongs to.
            if (raw != null && Decode(slot, raw, out var previous) == TokenCacheOpen.Opened && previous != null) UnindexChanged(slot, previous, stored);
            return;
        }
        throw new InvalidOperationException("token cache: the session could not be written (too many concurrent writes)");
    }

    DateTime? Expiry(SessionTokens tokens) => options.ExpiresAt(tokens.CreatedAt, tokens.LastUsedAt);

    /// <inheritdoc />
    public void Remove(string sessionId)
    {
        var slot = TokenCacheSlots.Session(keys, sessionId);
        var raw = backend.Get(slot);
        backend.Remove(slot);
        DropMarker(slot);
        if (raw != null && Decode(slot, raw, out var gone) == TokenCacheOpen.Opened && gone != null) Unindex(slot, gone);
    }

    /// <inheritdoc />
    public bool CompareAndSet(string sessionId, long expectedVersion, SessionTokens? next)
    {
        var slot = TokenCacheSlots.Session(keys, sessionId);
        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            var raw = backend.Get(slot);
            if (raw == null) return false;
            if (Decode(slot, raw, out var current) != TokenCacheOpen.Opened || current == null || current.Version != expectedVersion) return false;
            if (next == null)
            {
                if (!backend.CompareAndSet(slot, raw, null)) continue;
                Unindex(slot, current);
                DropMarker(slot);
                return true;
            }
            var stored = Stamp(next, current);
            // The same sign-in: its marker is kept.
            if (current.Generation != 0) stored.Generation = current.Generation;
            // Listed before it is written, as in Set.
            Index(slot, stored);
            if (stored.Generation != current.Generation) WriteMarker(slot, stored.Generation);
            // A raw entry that changed under the same version is a touch
            // (lastUsedAt): try again against it.
            if (!backend.CompareAndSet(slot, raw, Encode(slot, stored), Expiry(stored))) continue;
            UnindexChanged(slot, current, stored);
            return true;
        }
        return false;
    }

    /// <inheritdoc />
    /// <remarks>
    /// The indexes are read, not emptied: each session is removed first, and only then taken out
    /// of the lists it was found in, so a failure part-way leaves every session still findable.
    /// When a session cannot be removed (the store keeps changing under it, or an index cannot be
    /// read) this throws, and the caller should treat the event as not handled.
    /// </remarks>
    public int RemoveMatching(string? subject, string? providerSession, string? email, bool endSessions = true) =>
        RemoveMatching(subject, providerSession, email, endSessions, null);

    /// <inheritdoc />
    public int RemoveMatching(string? subject, string? providerSession, string? email, bool endSessions, DateTime? createdAtOrBefore) =>
        RemoveMatchingFor(null, subject, providerSession, email, endSessions, createdAtOrBefore);

    // As RemoveMatching, for one event (the Shared Signals receiver passes
    // the SET's jti and the event type as eventKey). Within the redelivery
    // window (no cut-off) an entry this process cannot open fails the pass,
    // and the event's FIRST failure captures each list it read: the
    // unreadable entries on it, with their sign-in markers. Past the window
    // (a cut-off), an unreadable entry is deleted only when this event's
    // capture holds it with the same marker, or when this pass is the first
    // to read a list this event's first failure could not read (that
    // listing is the capture). A captured list that holds it under another
    // marker, or does not hold it, means a newer sign-in: kept, and that
    // always wins. With no capture for the list (none taken, or lost to the
    // bound) it is kept too. Kept is not a failure; one log line says how
    // many. An entry with no marker always fails. The capture is this
    // event's alone, and is forgotten when one of its passes succeeds or its
    // retry is dropped.
    internal int RemoveMatchingFor(string? eventKey, string? subject, string? providerSession, string? email, bool endSessions, DateTime? createdAtOrBefore)
    {
        var pastWindow = createdAtOrBefore != null;
        var state = eventKey == null ? null : CaptureOf(eventKey);
        var slots = new Dictionary<string, List<(string Kind, string Value)>>(StringComparer.Ordinal);
        var attempted = new HashSet<string>(StringComparer.Ordinal);
        var read = new HashSet<string>(StringComparer.Ordinal);
        void Listed(string kind, string value)
        {
            attempted.Add(ListKey(kind, value));
            var listed = ReadListed(kind, value);
            read.Add(ListKey(kind, value));
            foreach (var slot in listed)
            {
                if (!slots.TryGetValue(slot, out var from)) slots[slot] = from = new List<(string, string)>();
                from.Add((kind, value));
            }
        }
        // The entries this pass could not open, with their markers; and how
        // many were kept unopened.
        var unreadable = new Dictionary<string, long>(StringComparer.Ordinal);
        var kept = 0;
        // A pass goes on past what it cannot do (an index it cannot read, a
        // session the store keeps changing under it) and throws once at the
        // end, so one bad entry does not leave the others in place.
        Exception? failed = null;
        void Try(Action step)
        {
            try
            {
                step();
            }
            catch (Exception err)
            {
                failed ??= err;
            }
        }
        if (!string.IsNullOrEmpty(subject)) Try(() => Listed("sub", subject));
        if (!string.IsNullOrEmpty(providerSession)) Try(() => Listed("sid", providerSession));
        if (!string.IsNullOrEmpty(email)) Try(() => Listed("email", email.ToLowerInvariant()));
        bool? Decide(string slot, long marker, List<(string Kind, string Value)> from)
        {
            if (marker != 0) unreadable[slot] = marker;
            if (!pastWindow || marker == 0) return null;
            var same = false;
            var newer = false;
            var first = false;
            foreach (var (kind, value) in from)
            {
                var list = ListKey(kind, value);
                if (state != null && state.Lists.TryGetValue(list, out var captured))
                {
                    if (captured.TryGetValue(slot, out var seen) && seen == marker) same = true;
                    else newer = true;
                }
                else if (state != null && state.Unread.Contains(list))
                {
                    first = true;
                }
            }
            if (!newer && (same || first)) return true;
            kept++;
            return false;
        }
        var found = 0;
        foreach (var (slot, from) in slots)
        {
            Listing outcome;
            try
            {
                outcome = RemoveListed(slot, subject, providerSession, email, endSessions, createdAtOrBefore,
                    marker => Decide(slot, marker, from));
            }
            catch (Exception err)
            {
                failed ??= err;
                continue;
            }
            if (outcome == Listing.Kept) continue;
            if (outcome == Listing.Ended || outcome == Listing.Stripped) found += 1;
            if (outcome == Listing.Stripped) continue;
            // Gone (ended, stale or never written): out of the lists it was
            // found in. A failure here leaves a stale listing, which is harmless.
            foreach (var (kind, value) in from) TryUpdateIndex(kind, value, list => list.Remove(slot));
        }
        if (kept > 0) Warn(warnLog, "token cache: kept " + kept + " session(s) an event named that this process cannot read: a newer sign-in, or no capture of the event's first failure to compare with");
        if (failed != null)
        {
            if (eventKey != null) Captured(eventKey, attempted, read, slots, unreadable);
            throw new InvalidOperationException("token cache: not every session named could be removed (" + found + " were): " + failed.Message, failed);
        }
        if (eventKey != null) ForgetCapture(eventKey);
        return found;
    }

    readonly Action<string>? warnLog;

    // What an event's first failure captured: for each list it read, the
    // entries on it this process could not open, with their sign-in markers;
    // and the lists it could not read, each captured by the first pass that
    // reads it. By event, never shared; bounded, the oldest event first.
    sealed class EventCapture
    {
        public readonly Dictionary<string, Dictionary<string, long>> Lists = new(StringComparer.Ordinal);
        public readonly HashSet<string> Unread = new(StringComparer.Ordinal);
        // Its place in captureOrder, so forgetting it takes it out in constant time.
        public LinkedListNode<string>? Node;
    }

    readonly Dictionary<string, EventCapture> captures = new(StringComparer.Ordinal);
    // The events captured, oldest first; a forgotten one leaves it, so the
    // bound evicts only captures still held.
    readonly LinkedList<string> captureOrder = new();
    internal const int CaptureBound = 10_000;

    static string ListKey(string kind, string value) => kind + "\u0000" + TokenCacheSlots.Sha256(value);

    // A failed pass of an event: the first one captures every list it read
    // and names those it could not; a later one captures only a list the
    // first could not read, now read for the first time.
    void Captured(string eventKey, HashSet<string> attempted, HashSet<string> read,
        Dictionary<string, List<(string Kind, string Value)>> slots, Dictionary<string, long> unreadable)
    {
        Dictionary<string, long> EntriesOf(string list)
        {
            var entries = new Dictionary<string, long>(StringComparer.Ordinal);
            foreach (var (slot, marker) in unreadable)
            {
                if (slots.TryGetValue(slot, out var from) && from.Any(f => ListKey(f.Kind, f.Value) == list)) entries[slot] = marker;
            }
            return entries;
        }
        lock (captures)
        {
            if (!captures.TryGetValue(eventKey, out var state))
            {
                state = new EventCapture();
                foreach (var list in read) state.Lists[list] = EntriesOf(list);
                foreach (var list in attempted)
                {
                    if (!read.Contains(list)) state.Unread.Add(list);
                }
                Hold(eventKey, state);
                return;
            }
            foreach (var list in read)
            {
                if (!state.Unread.Remove(list)) continue;
                state.Lists[list] = EntriesOf(list);
            }
        }
    }

    // Holds a new capture, evicting the oldest past the bound. Under captures.
    void Hold(string eventKey, EventCapture state)
    {
        captures[eventKey] = state;
        state.Node = captureOrder.AddLast(eventKey);
        while (captures.Count > CaptureBound && captureOrder.First is { } oldest)
        {
            captureOrder.RemoveFirst();
            captures.Remove(oldest.Value);
        }
    }

    // An event of a SET whose earlier event failed never ran its own pass:
    // it gets a capture with every list it names unread, so the first pass
    // that reads a list past the window captures it. Nothing changes for an
    // event that already has one.
    internal void NoteUnread(string eventKey, string? subject, string? providerSession, string? email)
    {
        var state = new EventCapture();
        if (!string.IsNullOrEmpty(subject)) state.Unread.Add(ListKey("sub", subject));
        if (!string.IsNullOrEmpty(providerSession)) state.Unread.Add(ListKey("sid", providerSession));
        if (!string.IsNullOrEmpty(email)) state.Unread.Add(ListKey("email", email.ToLowerInvariant()));
        if (state.Unread.Count == 0) return;
        lock (captures)
        {
            if (captures.ContainsKey(eventKey)) return;
            Hold(eventKey, state);
        }
    }

    internal int CaptureCount
    {
        get
        {
            lock (captures) return captureOrder.Count;
        }
    }

    EventCapture? CaptureOf(string eventKey)
    {
        lock (captures)
        {
            if (!captures.TryGetValue(eventKey, out var state)) return null;
            var copy = new EventCapture();
            foreach (var (list, entries) in state.Lists) copy.Lists[list] = new Dictionary<string, long>(entries, StringComparer.Ordinal);
            foreach (var list in state.Unread) copy.Unread.Add(list);
            return copy;
        }
    }

    // Forgets what an event captured: when one of its passes succeeds, or
    // when the receiver drops its retry.
    internal void ForgetCapture(string eventKey)
    {
        lock (captures)
        {
            if (!captures.Remove(eventKey, out var state)) return;
            if (state.Node != null) captureOrder.Remove(state.Node);
        }
    }

    // The sign-in marker kept beside an entry, sealed under the index seal
    // key (which every process holds), or 0 when there is none.
    string MarkerSlot(string slot) => TokenCacheSlots.Index(keys, "gen", slot);

    long Marker(string slot)
    {
        var at = MarkerSlot(slot);
        var raw = indexes.Get(at);
        if (raw == null || ReadIndex(at, raw, out var list) != TokenCacheOpen.Opened || list == null || list.Count != 1) return 0;
        return long.TryParse(list[0], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var generation) ? generation : 0;
    }

    void WriteMarker(string slot, long generation)
    {
        var at = MarkerSlot(slot);
        indexes.Set(at, WriteIndex(at, new List<string> { generation.ToString(System.Globalization.CultureInfo.InvariantCulture) }));
    }

    void DropMarker(string slot)
    {
        try
        {
            indexes.Remove(MarkerSlot(slot));
        }
        catch (Exception)
        {
            // A marker left behind names a slot that is gone; it is harmless.
        }
    }

    enum Listing
    {
        // The slot is empty, or holds a session that no longer matches.
        Stale,
        Ended,
        Stripped,
        // Matches, and was created after the cut-off: stays, and stays listed.
        Kept,
    }

    Listing RemoveListed(string slot, string? subject, string? providerSession, string? email, bool endSessions, DateTime? createdAtOrBefore, Func<long, bool?> unreadable)
    {
        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            var raw = backend.Get(slot);
            if (raw == null) return Listing.Stale;
            var opened = Decode(slot, raw, out var tokens);
            if (opened == TokenCacheOpen.Invalid)
            {
                // Not authentic under a key this process holds: deleted.
                if (!backend.CompareAndSet(slot, raw, null)) continue;
                DropMarker(slot);
                return Listing.Ended;
            }
            if (opened != TokenCacheOpen.Opened || tokens == null)
            {
                // Under a key this process lacks (a rotation in progress).
                // Never deleted within the redelivery window (the pass fails
                // and the event comes back); past it, by the capture of the
                // first failure (Unreadable, above). The marker is the
                // sign-in's: a touch or a re-seal keeps it.
                var decision = unreadable(Marker(slot));
                if (decision == null) throw new InvalidOperationException("token cache: a session named by the event is under a key this process does not hold yet");
                if (decision == false) return Listing.Kept;
                if (!backend.CompareAndSet(slot, raw, null)) continue;
                DropMarker(slot);
                return Listing.Ended;
            }
            if (!Matches(tokens, subject, providerSession, email))
            {
                // The slot now holds another sign-in: nothing to remove here,
                // and its own listings hold.
                return Listing.Stale;
            }
            // A creation time is the sign-in's, kept through refreshes and
            // sealed in the record; an unknown one is covered.
            if (createdAtOrBefore != null && tokens.CreatedAt != default && tokens.CreatedAt > createdAtOrBefore.Value) return Listing.Kept;
            if (endSessions)
            {
                // A write-back or a touch between the read and here makes
                // this fail: read again, check again, and try again, so a
                // revocation is never lost to a refresh.
                if (!backend.CompareAndSet(slot, raw, null)) continue;
                Unindex(slot, tokens);
                DropMarker(slot);
                return Listing.Ended;
            }
            var stripped = Stamp(Stripped(tokens), tokens);
            if (!backend.CompareAndSet(slot, raw, Encode(slot, stripped), Expiry(stripped))) continue;
            return Listing.Stripped;
        }
        throw new InvalidOperationException("token cache: a session named by the event could not be removed (too many concurrent writes)");
    }

    // The session kept, its tokens gone: the next request for a token finds
    // no refresh token and an expired access token, and signs in again.
    static SessionTokens Stripped(SessionTokens tokens)
    {
        var stripped = tokens.Copy();
        stripped.AccessToken = "";
        stripped.RefreshToken = null;
        stripped.ExpiresAt = DateTime.UnixEpoch;
        return stripped;
    }

    static bool Matches(SessionTokens tokens, string? subject, string? providerSession, string? email) =>
        (!string.IsNullOrEmpty(subject) && tokens.Subject == subject) ||
        (!string.IsNullOrEmpty(providerSession) && tokens.Sid == providerSession) ||
        (!string.IsNullOrEmpty(email) && string.Equals(tokens.Email, email, StringComparison.OrdinalIgnoreCase));

    static SessionTokens Stamp(SessionTokens tokens, SessionTokens? previous)
    {
        var now = DateTime.UtcNow;
        var stored = tokens.Copy();
        // The sign-in time: set at the first write, kept by every later one,
        // and an unknown one (an entry written without it) stays unknown.
        if (stored.CreatedAt == default)
        {
            if (previous == null) stored.CreatedAt = now;
            else stored.CreatedAt = previous.CreatedAt;
        }
        // Write-once: a new sign-in gets one, every later write keeps it.
        if (stored.Generation == 0) stored.Generation = previous != null && previous.Generation != 0 ? previous.Generation : SessionTokens.NewVersion();
        stored.LastUsedAt = now;
        // Random, never previous + 1: a session removed and signed in again
        // under the same id must not match a version a refresh still holds.
        stored.Version = SessionTokens.NewVersion();
        return stored;
    }

    string Encode(string slot, SessionTokens tokens)
    {
        var json = tokens.ToJson();
        try
        {
            return keys == null ? Encoding.UTF8.GetString(json) : TokenCacheEnvelope.Seal(keys, SessionSpace, slot, json);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    TokenCacheOpen Decode(string slot, string raw, out SessionTokens? tokens)
    {
        tokens = null;
        byte[]? plain;
        if (keys == null)
        {
            plain = Encoding.UTF8.GetBytes(raw);
        }
        else
        {
            var opened = TokenCacheEnvelope.TryOpen(keys, SessionSpace, slot, raw, out plain);
            if (opened != TokenCacheOpen.Opened) return opened;
        }
        try
        {
            tokens = SessionTokens.FromJson(plain!);
            return tokens == null ? TokenCacheOpen.Invalid : TokenCacheOpen.Opened;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain!);
        }
    }

    // The bound of a MemoryTokenCacheStore dropped a session: out of the indexes too.
    void Evicted(string slot, string raw)
    {
        if (IsIndexSlot(slot)) return;
        DropMarker(slot);
        if (Decode(slot, raw, out var gone) == TokenCacheOpen.Opened && gone != null) Unindex(slot, gone);
    }

    void Index(string slot, SessionTokens tokens)
    {
        if (!string.IsNullOrEmpty(tokens.Subject)) List("sub", tokens.Subject, slot, true);
        if (!string.IsNullOrEmpty(tokens.Sid)) List("sid", tokens.Sid, slot, false);
        if (!string.IsNullOrEmpty(tokens.Email)) List("email", tokens.Email.ToLowerInvariant(), slot, false);
    }

    void Unindex(string slot, SessionTokens tokens)
    {
        if (!string.IsNullOrEmpty(tokens.Subject)) RemoveFromIndex("sub", tokens.Subject, slot);
        if (!string.IsNullOrEmpty(tokens.Sid)) RemoveFromIndex("sid", tokens.Sid, slot);
        if (!string.IsNullOrEmpty(tokens.Email)) RemoveFromIndex("email", tokens.Email.ToLowerInvariant(), slot);
    }

    void UnindexChanged(string slot, SessionTokens before, SessionTokens after)
    {
        if (!string.IsNullOrEmpty(before.Subject) && before.Subject != after.Subject) RemoveFromIndex("sub", before.Subject, slot);
        if (!string.IsNullOrEmpty(before.Sid) && before.Sid != after.Sid) RemoveFromIndex("sid", before.Sid, slot);
        if (!string.IsNullOrEmpty(before.Email) && !string.Equals(before.Email, after.Email, StringComparison.OrdinalIgnoreCase)) RemoveFromIndex("email", before.Email.ToLowerInvariant(), slot);
    }

    // Adds a slot to a list, and ends the oldest sessions of a list that
    // grows past MaxSessionsPerSubject, so a list (and the cost of a sign-in)
    // stays bounded. A slot leaves a list otherwise only when its session goes
    // or no longer matches. Throws when the list cannot be written.
    void List(string kind, string value, string slot, bool capped)
    {
        // Only a subject's list is capped: an address or a provider session
        // is not someone's sessions to end.
        var cap = capped ? options.MaxSessionsPerSubject : 0;
        var over = new List<string>();
        if (!TryUpdateIndex(kind, value, list =>
        {
            over.Clear();
            if (list.Contains(slot)) return false;
            list.Add(slot);
            while (cap > 0 && list.Count > cap)
            {
                over.Add(list[0]);
                list.RemoveAt(0);
            }
            return true;
        }))
        {
            throw new InvalidOperationException("token cache: the session could not be indexed (too many concurrent writes, or the index key is not available)");
        }
        if (over.Count > 0) Warn(warnLog, "token cache: a subject passed tokenCache.maxSessionsPerSubject (" + cap + "); ended its " + over.Count + " oldest session(s)");
        foreach (var oldest in over)
        {
            // Ended, not merely unlisted: a session that is in the store must
            // stay findable by the events that name it.
            var raw = backend.Get(oldest);
            if (raw == null) continue;
            if (Decode(oldest, raw, out var gone) == TokenCacheOpen.Opened && gone != null)
            {
                if (backend.CompareAndSet(oldest, raw, null))
                {
                    Unindex(oldest, gone);
                    DropMarker(oldest);
                }
            }
            else
            {
                backend.CompareAndSet(oldest, raw, null);
            }
        }
    }

    void RemoveFromIndex(string kind, string value, string slot) => TryUpdateIndex(kind, value, list => list.Remove(slot));

    List<string> ReadListed(string kind, string value)
    {
        var slot = TokenCacheSlots.Index(keys, kind, value);
        var raw = indexes.Get(slot);
        if (raw == null) return new List<string>();
        var opened = ReadIndex(slot, raw, out var list);
        if (opened == TokenCacheOpen.NoKey) throw new InvalidOperationException("token cache: an index could not be read (the index key is not available)");
        return list ?? new List<string>();
    }

    // A compare-and-set loop over one index entry, so two processes adding
    // sessions of one person at once both land. False when it could not be
    // written: out of attempts, or an entry this process cannot open (the
    // provider failed), which is left as it is.
    bool TryUpdateIndex(string kind, string value, Func<List<string>, bool> change)
    {
        var slot = TokenCacheSlots.Index(keys, kind, value);
        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            var raw = indexes.Get(slot);
            var list = new List<string>();
            if (raw != null)
            {
                var opened = ReadIndex(slot, raw, out var read);
                if (opened == TokenCacheOpen.NoKey) return false;
                if (read != null) list = read;
            }
            if (!change(list)) return true;
            var next = list.Count == 0 ? null : WriteIndex(slot, list);
            if (indexes.CompareAndSet(slot, raw, next)) return true;
        }
        return false;
    }

    TokenCacheOpen ReadIndex(string slot, string raw, out List<string>? list)
    {
        list = null;
        byte[]? plain;
        if (keys == null)
        {
            plain = Encoding.UTF8.GetBytes(raw);
        }
        else
        {
            var opened = TokenCacheEnvelope.TryOpen(indexSeal!, IndexSpace, slot, raw, out plain);
            if (opened != TokenCacheOpen.Opened) return opened;
        }
        try
        {
            using var document = JsonDocument.Parse(plain!);
            if (document.RootElement.ValueKind != JsonValueKind.Array) return TokenCacheOpen.Invalid;
            list = document.RootElement.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!).ToList();
            return TokenCacheOpen.Opened;
        }
        catch (JsonException)
        {
            return TokenCacheOpen.Invalid;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain!);
        }
    }

    string WriteIndex(string slot, List<string> list)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(list);
        try
        {
            return keys == null ? Encoding.UTF8.GetString(json) : TokenCacheEnvelope.Seal(indexSeal!, IndexSpace, slot, json);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    /// <summary>Says whether it encrypts, never what it holds.</summary>
    public override string ToString() => GetType().Name + "(encrypted=" + Encrypted + ")";

    // The indexes are sealed under a key derived from the index key, not
    // under the rotating current key: every process sharing the store holds
    // the index key (the slot names depend on it), so a process not yet given
    // a new current key still reads, merges and writes the indexes, and never
    // has to choose between leaving a session unindexed and overwriting
    // another process's entries.
    sealed class IndexSealKeys : ICacheKeyProvider
    {
        const string Kid = "idx";
        readonly ICacheKeyProvider keys;
        // The index key the seal key was derived from, and the seal key:
        // derived again when the provider's index key changes. Rotating the
        // index key renames every slot, so the old index entries are orphaned
        // (the sessions under them too): see docs/token-cache.md.
        sealed class Derivation
        {
            public readonly byte[] From;
            public readonly byte[] Key;

            public Derivation(byte[] from, byte[] key)
            {
                From = from;
                Key = key;
            }
        }

        Derivation? derived;

        public IndexSealKeys(ICacheKeyProvider keys) => this.keys = keys;

        byte[] Derived()
        {
            var index = keys.IndexKey();
            var held = Volatile.Read(ref derived);
            if (held != null && CryptographicOperations.FixedTimeEquals(held.From, index)) return held.Key;
            var made = HMACSHA256.HashData(index, Encoding.ASCII.GetBytes("iya-token-cache/v1 index seal"));
            Volatile.Write(ref derived, new Derivation((byte[])index.Clone(), made));
            return made;
        }

        public (string Kid, byte[] Key) Current() => (Kid, Derived());

        public byte[]? ById(string kid) => kid == Kid ? Derived() : null;

        public byte[] IndexKey() => keys.IndexKey();

        public override string ToString() => "IndexSealKeys";
    }
}

/// <summary>
/// The default session token store: a <see cref="ProtectedSessionTokenStore"/> over a bounded
/// <see cref="MemoryTokenCacheStore"/> (oldest dropped first, and taken out of the indexes),
/// encrypted with a random key held only in this process's memory. Its secondary indexes are kept
/// apart and unbounded (a slot leaves them when its session goes), so the bound counts sessions.
/// </summary>
public sealed class MemorySessionTokenStore : ProtectedSessionTokenStore
{
    /// <summary>A store holding at most <paramref name="maxSessions"/> sessions.</summary>
    public MemorySessionTokenStore(int maxSessions = 100_000) : this(maxSessions, null) { }

    /// <summary>A store holding at most <paramref name="maxSessions"/> sessions, with these lifetimes.</summary>
    public MemorySessionTokenStore(int maxSessions, TokenCacheOptions? options)
        : base(new MemoryTokenCacheStore(Max(maxSessions)), null, options, null, new MemoryTokenCacheStore(0)) { }

    static int Max(int maxSessions) => maxSessions <= 0 ? 100_000 : maxSessions;
}
