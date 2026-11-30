// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Net;
using System.Reflection;
using System.Text;
using IyaSec.Oidc;
using Xunit;

namespace IyaSec.OidcCaepRisc.Tests;

/// <summary>The concurrency tests run on their own, so their load slows no timing test elsewhere.</summary>
[CollectionDefinition("Concurrency", DisableParallelization = true)]
public class ConcurrencyCollection
{
}

/// <summary>
/// The concurrency suite: one relying party, one session index and one
/// receiver shared by many request threads, as a web application shares
/// them. Threads start together (a barrier) and each test repeats enough
/// rounds to catch the race it guards, in a few seconds.
/// </summary>
[Collection("Concurrency")]
public class ConcurrencyTests : IClassFixture<ProviderFixture>, IClassFixture<TransmitterFixture>
{
    const int Users = 8;
    readonly ProviderFixture fx;
    readonly TransmitterFixture tx;

    public ConcurrencyTests(ProviderFixture provider, TransmitterFixture transmitter)
    {
        fx = provider;
        tx = transmitter;
    }

    static void Together(int count, Action<int> body)
    {
        using var barrier = new Barrier(count);
        var errors = new List<Exception>();
        var threads = Enumerable.Range(0, count).Select(index => new Thread(() =>
        {
            barrier.SignalAndWait();
            try
            {
                body(index);
            }
            catch (Exception err)
            {
                lock (errors) errors.Add(err);
            }
        }) { IsBackground = true }).ToList();
        threads.ForEach(t => t.Start());
        threads.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(60)), "a thread did not finish"));
        Assert.Empty(errors);
    }

    Dictionary<string, object?> ConfigMap() => new()
    {
        ["metadataUrl"] = fx.State.Url + "/.well-known/openid-configuration",
        ["clientId"] = ProviderFixture.Client,
        ["clientSecret"] = ProviderFixture.Secret,
        ["tokenEndpointAuthMethod"] = "client_secret_basic",
        ["redirectUri"] = "http://127.0.0.1/callback",
        ["scopes"] = ProviderFixture.Scopes,
        ["clockToleranceSec"] = 30,
        ["maxIdTokenAgeSec"] = 600,
        ["allowInsecure"] = true,
    };

    static Dictionary<string, string> Callback(string url)
    {
        using var client = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false });
        using var response = client.GetAsync(url).GetAwaiter().GetResult();
        var location = response.Headers.Location!.ToString();
        return ProviderFixture.Form(new Uri(location).Query.TrimStart('?'));
    }

    static RelyingParty.Login SignIn(RelyingParty rp, string user, string sid)
    {
        var request = rp.Authorize(new RelyingParty.AuthorizeOptions { LoginHint = user });
        return rp.Complete(Callback(request.Url!), request, sid);
    }

    void Expire(RelyingParty rp, string sid)
    {
        var held = rp.SessionStore.Get(sid)!;
        rp.SessionStore.Set(sid, new SessionTokens
        {
            Subject = held.Subject, AccessToken = held.AccessToken, TokenType = held.TokenType,
            RefreshToken = held.RefreshToken, IdToken = held.IdToken, Scope = held.Scope,
            ExpiresAt = DateTime.UtcNow.AddSeconds(-5),
        });
    }

    void ResetProvider()
    {
        lock (fx.State)
        {
            fx.State.Reset();
            fx.State.RotateRefresh = false;
            fx.State.RefreshCalls = 0;
            fx.State.CredentialCalls = 0;
            fx.State.TokenDelayMs = 0;
            fx.State.JwksCalls = 0;
        }
    }

    [Fact]
    public void Concurrency_users_sign_in_at_once_and_each_keeps_their_own_session()
    {
        ResetProvider();
        var rp = RelyingParty.Create(ConfigMap());
        for (var round = 0; round < 3; round++)
        {
            var logins = new RelyingParty.Login[Users];
            Together(Users, k => logins[k] = SignIn(rp, "user-" + round + "-" + k, "sid-" + round + "-" + k));
            for (var k = 0; k < Users; k++)
            {
                var user = "user-" + round + "-" + k;
                Assert.Equal(user, logins[k].Subject);
                Assert.Equal(user + "@example.com", logins[k].Email);
                Assert.Equal("sid-" + user, logins[k].Sid);
                var held = rp.SessionStore.Get("sid-" + round + "-" + k)!;
                Assert.Equal(user, held.Subject);
                Assert.Equal(logins[k].AccessToken, held.AccessToken);
                Assert.Equal(user, rp.UserInfo(held.AccessToken, user)["sub"]);
            }
            Assert.Equal(Users, logins.Select(l => l.AccessToken).Distinct().Count());
            // One user's sign-out leaves every other user signed in.
            rp.RemoveSession("sid-" + round + "-0");
            Assert.Null(rp.SessionStore.Get("sid-" + round + "-0"));
            Together(Users - 1, k =>
            {
                var sid = "sid-" + round + "-" + (k + 1);
                Assert.Equal(rp.SessionStore.Get(sid)!.AccessToken, rp.SessionAccessToken(sid));
            });
        }
    }

    [Fact]
    public void Concurrency_an_authorization_code_is_accepted_once()
    {
        ResetProvider();
        var rp = RelyingParty.Create(ConfigMap());
        for (var round = 0; round < 15; round++)
        {
            var request = rp.Authorize(new RelyingParty.AuthorizeOptions { LoginHint = "code-user" });
            var query = Callback(request.Url!);
            var won = 0;
            var already = 0;
            Together(Users, k =>
            {
                try
                {
                    rp.Complete(query, request, "code-" + round + "-" + k);
                    Interlocked.Increment(ref won);
                }
                catch (OidcError err) when (err.Message.Contains("already used", StringComparison.Ordinal))
                {
                    Interlocked.Increment(ref already);
                }
            });
            Assert.Equal(1, won);
            Assert.Equal(Users - 1, already);
        }
    }

    [Fact]
    public void Concurrency_one_refresh_per_session_and_the_losers_stay_signed_in()
    {
        ResetProvider();
        var rp = RelyingParty.Create(ConfigMap());
        lock (fx.State) fx.State.RotateRefresh = true;
        for (var round = 0; round < 10; round++)
        {
            var sid = "refresh-" + round;
            SignIn(rp, "refresh-user-" + round, sid);
            Expire(rp, sid);
            lock (fx.State) fx.State.RefreshCalls = 0;
            var tokens = new string[Users];
            Together(Users, k => tokens[k] = rp.SessionAccessToken(sid));
            Assert.Single(tokens.Distinct());
            Assert.Equal(1, fx.State.RefreshCalls);
            Assert.NotNull(rp.SessionStore.Get(sid));
            Assert.Equal(tokens[0], rp.SessionStore.Get(sid)!.AccessToken);
        }
    }

    [Fact]
    public void Concurrency_a_refresh_never_resurrects_a_session_signed_out_while_it_ran()
    {
        ResetProvider();
        var rp = RelyingParty.Create(ConfigMap());
        for (var round = 0; round < 3; round++)
        {
            var sid = "resurrect-" + round;
            SignIn(rp, "resurrect-user", sid);
            Expire(rp, sid);
            lock (fx.State) fx.State.TokenDelayMs = 400;
            var refreshing = Task.Run(() =>
            {
                try
                {
                    return rp.SessionAccessToken(sid);
                }
                catch (OidcError)
                {
                    return null;
                }
            });
            Thread.Sleep(150);
            rp.RemoveSession(sid);
            refreshing.Wait(TimeSpan.FromSeconds(10));
            lock (fx.State) fx.State.TokenDelayMs = 0;
            Assert.Null(rp.SessionStore.Get(sid));
            var gone = Assert.Throws<OidcError>(() => rp.SessionAccessToken(sid));
            Assert.Equal("session", gone.Code);
        }
    }

    [Fact]
    public void Concurrency_client_credentials_and_keys_are_fetched_once()
    {
        ResetProvider();
        var rp = RelyingParty.Create(ConfigMap());
        lock (fx.State) fx.State.TokenDelayMs = 100;
        var tokens = new string[Users];
        Together(Users, k => tokens[k] = rp.ClientCredentials("ssf.manage").AccessToken);
        lock (fx.State) fx.State.TokenDelayMs = 0;
        Assert.All(tokens, t => Assert.Equal("cc-token", t));
        Assert.Equal(1, fx.State.CredentialCalls);

        var keys = typeof(RelyingParty).GetMethod("Keys", BindingFlags.NonPublic | BindingFlags.Instance)!;
        object?[] Args(bool force, object? stale) => keys.GetParameters().Length == 2 ? new[] { force, stale } : new object?[] { force };
        lock (fx.State) fx.State.JwksCalls = 0;
        var first = new object?[Users];
        Together(Users, k => first[k] = keys.Invoke(rp, Args(false, null)));
        Assert.Equal(1, fx.State.JwksCalls);
        Assert.All(first, set => Assert.Same(first[0], set));
        // Many ID tokens failing their signature at once refetch the keys once.
        var forced = new object?[Users];
        Together(Users, k => forced[k] = keys.Invoke(rp, Args(true, first[0])));
        Assert.Equal(2, fx.State.JwksCalls);
        Assert.All(forced, set => Assert.Same(forced[0], set));
    }

    [Fact]
    public void Concurrency_the_session_index_survives_concurrent_add_remove_find_and_iterate()
    {
        var index = new SessionIndex();
        var errors = 0;
        var lost = 0;
        var until = DateTime.UtcNow.AddMilliseconds(1500);
        Together(Users, k =>
        {
            var i = 0;
            while (DateTime.UtcNow < until)
            {
                try
                {
                    if (k % 2 == 0)
                    {
                        var mine = "w" + k + "-" + (i % 50);
                        index.Add(new Dictionary<string, object?> { ["local_id"] = mine, ["person"] = "p" + k, ["idp_session"] = "i" + k + "-" + i, ["email"] = "P" + k + "@x.com" });
                        if (!index.ByPerson("p" + k).Contains(mine)) Interlocked.Increment(ref lost);
                        if (i % 3 == 0) index.Remove(mine);
                    }
                    else
                    {
                        index.ByPerson("p" + (k - 1));
                        index.ByEmail("p" + (k - 1) + "@X.com");
                        index.ByIdpSession("i0-" + i);
                        foreach (var live in index.Live()) _ = live["local_id"];
                    }
                }
                catch (Exception)
                {
                    Interlocked.Increment(ref errors);
                }
                i++;
            }
        });
        Assert.Equal(0, errors);
        Assert.Equal(0, lost);
    }

    SignalsReceiver Receiver(Action<IReadOnlyList<string>, Dictionary<string, object?>> onEnd, SessionIndex? index = null)
    {
        var builder = SignalsReceiver.New(tx.Stub.BaseUrl, onEnd)
            .WithHeaders(() => new Dictionary<string, string> { ["authorization"] = "Bearer app-token" })
            .WithPollIntervalMs(60_000)
            .WithLog(new Quiet());
        if (index != null) builder = builder.WithSessionIndex(index);
        return builder.Build();
    }

    Dictionary<string, object?> Complex(string person, string sid) => new()
    {
        ["format"] = "complex",
        ["user"] = new Dictionary<string, object?> { ["format"] = "iss_sub", ["iss"] = tx.Stub.BaseUrl, ["sub"] = "urn:uuid:" + person },
        ["session"] = new Dictionary<string, object?> { ["format"] = "opaque", ["id"] = sid },
    };

    static Dictionary<string, object?> Session(string localId, string person, string sid) => new()
    {
        ["local_id"] = localId, ["person"] = "urn:uuid:" + person, ["email"] = person + "@example.com", ["idp_session"] = sid,
    };

    [Fact]
    public void Concurrency_a_session_revoked_for_one_user_ends_only_that_users_sessions()
    {
        var ended = new List<string>();
        var receiver = Receiver((ids, _) => { lock (ended) ended.AddRange(ids); });
        receiver.Start();
        try
        {
            Together(Users, k =>
            {
                receiver.Track(Session("L-a" + k, "alice", "IDP-A" + k));
                receiver.Track(Session("L-b" + k, "bob", "IDP-B" + k));
            });
            tx.Deliver(Events.Event["sessionRevoked"], Complex("alice", "IDP-A3"), null, tx.Signing);
            tx.Deliver(Events.Event["sessionRevoked"], Complex("carol", "IDP-UNKNOWN"), null, tx.Signing);
            receiver.PollOnce();
            Assert.Equal(new[] { "L-a3" }, ended);
            tx.Deliver(Events.Event["credentialChange"], new Dictionary<string, object?> { ["format"] = "iss_sub", ["iss"] = tx.Stub.BaseUrl, ["sub"] = "urn:uuid:alice" }, new Dictionary<string, object?> { ["credential_type"] = "password" }, tx.Signing);
            receiver.PollOnce();
            receiver.PollOnce();
            Assert.DoesNotContain(ended, id => id.StartsWith("L-b", StringComparison.Ordinal));
        }
        finally
        {
            receiver.Stop();
        }
    }

    [Fact]
    public void Concurrency_track_and_untrack_of_one_person_keep_the_subscription_and_handlers_register_while_polling()
    {
        var index = new SessionIndex();
        var receiver = Receiver((_, _) => { }, index);
        receiver.Start();
        try
        {
            Together(Users, k =>
            {
                for (var i = 0; i < 40; i++)
                {
                    var local = "T-" + k + "-" + i;
                    receiver.Track(Session(local, "dana", "IDP-D" + k + "-" + i));
                    if (i % 2 == 0) receiver.Untrack(local);
                    if (k == 0 && i % 10 == 0) receiver.On("*", _ => { });
                    if (k == 1 && i % 10 == 0) receiver.PollOnce();
                }
            });
            Assert.Equal(Users * 20, index.Live().Count);
            Assert.Equal(Users * 20, index.ByPerson("urn:uuid:dana").Count);
        }
        finally
        {
            receiver.Stop();
        }
    }

    static bool IsRunning(SignalsReceiver receiver) =>
        (bool)typeof(SignalsReceiver).GetField("running", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(receiver)!;

    static Thread? LoopThread(SignalsReceiver receiver) =>
        (Thread?)typeof(SignalsReceiver).GetField("loopThread", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(receiver);

    [Fact]
    public void Concurrency_a_stop_during_start_wins()
    {
        for (var round = 0; round < 3; round++)
        {
            var receiver = Receiver((_, _) => { });
            Task start;
            // Holding the transmitter stub keeps Start inside its discovery.
            lock (tx.Stub)
            {
                start = Task.Run(receiver.Start);
                Thread.Sleep(150);
                receiver.Stop();
            }
            Assert.True(start.Wait(TimeSpan.FromSeconds(20)));
            Assert.False(IsRunning(receiver), "a Stop during Start was lost in round " + round);
            Assert.Null(LoopThread(receiver));
        }
    }

    [Fact]
    public void Concurrency_start_and_stop_race_leaves_at_most_one_poll_thread()
    {
        for (var round = 0; round < 12; round++)
        {
            var receiver = Receiver((_, _) => { });
            using var go = new ManualResetEventSlim();
            var start = Task.Run(() => { go.Wait(); receiver.Start(); });
            var again = Task.Run(() => { go.Wait(); receiver.Start(); });
            var stop = Task.Run(() => { go.Wait(); Thread.Sleep(round % 4 * 5); receiver.Stop(); });
            go.Set();
            Assert.True(Task.WaitAll(new[] { start, again, stop }, 20_000), "Start and Stop did not finish in round " + round);
            var thread = LoopThread(receiver);
            Assert.Equal(IsRunning(receiver), thread != null);
            receiver.Stop();
            Assert.True(thread == null || thread.Join(TimeSpan.FromSeconds(5)), "the poll thread outlived Stop in round " + round);
            Assert.False(IsRunning(receiver));
        }
    }

    [Fact]
    public void Concurrency_poll_while_stopping_raises_nothing_unexpected()
    {
        var receiver = Receiver((_, _) => { });
        receiver.Start();
        var polls = Task.Run(() =>
        {
            for (var i = 0; i < 20; i++)
            {
                try
                {
                    receiver.PollOnce();
                }
                catch (OidcError)
                {
                    // A poll after Stop may be refused; it may not throw anything else.
                }
            }
        });
        Thread.Sleep(20);
        receiver.Stop();
        Assert.True(polls.Wait(TimeSpan.FromSeconds(20)));
        Assert.Null(polls.Exception);
    }

    [Fact]
    public void Concurrency_anchored_http_clients_are_reused()
    {
        var field = typeof(Http).GetField("Anchored", BindingFlags.NonPublic | BindingFlags.Static)!;
        var cache = (System.Collections.IDictionary)field.GetValue(null)!;
        var pem = TestAnchor();
        var tls = new Dictionary<string, string> { ["ca"] = pem };
        Together(Users, k =>
        {
            for (var i = 0; i < 5; i++)
            {
                Http.Send(fx.State.Url + "/jwks", "GET", null, null, tls, "protocol");
            }
        });
        var mine = cache.Keys.Cast<string>().Count(key => key.EndsWith(pem, StringComparison.Ordinal) && key.StartsWith("127.0.0.1\n", StringComparison.Ordinal));
        Assert.Equal(1, mine);
        Assert.True(cache.Count <= Http.MaxCachedClients);
    }

    static string TestAnchor()
    {
        using var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=concurrency test anchor", key, System.Security.Cryptography.HashAlgorithmName.SHA256);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return cert.ExportCertificatePem();
    }

    [Fact]
    public async Task Concurrency_send_async_answers_like_send()
    {
        var answers = await Task.WhenAll(Enumerable.Range(0, Users).Select(_ => Http.SendAsync(fx.State.Url + "/jwks", "GET", null, null, null, "protocol")));
        Assert.All(answers, a => Assert.Equal(200, a.Status));
        Assert.Equal(Http.Send(fx.State.Url + "/jwks", "GET", null, null, null, "protocol").Body, answers[0].Body);
    }

    // ---- The demo ----

    // The demo's own state, read where it is kept.
    static object Field(DemoApp app, string name) =>
        typeof(DemoApp).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(app)!;

    static bool HasSession(DemoApp app, string sid)
    {
        lock (Field(app, "gate")) return ((System.Collections.IDictionary)Field(app, "sessions")).Contains(sid);
    }

    static int LiveEventCount(DemoApp app)
    {
        lock (Field(app, "gate")) return ((System.Collections.ICollection)Field(app, "liveEvents")).Count;
    }

    static RelyingParty.Login Person(string user) => new()
    {
        Subject = "sub-" + user,
        PreferredUsername = user,
        Issuer = "https://op.example",
        TokenType = "Bearer",
        Claims = new Dictionary<string, object?> { ["sub"] = "sub-" + user, ["preferred_username"] = user },
    };

    static string Plant(DemoApp app, RelyingParty party, string user)
    {
        var sid = app.Plant(Person(user), new Dictionary<string, object?> { ["username"] = user, ["sub"] = "sub-" + user });
        party.SessionStore.Set(sid, new SessionTokens { Subject = "sub-" + user, AccessToken = "at-" + user, TokenType = "Bearer", ExpiresAt = DateTime.UtcNow.AddHours(1) });
        return sid;
    }

    [Fact]
    public void Concurrency_demo_an_unmatched_session_revoked_ends_nobodys_session()
    {
        var party = DemoPagesTests.Party(null);
        var app = new DemoApp(Encoding.UTF8.GetBytes("demo-secret-for-tests-only"), "missing-oidc.json", "", false);
        app.Install(party);
        var lone = Plant(app, party, "lone-user");
        app.RememberLiveEvent(new Dictionary<string, object?>
        {
            ["type"] = Events.Event["sessionRevoked"], ["jti"] = "j1", ["sessions"] = new List<string>(), ["ended"] = false,
        });
        Assert.True(HasSession(app, lone));
        Assert.NotNull(party.SessionStore.Get(lone));
    }

    [Fact]
    public void Concurrency_demo_ending_sessions_drops_the_library_tokens_and_only_those()
    {
        var party = DemoPagesTests.Party(null);
        var app = new DemoApp(Encoding.UTF8.GetBytes("demo-secret-for-tests-only"), "missing-oidc.json", "", false);
        app.Install(party);
        var a = Plant(app, party, "user-a");
        var b = Plant(app, party, "user-b");
        app.EndSessions(new[] { a });
        Assert.False(HasSession(app, a));
        Assert.Null(party.SessionStore.Get(a));
        Assert.True(HasSession(app, b));
        Assert.NotNull(party.SessionStore.Get(b));
    }

    [Fact]
    public void Concurrency_demo_live_events_are_capped()
    {
        var app = new DemoApp(Encoding.UTF8.GetBytes("demo-secret-for-tests-only"), "missing-oidc.json", "", false);
        Together(Users, k =>
        {
            for (var i = 0; i < 100; i++)
            {
                app.RememberLiveEvent(new Dictionary<string, object?> { ["type"] = "t", ["jti"] = k + "-" + i });
            }
        });
        Assert.Equal(DemoApp.MaxLiveEvents, LiveEventCount(app));
    }

    [Fact]
    public async Task Concurrency_demo_serves_users_in_parallel_and_each_sees_their_own_session()
    {
        // The demo's handlers and the PDP stub's both block a pool thread for
        // the length of a decision; a small CI runner starts with as many pool
        // threads as cores and adds them slowly, which would time the PEP out.
        ThreadPool.GetMinThreads(out var workers, out var ports);
        ThreadPool.SetMinThreads(Math.Max(workers, 64), ports);
#if IYA_PEP
        using var pdp = new PdpStub { Evaluation = true, DelayMs = 600 };
        await using var site = new DemoPagesTests.Site(DemoPagesTests.Party(pdp.Url));
#else
        await using var site = new DemoPagesTests.Site(DemoPagesTests.Party(null));
#endif
        var sids = Enumerable.Range(0, Users).Select(k => Plant(site.App, site.Party, "user-" + k)).ToArray();
        var clock = Stopwatch.StartNew();
        var pages = await Task.WhenAll(Enumerable.Range(0, Users).Select(k => site.Send("GET", "/orders/42", sids[k])));
        clock.Stop();
        for (var k = 0; k < Users; k++)
        {
            Assert.Contains("<summary>user-" + k + "</summary>", pages[k].Body);
            for (var other = 0; other < Users; other++)
            {
                if (other != k) Assert.DoesNotContain("<summary>user-" + other + "</summary>", pages[k].Body);
            }
#if IYA_PEP
            Assert.Equal(200, pages[k].Status);
#endif
        }
#if IYA_PEP
        // Eight decisions of 600 ms each: served one at a time they take 4.8 s.
        Assert.True(clock.ElapsedMilliseconds < 3_000, "the demo served the users one at a time (" + clock.ElapsedMilliseconds + " ms)");
#endif
        var homes = await Task.WhenAll(Enumerable.Range(0, Users).Select(k => site.Send("GET", "/", sids[k])));
        for (var k = 0; k < Users; k++)
        {
            Assert.Contains("<h1>Signed in as user-" + k + "</h1>", homes[k].Body);
        }
        // One user's sign-out leaves the others signed in.
        await site.Send("POST", "/logout", sids[0]);
        Assert.False(HasSession(site.App, sids[0]));
        for (var k = 1; k < Users; k++) Assert.True(HasSession(site.App, sids[k]));
    }

    sealed class Quiet : SignalsReceiver.Log
    {
        public void Info(string message) { }
        public void Warn(string message) { }
        public void Error(string message) { }
    }
}
