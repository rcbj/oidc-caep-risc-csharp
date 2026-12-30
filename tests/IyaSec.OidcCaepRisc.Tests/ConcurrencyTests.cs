// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Net;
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
        // The demo's receiver authenticates with the relying party's client
        // credentials, which the provider stub issues as cc-token.
        tx.Stub.AcceptedToken = "cc-token";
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

        // A fresh relying party's first sign-ins, all at once, fetch the
        // provider's keys once.
        var fresh = RelyingParty.Create(ConfigMap());
        var requests = Enumerable.Range(0, Users).Select(k => fresh.Authorize(new RelyingParty.AuthorizeOptions { LoginHint = "keys-user-" + k })).ToArray();
        var callbacks = requests.Select(request => Callback(request.Url!)).ToArray();
        lock (fx.State) fx.State.JwksCalls = 0;
        Together(Users, k => fresh.Complete(callbacks[k], requests[k], "keys-" + k));
        Assert.Equal(1, fx.State.JwksCalls);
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
            .WithHeaders(() => new Dictionary<string, string> { ["authorization"] = "Bearer " + tx.Stub.AcceptedToken })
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
            Assert.False(receiver.Running, "a Stop during Start was lost in round " + round);
        }
    }

    [Fact]
    public void Concurrency_start_and_stop_race_leaves_no_poll_running_after_stop()
    {
        for (var round = 0; round < 8; round++)
        {
            var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { })
                .WithHeaders(() => new Dictionary<string, string> { ["authorization"] = "Bearer " + tx.Stub.AcceptedToken })
                .WithPollIntervalMs(30)
                .WithLog(new Quiet())
                .Build();
            using var go = new ManualResetEventSlim();
            var start = Task.Run(() => { go.Wait(); receiver.Start(); });
            var again = Task.Run(() => { go.Wait(); receiver.Start(); });
            var stop = Task.Run(() => { go.Wait(); Thread.Sleep(round % 4 * 5); receiver.Stop(); });
            go.Set();
            Assert.True(Task.WaitAll(new[] { start, again, stop }, 20_000), "Start and Stop did not finish in round " + round);
            receiver.Stop();
            Assert.False(receiver.Running);
            // No poll loop outlives Stop: the stub sees no poll afterwards.
            var before = Volatile.Read(ref tx.Stub.Polls);
            Thread.Sleep(200);
            Assert.Equal(before, Volatile.Read(ref tx.Stub.Polls));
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
    public async Task Concurrency_send_async_answers_like_send()
    {
        var answers = await Task.WhenAll(Enumerable.Range(0, Users).Select(_ => Http.SendAsync(fx.State.Url + "/jwks", "GET", null, null, null, "protocol")));
        Assert.All(answers, a => Assert.Equal(200, a.Status));
        Assert.Equal(Http.Send(fx.State.Url + "/jwks", "GET", null, null, null, "protocol").Body, answers[0].Body);
    }

    // ---- The demo, driven over HTTP as browsers drive it ----

    static async Task<Dictionary<string, object?>> Status(Site site, Jar browser) =>
        Jsons.Map(Jsons.Read((await site.Send("GET", "/live-status", browser)).Body))!;

    static async Task<bool> SignedIn(Site site, Jar browser) => (await Status(site, browser))["signedIn"] is true;

    static async Task WaitForEvents(Site site, Jar browser, int count)
    {
        var until = DateTime.UtcNow.AddSeconds(20);
        while (DateTime.UtcNow < until)
        {
            if (Jsons.List((await Status(site, browser))["events"])!.Count >= count) return;
            await Task.Delay(100);
        }
        Assert.Fail("the demo did not receive " + count + " event(s)");
    }

    Dictionary<string, object?> Revoked(string person, string session) => new()
    {
        ["format"] = "complex",
        ["user"] = new Dictionary<string, object?> { ["format"] = "iss_sub", ["iss"] = tx.Stub.BaseUrl, ["sub"] = person },
        ["session"] = new Dictionary<string, object?> { ["format"] = "opaque", ["id"] = session },
    };

    [Fact]
    public async Task Concurrency_demo_a_session_revoked_ends_only_the_named_users_session()
    {
        Site.ResetProvider(fx);
        await using var site = new Site(fx, transmitter: tx.Stub.BaseUrl);
        var alice = new Jar();
        var bob = new Jar();
        lock (fx.State)
        {
            fx.State.Users.Enqueue("demo-alice");
            fx.State.Users.Enqueue("demo-bob");
        }
        await site.SignIn(alice);
        await site.SignIn(bob);
        // An event about someone not signed in here ends nobody's session.
        tx.Deliver(Events.Event["sessionRevoked"], Revoked("demo-carol", "sid-demo-carol"), null, tx.Signing);
        await WaitForEvents(site, alice, 1);
        Assert.True(await SignedIn(site, alice));
        Assert.True(await SignedIn(site, bob));
        // One about alice's sign-on session ends alice's, and only hers.
        tx.Deliver(Events.Event["sessionRevoked"], Revoked("demo-alice", "sid-demo-alice"), null, tx.Signing);
        await WaitForEvents(site, bob, 2);
        Assert.False(await SignedIn(site, alice));
        Assert.True(await SignedIn(site, bob));
    }

    [Fact]
    public async Task Concurrency_demo_live_events_are_capped()
    {
        Site.ResetProvider(fx);
        await using var site = new Site(fx, transmitter: tx.Stub.BaseUrl);
        var browser = new Jar();
        for (var i = 0; i < DemoApp.MaxLiveEvents + 10; i++)
        {
            tx.Deliver(Events.Event["credentialChange"], new Dictionary<string, object?> { ["format"] = "email", ["email"] = "nobody-" + i + "@example.com" }, new Dictionary<string, object?> { ["credential_type"] = "password" }, tx.Signing);
        }
        var until = DateTime.UtcNow.AddSeconds(30);
        while (DateTime.UtcNow < until)
        {
            int left;
            lock (tx.Stub.Queue) left = tx.Stub.Queue.Count;
            if (left == 0) break;
            await Task.Delay(100);
        }
        lock (tx.Stub.Queue) Assert.Empty(tx.Stub.Queue);
        Assert.Equal(DemoApp.MaxLiveEvents, Jsons.List((await Status(site, browser))["events"])!.Count);
    }

    [Fact]
    public async Task Concurrency_demo_serves_users_in_parallel_and_each_sees_their_own_session()
    {
        // The demo's handlers block a pool thread for the length of a decision
        // (the PDP stub's run on threads of their own); a small CI runner starts
        // with as many pool threads as cores and adds them slowly, which would
        // time the PEP out.
        ThreadPool.GetMinThreads(out var workers, out var ports);
        ThreadPool.SetMinThreads(Math.Max(workers, 64), ports);
        Site.ResetProvider(fx);
#if IYA_PEP
        using var pdp = new PdpStub { Evaluation = true, DelayMs = 600 };
        await using var site = new Site(fx, pdp: pdp.Url);
#else
        await using var site = new Site(fx);
#endif
        lock (fx.State)
        {
            for (var k = 0; k < Users; k++) fx.State.Users.Enqueue("demo-user-" + k);
        }
        var browsers = Enumerable.Range(0, Users).Select(_ => new Jar()).ToArray();
        await Task.WhenAll(browsers.Select(site.SignIn));
        // Each browser is someone different, and stays that someone.
        var names = await Task.WhenAll(browsers.Select(async browser => (string)(await Status(site, browser))["sub"]!));
        Assert.Equal(Users, names.Distinct().Count());
        Assert.All(names, name => Assert.StartsWith("demo-user-", name));
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var pages = await Task.WhenAll(browsers.Select(browser => site.Send("GET", "/orders/42", browser)));
        clock.Stop();
        for (var k = 0; k < Users; k++)
        {
            Assert.Contains("<summary>" + names[k] + "</summary>", pages[k].Body);
            for (var other = 0; other < Users; other++)
            {
                if (other != k) Assert.DoesNotContain("<summary>" + names[other] + "</summary>", pages[k].Body);
            }
#if IYA_PEP
            Assert.Equal(200, pages[k].Status);
#endif
        }
#if IYA_PEP
        // Eight decisions of 600 ms each: served one at a time they take 4.8 s.
        Assert.True(clock.ElapsedMilliseconds < 3_000, "the demo served the users one at a time (" + clock.ElapsedMilliseconds + " ms)");
#endif
        // One user's sign-out leaves the others signed in.
        await site.Send("POST", "/logout", browsers[0]);
        Assert.False(await SignedIn(site, browsers[0]));
        for (var k = 1; k < Users; k++) Assert.True(await SignedIn(site, browsers[k]));
    }

    sealed class Quiet : SignalsReceiver.Log
    {
        public void Info(string message) { }
        public void Warn(string message) { }
        public void Error(string message) { }
    }
}
