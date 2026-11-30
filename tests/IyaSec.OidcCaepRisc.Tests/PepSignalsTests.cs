// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The embedded PEP's tests: built with -p:IyaPep=true (Directory.Build.props).
#if IYA_PEP

using System.Net;
using System.Security.Cryptography;
using System.Text;
using IyaSec.IyaPep;
using IyaSec.Oidc;
using Xunit;

namespace IyaSec.OidcCaepRisc.Tests;

/// <summary>
/// The receiver reports the PEP's stream and adds subjects. The transmitter here is this
/// test's listener, not <c>TransmitterFixture</c>, which has no Add Subject route.
/// </summary>
public class PepSignalsTests
{
    const string PollMethod = "urn:ietf:rfc:8936";

    [Fact]
    public void AReusedStreamIsPatchedAndSubjectsAreAddedAndTheApplicationIsNotRemoved()
    {
        using var hub = new Hub();
        hub.Streams.Add(Stream(hub, "stream-1", new List<object?> { "https://schemas.openid.net/secevent/caep/event-type/session-revoked" }, null));
        var party = Party(hub, "local", 0);
        var receiver = Receiver(hub, party);
        try
        {
            receiver.Start();
            Assert.Equal(EventStream.Requested, party.Pep()!.Status().EventStream);
            var patch = hub.Bodies("PATCH", "/ssf/stream");
            Assert.NotEmpty(patch);
            Assert.Contains(Pep.PoliciesChangedEvent, patch[0]);
            receiver.Track(new Dictionary<string, object?> { ["local_id"] = "local-1", ["person"] = "person-1" });
            var added = string.Join("\n", hub.Bodies("POST", "/ssf/add"));
            Assert.Contains("\"format\":\"opaque\"", added);
            Assert.Contains("\"id\":\"demo-client\"", added);
            Assert.Contains("\"format\":\"iss_sub\"", added);
            Assert.Contains("\"sub\":\"person-1\"", added);
            Assert.Contains("\"iss\":\"https://transmitter.example\"", added);
            Assert.Contains("\"verified\":true", added);
            receiver.Untrack("local-1");
            var removed = string.Join("\n", hub.Bodies("POST", "/ssf/remove"));
            Assert.Contains("\"sub\":\"person-1\"", removed);
            Assert.DoesNotContain("opaque", removed);
        }
        finally
        {
            receiver.Stop();
            party.Stop();
        }
    }

    [Fact]
    public void APollFailureReportsDownAndAGoodPollRestoresTheRememberedStream()
    {
        using var hub = new Hub();
        var asked = new List<object?> { Pep.PoliciesChangedEvent };
        hub.Streams.Add(Stream(hub, "stream-2", asked, asked));
        var party = Party(hub, "local", 0);
        var receiver = Receiver(hub, party);
        try
        {
            receiver.Start();
            var until = DateTime.UtcNow.AddSeconds(5);
            while (hub.Bodies("POST", "/ssf/poll").Count < 1 && DateTime.UtcNow < until) Thread.Sleep(20);
            Thread.Sleep(50);
            Assert.Equal(EventStream.Requested, party.Pep()!.Status().EventStream);
            hub.PollStatus = 500;
            var failed = Assert.Throws<OidcError>(() => receiver.PollOnce());
            Assert.Contains("the poll answered 500", failed.Message);
            Assert.Equal(EventStream.Down, party.Pep()!.Status().EventStream);
            hub.PollStatus = 200;
            Assert.False(receiver.PollOnce());
            Assert.Equal(EventStream.Requested, party.Pep()!.Status().EventStream);
        }
        finally
        {
            receiver.Stop();
            Assert.Equal(EventStream.Down, party.Pep()!.Status().EventStream);
            party.Stop();
        }
    }

    [Fact]
    public void CentralWithoutAPermitCacheDoesNotNameTheApplication()
    {
        using var hub = new Hub();
        var party = Party(hub, "central", 0);
        var receiver = Receiver(hub, party);
        try
        {
            receiver.Start();
            var created = string.Join("\n", hub.Bodies("POST", "/ssf/stream"));
            Assert.DoesNotContain(Pep.PoliciesChangedEvent, created);
            Assert.Empty(hub.Bodies("POST", "/ssf/add"));
            Assert.Equal(EventStream.None, party.Pep()!.Status().EventStream);
        }
        finally
        {
            receiver.Stop();
            party.Stop();
        }
    }

    static SignalsReceiver Receiver(Hub hub, RelyingParty party) =>
        SignalsReceiver.New(hub.Url, (_, _) => { })
            .WithRelyingParty(party)
            .WithPollIntervalMs(60_000)
            .Build();

    static RelyingParty Party(Hub hub, string mode, long cache)
    {
        var config = new Dictionary<string, object?>
        {
            ["metadata"] = new Dictionary<string, object?>
            {
                ["issuer"] = "https://op.example",
                ["authorization_endpoint"] = "https://op.example/authorize",
                ["token_endpoint"] = hub.Url + "/oauth2/token",
                ["jwks_uri"] = "https://op.example/jwks",
                ["response_types_supported"] = new List<object?> { "code" },
                ["subject_types_supported"] = new List<object?> { "public" },
                ["id_token_signing_alg_values_supported"] = new List<object?> { "RS256" },
            },
            ["clientId"] = "demo-client",
            ["clientSecret"] = "secret",
            ["redirectUri"] = "http://127.0.0.1/callback",
            ["signals"] = false,
            ["allowInsecure"] = true,
            ["pep"] = new Dictionary<string, object?>
            {
                ["name"] = "pep-demo",
                ["mode"] = mode,
                ["assertionKey"] = KeyFile(),
                ["pdpUrl"] = hub.Url,
                ["application"] = "demo-client",
                ["signals"] = false,
                ["permitCacheMs"] = cache,
                ["timeoutMs"] = 2000,
                ["pollIntervalMs"] = 60000,
                ["heartbeatIntervalMs"] = 60000,
                ["fallbackPollMs"] = 60000,
            },
        };
        return RelyingParty.Create(config);
    }

    static string KeyFile()
    {
        var path = Path.Combine(Path.GetTempPath(), "oidc-pep-ssf-" + Guid.NewGuid().ToString("n") + ".pem");
        File.WriteAllText(path, ECDsa.Create(ECCurve.NamedCurves.nistP256).ExportPkcs8PrivateKeyPem());
        return path;
    }

    static Dictionary<string, object?> Stream(Hub hub, string id, List<object?>? requested, List<object?>? delivered)
    {
        var stream = new Dictionary<string, object?>
        {
            ["stream_id"] = id,
            ["delivery"] = new Dictionary<string, object?>
            {
                ["method"] = PollMethod,
                ["endpoint_url"] = hub.Url + "/ssf/poll",
            },
        };
        if (requested != null) stream["events_requested"] = requested;
        if (delivered != null) stream["events_delivered"] = delivered;
        return stream;
    }

    sealed class Hub : IDisposable
    {
        readonly HttpListener listener = new();
        readonly object gate = new();
        readonly List<(string Method, string Path, string Body)> hits = new();
        public string Url { get; }
        public List<object?> Streams { get; } = new();
        volatile int pollStatus = 200;
        public int PollStatus { get => pollStatus; set => pollStatus = value; }

        public Hub()
        {
            Url = Listen(listener);
            _ = Task.Run(Accept);
        }

        public List<string> Bodies(string method, string path)
        {
            lock (gate)
            {
                return hits.Where(hit => hit.Method == method && hit.Path == path).Select(hit => hit.Body).ToList();
            }
        }

        public void Dispose() => listener.Close();

        async Task Accept()
        {
            while (true)
            {
                HttpListenerContext ctx;
                try { ctx = await listener.GetContextAsync(); }
                catch { break; }
                try { Handle(ctx); }
                catch { try { ctx.Response.Abort(); } catch (Exception) { } }
            }
        }

        void Handle(HttpListenerContext ctx)
        {
            using var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
            var body = reader.ReadToEnd();
            var path = ctx.Request.Url!.AbsolutePath;
            var method = ctx.Request.HttpMethod;
            lock (gate) hits.Add((method, path, body));
            if (path == "/.well-known/ssf-configuration")
            {
                ProviderFixture.Json(ctx, 200, new Dictionary<string, object?>
                {
                    ["issuer"] = "https://transmitter.example",
                    ["jwks_uri"] = Url + "/jwks",
                    ["configuration_endpoint"] = Url + "/ssf/stream",
                    ["add_subject_endpoint"] = Url + "/ssf/add",
                    ["remove_subject_endpoint"] = Url + "/ssf/remove",
                    ["delivery_methods_supported"] = new List<object?> { PollMethod },
                });
                return;
            }
            if (path == "/jwks")
            {
                ProviderFixture.Json(ctx, 200, new Dictionary<string, object?> { ["keys"] = new List<object?>() });
                return;
            }
            if (path == "/oauth2/token")
            {
                var dpop = body.Contains("jwt-bearer", StringComparison.Ordinal);
                ProviderFixture.Json(ctx, 200, new Dictionary<string, object?>
                {
                    ["access_token"] = dpop ? "pep-token" : "app-token",
                    ["token_type"] = dpop ? "DPoP" : "Bearer",
                    ["expires_in"] = 300,
                });
                return;
            }
            if (path == "/xacml/pep/register")
            {
                ProviderFixture.Json(ctx, 201, new Dictionary<string, object?> { ["registered"] = true });
                return;
            }
            if (path == "/xacml/pep/heartbeat")
            {
                ProviderFixture.Json(ctx, 200, new Dictionary<string, object?> { ["acknowledged"] = true, ["current"] = true });
                return;
            }
            if (path == "/admin-api/pep-audit")
            {
                ProviderFixture.Json(ctx, 200, new Dictionary<string, object?> { ["acknowledged"] = 0 });
                return;
            }
            if (path == "/xacml/pep/authzen-catalogue")
            {
                ProviderFixture.Json(ctx, 200, new Dictionary<string, object?>
                {
                    ["syncToken"] = "c1",
                    ["rows"] = new List<object?>(),
                    ["fgaApplications"] = new List<object?>(),
                    ["settings"] = new Dictionary<string, object?> { ["obligationsProfile"] = true },
                });
                return;
            }
            if (path == "/ssf/stream" && method == "GET")
            {
                ProviderFixture.Json(ctx, 200, Streams);
                return;
            }
            if (path == "/ssf/stream" && method == "POST")
            {
                var asked = Jsons.Map(Jsons.Read(body));
                ProviderFixture.Json(ctx, 201, new Dictionary<string, object?>
                {
                    ["stream_id"] = "stream-made",
                    ["delivery"] = new Dictionary<string, object?>
                    {
                        ["method"] = PollMethod,
                        ["endpoint_url"] = Url + "/ssf/poll",
                    },
                    ["events_delivered"] = asked?.GetValueOrDefault("events_requested") ?? new List<object?>(),
                });
                return;
            }
            if (path == "/ssf/stream" && method == "PATCH")
            {
                var asked = Jsons.Map(Jsons.Read(body));
                ProviderFixture.Json(ctx, 200, new Dictionary<string, object?>
                {
                    ["stream_id"] = asked?.GetValueOrDefault("stream_id"),
                    ["delivery"] = new Dictionary<string, object?>
                    {
                        ["method"] = PollMethod,
                        ["endpoint_url"] = Url + "/ssf/poll",
                    },
                    ["events_requested"] = asked?.GetValueOrDefault("events_requested") ?? new List<object?>(),
                });
                return;
            }
            if (path is "/ssf/add" or "/ssf/remove")
            {
                ctx.Response.StatusCode = 204;
                ctx.Response.ContentLength64 = 0;
                ctx.Response.OutputStream.Close();
                ctx.Response.Close();
                return;
            }
            if (path == "/ssf/poll")
            {
                ProviderFixture.Json(ctx, PollStatus, new Dictionary<string, object?> { ["sets"] = new Dictionary<string, object?>() });
                return;
            }
            ProviderFixture.Json(ctx, 404, new Dictionary<string, object?> { ["error"] = "not_found" });
        }
    }

    static string Listen(HttpListener listener)
    {
        for (var attempt = 0; attempt < 20; attempt++)
        {
            var port = ProviderFixture.FreePort();
            if (port is 3000 or 8081 || port is >= 18481 and <= 18495) continue;
            try
            {
                listener.Prefixes.Add("http://127.0.0.1:" + port + "/");
                listener.Start();
                return "http://127.0.0.1:" + port;
            }
            catch (HttpListenerException)
            {
                listener.Prefixes.Clear();
            }
        }
        throw new InvalidOperationException("no loopback port");
    }
}
#endif
