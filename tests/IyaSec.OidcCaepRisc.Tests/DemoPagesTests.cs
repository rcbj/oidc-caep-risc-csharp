// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Net;
using System.Text;
#if IYA_PEP
using IyaSec.IyaPep;
#endif
using IyaSec.Oidc;
using Xunit;

namespace IyaSec.OidcCaepRisc.Tests;

public class DemoPagesTests
{
    [Fact]
    public async Task SignedOutPagesAskForASignInAndTheNavIsThere()
    {
        await using var site = new Site(Party(null));
        var home = await site.Send("GET", "/");
        Assert.Equal(200, home.Status);
        Assert.Contains("<h1>Sign in with OpenID Connect</h1>", home.Body);
        Assert.Contains("href=\"/attribute-protected\"", home.Body);
        Assert.Contains("href=\"/orders/42\"", home.Body);
        Assert.Contains("href=\"/\"", home.Body);
        Assert.DoesNotContain("acct-menu", home.Body);
        var attribute = await site.Send("GET", "/attribute-protected");
        Assert.Equal(401, attribute.Status);
        Assert.Contains("<h1>Sign in first</h1>", attribute.Body);
        var order = await site.Send("GET", "/orders/42");
        Assert.Equal(401, order.Status);
        Assert.Contains("href=\"/login\"", order.Body);
    }

    [Fact]
    public async Task APromptIsSentAndAMissingPepIs403()
    {
        await using var site = new Site(Party(null));
        var login = await site.Send("GET", "/login?prompt=login");
        Assert.Equal(302, login.Status);
        Assert.Contains("prompt=login", login.Location ?? "");
        var sid = SignIn(site.App, site.Party);
        var denied = await site.Send("GET", "/orders/42", sid);
        Assert.Equal(403, denied.Status);
#if IYA_PEP
        Assert.Contains("No decision could be asked for.", denied.Body);
#else
        Assert.Contains("built without the embedded PEP", denied.Body);
#endif
        Assert.Contains("acct-menu", denied.Body);
        Assert.Contains("<summary>oidc-demo-user</summary>", denied.Body);
        Assert.DoesNotContain("opaque-sub", denied.Body);
    }

#if IYA_PEP
    [Fact]
    public async Task TheUsernameComesFromUserInfoAndAPermitIs200()
    {
        using var stub = new PdpStub();
        stub.Evaluation = true;
        await using var site = new Site(Party(stub.Url));
        var sid = SignIn(site.App, site.Party);
        var home = await site.Send("GET", "/", sid);
        Assert.Equal(200, home.Status);
        Assert.Contains("<h1>Signed in as oidc-demo-user</h1>", home.Body);
        Assert.DoesNotContain("<h1>Signed in as other</h1>", home.Body);
        Assert.DoesNotContain("<h1>Signed in as opaque-sub</h1>", home.Body);
        Assert.Contains("<summary>oidc-demo-user</summary>", home.Body);
        var status = await site.Send("GET", "/live-status", sid);
        var doc = Jsons.Map(Jsons.Read(status.Body))!;
        Assert.Equal(true, doc["signedIn"]);
        Assert.Equal(false, doc["dpop"]);
        Assert.Equal("other", doc["subject"]);
        Assert.Equal("oidc-demo-user", doc["username"]);
        Assert.Equal("opaque-sub", doc["sub"]);
        Assert.Equal("urn:example:mfa", doc["acr"]);
        Assert.True(doc.ContainsKey("pep"));
        Assert.DoesNotContain("assertionKey", status.Body);
        var order = await site.Send("GET", "/orders/42", sid);
        Assert.Equal(200, order.Status);
        Assert.Contains("<h1>Order 42</h1>", order.Body);
        Assert.Contains("The PEP permitted <code>read</code>", order.Body);
        Assert.Contains("acct-menu", order.Body);
        var allowed = await site.Send("GET", "/attribute-protected", sid);
        Assert.Equal(200, allowed.Status);
        Assert.Contains("your <code>attr1</code> is <code>abc123</code>", allowed.Body);
        stub.Evaluation = false;
        var posted = await site.Send("POST", "/orders/42", sid);
        Assert.Equal(403, posted.Status);
        Assert.Contains("<h1>Not allowed</h1>", posted.Body);
    }
#endif

    static RelyingParty Party(string? pdp)
    {
        var config = new Dictionary<string, object?>
        {
            ["metadata"] = new Dictionary<string, object?>
            {
                ["issuer"] = "https://op.example",
                ["authorization_endpoint"] = "https://op.example/authorize",
                ["token_endpoint"] = "https://op.example/token",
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
        };
        if (pdp != null)
        {
            config["pep"] = new Dictionary<string, object?>
            {
                ["name"] = "pep-demo",
                ["mode"] = "central",
                ["assertionKey"] = Path.GetTempFileName() + ".pem",
                ["pdpUrl"] = pdp,
                ["application"] = "demo-client",
                ["signals"] = false,
                ["permitCacheMs"] = 0,
                ["timeoutMs"] = 2000,
                ["pollIntervalMs"] = 60000,
                ["heartbeatIntervalMs"] = 60000,
                ["fallbackPollMs"] = 60000,
            };
            var key = (string)((Dictionary<string, object?>)config["pep"]!)["assertionKey"]!;
            File.WriteAllText(key, System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256).ExportPkcs8PrivateKeyPem());
        }
        return RelyingParty.Create(config);
    }

    static string SignIn(DemoApp app, RelyingParty party)
    {
        var login = new RelyingParty.Login
        {
            Subject = "opaque-sub",
            PreferredUsername = "other",
            Issuer = "https://op.example",
            TokenType = "Bearer",
            Claims = new Dictionary<string, object?>
            {
                ["sub"] = "opaque-sub",
                ["preferred_username"] = "other",
                ["acr"] = "urn:example:mfa",
            },
        };
        var sid = app.Plant(login, new Dictionary<string, object?> { ["username"] = "oidc-demo-user", ["sub"] = "opaque-sub" });
        party.SessionStore.Set(sid, new SessionTokens
        {
            Subject = "opaque-sub",
            AccessToken = "cached-token",
            TokenType = "Bearer",
            ExpiresAt = DateTime.UtcNow.AddHours(1),
        });
        return sid;
    }

    sealed class Site : IAsyncDisposable
    {
        readonly HttpListener listener = new();
        public DemoApp App { get; }
        public RelyingParty Party { get; }
        public string Url { get; }
        readonly HttpClient client = new(new HttpClientHandler { AllowAutoRedirect = false });

        public Site(RelyingParty party)
        {
            Party = party;
            App = new DemoApp(Encoding.UTF8.GetBytes("demo-secret-for-tests-only"), "missing-oidc.json", "", false);
            App.Install(party);
            Url = Listen(listener);
            _ = Task.Run(Accept);
        }

        public async Task<(int Status, string Body, string? Location)> Send(string method, string path, string? sid = null)
        {
            var request = new HttpRequestMessage(new HttpMethod(method), Url + path);
            if (sid != null) request.Headers.TryAddWithoutValidation("Cookie", "oidc_session=" + sid);
            var response = await client.SendAsync(request);
            var body = await response.Content.ReadAsStringAsync();
            return ((int)response.StatusCode, body, response.Headers.Location?.ToString());
        }

        public async ValueTask DisposeAsync()
        {
            listener.Close();
            client.Dispose();
            App.Shutdown();
            await Task.CompletedTask;
        }

        async Task Accept()
        {
            while (true)
            {
                HttpListenerContext ctx;
                try { ctx = await listener.GetContextAsync(); }
                catch { break; }
                try { App.Route(ctx); }
                catch { try { ctx.Response.Abort(); } catch (Exception) { } }
            }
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
