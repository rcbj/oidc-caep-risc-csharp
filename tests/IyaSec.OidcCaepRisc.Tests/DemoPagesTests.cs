// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Net;
using System.Text;
using IyaSec.Oidc;
using Xunit;

namespace IyaSec.OidcCaepRisc.Tests;

/// <summary>
/// The demo's pages, driven as a browser drives them: the real demo, built
/// from a configuration file through its public entry points and served by
/// its own accept loop, signing in through the provider stub.
/// </summary>
public class DemoPagesTests : IClassFixture<ProviderFixture>
{
    readonly ProviderFixture fx;

    public DemoPagesTests(ProviderFixture fixture) => fx = fixture;

    [Fact]
    public async Task SignedOutPagesAskForASignInAndTheNavIsThere()
    {
        await using var site = new Site(fx);
        var browser = new Jar();
        var home = await site.Send("GET", "/", browser);
        Assert.Equal(200, home.Status);
        Assert.Contains("<h1>Sign in with OpenID Connect</h1>", home.Body);
        Assert.Contains("href=\"/attribute-protected\"", home.Body);
        Assert.Contains("href=\"/orders/42\"", home.Body);
        Assert.Contains("href=\"/\"", home.Body);
        Assert.DoesNotContain("acct-menu", home.Body);
        var attribute = await site.Send("GET", "/attribute-protected", browser);
        Assert.Equal(401, attribute.Status);
        Assert.Contains("<h1>Sign in first</h1>", attribute.Body);
        var order = await site.Send("GET", "/orders/42", browser);
        Assert.Equal(401, order.Status);
        Assert.Contains("href=\"/login\"", order.Body);
    }

    [Fact]
    public async Task APromptIsSentAndAMissingPepIs403()
    {
        Site.ResetProvider(fx);
        await using var site = new Site(fx);
        var browser = new Jar();
        var login = await site.Send("GET", "/login?prompt=login", browser);
        Assert.Equal(302, login.Status);
        Assert.Contains("prompt=login", login.Location ?? "");
        lock (fx.State)
        {
            fx.State.Users.Enqueue("opaque-sub");
            fx.State.IdTokenExtra["preferred_username"] = "other";
            fx.State.UserInfoExtra["username"] = "oidc-demo-user";
        }
        await site.SignIn(browser);
        var denied = await site.Send("GET", "/orders/42", browser);
        Assert.Equal(403, denied.Status);
#if IYA_PEP
        Assert.Contains("No decision could be asked for.", denied.Body);
#else
        Assert.Contains("built without the embedded PEP", denied.Body);
#endif
        Assert.Contains("acct-menu", denied.Body);
        // The account is named by its username (UserInfo, once read) or its
        // preferred_username, never by the opaque sub.
        Assert.Matches("<summary>(oidc-demo-user|other)</summary>", denied.Body);
        Assert.DoesNotContain("opaque-sub", denied.Body);
        Site.ResetProvider(fx);
    }

#if IYA_PEP
    [Fact]
    public async Task TheUsernameComesFromUserInfoAndAPermitIs200()
    {
        using var stub = new PdpStub();
        stub.Evaluation = true;
        Site.ResetProvider(fx);
        await using var site = new Site(fx, pdp: stub.Url);
        lock (fx.State)
        {
            fx.State.Users.Enqueue("opaque-sub");
            fx.State.Acr = "urn:example:mfa";
            fx.State.IdTokenExtra["preferred_username"] = "other";
            fx.State.UserInfoExtra["username"] = "oidc-demo-user";
        }
        var browser = new Jar();
        await site.SignIn(browser);
        var home = await site.Send("GET", "/", browser);
        Assert.Equal(200, home.Status);
        Assert.Contains("<h1>Signed in as oidc-demo-user</h1>", home.Body);
        Assert.DoesNotContain("<h1>Signed in as other</h1>", home.Body);
        Assert.DoesNotContain("<h1>Signed in as opaque-sub</h1>", home.Body);
        Assert.Contains("role=\"tablist\"", home.Body);
        Assert.Contains(">Identity</a>", home.Body);
        Assert.Contains("CAEP &amp; RISC events", home.Body);
        Assert.Contains(">Policy enforcement</a>", home.Body);
        Assert.Contains("<summary>oidc-demo-user</summary>", home.Body);
        var status = await site.Send("GET", "/live-status", browser);
        var doc = Jsons.Map(Jsons.Read(status.Body))!;
        Assert.Equal(true, doc["signedIn"]);
        Assert.Equal(false, doc["dpop"]);
        Assert.Equal("other", doc["subject"]);
        Assert.Equal("oidc-demo-user", doc["username"]);
        Assert.Equal("opaque-sub", doc["sub"]);
        Assert.Equal("urn:example:mfa", doc["acr"]);
        Assert.True(doc.ContainsKey("pep"));
        Assert.DoesNotContain("assertionKey", status.Body);
        var order = await site.Send("GET", "/orders/42", browser);
        Assert.Equal(200, order.Status);
        Assert.Contains("<h1>Order 42</h1>", order.Body);
        Assert.Contains("The PEP permitted <code>read</code>", order.Body);
        Assert.Contains("acct-menu", order.Body);
        var allowed = await site.Send("GET", "/attribute-protected", browser);
        Assert.Equal(200, allowed.Status);
        Assert.Contains("your <code>attr1</code> is <code>abc123</code>", allowed.Body);
        stub.Evaluation = false;
        var posted = await site.Send("POST", "/orders/42", browser);
        Assert.Equal(403, posted.Status);
        Assert.Contains("<h1>Not allowed</h1>", posted.Body);
        Site.ResetProvider(fx);
    }
#endif

    internal static string Listen(HttpListener listener)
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

/// <summary>One browser's cookies, kept by hand: the demo's cookies are Secure and the tests speak http.</summary>
sealed class Jar
{
    readonly Dictionary<string, string> cookies = new(StringComparer.Ordinal);

    public string Header()
    {
        lock (cookies) return string.Join("; ", cookies.Select(entry => entry.Key + "=" + entry.Value));
    }

    public void Take(HttpResponseMessage response)
    {
        if (!response.Headers.TryGetValues("Set-Cookie", out var values)) return;
        lock (cookies)
        {
            foreach (var raw in values)
            {
                var pair = raw.Split(';')[0];
                var at = pair.IndexOf('=');
                if (at <= 0) continue;
                var name = pair[..at];
                var value = pair[(at + 1)..];
                if (value.Length == 0 || raw.Contains("Max-Age=0", StringComparison.Ordinal)) cookies.Remove(name);
                else cookies[name] = value;
            }
        }
    }
}

/// <summary>
/// The real demo: a configuration file, <see cref="DemoApp"/> built from it
/// and warmed, and <see cref="DemoServer.Serve"/> answering on a loopback port.
/// </summary>
sealed class Site : IAsyncDisposable
{
    readonly HttpListener listener = new();
    readonly HttpClient client = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false }) { Timeout = TimeSpan.FromSeconds(30) };
    readonly string dir;
    public DemoApp App { get; }
    public string Url { get; }

    public Site(ProviderFixture provider, string? pdp = null, string? transmitter = null, string pepMode = "central", long heartbeatIntervalMs = 60000, long pollIntervalMs = 60000)
    {
        Url = DemoPagesTests.Listen(listener);
        dir = Directory.CreateTempSubdirectory("oidc-demo-").FullName;
        var config = new Dictionary<string, object?>
        {
            ["metadataUrl"] = provider.State.Url + "/.well-known/openid-configuration",
            ["clientId"] = ProviderFixture.Client,
            ["clientSecret"] = ProviderFixture.Secret,
            ["tokenEndpointAuthMethod"] = "client_secret_basic",
            ["redirectUri"] = Url + "/callback",
            ["scopes"] = ProviderFixture.Scopes,
            ["allowInsecure"] = true,
            ["signals"] = transmitter != null,
        };
        if (transmitter != null) config["ssf"] = new Dictionary<string, object?> { ["transmitter"] = transmitter, ["pollIntervalMs"] = 200 };
        if (pdp != null)
        {
            var key = Path.Combine(dir, "pep-key.pem");
            using (var ec = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256))
                File.WriteAllText(key, ec.ExportPkcs8PrivateKeyPem());
            config["pep"] = new Dictionary<string, object?>
            {
                ["name"] = "pep-demo",
                ["mode"] = pepMode,
                ["assertionKey"] = key,
                ["pdpUrl"] = pdp,
                ["application"] = ProviderFixture.Client,
                ["signals"] = false,
                ["permitCacheMs"] = 0,
                ["timeoutMs"] = 2000,
                ["pollIntervalMs"] = pollIntervalMs,
                ["heartbeatIntervalMs"] = heartbeatIntervalMs,
                ["fallbackPollMs"] = 60000,
            };
        }
        var path = Path.Combine(dir, "oidc.json");
        File.WriteAllText(path, Jsons.Write(config));
        App = new DemoApp(Encoding.UTF8.GetBytes("demo-secret-for-tests-only"), path, "", false);
        App.Warm();
        _ = Task.Factory.StartNew(() => DemoServer.Serve(listener, App), TaskCreationOptions.LongRunning);
    }

    public static void ResetProvider(ProviderFixture provider)
    {
        lock (provider.State)
        {
            provider.State.Reset();
            provider.State.Users.Clear();
            provider.State.IdTokenExtra.Clear();
            provider.State.UserInfoExtra.Clear();
        }
    }

    public async Task<(int Status, string Body, string? Location)> Send(string method, string pathOrUrl, Jar browser)
    {
        var target = pathOrUrl.StartsWith("http", StringComparison.Ordinal) ? pathOrUrl : Url + pathOrUrl;
        using var request = new HttpRequestMessage(new HttpMethod(method), target);
        var cookie = browser.Header();
        if (cookie.Length > 0 && target.StartsWith(Url, StringComparison.Ordinal)) request.Headers.TryAddWithoutValidation("Cookie", cookie);
        using var response = await client.SendAsync(request);
        if (target.StartsWith(Url, StringComparison.Ordinal)) browser.Take(response);
        var body = await response.Content.ReadAsStringAsync();
        return ((int)response.StatusCode, body, response.Headers.Location?.ToString());
    }

    /// <summary>A whole sign-in: /login, the provider's authorization endpoint, /callback.</summary>
    public async Task SignIn(Jar browser)
    {
        var login = await Send("GET", "/login", browser);
        Assert.Equal(302, login.Status);
        var authorized = await Send("GET", login.Location!, browser);
        Assert.Equal(302, authorized.Status);
        var back = new Uri(authorized.Location!);
        var callback = await Send("GET", back.PathAndQuery, browser);
        Assert.Equal(303, callback.Status);
    }

    public async ValueTask DisposeAsync()
    {
        listener.Close();
        client.Dispose();
        App.Shutdown();
        try
        {
            Directory.Delete(dir, true);
        }
        catch (IOException)
        {
            // A file still held is left for the system to remove.
        }
        await Task.CompletedTask;
    }
}
