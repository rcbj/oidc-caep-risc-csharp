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

public class PepWiringTests : IDisposable
{
    readonly string dir = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "oidc-pep-" + Guid.NewGuid().ToString("n"))).FullName;

    public void Dispose()
    {
        try { Directory.Delete(dir, true); } catch (Exception) { }
    }

    [Fact]
    public void NoSectionBuildsNoPepAndDecideIsUnavailable()
    {
        var party = RelyingParty.Create(Base());
        Assert.Null(party.Pep());
        var decision = party.Decide(Person(), Access.Of("read", "order", "42"));
        Assert.Equal(DecisionKind.Unavailable, decision.Kind);
        Assert.Equal("no pep section is configured", decision.Why);
        Assert.Equal(403, decision.HttpStatus);
        var missing = party.DecideSession("none", Access.Of("read", "order", "42"));
        Assert.Equal(DecisionKind.Deny, missing.Kind);
        Assert.Equal("no signed-in session", missing.Why);
        Assert.Equal(403, missing.HttpStatus);
    }

    [Fact]
    public void ABadMemberAndAMissingKeyAreRefused()
    {
        var unknown = Base();
        unknown["pep"] = Section(KeyFile("a"), extra: new Dictionary<string, object?> { ["notASetting"] = true });
        var err = Assert.Throws<OidcError>(() => RelyingParty.Create(unknown));
        Assert.Contains("pep.notASetting is not a setting", err.Message);
        var missing = Base();
        missing["pep"] = new Dictionary<string, object?> { ["name"] = "pep-demo" };
        var key = Assert.Throws<OidcError>(() => RelyingParty.Create(missing));
        Assert.Contains("pep.assertionKey must name the PEP's private key file", key.Message);
    }

    [Fact]
    public void TheAssertionKeyCannotBeTheRelyingPartyKeyTheDpopKeyOrTheTlsClientKey()
    {
        var rsaPem = RSA.Create(2048).ExportPkcs8PrivateKeyPem();
        var rsaPath = Path.Combine(dir, "rsa.pem");
        File.WriteAllText(rsaPath, rsaPem);
        var own = Base();
        own.Remove("clientSecret");
        own["tokenEndpointAuthMethod"] = "private_key_jwt";
        own["privateKeyPem"] = rsaPem;
        own["privateKeyAlg"] = "RS256";
        own["pep"] = Section(rsaPath);
        var ownErr = Assert.Throws<OidcError>(() => RelyingParty.Create(own));
        Assert.Equal(PepWiring.OwnKey, ownErr.Message);

        var ecPem = ECDsa.Create(ECCurve.NamedCurves.nistP256).ExportPkcs8PrivateKeyPem();
        var ecPath = Path.Combine(dir, "ec.pem");
        File.WriteAllText(ecPath, ecPem);
        var dpop = Base();
        var meta = (Dictionary<string, object?>)dpop["metadata"]!;
        meta["dpop_signing_alg_values_supported"] = new List<object?> { "ES256" };
        dpop["dpop"] = "always";
        dpop["dpopKey"] = ecPem;
        dpop["pep"] = Section(ecPath);
        var dpopErr = Assert.Throws<OidcError>(() => RelyingParty.Create(dpop));
        Assert.Equal(PepWiring.DpopKeyMessage, dpopErr.Message);

        var tls = Base();
        tls["signals"] = false;
        tls["ssf"] = new Dictionary<string, object?> { ["clientKey"] = ecPem };
        tls["pep"] = Section(ecPath);
        var tlsErr = Assert.Throws<OidcError>(() => RelyingParty.Create(tls));
        Assert.Equal(PepWiring.TlsKey, tlsErr.Message);
    }

    [Fact]
    public void SubjectIdPrefersUsernameThenPreferredUsernameThenSub()
    {
        var named = new RelyingParty.Login
        {
            Subject = "opaque-sub",
            PreferredUsername = "other",
            Claims = new Dictionary<string, object?> { ["username"] = "oidc-demo-user" },
        };
        Assert.Equal("oidc-demo-user", PepWiring.SubjectId(named));
        named.Claims.Remove("username");
        Assert.Equal("other", PepWiring.SubjectId(named));
        named.PreferredUsername = null;
        Assert.Equal("opaque-sub", PepWiring.SubjectId(named));
    }

    [Fact]
    public void FromFileKeepsTheSectionAndAnUnreachablePdpIsNotAPermit()
    {
        var key = KeyFile("file");
        var metadata = Path.Combine(dir, "metadata.json");
        File.WriteAllText(metadata, Jsons.Write(Metadata()));
        var config = Path.Combine(dir, "oidc.json");
        File.WriteAllText(config, Jsons.Write(new Dictionary<string, object?>
        {
            ["metadataFile"] = metadata,
            ["clientId"] = "demo-client",
            ["clientSecret"] = "secret",
            ["redirectUri"] = "http://127.0.0.1/callback",
            ["signals"] = false,
            ["pep"] = new Dictionary<string, object?>
            {
                ["name"] = "pep-file",
                ["mode"] = "local",
                ["assertionKey"] = key,
                ["pdpUrl"] = "http://127.0.0.1:1",
                ["timeoutMs"] = 100,
                ["signals"] = false,
            },
        }));
        var party = RelyingParty.FromFile(config);
        try
        {
            Assert.NotNull(party.Pep());
            var decision = party.Decide(Person(), Access.Of("read", "order", "42"));
            Assert.Equal(DecisionKind.Unavailable, decision.Kind);
            Assert.Equal(403, decision.HttpStatus);
            Assert.False(decision.IsPermit);
        }
        finally
        {
            party.Stop();
        }
    }

    [Fact]
    public void CentralPermitIs200AndAMissingSessionDoesNotAsk()
    {
        using var stub = new PdpStub();
        stub.Evaluation = true;
        var party = PartyAt(stub.Url, "central", 0);
        try
        {
            Assert.Equal(EventStream.None, party.Pep()!.Status().EventStream);
            var before = stub.Evaluations;
            var missing = party.DecideSession("no-such-session", Access.Of("read", "order", "42"));
            Assert.Equal(DecisionKind.Deny, missing.Kind);
            Assert.Equal(before, stub.Evaluations);
            var permit = party.Decide(Person(), Access.Of("read", "order", "42"));
            Assert.True(permit.IsPermit);
            Assert.Equal(200, permit.HttpStatus);
            Assert.True(stub.Evaluations > before);
            stub.Evaluation = false;
            var deny = party.Decide(Person(), Access.Of("read", "order", "42"));
            Assert.Equal(DecisionKind.Deny, deny.Kind);
            Assert.Equal(403, deny.HttpStatus);
        }
        finally
        {
            party.Stop();
        }
    }

    [Fact]
    public void LocalWithoutPolicyIsUnavailable()
    {
        var party = PartyAt("http://127.0.0.1:1", "local", 0, 100);
        try
        {
            var decision = party.Decide(Person(), Access.Of("read", "order", "42"));
            Assert.Equal(DecisionKind.Unavailable, decision.Kind);
            Assert.Equal(403, decision.HttpStatus);
            Assert.False(party.Pep()!.Status().HoldsPolicy);
        }
        finally
        {
            party.Stop();
        }
    }

    static RelyingParty PartyAt(string pdp, string mode, long cache, long timeout = 2000)
    {
        var config = Base();
        config["signals"] = false;
        config["pep"] = new Dictionary<string, object?>
        {
            ["name"] = "pep-demo",
            ["mode"] = mode,
            ["assertionKey"] = NewKeyFile(),
            ["pdpUrl"] = pdp,
            ["application"] = "demo-client",
            ["signals"] = false,
            ["permitCacheMs"] = cache,
            ["timeoutMs"] = timeout,
            ["pollIntervalMs"] = 60000,
            ["heartbeatIntervalMs"] = 60000,
            ["fallbackPollMs"] = 60000,
        };
        return RelyingParty.Create(config);
    }

    string KeyFile(string name)
    {
        var path = Path.Combine(dir, name + ".pem");
        File.WriteAllText(path, ECDsa.Create(ECCurve.NamedCurves.nistP256).ExportPkcs8PrivateKeyPem());
        return path;
    }

    static string NewKeyFile()
    {
        var path = Path.Combine(Path.GetTempPath(), "oidc-pep-key-" + Guid.NewGuid().ToString("n") + ".pem");
        File.WriteAllText(path, ECDsa.Create(ECCurve.NamedCurves.nistP256).ExportPkcs8PrivateKeyPem());
        return path;
    }

    static Dictionary<string, object?> Section(string key, Dictionary<string, object?>? extra = null)
    {
        var section = new Dictionary<string, object?>
        {
            ["name"] = "pep-demo",
            ["assertionKey"] = key,
            ["pdpUrl"] = "http://127.0.0.1:1",
            ["signals"] = false,
            ["timeoutMs"] = 100,
        };
        if (extra != null)
        {
            foreach (var entry in extra) section[entry.Key] = entry.Value;
        }
        return section;
    }

    static Dictionary<string, object?> Base() => new()
    {
        ["metadata"] = Metadata(),
        ["clientId"] = "demo-client",
        ["clientSecret"] = "secret",
        ["redirectUri"] = "http://127.0.0.1/callback",
        ["signals"] = false,
        ["allowInsecure"] = true,
    };

    static Dictionary<string, object?> Metadata() => new()
    {
        ["issuer"] = "https://op.example",
        ["authorization_endpoint"] = "https://op.example/authorize",
        ["token_endpoint"] = "https://op.example/token",
        ["jwks_uri"] = "https://op.example/jwks",
        ["response_types_supported"] = new List<object?> { "code" },
        ["subject_types_supported"] = new List<object?> { "public" },
        ["id_token_signing_alg_values_supported"] = new List<object?> { "RS256" },
    };

    static RelyingParty.Login Person() => new()
    {
        Subject = "opaque-sub",
        PreferredUsername = "other",
        Issuer = "https://op.example",
    };

}

/// <summary>A loopback PDP. Token answers are DPoP. Evaluation is the bool this stub holds.</summary>
sealed class PdpStub : IDisposable
{
    readonly HttpListener listener = new();
    readonly CancellationTokenSource stop = new();
    public string Url { get; }
    public bool Evaluation { get; set; } = true;
    public int Evaluations;
    /// <summary>How long an evaluation is held, so the concurrency tests can see requests overlap.</summary>
    public int DelayMs { get; set; }

    public PdpStub()
    {
        var port = ProviderFixture.FreePort();
        if (port is 3000 or 8081 || (port >= 18481 && port <= 18495)) port = ProviderFixture.FreePort();
        listener.Prefixes.Add("http://127.0.0.1:" + port + "/");
        listener.Start();
        Url = "http://127.0.0.1:" + port;
        _ = Task.Run(Accept);
    }

    public void Dispose()
    {
        stop.Cancel();
        listener.Close();
    }

    async Task Accept()
    {
        while (!stop.IsCancellationRequested)
        {
            HttpListenerContext ctx;
            try { ctx = await listener.GetContextAsync(); }
            catch { break; }
            // The handler runs on its own thread, one per request: it sleeps for
            // DelayMs when a test holds an evaluation, so on the shared pool the
            // held answers would queue behind each other and could outlast the
            // PEP's timeout.
            new Thread(() =>
            {
                try { Handle(ctx); }
                catch { try { ctx.Response.Abort(); } catch (Exception) { } }
            }) { IsBackground = true }.Start();
        }
    }

    void Handle(HttpListenerContext ctx)
    {
        using var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
        var path = ctx.Request.Url!.AbsolutePath;
        if (path == "/oauth2/token")
        {
            ProviderFixture.Json(ctx, 200, new Dictionary<string, object?>
            {
                ["access_token"] = "pep-token", ["token_type"] = "DPoP", ["expires_in"] = 300,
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
        if (path == "/access/v1/evaluation")
        {
            Interlocked.Increment(ref Evaluations);
            if (DelayMs > 0) Thread.Sleep(DelayMs);
            ProviderFixture.Json(ctx, 200, new Dictionary<string, object?> { ["decision"] = Evaluation });
            return;
        }
        ProviderFixture.Json(ctx, 404, new Dictionary<string, object?> { ["error"] = "not_found" });
    }
}
#endif
