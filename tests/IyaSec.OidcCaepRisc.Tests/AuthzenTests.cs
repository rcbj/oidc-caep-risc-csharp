// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// The embedded PEP's tests: built with -p:IyaPep=true (Directory.Build.props).
#if IYA_PEP

using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using IyaSec.IyaPep;
using IyaSec.Oidc;
using Xunit;

namespace IyaSec.OidcCaepRisc.Tests;

/// <summary>The AuthZEN case table through a local PEP and a stub PDP. The live run stays ignored.</summary>
public class AuthzenTests
{
    static readonly Dictionary<string, object?> Table = Load();

    [Fact]
    public void TheTableIsWellFormed()
    {
        var apps = Obj(Table["applications"]);
        var cases = List(Table["cases"]);
        Assert.True(cases.Count >= 40, cases.Count + " cases");
        var names = new HashSet<string>();
        foreach (var item in cases)
        {
            var one = Obj(item);
            var name = Str(one["name"]);
            Assert.True(names.Add(name), "a case name is used twice: " + name);
            Assert.True(apps.ContainsKey(Str(one["app"])), name);
            Assert.Contains(Str(Obj(one["expect"])["decision"]), new[] { "Permit", "Deny", "Unavailable" });
        }
        foreach (var app in apps.Keys)
        {
            var roots = List(Table["policies"]).Count(item => Str(Obj(item)["app"]) == app && Obj(item)["root"] is true);
            Assert.Equal(1, roots);
        }
        var pulled = Catalogue.FromPull(Node(new Dictionary<string, object?> { ["rows"] = Table["catalogue"] }));
        Assert.Equal(List(Table["catalogue"]).Count, pulled.Rows.Count);
    }

    [Fact]
    public void TheTableDecidesAsExpectedInLocalMode()
    {
        var missing = List(Table["policies"]).Where(item => List(Obj(item).GetValueOrDefault("xacml")).Count == 0).Select(item => Str(Obj(item)["name"])).ToList();
        Assert.True(missing.Count == 0, "policies without xacml: " + string.Join(", ", missing));
        using var pdp = new TablePdp(Table);
        var parties = new List<RelyingParty>();
        var byApp = new Dictionary<string, RelyingParty>();
        try
        {
            foreach (var entry in Obj(Table["applications"]))
            {
                var app = Obj(entry.Value);
                var name = "pep-az-" + entry.Key + "-local";
                var party = Party(pdp.Url, name, Str(app["identifier"]), KeyFile());
                parties.Add(party);
                Assert.True(Ready(party), name + " never held its policy: " + party.Pep()!.Status().LastError);
                byApp[entry.Key] = party;
            }
            var wrong = new List<string>();
            var index = 0;
            foreach (var item in List(Table["cases"]))
            {
                var one = Obj(item);
                var party = byApp[Str(one["app"])];
                var decision = Decide(party, one, index);
                var right = Same(decision, one);
                if (one.GetValueOrDefault("knownLocalDefect") is string)
                {
                    if (right) wrong.Add(Str(one["name"]) + ": local now answers as expected; remove knownLocalDefect");
                }
                else if (!right)
                {
                    wrong.Add(Str(one["name"]) + ": got " + Seen(decision) + " (" + decision.Why + "), expected " + Expected(one));
                }
                index++;
            }
            Assert.True(pdp.PipQueries > 0, "the PIP was asked");
            Assert.True(wrong.Count == 0, wrong.Count + " of " + index + " cases:\n" + string.Join("\n", wrong));
        }
        finally
        {
            foreach (var party in parties) party.Stop();
        }
    }

    [Fact(Skip = "needs a provisioned iya-sts: scripts/live_iya_sts.py --authzen")]
    public void LiveCentralEqualsLocal()
    {
    }

    static RelyingParty Party(string pdp, string name, string application, string key)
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
            ["clientId"] = application,
            ["clientSecret"] = "secret",
            ["redirectUri"] = "http://127.0.0.1/callback",
            ["signals"] = false,
            ["allowInsecure"] = true,
            ["pep"] = new Dictionary<string, object?>
            {
                ["name"] = name,
                ["mode"] = "local",
                ["assertionKey"] = key,
                ["pdpUrl"] = pdp,
                ["application"] = application,
                ["signals"] = false,
                ["supportedObligations"] = Table["supportedObligations"],
                // The PEP's smallest interval: the policy is pulled once as the
                // PEP starts, and a pull that failed is retried well within
                // Ready's wait rather than after it.
                ["pollIntervalMs"] = 1000,
                ["heartbeatIntervalMs"] = 60000,
                ["fallbackPollMs"] = 60000,
                ["timeoutMs"] = 5000,
            },
        };
        return RelyingParty.Create(config);
    }

    static bool Ready(RelyingParty party)
    {
        var deadline = DateTime.UtcNow.AddSeconds(60);
        while (DateTime.UtcNow < deadline)
        {
            var status = party.Pep()!.Status();
            if (status.Registered && status.HoldsPolicy) return true;
            Thread.Sleep(200);
        }
        return false;
    }

    static Decision Decide(RelyingParty party, Dictionary<string, object?> one, int index)
    {
        var login = LoginOf(one);
        var access = AccessOf(one);
        if (one.GetValueOrDefault("session") is not string state)
        {
            return party.Decide(login, access);
        }
        login.SessionId = "authzen-case-" + index;
        party.RememberSession(login);
        if (state == "ended") party.RemoveSession(login.SessionId);
        return party.DecideSession(login.SessionId, access);
    }

    static RelyingParty.Login LoginOf(Dictionary<string, object?> one)
    {
        var login = Obj(one["login"]);
        var username = Str(login.GetValueOrDefault("username"));
        var claims = Obj(login.GetValueOrDefault("claims"));
        var subject = "sub-" + username;
        claims["sub"] = subject;
        claims["preferred_username"] = username;
        return new RelyingParty.Login
        {
            Subject = subject,
            PreferredUsername = username,
            Issuer = "https://op.example",
            Claims = claims,
        };
    }

    static Access AccessOf(Dictionary<string, object?> one)
    {
        var access = Obj(one["access"]);
        var made = Access.Of(Str(access.GetValueOrDefault("action")), Str(access.GetValueOrDefault("type")), Str(access.GetValueOrDefault("id")));
        if (access.GetValueOrDefault("actionProperties") is Dictionary<string, object?> action) made.ActionProperties = Node(action);
        if (access.GetValueOrDefault("resource") is Dictionary<string, object?> resource) made.ResourceProperties = Node(resource);
        if (access.GetValueOrDefault("context") is Dictionary<string, object?> context) made.Context = Node(context);
        return made;
    }

    static bool Same(Decision decision, Dictionary<string, object?> one)
    {
        var expect = Obj(one["expect"]);
        if (!string.Equals(decision.Kind.ToString(), Str(expect["decision"]), StringComparison.Ordinal)) return false;
        var got = Obligations(decision);
        var wanted = new List<string>();
        foreach (var item in List(expect.GetValueOrDefault("obligations")))
        {
            var row = Obj(item);
            wanted.Add(Str(row.GetValueOrDefault("type")) + " " + Canon(Node(row.GetValueOrDefault("properties") ?? new Dictionary<string, object?>())));
        }
        got.Sort(StringComparer.Ordinal);
        wanted.Sort(StringComparer.Ordinal);
        return got.SequenceEqual(wanted);
    }

    static List<string> Obligations(Decision decision)
    {
        var got = new List<string>();
        foreach (var item in decision.Obligations)
        {
            got.Add(item.Kind + " " + Canon(item.Properties));
        }
        return got;
    }

    static string Seen(Decision decision) => decision.Kind + (decision.Obligations.Count == 0 ? "" : " " + string.Join("; ", Obligations(decision)));

    static string Expected(Dictionary<string, object?> one) => Jsons.Write(one["expect"]);

    static string Canon(JNode node)
    {
        if (node.IsObject)
        {
            var parts = node.Props.OrderBy(pair => pair.Key, StringComparer.Ordinal)
                .Select(pair => JsonSerializer.Serialize(pair.Key) + ":" + Canon(pair.Value));
            return "{" + string.Join(",", parts) + "}";
        }
        if (node.IsArray) return "[" + string.Join(",", node.Items.Select(Canon)) + "]";
        return node.Dump();
    }

    static Dictionary<string, object?> Load()
    {
        var path = Path.Combine(AppContext.BaseDirectory, "authzen_cases.json");
        return Obj(Jsons.Read(File.ReadAllText(path)));
    }

    static Dictionary<string, object?> Obj(object? value) => Jsons.Map(value) ?? new Dictionary<string, object?>();

    static List<object?> List(object? value) => Jsons.List(value) ?? new List<object?>();

    static string Str(object? value) => value == null ? "" : Convert.ToString(value) ?? "";

    static JNode Node(object? value) => JNode.Parse(Jsons.Write(value)) ?? JNode.Object();

    static string KeyFile()
    {
        var path = Path.Combine(Path.GetTempPath(), "oidc-authzen-" + Guid.NewGuid().ToString("n") + ".pem");
        File.WriteAllText(path, ECDsa.Create(ECCurve.NamedCurves.nistP256).ExportPkcs8PrivateKeyPem());
        return path;
    }

    sealed class TablePdp : IDisposable
    {
        readonly HttpListener listener = new();
        readonly Dictionary<string, object?> table;
        public string Url { get; }
        public int PipQueries;

        public TablePdp(Dictionary<string, object?> table)
        {
            this.table = table;
            Url = Listen(listener);
            _ = Task.Run(Accept);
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
                var fga = new List<object?>();
                foreach (var entry in Obj(table["applications"]))
                {
                    var app = Obj(entry.Value);
                    if (app.GetValueOrDefault("fga") is true) fga.Add(app["identifier"]);
                }
                ProviderFixture.Json(ctx, 200, new Dictionary<string, object?>
                {
                    ["syncToken"] = "c1",
                    ["rows"] = table["catalogue"],
                    ["fgaApplications"] = fga,
                    ["settings"] = new Dictionary<string, object?> { ["obligationsProfile"] = true },
                });
                return;
            }
            if (path == "/xacml/pep/policies")
            {
                var name = ctx.Request.QueryString["pep"] ?? "";
                var app = name.StartsWith("pep-az-", StringComparison.Ordinal) ? name["pep-az-".Length..] : name;
                if (app.EndsWith("-local", StringComparison.Ordinal)) app = app[..^"-local".Length];
                ProviderFixture.Json(ctx, 200, new Dictionary<string, object?>
                {
                    ["syncToken"] = "p-" + app,
                    ["policies"] = PolicyRows(app),
                    ["withheld"] = new List<object?>(),
                    ["note"] = "",
                });
                return;
            }
            if (path == "/xacml/pip")
            {
                Interlocked.Increment(ref PipQueries);
                var xml = Encoding.UTF8.GetBytes(PipAnswer(body));
                ctx.Response.StatusCode = 200;
                ctx.Response.ContentType = "application/xml";
                ctx.Response.ContentLength64 = xml.Length;
                ctx.Response.OutputStream.Write(xml);
                ctx.Response.Close();
                return;
            }
            ProviderFixture.Json(ctx, 404, new Dictionary<string, object?> { ["error"] = "not_found" });
        }

        List<object?> PolicyRows(string app)
        {
            var rows = new List<object?>();
            foreach (var item in List(table["policies"]))
            {
                var policy = Obj(item);
                if (Str(policy["app"]) != app) continue;
                var document = string.Join("\n", List(policy.GetValueOrDefault("xacml")).Select(Str));
                var at = document.IndexOf("<Policy", StringComparison.Ordinal);
                var root = at < 0 ? document : document[at..];
                var set = root.StartsWith("<PolicySet", StringComparison.Ordinal);
                var headEnd = root.IndexOf('>');
                var head = headEnd < 0 ? root : root[..headEnd];
                rows.Add(new Dictionary<string, object?>
                {
                    ["name"] = policy["name"],
                    ["policyId"] = AttributeIn(head, set ? "PolicySetId" : "PolicyId") ?? "",
                    ["kind"] = set ? "PolicySet" : "Policy",
                    ["version"] = AttributeIn(head, "Version") ?? "1.0",
                    ["isRoot"] = policy.GetValueOrDefault("root") is true,
                    ["description"] = "",
                    ["document"] = document,
                });
            }
            return rows;
        }

        string PipAnswer(string query)
        {
            var subject = "";
            var marker = query.IndexOf("subject:subject-id", StringComparison.Ordinal);
            if (marker >= 0)
            {
                var valueAt = query.IndexOf("<AttributeValue", marker, StringComparison.Ordinal);
                if (valueAt >= 0)
                {
                    var open = query.IndexOf('>', valueAt);
                    var close = open < 0 ? -1 : query.IndexOf("</AttributeValue>", open, StringComparison.Ordinal);
                    if (open >= 0 && close > open) subject = query[(open + 1)..close];
                }
            }
            Dictionary<string, object?>? user = null;
            foreach (var item in List(table["users"]))
            {
                var row = Obj(item);
                if (Str(row["username"]) == subject)
                {
                    user = row;
                    break;
                }
            }
            var attributes = Obj(user?.GetValueOrDefault("attributes"));
            var byCategory = new SortedDictionary<string, string>();
            foreach (var piece in query.Split("<AttributeDesignator").Skip(1))
            {
                var end = piece.IndexOf("/>", StringComparison.Ordinal);
                var tag = end < 0 ? piece : piece[..end];
                var category = AttributeIn(tag, "Category");
                var id = AttributeIn(tag, "AttributeId");
                var dataType = AttributeIn(tag, "DataType");
                if (category == null || id == null || dataType == null) continue;
                if (!attributes.TryGetValue(id, out var raw) || raw is not string value) continue;
                if (!byCategory.ContainsKey(category)) byCategory[category] = "";
                byCategory[category] += "<Attribute AttributeId=\"" + id + "\" IncludeInResult=\"false\"><AttributeValue DataType=\""
                    + dataType + "\">" + value + "</AttributeValue></Attribute>";
            }
            const string xacml = "urn:oasis:names:tc:xacml:3.0:core:schema:wd-17";
            var xml = "<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\">";
            foreach (var entry in byCategory)
            {
                xml += "<Attributes xmlns=\"" + xacml + "\" Category=\"" + entry.Key + "\">" + entry.Value + "</Attributes>";
            }
            return xml + "</PIPResponse>";
        }
    }

    static string? AttributeIn(string tag, string name)
    {
        var key = name + "=\"";
        var start = tag.IndexOf(key, StringComparison.Ordinal);
        if (start < 0) return null;
        start += key.Length;
        var end = tag.IndexOf('"', start);
        if (end < 0) return null;
        return tag[start..end].Replace("&lt;", "<", StringComparison.Ordinal).Replace("&gt;", ">", StringComparison.Ordinal)
            .Replace("&quot;", "\"", StringComparison.Ordinal).Replace("&amp;", "&", StringComparison.Ordinal);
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
