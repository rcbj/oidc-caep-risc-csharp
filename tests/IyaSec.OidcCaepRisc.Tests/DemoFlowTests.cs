// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#if IYA_PEP

using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using IyaSec.Oidc;
using Xunit;

namespace IyaSec.OidcCaepRisc.Tests;

/// <summary>
/// The demo's signed-out pages, verification event, and local policy, in one flow.
/// The subject id is the queued sub: the provider copies it to preferred_username.
/// </summary>
public class DemoFlowTests : IClassFixture<ProviderFixture>
{
    const string AllowedUser = "oidc-demo-user";
    const string DeniedUser = "oidc-demo-denied";
    static readonly string Verification = Events.Event["verification"];

    readonly ProviderFixture fx;

    public DemoFlowTests(ProviderFixture fixture) => fx = fixture;

    [Fact]
    public async Task DemoFlowMatchesThePolicy()
    {
        using var pdp = new OrdersPdp(AllowedUser, "pep-oidc-csharp");
        using var tx = new VerificationTx("Bearer cc-token", Verification);
        Site.ResetProvider(fx);
        lock (fx.State)
        {
            fx.State.Acr = "mfa";
            fx.State.Users.Enqueue(AllowedUser);
            fx.State.Users.Enqueue(DeniedUser);
        }
        // The PEP's smallest intervals. Ready waits for the policy and for a
        // heartbeat that succeeded; a pull or a heartbeat that did not is
        // retried well within its wait, not after it.
        await using var site = new Site(fx, pdp.Url, tx.Url, "local", heartbeatIntervalMs: 1000, pollIntervalMs: 1000);
        var signedOut = new Jar();
        foreach (var path in new[] { "/attribute-protected", "/orders/42" })
        {
            var blocked = await site.Send("GET", path, signedOut);
            Assert.Equal(401, blocked.Status);
            Assert.Contains("<h1>Sign in first</h1>", blocked.Body);
        }

        var allowed = new Jar();
        await site.SignIn(allowed);
        var home = await site.Send("GET", "/", allowed);
        Assert.Equal(200, home.Status);
        AssertTabs(home.Body);
        await Ready(site, allowed);

        var events = await site.Send("GET", "/?tab=events", allowed);
        Assert.Contains("Request verification event", events.Body);
        Assert.Equal(0, LogItems(events.Body));
        await AssertCounts(site, allowed, 0, 0, 0);

        var posted = await site.Send("POST", "/signals/verify", allowed);
        Assert.Equal(303, posted.Status);
        var logged = await UntilLog(site, allowed);
        Assert.Equal(1, LogItems(logged));
        Assert.Contains(Verification, logged);

        var attribute = await site.Send("GET", "/attribute-protected", allowed);
        Assert.Equal(200, attribute.Status);
        Assert.Contains("<h1>Allowed</h1>", attribute.Body);
        Assert.Contains("<code>abc123</code>", attribute.Body);
        var order = await site.Send("GET", "/orders/42", allowed);
        Assert.Equal(200, order.Status);
        Assert.Contains("<h1>Order 42</h1>", order.Body);
        Assert.Contains("The PEP permitted <code>read</code>", order.Body);
        var write = await site.Send("POST", "/orders/42", allowed);
        Assert.Equal(403, write.Status);
        Assert.Contains("<h1>Not allowed</h1>", write.Body);
        await AssertCounts(site, allowed, 3, 2, 1);

        var denied = new Jar();
        await site.SignIn(denied);
        var deniedHome = await site.Send("GET", "/", denied);
        Assert.Equal(200, deniedHome.Status);
        Assert.Contains(">Policy enforcement</a>", deniedHome.Body);
        await AssertCounts(site, denied, 3, 2, 1);

        var deniedAttribute = await site.Send("GET", "/attribute-protected", denied);
        Assert.Equal(403, deniedAttribute.Status);
        Assert.Contains("<h1>Not allowed</h1>", deniedAttribute.Body);
        var deniedOrder = await site.Send("GET", "/orders/42", denied);
        Assert.Equal(200, deniedOrder.Status);
        Assert.Contains("The PEP permitted <code>read</code>", deniedOrder.Body);
        var deniedWrite = await site.Send("POST", "/orders/42", denied);
        Assert.Equal(403, deniedWrite.Status);
        Assert.Contains("<h1>Not allowed</h1>", deniedWrite.Body);
        await AssertCounts(site, denied, 6, 3, 3);
    }

    static void AssertTabs(string html)
    {
        Assert.Contains("role=\"tablist\"", html);
        Assert.Contains(">Identity</a>", html);
        Assert.Contains("CAEP &amp; RISC events", html);
        Assert.Contains(">Policy enforcement</a>", html);
    }

    static async Task AssertCounts(Site site, Jar browser, int decisions, int allowed, int refused)
    {
        var live = await site.Send("GET", "/live-status", browser);
        using (var doc = JsonDocument.Parse(live.Body))
        {
            var pep = doc.RootElement.GetProperty("pep");
            Assert.Equal(decisions, Number(pep.GetProperty("decisions")));
            Assert.Equal(allowed, Number(pep.GetProperty("allowed")));
            Assert.Equal(refused, Number(pep.GetProperty("refused")));
        }
        var page = await site.Send("GET", "/?tab=pep", browser);
        HtmlCounts(page.Body, decisions, allowed, refused);
    }

    static void HtmlCounts(string html, int decisions, int allowed, int refused)
    {
        Assert.Contains("<th>Decisions</th><td>" + decisions + "</td>", html);
        Assert.Contains("<th>Allowed</th><td>" + allowed + "</td>", html);
        Assert.Contains("<th>Denied</th><td>" + refused + "</td>", html);
        Assert.Contains("id=\"pep-decisions\"", html);
        Assert.Contains("id=\"pep-cached-policy\"", html);
        Assert.Contains("id=\"pep-the-pep\"", html);
        Assert.Contains("id=\"pep-control-plane\"", html);
    }

    static async Task Ready(Site site, Jar browser)
    {
        var detail = "";
        var until = DateTime.UtcNow.AddSeconds(20);
        while (DateTime.UtcNow < until)
        {
            var status = await site.Send("GET", "/live-status", browser);
            using var doc = JsonDocument.Parse(status.Body);
            var root = doc.RootElement;
            var receiver = root.TryGetProperty("receiver", out var rec) ? rec.GetString() ?? "" : "";
            if (!root.TryGetProperty("pep", out var pep))
            {
                detail = "no pep on live-status; receiver=" + receiver;
            }
            else
            {
                var held = pep.TryGetProperty("holdsPolicy", out var bit) && bit.ValueKind == JsonValueKind.True;
                var count = pep.TryGetProperty("policyCount", out var policies) ? Number(policies) : -1;
                var err = Text(pep, "lastError");
                var beats = pep.TryGetProperty("heartbeats", out var beat) ? Number(beat) : 0;
                detail = "holdsPolicy=" + held + " policyCount=" + count + " heartbeats=" + beats + " lastError=" + err + " receiver=" + receiver;
                // Ready is a heartbeat that SUCCEEDED and no problem left after it, not
                // the first heartbeat's outcome: one that timed out is retried at the
                // next interval, and lastError clears when one succeeds.
                if (held && count == 1 && beats >= 1 && err.Length == 0 && receiver.Contains("polling", StringComparison.Ordinal)) return;
            }
            await Task.Delay(100);
        }
        Assert.Fail(detail);
    }

    static async Task<string> UntilLog(Site site, Jar browser)
    {
        var body = "";
        var until = DateTime.UtcNow.AddSeconds(20);
        while (DateTime.UtcNow < until)
        {
            var page = await site.Send("GET", "/?tab=events", browser);
            body = page.Body;
            if (LogItems(body) == 1 && body.Contains(Verification, StringComparison.Ordinal)) return body;
            await Task.Delay(100);
        }
        Assert.Fail("log-items=" + LogItems(body) + " refused=" + body.Contains("refused", StringComparison.Ordinal));
        return body;
    }

    static int LogItems(string html)
    {
        var count = 0;
        var at = 0;
        const string mark = "class=\"log-item\"";
        while ((at = html.IndexOf(mark, at, StringComparison.Ordinal)) >= 0)
        {
            count++;
            at += mark.Length;
        }
        return count;
    }

    static int Number(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Number)
            return value.TryGetInt32(out var narrow) ? narrow : (int)value.GetInt64();
        return int.Parse(value.GetString() ?? "0", System.Globalization.CultureInfo.InvariantCulture);
    }

    static string Text(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String) return "";
        return value.GetString() ?? "";
    }
}

/// <summary>Token, register, heartbeat, policies, catalogue, PIP, and audit. Other calls need a DPoP proof.</summary>
sealed class OrdersPdp : IDisposable
{
    const string PolicyXml =
        "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"urn:example:pepdemo-orders\" Version=\"1.0\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable\"><Target/>" +
        "<Rule RuleId=\"readOrder\" Effect=\"Permit\"><Target><AnyOf><AllOf>" +
        "<Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">read</AttributeValue><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:action\" AttributeId=\"urn:oasis:names:tc:xacml:1.0:action:action-id\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/></Match>" +
        "<Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">order</AttributeValue><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:resource\" AttributeId=\"urn:sts:xacml:authzen:resource-type\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/></Match>" +
        "</AllOf></AnyOf></Target><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:integer-greater-than\"><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-bag-size\"><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\" AttributeId=\"urn:example:acr\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/></Apply><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#integer\">0</AttributeValue></Apply></Condition></Rule>" +
        "<Rule RuleId=\"readAttributeProtected\" Effect=\"Permit\"><Target><AnyOf><AllOf>" +
        "<Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">read</AttributeValue><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:action\" AttributeId=\"urn:oasis:names:tc:xacml:1.0:action:action-id\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/></Match>" +
        "<Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">attribute-protected</AttributeValue><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:resource\" AttributeId=\"urn:sts:xacml:authzen:resource-type\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/></Match>" +
        "</AllOf></AnyOf></Target><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-is-in\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">abc123</AttributeValue><AttributeDesignator Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\" AttributeId=\"urn:sts:xacml:attribute:attr1\" DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/></Apply></Condition></Rule>" +
        "<Rule RuleId=\"otherwise\" Effect=\"Deny\"/></Policy>";

    readonly HttpListener listener = new();
    readonly string allowedUser;
    readonly string name;
    readonly string policies;
    readonly string catalogue;

    public string Url { get; }

    public OrdersPdp(string allowedUser, string name)
    {
        this.allowedUser = allowedUser;
        this.name = name;
        policies = new JsonObject
        {
            ["syncToken"] = "p1",
            ["root"] = "orders",
            ["policies"] = new JsonArray(new JsonObject
            {
                ["name"] = "orders",
                ["policyId"] = "urn:example:pepdemo-orders",
                ["kind"] = "Policy",
                ["version"] = "1.0",
                ["combiningAlgId"] = "urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable",
                ["isRoot"] = true,
                ["description"] = "",
                ["document"] = PolicyXml,
            }),
            ["withheld"] = new JsonArray(),
            ["note"] = "",
        }.ToJsonString();
        catalogue = new JsonObject
        {
            ["syncToken"] = "c1",
            ["realm"] = "demo",
            ["rows"] = new JsonArray(new JsonObject
            {
                ["object"] = "subject",
                ["property"] = "acr",
                ["attributeId"] = "urn:example:acr",
            }),
            ["settings"] = new JsonObject { ["enabled"] = true, ["obligationsProfile"] = false },
            ["note"] = "",
        }.ToJsonString();
        Url = DemoPagesTests.Listen(listener);
        _ = Task.Factory.StartNew(Serve, TaskCreationOptions.LongRunning);
    }

    void Serve()
    {
        while (listener.IsListening)
        {
            HttpListenerContext ctx;
            try { ctx = listener.GetContext(); }
            catch { return; }
            // The handler runs on its own thread, one per request, so a busy
            // shared pool cannot hold an answer past the PEP's timeout.
            new Thread(() => Handle(ctx)) { IsBackground = true }.Start();
        }
    }

    void Handle(HttpListenerContext ctx)
    {
        try
        {
            using var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
            var raw = reader.ReadToEnd();
            var path = ctx.Request.Url?.AbsolutePath ?? "/";
            var method = ctx.Request.HttpMethod;
            if (method == "POST" && path == "/oauth2/token")
            {
                Json(ctx, 200, "{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
                return;
            }
            var authorization = ctx.Request.Headers["Authorization"] ?? "";
            var dpop = ctx.Request.Headers["DPoP"] ?? "";
            if (!authorization.StartsWith("DPoP ", StringComparison.Ordinal) || dpop.Length == 0)
            {
                Json(ctx, 401, "{\"error\":\"invalid_token\"}");
                return;
            }
            if (method == "POST" && path == "/xacml/pep/register")
            {
                Json(ctx, 201, "{\"registered\":true,\"name\":" + JsonSerializer.Serialize(name) + ",\"created\":true}");
                return;
            }
            if (method == "POST" && path == "/xacml/pep/heartbeat")
            {
                Json(ctx, 200, "{\"acknowledged\":true,\"name\":" + JsonSerializer.Serialize(name) + ",\"syncToken\":\"p1\",\"current\":true,\"action\":\"\"}");
                return;
            }
            if (method == "GET" && path == "/xacml/pep/policies")
            {
                if (Matches(ctx.Request.Headers["If-None-Match"], "p1"))
                {
                    Empty(ctx, 304, "\"p1\"");
                    return;
                }
                Json(ctx, 200, policies, "\"p1\"");
                return;
            }
            if (method == "GET" && path == "/xacml/pep/authzen-catalogue")
            {
                if (Matches(ctx.Request.Headers["If-None-Match"], "c1"))
                {
                    Empty(ctx, 304, "\"c1\"");
                    return;
                }
                Json(ctx, 200, catalogue, "\"c1\"");
                return;
            }
            if (method == "POST" && path == "/xacml/pip")
            {
                var value = raw.Contains(">" + allowedUser + "<", StringComparison.Ordinal) ? "abc123" : "not-abc123";
                var xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"><Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\"><Attribute AttributeId=\"urn:sts:xacml:attribute:attr1\" IncludeInResult=\"false\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">" + value + "</AttributeValue></Attribute></Attributes></PIPResponse>";
                Bytes(ctx, 200, Encoding.UTF8.GetBytes(xml), "application/xml");
                return;
            }
            if (method == "POST" && path == "/admin-api/pep-audit")
            {
                Json(ctx, 200, "{\"acknowledged\":1,\"recorded\":1,\"duplicates\":0,\"ignored\":0,\"recording\":true}");
                return;
            }
            Json(ctx, 404, "{\"error\":\"not_found\"}");
        }
        catch
        {
            try { ctx.Response.Abort(); } catch { }
        }
    }

    static bool Matches(string? header, string token)
    {
        var value = (header ?? "").Trim();
        return value == token || value == "\"" + token + "\"";
    }

    static void Json(HttpListenerContext ctx, int status, string json, string? etag = null) =>
        Bytes(ctx, status, Encoding.UTF8.GetBytes(json), "application/json", etag);

    static void Empty(HttpListenerContext ctx, int status, string etag)
    {
        ctx.Response.StatusCode = status;
        ctx.Response.Headers["ETag"] = etag;
        ctx.Response.ContentLength64 = 0;
        ctx.Response.Close();
    }

    static void Bytes(HttpListenerContext ctx, int status, byte[] body, string type, string? etag = null)
    {
        ctx.Response.StatusCode = status;
        ctx.Response.ContentType = type;
        if (etag != null) ctx.Response.Headers["ETag"] = etag;
        ctx.Response.ContentLength64 = body.Length;
        ctx.Response.OutputStream.Write(body);
        ctx.Response.Close();
    }

    public void Dispose()
    {
        listener.Close();
    }
}

/// <summary>Queues one verification SET when verify is called. Metadata and JWKS stay open.</summary>
sealed class VerificationTx : IDisposable
{
    readonly HttpListener listener = new();
    readonly RSA key = RSA.Create(2048);
    readonly JsonObject jwk;
    readonly string? bearer;
    readonly string eventUri;
    readonly object gate = new();
    readonly Dictionary<string, string> queue = new();
    readonly List<string> order = new();
    const string Aud = "demo-aud";

    public string Url { get; }

    public VerificationTx(string? bearer, string eventUri)
    {
        this.bearer = bearer;
        this.eventUri = eventUri;
        var parts = key.ExportParameters(false);
        jwk = new JsonObject
        {
            ["kty"] = "RSA",
            ["n"] = Unsigned(parts.Modulus ?? Array.Empty<byte>()),
            ["e"] = Unsigned(parts.Exponent ?? Array.Empty<byte>()),
            ["kid"] = "k1",
            ["alg"] = "RS256",
            ["use"] = "sig",
        };
        Url = DemoPagesTests.Listen(listener);
        _ = Task.Factory.StartNew(Serve, TaskCreationOptions.LongRunning);
    }

    void Serve()
    {
        while (listener.IsListening)
        {
            HttpListenerContext ctx;
            try { ctx = listener.GetContext(); }
            catch { return; }
            // The handler runs on its own thread, one per request, so a busy
            // shared pool cannot hold an answer past the PEP's timeout.
            new Thread(() => Handle(ctx)) { IsBackground = true }.Start();
        }
    }

    void Handle(HttpListenerContext ctx)
    {
        try
        {
            using var reader = new StreamReader(ctx.Request.InputStream, Encoding.UTF8);
            var raw = reader.ReadToEnd();
            var path = ctx.Request.Url?.AbsolutePath ?? "/";
            var open = path.EndsWith("/.well-known/ssf-configuration", StringComparison.Ordinal) || path == "/jwks";
            if (!open && bearer != null && (ctx.Request.Headers["Authorization"] ?? "") != bearer)
            {
                OrdersPdpSend(ctx, 401, "{\"error\":\"invalid_token\"}");
                return;
            }
            if (path.EndsWith("/.well-known/ssf-configuration", StringComparison.Ordinal))
            {
                var doc = new JsonObject
                {
                    ["issuer"] = Url,
                    ["jwks_uri"] = Url + "/jwks",
                    ["configuration_endpoint"] = Url + "/ssf/stream",
                    ["verification_endpoint"] = Url + "/ssf/verify",
                    ["delivery_methods_supported"] = new JsonArray("urn:ietf:rfc:8936"),
                };
                OrdersPdpSend(ctx, 200, doc.ToJsonString());
                return;
            }
            if (path == "/jwks")
            {
                OrdersPdpSend(ctx, 200, new JsonObject { ["keys"] = new JsonArray(jwk.DeepClone()) }.ToJsonString());
                return;
            }
            if (path == "/ssf/stream" && ctx.Request.HttpMethod == "GET")
            {
                OrdersPdpSend(ctx, 200, "[]");
                return;
            }
            if (path == "/ssf/stream" && ctx.Request.HttpMethod == "POST")
            {
                var body = string.IsNullOrEmpty(raw) ? new JsonObject() : JsonNode.Parse(raw)!.AsObject();
                var method = body["delivery"]?["method"]?.GetValue<string>() ?? "urn:ietf:rfc:8936";
                var events = body["events_requested"]?.DeepClone() ?? new JsonArray();
                var made = new JsonObject
                {
                    ["stream_id"] = "ssf-demo",
                    ["iss"] = Url,
                    ["aud"] = Aud,
                    ["delivery"] = new JsonObject { ["method"] = method, ["endpoint_url"] = Url + "/ssf/poll/ssf-demo" },
                    ["events_requested"] = events,
                    ["events_delivered"] = events.DeepClone(),
                };
                OrdersPdpSend(ctx, 201, made.ToJsonString());
                return;
            }
            if (path == "/ssf/stream" && ctx.Request.HttpMethod == "PATCH")
            {
                var body = string.IsNullOrEmpty(raw) ? new JsonObject() : JsonNode.Parse(raw)!.AsObject();
                body["delivery"] = new JsonObject { ["method"] = "urn:ietf:rfc:8936", ["endpoint_url"] = Url + "/ssf/poll/ssf-demo" };
                if (body["events_requested"] != null) body["events_delivered"] = body["events_requested"]!.DeepClone();
                OrdersPdpSend(ctx, 200, body.ToJsonString());
                return;
            }
            if (path == "/ssf/verify" && ctx.Request.HttpMethod == "POST")
            {
                var state = "";
                if (!string.IsNullOrEmpty(raw))
                    state = JsonNode.Parse(raw)?["state"]?.GetValue<string>() ?? "";
                Enqueue(state);
                ctx.Response.StatusCode = 204;
                ctx.Response.ContentLength64 = 0;
                ctx.Response.Close();
                return;
            }
            if (path.StartsWith("/ssf/poll/", StringComparison.Ordinal))
            {
                OrdersPdpSend(ctx, 200, Poll(raw));
                return;
            }
            OrdersPdpSend(ctx, 404, "{\"error\":\"not_found\"}");
        }
        catch
        {
            try { ctx.Response.Abort(); } catch { }
        }
    }

    void Enqueue(string state)
    {
        var jti = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var token = Sign(new JsonObject
        {
            ["iss"] = Url,
            ["aud"] = Aud,
            ["jti"] = jti,
            ["iat"] = now,
            ["events"] = new JsonObject { [eventUri] = new JsonObject { ["state"] = state } },
        });
        lock (gate)
        {
            queue[jti] = token;
            order.Add(jti);
        }
    }

    string Poll(string raw)
    {
        lock (gate)
        {
            if (!string.IsNullOrEmpty(raw) && JsonNode.Parse(raw)?["ack"] is JsonArray ack)
            {
                foreach (var item in ack)
                {
                    var jti = item?.GetValue<string>();
                    if (jti != null) queue.Remove(jti);
                }
            }
            var sets = new JsonObject();
            foreach (var jti in order)
                if (queue.TryGetValue(jti, out var token)) sets[jti] = token;
            return new JsonObject { ["sets"] = sets, ["moreAvailable"] = false }.ToJsonString();
        }
    }

    string Sign(JsonObject payload)
    {
        var header = new JsonObject { ["alg"] = "RS256", ["kid"] = "k1", ["typ"] = "secevent+jwt" };
        var h = B64(Encoding.UTF8.GetBytes(header.ToJsonString()));
        var p = B64(Encoding.UTF8.GetBytes(payload.ToJsonString()));
        var sig = key.SignData(Encoding.ASCII.GetBytes(h + "." + p), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return h + "." + p + "." + B64(sig);
    }

    static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    static string Unsigned(byte[] data)
    {
        var start = 0;
        while (start < data.Length - 1 && data[start] == 0) start++;
        return B64(data[start..]);
    }

    static void OrdersPdpSend(HttpListenerContext ctx, int status, string json)
    {
        var body = Encoding.UTF8.GetBytes(json);
        ctx.Response.StatusCode = status;
        ctx.Response.ContentType = "application/json";
        ctx.Response.ContentLength64 = body.Length;
        ctx.Response.OutputStream.Write(body);
        ctx.Response.Close();
    }

    public void Dispose()
    {
        listener.Close();
        key.Dispose();
    }
}

#endif
