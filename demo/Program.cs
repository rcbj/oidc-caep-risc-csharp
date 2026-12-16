// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
#if IYA_PEP
using IyaSec.IyaPep;
#endif
using IyaSec.Oidc;
using static DemoSupport;

var options = ParseArgs(args);
var configPath = options.Config;
if (string.IsNullOrEmpty(configPath)) configPath = Environment.GetEnvironmentVariable("OIDC_CONFIG");
if (!string.IsNullOrEmpty(options.Config)) Environment.SetEnvironmentVariable("OIDC_CONFIG", options.Config);
if (string.IsNullOrEmpty(configPath))
{
    configPath = File.Exists("demo/oidc.json") ? "demo/oidc.json" : "oidc.json";
}
var publicGiven = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("PUBLIC_URL"))
    || !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("OIDC_PUBLIC_URL_GIVEN"));
var publicUrl = Environment.GetEnvironmentVariable("PUBLIC_URL") ?? "";
if (!string.IsNullOrEmpty(options.PublicUrl))
{
    publicUrl = options.PublicUrl.TrimEnd('/');
    publicGiven = true;
}
var secretText = Environment.GetEnvironmentVariable("SESSION_SECRET");
var secret = string.IsNullOrEmpty(secretText) ? RandomNumberGenerator.GetBytes(32) : Encoding.UTF8.GetBytes(secretText);
var port = EnvPort();
var application = new DemoApp(secret, configPath, publicUrl, publicGiven);
if (File.Exists(configPath))
{
    try
    {
        var doc = Jsons.Map(Jsons.Read(File.ReadAllText(configPath)));
        if (doc != null)
        {
            ApplyRedirects(doc, port, publicUrl, publicGiven);
            var redirect = Sprint(doc.GetValueOrDefault("redirectUri"));
            if (redirect.Length == 0) redirect = Sprint(doc.GetValueOrDefault("redirect_uri"));
            if (redirect.Length == 0) redirect = "http://localhost/";
            if (Uri.TryCreate(redirect, UriKind.Absolute, out var parsed))
            {
                application.SecureCookies = parsed.Scheme == "https" || parsed.Host == "localhost" || parsed.Host == "127.0.0.1";
            }
        }
    }
    catch (Exception err)
    {
        Console.Error.WriteLine("cannot read configuration: " + err.Message);
    }
}
else
{
    Console.Error.WriteLine("cannot read configuration: " + configPath);
}

// The relying party (and its Shared Signals receiver) is built once, before
// the first request, so concurrent requests share one object and none of them
// waits behind the provider's discovery. A failure is shown on the pages.
application.Warm();
using var listener = Listen(port);
Console.WriteLine("oidc-caep-risc-csharp demo on port " + port);
try
{
    DemoServer.Serve(listener, application);
}
finally
{
    application.Shutdown();
}

static HttpListener Listen(int port)
{
    var prefixes = new[] { "http://+:" + port + "/", "http://*:" + port + "/", "http://127.0.0.1:" + port + "/" };
    Exception? last = null;
    foreach (var prefix in prefixes)
    {
        var listener = new HttpListener();
        listener.Prefixes.Add(prefix);
        try
        {
            listener.Start();
            return listener;
        }
        catch (Exception err)
        {
            last = err;
            listener.Close();
        }
    }
    throw last ?? new InvalidOperationException("could not listen");
}

static (string? PublicUrl, string? Config) ParseArgs(string[] argv)
{
    string? publicUrl = null;
    string? config = null;
    for (var i = 0; i < argv.Length; i++)
    {
        var arg = argv[i];
        if (arg == "--public-url" && i + 1 < argv.Length) publicUrl = argv[++i];
        else if (arg.StartsWith("--public-url=", StringComparison.Ordinal)) publicUrl = arg["--public-url=".Length..];
        else if (arg == "--config" && i + 1 < argv.Length) config = argv[++i];
        else if (arg.StartsWith("--config=", StringComparison.Ordinal)) config = arg["--config=".Length..];
        else if (arg == "-h" || arg == "--help")
        {
            Console.Error.WriteLine("oidc-caep-risc-demo [--public-url ORIGIN] [--config PATH]");
            Environment.Exit(0);
        }
        else
        {
            Console.Error.WriteLine("unknown argument: " + arg);
            Environment.Exit(2);
        }
    }
    return (publicUrl, config);
}

/// <summary>
/// The demo's accept loop. Each request is handled on the thread pool, so
/// several users are served at once, as in any web application; the
/// application's shared state is under its own lock.
/// </summary>
public static class DemoServer
{
    public static void Serve(HttpListener listener, DemoApp application)
    {
        while (listener.IsListening)
        {
            HttpListenerContext context;
            try
            {
                context = listener.GetContext();
            }
            catch (HttpListenerException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (InvalidOperationException)
            {
                break;
            }
            ThreadPool.UnsafeQueueUserWorkItem(_ => Handle(application, context), null);
        }
    }

    static void Handle(DemoApp application, HttpListenerContext context)
    {
        try
        {
            application.Route(context);
        }
        catch (Exception err)
        {
            Console.Error.WriteLine("demo: " + err);
            try
            {
                application.Send(context.Response, 500, DemoSupport.Page("Error", "<h1>Something went wrong</h1><p class=\"problem\">" + DemoApp.Logged + "</p><p><a href=\"/\">Home</a></p>"), "text/html; charset=utf-8", null);
            }
            catch (Exception)
            {
                try { context.Response.Abort(); } catch (Exception) { }
            }
        }
    }
}

static class DemoSupport
{
public static int EnvPort()
{
    var raw = (Environment.GetEnvironmentVariable("PORT") ?? "").Trim();
    if (raw.Length == 0) return 3000;
    if (!int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port < 1 || port > 65535 || port.ToString(CultureInfo.InvariantCulture) != raw)
    {
        return 3000;
    }
    return port;
}

public static void ApplyRedirects(Dictionary<string, object?> raw, int port, string publicUrl, bool given)
{
    var redirect = Sprint(raw.GetValueOrDefault("redirectUri"));
    if (redirect.Length == 0) redirect = Sprint(raw.GetValueOrDefault("redirect_uri"));
    var post = Sprint(raw.GetValueOrDefault("postLogoutRedirectUri"));
    if (post.Length == 0) post = Sprint(raw.GetValueOrDefault("post_logout_redirect_uri"));
    var (movedR, movedP) = RedirectsFor(redirect, post, publicUrl, given, port);
    if (raw.ContainsKey("redirectUri") || !raw.ContainsKey("redirect_uri")) raw["redirectUri"] = movedR;
    else raw["redirect_uri"] = movedR;
    if (raw.ContainsKey("postLogoutRedirectUri") || raw.ContainsKey("post_logout_redirect_uri") || post.Length > 0)
    {
        if (raw.ContainsKey("post_logout_redirect_uri") && !raw.ContainsKey("postLogoutRedirectUri")) raw["post_logout_redirect_uri"] = movedP;
        else raw["postLogoutRedirectUri"] = movedP;
    }
}

public static (string Redirect, string Post) RedirectsFor(string redirect, string post, string publicUrl, bool given, int port)
{
    if (given && publicUrl.Length > 0) return (MoveOrigin(redirect, publicUrl), MoveOrigin(post, publicUrl));
    if (port > 0) return (OnPort(redirect, port), OnPort(post, port));
    return (redirect, post);
}

public static string OnPort(string raw, int port)
{
    if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)) return raw;
    var host = uri.Host;
    if (host != "localhost" && host != "127.0.0.1" && host != "::1") return raw;
    var builder = new UriBuilder(uri) { Port = port };
    return builder.Uri.AbsoluteUri;
}

public static string MoveOrigin(string value, string publicUrl)
{
    var baseText = publicUrl.EndsWith('/') ? publicUrl : publicUrl + "/";
    if (!Uri.TryCreate(baseText, UriKind.Absolute, out var basis)) return value;
    if (!Uri.TryCreate(value, UriKind.Absolute, out var next)) return value;
    var builder = new UriBuilder(next)
    {
        Scheme = basis.Scheme,
        Host = basis.Host,
        Port = basis.IsDefaultPort ? -1 : basis.Port,
    };
    return builder.Uri.AbsoluteUri;
}

public static string Page(string title, string body, string? account = null)
{
    var menu = "";
    if (!string.IsNullOrEmpty(account))
    {
        menu = "<details class=\"acct-menu\"><summary>" + Web(account) + "</summary><div role=\"menu\">"
            + "<a role=\"menuitem\" href=\"/login?prompt=login\">Sign in with another account</a>"
            + "<form method=\"post\" action=\"/logout\"><button type=\"submit\">Sign out</button></form></div></details>";
    }
    var nav = "<nav class=\"site-nav\"><a href=\"/attribute-protected\">Attribute-protected</a> "
        + "<a href=\"/orders/42\">Order 42</a></nav>";
    return "<!doctype html>\n<html lang=\"en\">\n<head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>"
        + Web(title) + "</title><link rel=\"stylesheet\" href=\"/styles.css\"></head>\n<body><header class=\"topbar\"><a href=\"/\">oidc-caep-risc demo</a>"
        + nav + menu + "</header><main>\n"
        + body + "\n</main><footer>A traditional web application signing in with OpenID Connect through oidc-caep-risc.</footer></body>\n</html>\n";
}

public static string Web(string value) => System.Net.WebUtility.HtmlEncode(value);

public static string Sprint(object? value) => value switch
{
    null => "",
    string text => text,
    _ => Convert.ToString(value, CultureInfo.InvariantCulture) ?? "",
};

public static int Number(object? value)
{
    if (value == null) return 0;
    try { return Convert.ToInt32(value, CultureInfo.InvariantCulture); }
    catch (Exception) { return 0; }
}

public static string ConfigDir(string path)
{
    var dir = Path.GetDirectoryName(path);
    return string.IsNullOrEmpty(dir) ? "." : dir;
}
}

public sealed class DemoApp
{
    const string CookieSession = "oidc_caep_risc_csharp_sid";
    const string CookieTxn = "oidc_caep_risc_csharp_txn";
    readonly object gate = new();
    readonly Dictionary<string, Session> sessions = new();
    readonly byte[] secret;
    readonly string configPath;
    readonly string publicUrl;
    readonly bool publicGiven;
    RelyingParty? rp;
    Exception? rpErr;
    bool loaded;
    SignalsReceiver? receiver;
    string receiverState = "";
    readonly Queue<(string Type, string? Jti)> liveEvents = new();
    /// <summary>How many accepted events /live-status keeps; older ones are dropped.</summary>
    public const int MaxLiveEvents = 200;

    public DemoApp(byte[] secret, string configPath, string publicUrl, bool publicGiven)
    {
        this.secret = secret;
        this.configPath = configPath;
        this.publicUrl = publicUrl;
        this.publicGiven = publicGiven;
        SecureCookies = true;
    }

    public bool SecureCookies { get; set; }

    // What a page says in place of an exception's text, which goes to the demo's log instead: an
    // exception message can carry configuration paths and server details (CodeQL
    // cs/information-exposure-through-exception).
    public const string Logged = "The reason is in the demo's log.";

    // The handlers, keyed by "METHOD /path". A table lookup picks the handler, so no handler is guarded
    // by comparing the request's own path or method string in this code (CodeQL cs/user-controlled-bypass).
    Dictionary<string, Action<HttpListenerContext>>? routes;

    Dictionary<string, Action<HttpListenerContext>> Routes() => LazyInitializer.EnsureInitialized(ref routes, () => new Dictionary<string, Action<HttpListenerContext>>
    {
        ["GET /healthz"] = context => Send(context.Response, 200, "ok", "text/plain", null),
        ["GET /live-status"] = LiveStatus,
        ["GET /styles.css"] = context => Send(context.Response, 200, ReadAsset("styles.css"), "text/css; charset=utf-8", null),
        ["GET /app.js"] = context => Send(context.Response, 200, ReadAsset("app.js"), "text/javascript; charset=utf-8", null),
        ["GET /"] = Home,
        ["GET /login"] = Login,
        ["GET /callback"] = Callback,
        ["POST /logout"] = Logout,
        ["POST /signals/verify"] = VerifySignals,
        ["GET /attribute-protected"] = context => DecidePage(context, "read", "attribute-protected", "attr1", false, null),
        ["GET /orders/42"] = context => DecidePage(context, "read", "order", "42", true, "42"),
        ["POST /orders/42"] = context => DecidePage(context, "write", "order", "42", true, "42"),
    })!;

    public void Route(HttpListenerContext context)
    {
        var request = context.Request;
        var key = request.HttpMethod + " " + (request.Url?.AbsolutePath ?? "/");
        var handler = Routes().GetValueOrDefault(key, NotFound);
        handler(context);
    }

    void NotFound(HttpListenerContext context)
    {
        Send(context.Response, 404, Page("Not found", "<h1>Not found</h1>"), "text/html; charset=utf-8", null);
    }

    // Logs an exception and answers a page that does not carry its text.
    void Failed(HttpListenerContext context, int status, string title, string where, Exception err, IEnumerable<string>? cookies, string shown)
    {
        Console.Error.WriteLine("demo: " + where + ": " + err);
        Send(context.Response, status, Page(title, "<h1>" + Web(title) + "</h1><p class=\"problem\">" + Web(shown) + "</p><p><a href=\"/\">Start again</a></p>"), "text/html; charset=utf-8", cookies);
    }

    void Home(HttpListenerContext context)
    {
        var (sid, sess) = SessionOf(context.Request);
        string problem = "";
        RelyingParty? party;
        try
        {
            party = Open();
        }
        catch (Exception err)
        {
            party = null;
            Console.Error.WriteLine("demo: the relying party is not configured: " + err);
            problem = "The relying party is not configured yet. Run scripts/configure_iya_sts.py. " + Logged;
        }
        var tokens = "";
        if (sess?.Login != null && party != null)
        {
            // The library's session token cache: a valid access token for this session (refreshed,
            // with a DPoP proof when DPoP is in use, once it has 30 seconds or less left), then a
            // UserInfo call with it (DPoP-bound when the token is). A refusal ends the local session.
            try
            {
                var access = party.SessionAccessToken(sid);
                tokens = "access token valid (" + (party.UsesDpop ? "DPoP-bound" : "Bearer") + ")";
                try
                {
                    sess.Userinfo = party.UserInfo(access, sess.Login.Subject);
                    tokens += "; UserInfo answered for this subject";
                }
                catch (Exception err)
                {
                    Console.Error.WriteLine("demo: userinfo: " + err);
                    tokens += "; UserInfo failed. " + Logged;
                }
            }
            catch (OidcError err) when (err.Code == "session")
            {
                Console.Error.WriteLine("demo: the session's tokens were refused: " + err);
                EndSession(sid);
                sess = null;
            }
        }
        if (sess?.Login != null)
        {
            var login = sess.Login;
            var who = Username(login, sess.Userinfo);
            var rows = "";
            foreach (var row in new[]
            {
                ("Subject", login.Subject),
                ("Issuer", login.Issuer),
                ("Email", login.Email ?? ""),
                ("Name", login.Name ?? ""),
                ("Username", who),
                ("acr", Acr(login, sess.Userinfo)),
            })
            {
                if (row.Item2.Length == 0) continue;
                rows += "<tr><th>" + Web(row.Item1) + "</th><td>" + Web(row.Item2) + "</td></tr>";
            }
            var identity = "<table class=\"facts\">" + rows
                + "</table><p><small>The access token and the refresh token stay in this process. This page does not show them."
                + (tokens.Length == 0 ? "" : " Tokens: " + Web(tokens) + ".") + "</small></p><p><small>Shared Signals: "
                + Web(State()) + "</small></p><form method=\"post\" action=\"/logout\"><button type=\"submit\">Sign out</button></form>";
            var tab = TabOf(context.Request.QueryString["tab"]);
            var panel = tab switch
            {
                "events" => EventsPanel(context.Request.QueryString["verify"]),
                "pep" => PolicyPanel(party),
                _ => identity,
            };
            var body = "<h1>Signed in as " + Web(who ?? "") + "</h1>" + SectionTabs(tab)
                + "<div role=\"tabpanel\" id=\"panel\" data-tab=\"" + tab + "\">" + panel + "</div>";
            Send(context.Response, 200, Page("Signed in", body, who), "text/html; charset=utf-8", null);
            return;
        }
        var issuer = "";
        if (party != null)
        {
            var text = Sprint(party.Metadata.GetValueOrDefault("issuer"));
            if (text.Length > 0) issuer = " of " + Web(text);
        }
        var problemHtml = problem.Length == 0 ? "" : "<p class=\"problem\">" + Web(problem) + "</p>";
        var signedOut = "<h1>Sign in with OpenID Connect</h1>" + problemHtml
            + "<p>This application is a confidential client" + issuer
            + ". It sends the browser to the authorization endpoint (Authorization Code, PKCE S256) and takes the tokens on the back channel.</p><p class=\"buttons\"><a class=\"button primary\" href=\"/login\">Sign in with OpenID Connect</a></p>";
        Send(context.Response, 200, Page("Sign in", signedOut), "text/html; charset=utf-8", null);
    }

    static string TabOf(string? asked) => asked is "events" or "pep" ? asked : "identity";

    string SectionTabs(string active)
    {
        int count;
        lock (gate) count = liveEvents.Count;
        var shown = count == 0 ? "" : count.ToString(CultureInfo.InvariantCulture);
        var events = "CAEP &amp; RISC events <span class=\"count\" id=\"signal-count\">" + shown + "</span>";
        return "<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">"
            + TabLink("identity", "Identity", active)
            + TabLink("events", events, active)
            + TabLink("pep", "Policy enforcement", active)
            + "</nav>";
    }

    static string TabLink(string id, string label, string active)
    {
        var selected = id == active ? "true" : "false";
        return "<a class=\"page-tab\" role=\"tab\" href=\"/?tab=" + id + "\" aria-selected=\"" + selected + "\">" + label + "</a>";
    }

    // The events tab: a real form posts to the receiver's Verify, and each accepted event is a log row.
    string EventsPanel(string? verify)
    {
        List<(string Type, string? Jti)> items;
        string state;
        lock (gate)
        {
            items = liveEvents.ToList();
            state = receiverState;
        }
        var notice = verify switch
        {
            "sent" => "<p class=\"notice\">A verification event was requested; it appears below when the transmitter sends it.</p>",
            "refused" => "<p class=\"problem\">The transmitter refused the verification request.</p>",
            _ => "",
        };
        var list = "";
        for (var i = items.Count - 1; i >= 0; i--)
        {
            var jti = string.IsNullOrEmpty(items[i].Jti) ? "" : "<p><small>jti " + Web(items[i].Jti!) + "</small></p>";
            list += "<li class=\"log-item\"><p>" + Web(items[i].Type) + "</p>" + jti + "</li>";
        }
        if (list.Length == 0) list = "<li class=\"empty\">No CAEP or RISC event yet.</li>";
        return notice + "<p><small>Shared Signals: " + Web(state) + "</small></p>"
            + "<form id=\"verify-form\" method=\"post\" action=\"/signals/verify\"><button type=\"submit\">Request verification event</button></form>"
            + "<ul class=\"log\" id=\"log\">" + list + "</ul>";
    }

    void VerifySignals(HttpListenerContext context)
    {
        var (_, sess) = SessionOf(context.Request);
        if (sess?.Login == null)
        {
            Redirect(context.Response, 303, "/", Array.Empty<string>());
            return;
        }
        SignalsReceiver? current;
        lock (gate) current = receiver;
        var outcome = "refused";
        if (current != null)
        {
            try
            {
                current.Verify("demo-" + DateTimeOffset.UtcNow.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture));
                outcome = "sent";
            }
            catch (Exception err)
            {
                Console.Error.WriteLine("ssf: verification request refused: " + err.Message);
            }
        }
        Redirect(context.Response, 303, "/?tab=events&verify=" + outcome, Array.Empty<string>());
    }

    // The same public PEP status /live-status reports, as four panes.
    string PolicyPanel(RelyingParty? party)
    {
#if IYA_PEP
        var reported = PepWiring.StatusDict(party?.Pep());
#else
        Dictionary<string, object?>? reported = null;
#endif
        if (reported == null)
            return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
        return "<h2>Policy enforcement</h2>" + PepPanes(reported);
    }

    static string PepPanes(IReadOnlyDictionary<string, object?> status)
    {
        var local = PepField(status, "mode") as string == "local";
        var decisions = new StringBuilder();
        decisions.Append(PepFact("Decisions", PepText(PepField(status, "decisions"))));
        decisions.Append(PepFact("Allowed", PepText(PepField(status, "allowed"))));
        decisions.Append(PepFact("Denied", PepText(PepField(status, "refused"))));
        decisions.Append(PepFact("Unavailable (no decision; refused)", PepText(PepField(status, "unavailable"))));
        decisions.Append(PepFact("Stopped by an obligation", PepText(PepField(status, "undischargeable"))));
        decisions.Append(PepFact("Mean time per decision", PepMicros(PepField(status, "meanDecisionMicros"))));
        decisions.Append(PepFact("Slowest decision", PepMicros(PepField(status, "maxDecisionMicros"))));
        if (!local)
            decisions.Append(PepFact("Permit cache", PepText(PepField(status, "permitCacheEntries")) + " held, " + PepText(PepField(status, "permitCacheHits")) + " answered from it"));
        var policy = new StringBuilder();
        policy.Append(PepFact("Policies held", local ? PepText(PepField(status, "policyCount")) : "\u2014 (central mode: iya-sts decides)"));
        policy.Append(PepFact("Last policy update", PepAgo(PepField(status, "sincePolicyUpdateMs"))));
        policy.Append(PepFact("Last pull (changed or not)", PepAgo(PepField(status, "sinceLastPullMs"))));
        policy.Append(PepFact("Next scheduled pull", PepAhead(PepField(status, "untilNextPullMs"))));
        policy.Append(PepFact("Pulls", PepText(PepField(status, "pulls")) + " (" + PepText(PepField(status, "pullsChanged")) + " brought changes, " + PepText(PepField(status, "pullFailures")) + " failed)"));
        policy.Append(PepFact("Policy-change events", PepText(PepField(status, "eventsReceived")) + " acted on, " + PepText(PepField(status, "eventsIgnored")) + " for another PEP; last " + PepAgo(PepField(status, "sinceLastEventMs"))));
        policy.Append(PepFact("Catalogue claims sent", PepText(PepField(status, "catalogueSubjectProperties"))));
        if (local) policy.Append(PepFact("Policy set version", PepText(PepField(status, "syncToken"))));
        policy.Append(PepFact("Catalogue version", PepText(PepField(status, "catalogueToken"))));
        var up = PepAhead(PepField(status, "uptimeMs"));
        if (up.StartsWith("in ", StringComparison.Ordinal)) up = up[3..];
        var who = new StringBuilder();
        who.Append(PepFact("Name", PepText(PepField(status, "name"))));
        who.Append(PepFact("Mode", PepText(PepField(status, "mode"))));
        who.Append(PepFact("Application", PepText(PepField(status, "application"))));
        who.Append(PepFact("iya-sts", PepText(PepField(status, "pdpUrl"))));
        who.Append(PepFact("Registered", PepText(PepField(status, "registered"))));
        who.Append(PepFact("Running", PepText(PepField(status, "running")) + " (up " + up + ")"));
        who.Append(PepFact("Policy-change events on the stream", PepText(PepField(status, "eventStream"))));
        who.Append(PepFact("Protocol version", PepText(PepField(status, "protocolVersion"))));
        who.Append(PepFact("Key thumbprint", PepText(PepField(status, "keyThumbprint"))));
        var control = new StringBuilder();
        control.Append(PepFact("Heartbeats", PepText(PepField(status, "heartbeats")) + " (" + PepText(PepField(status, "heartbeatFailures")) + " failed)"));
        control.Append(PepFact("Last heartbeat", PepAgo(PepField(status, "sinceLastHeartbeatMs"))));
        control.Append(PepFact("Next heartbeat", PepAhead(PepField(status, "untilNextHeartbeatMs"))));
        control.Append(PepFact("Registrations", PepText(PepField(status, "registrations"))));
        control.Append(PepFact("Decision records", PepText(PepField(status, "recordsQueued")) + " queued, " + PepText(PepField(status, "recordsShipped")) + " sent, " + PepText(PepField(status, "recordsDropped")) + " dropped"));
        var html = new StringBuilder();
        if (PepField(status, "lastError") is string problem && problem.Length > 0)
            html.Append("<details class=\"card pane\" id=\"pep-problems\" open><summary><h2>Problems</h2></summary><p class=\"problem\">").Append(Web(problem)).Append("</p></details>");
        html.Append(PepPane("pep-decisions", "Decisions", decisions.ToString()));
        html.Append(PepPane("pep-cached-policy", "Cached policy", policy.ToString()));
        html.Append(PepPane("pep-the-pep", "The PEP", who.ToString()));
        html.Append(PepPane("pep-control-plane", "Control plane", control.ToString()));
        return html.ToString();
    }

    static string PepPane(string id, string title, string rows) =>
        "<details class=\"card pane\" id=\"" + id + "\" open><summary><h2>" + Web(title) + "</h2></summary><table class=\"facts\">" + rows + "</table></details>";

    static string PepFact(string label, string value) =>
        "<tr><th>" + Web(label) + "</th><td>" + Web(value) + "</td></tr>";

    static object? PepField(IReadOnlyDictionary<string, object?> status, string key) =>
        status.TryGetValue(key, out var value) ? value : null;

    static string PepText(object? value) => value switch
    {
        null => "\u2014",
        string text when text.Length == 0 => "\u2014",
        string text => text,
        bool bit => bit ? "yes" : "no",
        _ => Convert.ToString(value, CultureInfo.InvariantCulture) ?? "\u2014",
    };

    static string PepAgo(object? value) => PepWhen(value, true);

    static string PepAhead(object? value) => PepWhen(value, false);

    static string PepWhen(object? value, bool ago)
    {
        var ms = PepWhole(value);
        if (ms == null) return "\u2014";
        var seconds = ms.Value < 0 ? 0 : ms.Value / 1000;
        if (seconds == 0) return ago ? "just now" : "now";
        string text;
        if (seconds < 120) text = seconds.ToString(CultureInfo.InvariantCulture) + " s";
        else if (seconds < 7200) text = (seconds / 60).ToString(CultureInfo.InvariantCulture) + " min " + (seconds % 60).ToString(CultureInfo.InvariantCulture) + " s";
        else text = (seconds / 3600).ToString(CultureInfo.InvariantCulture) + " h " + ((seconds % 3600) / 60).ToString(CultureInfo.InvariantCulture) + " min";
        return ago ? text + " ago" : "in " + text;
    }

    static string PepMicros(object? value)
    {
        var n = PepWhole(value);
        if (n == null || n < 0) return "\u2014";
        if (n >= 1000) return (n.Value / 1000.0).ToString("0.0", CultureInfo.InvariantCulture) + " ms";
        return n.Value.ToString(CultureInfo.InvariantCulture) + " \u00B5s";
    }

    static long? PepWhole(object? value)
    {
        switch (value)
        {
            case null:
            case string:
            case bool:
                return null;
            case int n:
                return n;
            case long n:
                return n;
            case uint n:
                return n;
            default:
                try { return Convert.ToInt64(value, CultureInfo.InvariantCulture); }
                catch (Exception) { return null; }
        }
    }

    // GET /live-status: the sign-in and the Shared Signals events this process has
    // accepted, for scripts/live_iya_sts.py. It never carries a token or an ID Token.
    void LiveStatus(HttpListenerContext context)
    {
        var (sid, sess) = SessionOf(context.Request);
        RelyingParty? party = null;
        lock (gate) { if (loaded) party = rp; }
        if (sess?.Login != null && party != null)
        {
            try
            {
                KeepUserinfo(party, sid, sess);
            }
            catch (Exception err)
            {
                Console.Error.WriteLine("demo: userinfo: " + err);
            }
        }
        string? subject = null;
        string? username = null;
        string? sub = null;
        string? acr = null;
        string? tokenType = null;
        if (sess?.Login != null)
        {
            var login = sess.Login;
            subject = login.PreferredUsername;
            if (string.IsNullOrEmpty(subject)) subject = login.Email;
            if (string.IsNullOrEmpty(subject)) subject = login.Subject;
            if (string.IsNullOrEmpty(subject)) subject = null;
            username = Username(login, sess.Userinfo);
            sub = login.Subject;
            var shown = Acr(login, sess.Userinfo);
            acr = shown.Length == 0 ? null : shown;
            tokenType = login.TokenType.Length == 0 ? null : login.TokenType;
            if (party != null)
            {
                var held = party.SessionStore.Get(sid);
                if (held != null && held.TokenType.Length > 0) tokenType = held.TokenType;
            }
        }
        List<Dictionary<string, object?>> events;
        string state;
        lock (gate)
        {
            events = liveEvents.Select(item => new Dictionary<string, object?> { ["type"] = item.Type, ["jti"] = item.Jti }).ToList();
            state = receiverState;
        }
        bool? dpop;
        lock (gate) dpop = loaded && rp != null ? rp.UsesDpop : null;
        var payload = new Dictionary<string, object?>
        {
            ["signedIn"] = sess?.Login != null,
            ["dpop"] = dpop,
            ["subject"] = subject,
            ["username"] = username,
            ["sub"] = sub,
            ["acr"] = acr,
            ["tokenType"] = tokenType,
            ["receiver"] = state,
            ["events"] = events,
        };
#if IYA_PEP
        var reported = PepWiring.StatusDict(party?.Pep());
        if (reported != null) payload["pep"] = reported;
#else
        payload["pep"] = new Dictionary<string, object?> { ["enabled"] = false, ["why"] = "this demo was built without the embedded PEP (-p:IyaPep=true)" };
#endif
        var body = JsonSerializer.Serialize(payload);
        Send(context.Response, 200, body, "application/json", null);
    }

    // Every accepted event is remembered for /live-status, and every signed-in
    // user sees the list. Ending sessions is the receiver's job: it ends only
    // the sessions whose provider session, person or email the event names
    // (onEndSessions below). An event that names none of them ends nothing,
    // whoever happens to be signed in.
    void RememberLiveEvent(Dictionary<string, object?> signal)
    {
        var type = Sprint(signal.GetValueOrDefault("type"));
        var jti = Sprint(signal.GetValueOrDefault("jti"));
        lock (gate)
        {
            liveEvents.Enqueue((type, jti.Length == 0 ? null : jti));
            while (liveEvents.Count > MaxLiveEvents) liveEvents.Dequeue();
        }
    }

    /// <summary>The receiver's onEndSessions: the demo's records and the library's tokens of exactly these sessions.</summary>
    void EndSessions(IReadOnlyList<string> ids)
    {
        RelyingParty? party;
        lock (gate)
        {
            foreach (var id in ids) sessions.Remove(id);
            party = rp;
        }
        foreach (var id in ids) party?.RemoveSession(id);
    }

    /// <summary>Builds the relying party before the server listens. A failure is kept and shown on the pages.</summary>
    public void Warm()
    {
        try
        {
            Open();
        }
        catch (Exception err)
        {
            Console.Error.WriteLine("demo: the relying party could not be built: " + err.Message);
        }
    }

    void Login(HttpListenerContext context)
    {
        RelyingParty party;
        try
        {
            party = Open();
        }
        catch (Exception err)
        {
            Failed(context, 500, "Something went wrong", "sign-in", err, null, Logged);
            return;
        }
        RelyingParty.Transaction request;
        try
        {
            var prompt = context.Request.QueryString["prompt"];
            RelyingParty.AuthorizeOptions? options = null;
            if (!string.IsNullOrEmpty(prompt)) options = new RelyingParty.AuthorizeOptions { Prompt = prompt };
            request = party.Authorize(options);
        }
        catch (Exception err)
        {
            Failed(context, 500, "Something went wrong", "sign-in", err, null, Logged);
            return;
        }
        var txn = new Dictionary<string, string>
        {
            ["state"] = request.State ?? "",
            ["nonce"] = request.Nonce ?? "",
            ["code_verifier"] = request.CodeVerifier ?? "",
            ["redirect_uri"] = request.RedirectUri ?? "",
            ["acr_values"] = request.AcrValues ?? "",
        };
        Redirect(context.Response, 302, request.Url ?? "/", new[] { Cookie(CookieTxn, Seal(txn), "/callback", 600) });
    }

    void Callback(HttpListenerContext context)
    {
        var clear = Cookie(CookieTxn, "", "/callback", 0);
        RelyingParty party;
        try
        {
            party = Open();
        }
        catch (Exception err)
        {
            Failed(context, 500, "Something went wrong", "callback", err, new[] { clear }, Logged);
            return;
        }
        var query = new Dictionary<string, string>();
        if (context.Request.QueryString.Count > 0)
        {
            foreach (var key in context.Request.QueryString.AllKeys)
            {
                if (key == null) continue;
                query[key] = context.Request.QueryString[key] ?? "";
            }
        }
        var txn = Unseal(CookieValue(context.Request, CookieTxn));
        if (txn == null)
        {
            Send(context.Response, 400, Page("Sign-in failed", "<h1>Sign-in failed</h1><p class=\"problem\">validation: this callback is not a sign-in this browser started</p><p><a href=\"/\">Start again</a></p>"), "text/html; charset=utf-8", new[] { clear });
            return;
        }
        var request = new RelyingParty.Transaction
        {
            State = txn.GetValueOrDefault("state"),
            Nonce = txn.GetValueOrDefault("nonce"),
            CodeVerifier = txn.GetValueOrDefault("code_verifier"),
            RedirectUri = txn.GetValueOrDefault("redirect_uri"),
            AcrValues = string.IsNullOrEmpty(txn.GetValueOrDefault("acr_values")) ? null : txn["acr_values"],
        };
        // The local session id is also the key of the library's session token cache.
        var sid = Codec.RandomToken();
        RelyingParty.Login login;
        try
        {
            login = party.Complete(query, request, sid);
        }
        catch (Exception err)
        {
            // The page names the kind of failure from the library's fixed set of error codes, written
            // here as literals so no exception text reaches the page; the message, which can quote what
            // the provider sent, goes to the log only.
            var kind = (err as OidcError)?.Code switch
            {
                "validation" => "validation",
                "signature" => "signature",
                "protocol" => "protocol",
                "discovery" => "discovery",
                "config" => "config",
                _ => "error",
            };
            Failed(context, 400, "Sign-in failed", "sign-in refused", err, new[] { clear }, kind + ". " + Logged);
            return;
        }
        SignalsReceiver? current;
        lock (gate)
        {
            sessions[sid] = new Session(login, DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 8 * 3600);
            current = receiver;
        }
        current?.Track(SessionIndex.TrackedFromLogin(sid, login, null));
        Redirect(context.Response, 303, "/", new[] { clear, Cookie(CookieSession, sid, "/", 8 * 3600) });
    }

    void Logout(HttpListenerContext context)
    {
        var (sid, _) = SessionOf(context.Request);
        if (sid.Length > 0) EndSession(sid);
        Redirect(context.Response, 303, "/", new[] { Cookie(CookieSession, "", "/", 0) });
    }

    // Ends a local session: the demo's own record, the receiver's tracking, and the library's
    // cached tokens.
    void EndSession(string sid)
    {
        SignalsReceiver? current;
        RelyingParty? party;
        lock (gate)
        {
            sessions.Remove(sid);
            current = receiver;
            party = rp;
        }
        current?.Untrack(sid);
        party?.RemoveSession(sid);
    }

    RelyingParty Open()
    {
        lock (gate)
        {
            if (loaded)
            {
                if (rpErr != null) throw rpErr;
                return rp!;
            }
            loaded = true;
            try
            {
                rp = Load();
            }
            catch (Exception err)
            {
                rpErr = err;
                throw;
            }
            StartReceiver(rp);
            return rp;
        }
    }

    RelyingParty Load()
    {
        var raw = File.ReadAllText(configPath);
        var doc = Jsons.Map(Jsons.Read(raw)) ?? throw new OidcError("config", "the configuration must be a JSON object");
        var metadataFile = Environment.GetEnvironmentVariable("OIDC_METADATA_FILE");
        if (!string.IsNullOrEmpty(metadataFile))
        {
            doc["metadataFile"] = metadataFile;
            doc.Remove("metadataUrl");
            doc.Remove("issuer");
        }
        ApplyRedirects(doc, EnvPort(), publicUrl, publicGiven);
        if (doc.GetValueOrDefault("signals") is false)
        {
            receiverState = "not configured (signals are off)";
        }
        else if (doc.GetValueOrDefault("ssf") is not Dictionary<string, object?> ssf || Sprint(ssf.GetValueOrDefault("transmitter")).Length == 0)
        {
            receiverState = "not configured (no ssf block in the configuration file)";
        }
        else
        {
            receiverState = "starting";
        }
        var resolved = Config.ResolveConfig(doc, ConfigDir(configPath));
        return IyaSec.Oidc.RelyingParty.Create(resolved);
    }

    void StartReceiver(RelyingParty party)
    {
        var cfg = party.ConfigMap;
        if (cfg.GetValueOrDefault("signals") is false || cfg.GetValueOrDefault("ssf") == null || receiver != null)
        {
            if (cfg.GetValueOrDefault("signals") is false) receiverState = "not configured (signals are off)";
            return;
        }
        if (cfg.GetValueOrDefault("ssf") is not Dictionary<string, object?> ssf) return;
        var transmitter = Sprint(ssf.GetValueOrDefault("transmitter"));
        if (transmitter.Length == 0) return;
        var interval = Number(ssf.GetValueOrDefault("pollIntervalMs"));
        if (interval == 0) interval = 5000;
        SignalsReceiver built;
        try
        {
            built = SignalsReceiver.New(transmitter, (ids, _) => EndSessions(ids))
                .WithTls(party.Tls())
                .WithRelyingParty(party, "ssf.manage")
                .WithDescription("oidc-caep-risc-csharp demo (" + Sprint(cfg.GetValueOrDefault("clientId")) + ")")
                .WithPollIntervalMs(interval)
                .Build();
        }
        catch (Exception err)
        {
            receiverState = "not running. " + Logged;
            Console.Error.WriteLine("ssf: the receiver did not start: " + err);
            return;
        }
        built.On("*", RememberLiveEvent);
        receiver = built;
        try
        {
            built.Start();
        }
        catch (Exception err)
        {
            receiver = null;
            receiverState = "not running. " + Logged;
            Console.Error.WriteLine("ssf: the receiver did not start: " + err);
            return;
        }
        var streamId = built.Stream == null ? "" : Sprint(built.Stream.GetValueOrDefault("stream_id"));
        receiverState = "polling stream " + streamId + " at " + transmitter;
    }

    string State()
    {
        lock (gate) return receiverState;
    }

    (string Sid, Session? Session) SessionOf(HttpListenerRequest request)
    {
        var sid = CookieValue(request, CookieSession);
        lock (gate)
        {
            if (!sessions.TryGetValue(sid, out var sess)) return ("", null);
            if (sess.Expires <= DateTimeOffset.UtcNow.ToUnixTimeSeconds())
            {
                sessions.Remove(sid);
                return ("", null);
            }
            return (sid, sess);
        }
    }

    string Cookie(string name, string value, string path, int maxAge)
    {
        var parts = new List<string> { name + "=" + value, "Path=" + path, "HttpOnly", "SameSite=Lax" };
        if (SecureCookies) parts.Add("Secure");
        if (maxAge >= 0) parts.Add("Max-Age=" + maxAge.ToString(CultureInfo.InvariantCulture));
        return string.Join("; ", parts);
    }

    public void Send(HttpListenerResponse response, int status, string body, string contentType, IEnumerable<string>? cookies)
    {
        var bytes = Encoding.UTF8.GetBytes(body);
        response.StatusCode = status;
        response.ContentType = contentType;
        response.Headers["Cache-Control"] = "no-store";
        response.Headers["Referrer-Policy"] = "no-referrer";
        response.Headers["X-Content-Type-Options"] = "nosniff";
        response.Headers["X-Frame-Options"] = "DENY";
        response.Headers["Content-Security-Policy"] = "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
        if (cookies != null)
        {
            foreach (var cookie in cookies) response.AppendHeader("Set-Cookie", cookie);
        }
        response.ContentLength64 = bytes.Length;
        response.OutputStream.Write(bytes, 0, bytes.Length);
        response.OutputStream.Close();
        response.Close();
    }

    void Redirect(HttpListenerResponse response, int status, string location, IEnumerable<string> cookies)
    {
        response.StatusCode = status;
        response.Headers["Location"] = location;
        response.Headers["Cache-Control"] = "no-store";
        response.Headers["Referrer-Policy"] = "no-referrer";
        foreach (var cookie in cookies) response.AppendHeader("Set-Cookie", cookie);
        response.ContentLength64 = 0;
        response.OutputStream.Close();
        response.Close();
    }

    string Seal(Dictionary<string, string> value)
    {
        var raw = JsonSerializer.Serialize(value);
        var body = Codec.B64UrlEncode(Encoding.UTF8.GetBytes(raw));
        return body + "." + Mac(body);
    }

    Dictionary<string, string>? Unseal(string token)
    {
        var dot = token.IndexOf('.');
        if (token.Length == 0 || dot < 0) return null;
        var body = token[..dot];
        var tag = token[(dot + 1)..];
        var expected = Encoding.ASCII.GetBytes(Mac(body));
        var actual = Encoding.ASCII.GetBytes(tag);
        if (expected.Length != actual.Length || !CryptographicOperations.FixedTimeEquals(expected, actual)) return null;
        try
        {
            var raw = Codec.B64UrlDecode(body, "transaction");
            return JsonSerializer.Deserialize<Dictionary<string, string>>(raw);
        }
        catch (Exception)
        {
            return null;
        }
    }

    string Mac(string value)
    {
        var sum = HMACSHA256.HashData(secret, Encoding.UTF8.GetBytes(value));
        return Codec.B64UrlEncode(sum);
    }

    static string CookieValue(HttpListenerRequest request, string name)
    {
        var cookies = request.Cookies;
        if (cookies == null) return "";
        var cookie = cookies[name];
        return cookie?.Value ?? "";
    }

    public void Shutdown()
    {
        SignalsReceiver? current;
        RelyingParty? party;
        lock (gate)
        {
            current = receiver;
            party = rp;
            receiver = null;
        }
        try { current?.Stop(); }
        catch (Exception err) { Console.Error.WriteLine("ssf: stop: " + err.Message); }
        try { party?.Stop(); }
        catch (Exception err) { Console.Error.WriteLine("pep: stop: " + err.Message); }
    }

    void DecidePage(HttpListenerContext context, string action, string resourceType, string resourceId, bool order, string? orderId)
    {
        var (sid, sess) = SessionOf(context.Request);
        if (sess?.Login == null)
        {
            Send(context.Response, 401, Page("Sign in first", "<h1>Sign in first</h1><p><a href=\"/login\">Sign in</a></p>"), "text/html; charset=utf-8", null);
            return;
        }
        RelyingParty? party;
        try
        {
            party = Open();
        }
        catch (Exception err)
        {
            Console.Error.WriteLine("demo: the relying party is not configured: " + err);
            party = null;
        }
        var who = Username(sess.Login, sess.Userinfo);
#if !IYA_PEP
        // Built without the embedded PEP: nothing can be decided, and only a
        // Permit is ever a 200.
        Send(context.Response, 403, Page("Not allowed", "<h1>Not allowed</h1><p>This demo was built without the embedded PEP.</p>", who), "text/html; charset=utf-8", null);
#else
        if (party == null || party.Pep() == null)
        {
            Send(context.Response, 403, Page("Not allowed", "<h1>Not allowed</h1><p>No decision could be asked for.</p>", who), "text/html; charset=utf-8", null);
            return;
        }
        Access access;
        try
        {
            access = Access.Of(action, resourceType, resourceId);
        }
        catch (Exception err)
        {
            Console.Error.WriteLine("demo: access: " + err);
            Send(context.Response, 403, Page("Not allowed", "<h1>Not allowed</h1><p>No decision could be asked for.</p>", who), "text/html; charset=utf-8", null);
            return;
        }
        IReadOnlyDictionary<string, object?>? info = sess.Userinfo;
        try
        {
            info = KeepUserinfo(party, sid, sess);
        }
        catch (Exception err)
        {
            Console.Error.WriteLine("demo: userinfo: " + err);
        }
        who = Username(sess.Login, info);
        var decision = party.Decide(sess.Login, access, info);
        if (decision.IsPermit)
        {
            if (order)
            {
                var body = "<h1>Order " + Web(orderId ?? "") + "</h1><p>The PEP permitted <code>" + Web(action) + "</code>.</p>";
                Send(context.Response, decision.HttpStatus, Page("Order " + (orderId ?? ""), body, who), "text/html; charset=utf-8", null);
                return;
            }
            Send(context.Response, decision.HttpStatus, Page("Allowed", "<h1>Allowed</h1><p>The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>", who), "text/html; charset=utf-8", null);
            return;
        }
        Send(context.Response, decision.HttpStatus, Page("Not allowed", "<h1>Not allowed</h1>", who), "text/html; charset=utf-8", null);
#endif
    }

    Dictionary<string, object?> KeepUserinfo(RelyingParty party, string sid, Session sess)
    {
        var cached = sess.Userinfo ?? new Dictionary<string, object?>();
        var access = party.SessionAccessToken(sid);
        var info = party.UserInfo(access, sess.Login.Subject);
        sess.Userinfo = info;
        return info;
    }

    static string Username(RelyingParty.Login login, IReadOnlyDictionary<string, object?>? info)
    {
        var claims = new Dictionary<string, object?>();
        if (login.Claims != null)
        {
            foreach (var entry in login.Claims) claims[entry.Key] = entry.Value;
        }
        if (info != null)
        {
            foreach (var entry in info) claims[entry.Key] = entry.Value;
        }
        foreach (var key in new[] { "username", "preferred_username" })
        {
            if (claims.TryGetValue(key, out var value) && value is string text && text.Length > 0) return text;
        }
        if (!string.IsNullOrEmpty(login.PreferredUsername)) return login.PreferredUsername;
        return login.Subject ?? "";
    }

    static string Acr(RelyingParty.Login login, IReadOnlyDictionary<string, object?>? info)
    {
        object? value = null;
        if (info != null && info.ContainsKey("acr")) value = info["acr"];
        else if (login.Claims != null && login.Claims.ContainsKey("acr")) value = login.Claims["acr"];
        if (value is System.Collections.IEnumerable list && value is not string)
        {
            var parts = new List<string>();
            foreach (var item in list)
            {
                var text = Convert.ToString(item, CultureInfo.InvariantCulture) ?? "";
                if (text.Trim().Length > 0) parts.Add(text);
            }
            return string.Join(" ", parts);
        }
        return value == null ? "" : Convert.ToString(value, CultureInfo.InvariantCulture) ?? "";
    }

    static string ReadAsset(string name)
    {
        foreach (var path in new[]
        {
            Path.Combine("demo", "public", name),
            Path.Combine("public", name),
            Path.Combine(AppContext.BaseDirectory, "public", name),
            Path.Combine(AppContext.BaseDirectory, "demo", "public", name),
        })
        {
            if (File.Exists(path)) return File.ReadAllText(path);
        }
        return "";
    }

    sealed class Session
    {
        public Session(RelyingParty.Login login, long expires)
        {
            Login = login;
            Expires = expires;
        }

        public RelyingParty.Login Login { get; }
        public long Expires { get; }
        public Dictionary<string, object?>? Userinfo { get; set; }
    }
}
