// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace IyaSec.Oidc;

/// <summary>
/// One back-channel request. TLS is verified. Redirects are not followed.
/// Safe from any thread: the clients are shared, one for the platform's roots
/// and one per configured trust anchor and host, and reused for every call.
/// <see cref="Send"/> blocks the calling thread for the whole exchange;
/// <see cref="SendAsync"/> holds no thread while it waits.
/// </summary>
public static class Http
{
    public const int MaxBytes = 2 * 1024 * 1024;
    public const int TimeoutSeconds = 15;
    /// <summary>How many trust-anchor clients are kept before the cache is emptied.</summary>
    public const int MaxCachedClients = 64;

    static readonly HttpClient Plain = Build(null);
    static readonly System.Collections.Concurrent.ConcurrentDictionary<string, HttpClient> Anchored = new(StringComparer.Ordinal);

    /// <summary>A response: its status, content type, body, and headers (names compared without case).</summary>
    public readonly record struct Result(int Status, string ContentType, string Body, IReadOnlyDictionary<string, string>? Headers = null)
    {
        /// <summary>One response header, or null when the response did not carry it.</summary>
        public string? Header(string name) => Headers != null && Headers.TryGetValue(name, out var value) ? value : null;
    }

    public static Result Send(string url, string method, IReadOnlyDictionary<string, string>? headers, byte[]? body, IReadOnlyDictionary<string, string>? tls, string code)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != "http" && uri.Scheme != "https") || string.IsNullOrEmpty(uri.Host))
        {
            throw new OidcError(code, url + " is not an http(s) URL");
        }
        var client = Client(tls, code, url, uri);
        using var request = Request(uri, method, headers, body);
        try
        {
            using var response = client.Send(request, HttpCompletionOption.ResponseHeadersRead);
            var raw = ReadLimited(response, url, code);
            return Answer(response, raw);
        }
        catch (Exception err) when (err is not OidcError)
        {
            throw Failure(err, url, code);
        }
    }

    /// <summary><see cref="Send"/> without blocking a thread: the request, the headers and the body are awaited.</summary>
    public static async Task<Result> SendAsync(string url, string method, IReadOnlyDictionary<string, string>? headers, byte[]? body,
        IReadOnlyDictionary<string, string>? tls, string code, CancellationToken cancel = default)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != "http" && uri.Scheme != "https") || string.IsNullOrEmpty(uri.Host))
        {
            throw new OidcError(code, url + " is not an http(s) URL");
        }
        var client = Client(tls, code, url, uri);
        using var request = Request(uri, method, headers, body);
        try
        {
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancel).ConfigureAwait(false);
            await using var stream = await response.Content.ReadAsStreamAsync(cancel).ConfigureAwait(false);
            using var memory = new MemoryStream();
            var buffer = new byte[8192];
            while (true)
            {
                int n = await stream.ReadAsync(buffer, cancel).ConfigureAwait(false);
                if (n <= 0) break;
                if (memory.Length + n > MaxBytes) throw new OidcError(code, url + " answered more than " + MaxBytes + " bytes");
                memory.Write(buffer, 0, n);
            }
            return Answer(response, memory.ToArray());
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception err) when (err is not OidcError)
        {
            throw Failure(err, url, code);
        }
    }

    static Result Answer(HttpResponseMessage response, byte[] raw)
    {
        var contentType = response.Content.Headers.ContentType?.ToString() ?? "";
        var named = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var header in response.Headers) named[header.Key] = string.Join(", ", header.Value);
        return new Result((int)response.StatusCode, contentType, Encoding.UTF8.GetString(raw), named);
    }

    static OidcError Failure(Exception err, string url, string code)
    {
        if (err is TaskCanceledException) return new OidcError(code, url + " did not answer within " + TimeoutSeconds + " s", err);
        var message = err.Message ?? "";
        if (message.Contains("timed out", StringComparison.OrdinalIgnoreCase) || message.Contains("timeout", StringComparison.OrdinalIgnoreCase))
        {
            return new OidcError(code, url + " did not answer within " + TimeoutSeconds + " s", err);
        }
        return new OidcError(code, url + ": " + err.Message, err);
    }

    static HttpRequestMessage Request(Uri uri, string method, IReadOnlyDictionary<string, string>? headers, byte[]? body)
    {
        var request = new HttpRequestMessage(new HttpMethod(method), uri);
        request.Version = HttpVersion.Version11;
        request.VersionPolicy = HttpVersionPolicy.RequestVersionOrLower;
        request.Headers.TryAddWithoutValidation("Connection", "close");
        if (headers != null)
        {
            foreach (var entry in headers)
            {
                if (string.IsNullOrEmpty(entry.Key) || entry.Value == null) continue;
                if (entry.Key.Equals("content-length", StringComparison.OrdinalIgnoreCase) || entry.Key.Equals("host", StringComparison.OrdinalIgnoreCase)) continue;
                if (entry.Key.Equals("content-type", StringComparison.OrdinalIgnoreCase)) continue;
                request.Headers.TryAddWithoutValidation(entry.Key, entry.Value);
            }
        }
        if (body != null)
        {
            var type = "application/octet-stream";
            if (headers != null)
            {
                foreach (var entry in headers)
                {
                    if (entry.Key.Equals("content-type", StringComparison.OrdinalIgnoreCase)) type = entry.Value;
                }
            }
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.ContentType = System.Net.Http.Headers.MediaTypeHeaderValue.Parse(type);
        }
        return request;
    }

    static byte[] ReadLimited(HttpResponseMessage response, string url, string code)
    {
        using var stream = response.Content.ReadAsStream();
        using var memory = new MemoryStream();
        var buffer = new byte[8192];
        while (true)
        {
            int n = stream.Read(buffer, 0, buffer.Length);
            if (n <= 0) break;
            if (memory.Length + n > MaxBytes) throw new OidcError(code, url + " answered more than " + MaxBytes + " bytes");
            memory.Write(buffer, 0, n);
        }
        return memory.ToArray();
    }

    static HttpClient Client(IReadOnlyDictionary<string, string>? tls, string code, string url, Uri uri)
    {
        var ca = tls != null && tls.TryGetValue("ca", out var pem) ? pem : null;
        if (string.IsNullOrEmpty(ca)) return Plain;
        var host = HostOf(uri);
        // The callback checks the name against the host, so a client is kept
        // per anchor set AND host. The cache is bounded: past the cap it is
        // emptied (a client in use is not disposed, and is collected once its
        // requests end).
        var key = host + "\n" + ca;
        if (Anchored.TryGetValue(key, out var kept)) return kept;
        try
        {
            if (Anchored.Count >= MaxCachedClients) Anchored.Clear();
            return Anchored.GetOrAdd(key, _ => Build(ca, host));
        }
        catch (OidcError)
        {
            throw;
        }
        catch (Exception err)
        {
            throw new OidcError(code, url + ": " + err.Message, err);
        }
    }

    static HttpClient Build(string? ca, string host = "")
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = false,
            AutomaticDecompression = DecompressionMethods.None,
            ConnectTimeout = TimeSpan.FromSeconds(TimeoutSeconds),
            PooledConnectionLifetime = TimeSpan.Zero,
        };
        if (!string.IsNullOrEmpty(ca))
        {
            X509Certificate2Collection extra;
            try
            {
                extra = LoadPem(ca);
            }
            catch (Exception err)
            {
                throw new OidcError("config", "the configured tlsCa is not a PEM trust anchor", err);
            }
            if (extra.Count == 0) throw new OidcError("config", "the configured tlsCa is not a PEM trust anchor");
            handler.SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, cert, _, errors) => Accept(cert, errors, extra, host),
            };
        }
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(TimeoutSeconds) };
    }

    // The callback replaces the platform's whole decision, the name check
    // included. A chain error alone is answered by building to the configured
    // anchors; a name the host does not match is refused whatever the chain,
    // and the name is checked here as well rather than trusted to the flag.
    // An IP literal must match an IP address SAN.
    internal static bool Accept(X509Certificate? cert, SslPolicyErrors errors, X509Certificate2Collection anchors, string host)
    {
        if (cert == null) return false;
        if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0) return false;
        if ((errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0) return false;
        using var leaf = new X509Certificate2(cert);
        if (!NameMatches(leaf, host)) return false;
        if (errors == SslPolicyErrors.None) return true;
        using var built = new X509Chain();
        built.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        built.ChainPolicy.CustomTrustStore.AddRange(anchors);
        built.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        return built.Build(leaf);
    }

    static string HostOf(Uri uri)
    {
        var host = uri.IdnHost;
        if (host.StartsWith('[') && host.EndsWith(']')) host = host[1..^1];
        return host;
    }

    static bool NameMatches(X509Certificate2 leaf, string host)
    {
        if (string.IsNullOrEmpty(host)) return false;
        try
        {
            return leaf.MatchesHostname(host, allowWildcards: true, allowCommonName: false);
        }
        catch
        {
            return false;
        }
    }

    static X509Certificate2Collection LoadPem(string pem)
    {
        var store = new X509Certificate2Collection();
        var parts = pem.Split("-----END CERTIFICATE-----", StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts)
        {
            var block = part.Trim();
            if (!block.Contains("BEGIN CERTIFICATE", StringComparison.Ordinal)) continue;
            store.ImportFromPem(block + "\n-----END CERTIFICATE-----\n");
        }
        return store;
    }
}
