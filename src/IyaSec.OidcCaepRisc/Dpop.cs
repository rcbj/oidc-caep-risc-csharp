// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace IyaSec.Oidc;

/// <summary>
/// DPoP (RFC 9449) proofs signed with one key. The key is generated when the relying party is
/// created and held in memory only (P-256, ES256, unless <c>dpopAlg</c> names another algorithm),
/// or read from the <c>dpopKey</c> setting (PEM or private JWK), for an application that runs
/// several processes. Every algorithm iya-sts accepts for DPoP is offered: RS256/384/512,
/// PS256/384/512, ES256/384/512, ES256K, EdDSA on Ed25519, ML-DSA, SLH-DSA and the composites
/// (<see cref="JwsSigningKey"/>). EdDSA on Ed448 is refused: iya-sts refuses an Ed448 DPoP proof
/// until rcbj/iya-sts#2708. The latest <c>DPoP-Nonce</c> each server origin gave is remembered and
/// sent on the next proof to it.
/// </summary>
public sealed class Dpop : IDisposable
{
    /// <summary>The default proof algorithm (a generated P-256 key).</summary>
    public const string Algorithm = "ES256";

    /// <summary>The refusal of an Ed448 DPoP key.</summary>
    public const string Ed448Refused = "DPoP with an Ed448 key (EdDSA) is refused: iya-sts refuses an Ed448 DPoP proof until rcbj/iya-sts#2708; use an Ed25519, EC, RSA or post-quantum key";

    readonly JwsSigningKey key;
    readonly Dictionary<string, object?> jwk;
    readonly ConcurrentDictionary<string, string> nonces = new(StringComparer.Ordinal);

    /// <summary>A signer over a new P-256 key pair, or over the private key given.</summary>
    /// <param name="pem">A PEM private key or private JWK, or null to generate a P-256 key.</param>
    public Dpop(string? pem = null) : this(pem, null, null) { }

    /// <summary>
    /// A signer over <paramref name="keyText"/> (PEM or private JWK), or over a new key for
    /// <paramref name="alg"/> (default ES256). <paramref name="alg"/>, when given, must fit the key;
    /// <paramref name="advertised"/> (the provider's <c>dpop_signing_alg_values_supported</c>), when
    /// not null, must list the algorithm used.
    /// </summary>
    public Dpop(string? keyText, string? alg, IEnumerable<string>? advertised)
    {
        try
        {
            key = string.IsNullOrEmpty(keyText) ? JwsSigningKey.Generate(string.IsNullOrEmpty(alg) ? Algorithm : alg) : JwsSigningKey.Parse(keyText);
        }
        catch (ArgumentException err)
        {
            throw new OidcError("config", (string.IsNullOrEmpty(keyText) ? "dpopAlg " : "dpopKey ") + "cannot be used: " + err.Message, err);
        }
        if (key.Kty == "OKP" && key.Curve == "Ed448") throw new OidcError("config", Ed448Refused);
        try
        {
            ProofAlgorithm = key.Choose(alg, advertised, "dpopAlg");
        }
        catch (ArgumentException err)
        {
            throw new OidcError(advertised != null && (string.IsNullOrEmpty(alg) || key.Algorithms.Contains(alg)) ? "discovery" : "config", "DPoP: " + err.Message, err);
        }
        jwk = new Dictionary<string, object?>();
        foreach (var member in key.PublicJwk()) jwk[member.Key] = member.Value!.GetValue<string>();
        Thumbprint = key.Thumbprint();
    }

    /// <summary>The algorithm every proof is signed with.</summary>
    public string ProofAlgorithm { get; }

    /// <summary>The public key as a JWK (RSA n/e, EC crv/x/y, OKP crv/x, or AKP alg/pub).</summary>
    public IReadOnlyDictionary<string, object?> PublicJwk => jwk;

    /// <summary>The RFC 7638 SHA-256 thumbprint of the public key: the value of <c>dpop_jkt</c>.</summary>
    public string Thumbprint { get; }

    /// <summary>
    /// A proof for one request: <c>typ</c> <c>dpop+jwt</c>, the public <c>jwk</c>, and
    /// <c>jti</c>, <c>htm</c>, <c>htu</c> (without query or fragment), <c>iat</c>, the origin's
    /// latest nonce when one is known, and <c>ath</c> when an access token is given.
    /// </summary>
    /// <param name="method">The HTTP method.</param>
    /// <param name="url">The request URL.</param>
    /// <param name="accessToken">The access token the request carries, for <c>ath</c>.</param>
    public string Proof(string method, string url, string? accessToken = null)
    {
        var header = new Dictionary<string, object?>
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = ProofAlgorithm,
            ["jwk"] = jwk,
        };
        var payload = new Dictionary<string, object?>
        {
            ["jti"] = Codec.RandomToken(),
            ["htm"] = method.ToUpperInvariant(),
            ["htu"] = Htu(url),
            ["iat"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
        };
        if (nonces.TryGetValue(Origin(url), out var nonce)) payload["nonce"] = nonce;
        if (!string.IsNullOrEmpty(accessToken))
        {
            payload["ath"] = Codec.B64UrlEncode(Codec.Sha256(Encoding.ASCII.GetBytes(accessToken)));
        }
        var input = Codec.B64UrlEncode(Encoding.UTF8.GetBytes(Jsons.Write(header)))
            + "." + Codec.B64UrlEncode(Encoding.UTF8.GetBytes(Jsons.Write(payload)));
        var signature = key.Sign(ProofAlgorithm, Encoding.ASCII.GetBytes(input));
        return input + "." + Codec.B64UrlEncode(signature);
    }

    /// <summary>Remembers the <c>DPoP-Nonce</c> a response carried, for the next proof to that origin.</summary>
    /// <returns>True when the response carried a nonce.</returns>
    public bool Remember(string url, Http.Result answer)
    {
        var nonce = answer.Header("DPoP-Nonce");
        if (string.IsNullOrEmpty(nonce)) return false;
        nonces[Origin(url)] = nonce.Trim();
        return true;
    }

    /// <summary>The latest nonce remembered for the origin of <paramref name="url"/>, or null.</summary>
    public string? NonceFor(string url) => nonces.TryGetValue(Origin(url), out var nonce) ? nonce : null;

    /// <summary>The <c>htu</c> of a URL: scheme, authority, and path, without query or fragment.</summary>
    public static string Htu(string url)
    {
        var uri = new Uri(url);
        return uri.GetComponents(UriComponents.SchemeAndServer | UriComponents.Path, UriFormat.UriEscaped);
    }

    /// <summary>True when a resource server's 401 asks for a DPoP nonce (<c>WWW-Authenticate: DPoP error="use_dpop_nonce"</c>).</summary>
    public static bool ResourceAsksForNonce(Http.Result answer)
    {
        if (answer.Status != 401) return false;
        var challenge = answer.Header("WWW-Authenticate") ?? "";
        return System.Text.RegularExpressions.Regex.IsMatch(challenge, "(^|[\\s,])DPoP(\\s|$)", System.Text.RegularExpressions.RegexOptions.IgnoreCase)
            && System.Text.RegularExpressions.Regex.IsMatch(challenge, "error\\s*=\\s*\"?use_dpop_nonce\"?", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
    }

    static string Origin(string url)
    {
        var uri = new Uri(url);
        return uri.GetComponents(UriComponents.SchemeAndServer, UriFormat.UriEscaped).ToLowerInvariant();
    }

    /// <summary>The private key as PKCS#8 PEM, so a thumbprint can use <c>SigningKey.PemThumbprint</c>.</summary>
    public string ExportPkcs8Pem() => key.ExportPkcs8Pem();

    /// <summary>Releases the key.</summary>
    public void Dispose() { }
}
