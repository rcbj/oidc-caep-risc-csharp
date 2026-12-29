// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;

namespace IyaSec.Oidc;

/// <summary>ID token checks: signature, issuer, audience, time, nonce, and at_hash / c_hash.</summary>
public static class IdToken
{
    static readonly HashSet<string> NotIdToken = new(StringComparer.Ordinal)
    {
        "at+jwt", "application/at+jwt", "logout+jwt", "secevent+jwt", "dpop+jwt",
        "token-introspection+jwt", "software-statement+jwt", "jwt-bearer",
    };

    /// <summary>
    /// The hash behind at_hash, c_hash and s_hash for each ID token algorithm. No standard defines it
    /// for the post-quantum and composite algorithms, so this is iya-sts's table (the interop SPEC's
    /// addendum), never a rule read from the digits in the name. EdDSA is SHA-512 on both curves, as
    /// is the RFC 9864 name Ed25519. Anything not listed is SHA-256.
    /// </summary>
    static readonly Dictionary<string, string> ClaimHashes = new(StringComparer.Ordinal)
    {
        ["RS256"] = "SHA-256", ["PS256"] = "SHA-256", ["ES256"] = "SHA-256", ["HS256"] = "SHA-256", ["ES256K"] = "SHA-256",
        ["RS384"] = "SHA-384", ["PS384"] = "SHA-384", ["ES384"] = "SHA-384", ["HS384"] = "SHA-384",
        ["RS512"] = "SHA-512", ["PS512"] = "SHA-512", ["ES512"] = "SHA-512", ["HS512"] = "SHA-512",
        ["EdDSA"] = "SHA-512", ["Ed25519"] = "SHA-512",
        ["ML-DSA-44"] = "SHA-256", ["ML-DSA-65"] = "SHA-384", ["ML-DSA-87"] = "SHA-512",
        ["SLH-DSA-SHA2-128s"] = "SHA-256", ["SLH-DSA-SHAKE-128s"] = "SHA-256",
        ["ML-DSA-44-ES256"] = "SHA-256", ["ML-DSA-65-ES256"] = "SHA-256",
        ["ML-DSA-65-ES384"] = "SHA-384", ["ML-DSA-87-ES384"] = "SHA-384",
        ["ML-DSA-44-Ed25519"] = "SHA-512", ["ML-DSA-65-Ed25519"] = "SHA-512",
        ["ML-DSA-87-Ed448"] = "SHAKE256-114",
    };

    /// <summary>The hash name <see cref="HashClaim"/> uses for an algorithm.</summary>
    public static string ClaimHash(string? alg) => alg != null && ClaimHashes.TryGetValue(alg, out var name) ? name : "SHA-256";

    /// <summary>base64url of the left half of H(ASCII value), H from <see cref="ClaimHash"/>.</summary>
    public static string HashClaim(string value, string alg)
    {
        var data = Encoding.UTF8.GetBytes(value);
        byte[] digest;
        switch (ClaimHash(alg))
        {
            case "SHA-384": digest = Codec.Sha384(data); break;
            case "SHA-512": digest = Codec.Sha512(data); break;
            case "SHAKE256-114":
                var shake = new Org.BouncyCastle.Crypto.Digests.ShakeDigest(256);
                shake.BlockUpdate(data, 0, data.Length);
                digest = new byte[114];
                shake.OutputFinal(digest, 0, digest.Length);
                break;
            default: digest = Codec.Sha256(data); break;
        }
        return Codec.B64UrlEncode(digest[..(digest.Length / 2)]);
    }

    public static Dictionary<string, object?> Validate(string token, IReadOnlyDictionary<string, object?> checks)
    {
        var header = Part(token, 0);
        var alg = header.GetValueOrDefault("alg") == null ? "" : Convert.ToString(header["alg"])!;
        var algorithms = Strings(checks.GetValueOrDefault("algorithms"));
        if (!algorithms.Contains(alg))
        {
            throw new OidcError("signature", "the ID token is signed with " + (alg.Length == 0 ? "(no alg)" : alg) + ", which this client does not accept");
        }
        if (header.ContainsKey("crit") && header["crit"] != null)
        {
            throw new OidcError("validation", "the ID token has a crit header this client does not understand");
        }
        // requireTypAndAtHash (the requireIdTokenTypAndAtHash setting, default true): typ must be
        // present and at_hash must be present when the token response carried an access token.
        // False checks each only when present.
        var strict = checks.GetValueOrDefault("requireTypAndAtHash") is true;
        var typ = header.GetValueOrDefault("typ") == null ? "" : Convert.ToString(header["typ"])!.ToLowerInvariant();
        if (typ.Length == 0 && strict) throw new OidcError("validation", "the ID token header has no typ");
        if (typ.Length > 0 && ((typ != "jwt" && typ != "application/jwt") || NotIdToken.Contains(typ)))
        {
            throw new OidcError("validation", "the ID token typ is " + header["typ"] + ", not an ID token");
        }
        if (alg.StartsWith("HS", StringComparison.Ordinal) && string.IsNullOrEmpty(Convert.ToString(checks.GetValueOrDefault("clientSecret"))))
        {
            throw new OidcError("config", alg + " ID tokens need the client secret");
        }
        var payload = Part(token, 1);
        bool ok;
        try
        {
            ok = SignatureOk(token, alg, Maps(checks.GetValueOrDefault("jwks")), checks.GetValueOrDefault("clientSecret") == null ? "" : Convert.ToString(checks["clientSecret"])!);
        }
        catch (OidcError)
        {
            throw;
        }
        catch (Exception err)
        {
            throw new OidcError("signature", "the ID token was refused: signature: " + err.Message, err);
        }
        if (!ok) throw new OidcError("signature", "the ID token was refused: signature verification failed");
        if (Convert.ToString(checks.GetValueOrDefault("issuer")) != Convert.ToString(payload.GetValueOrDefault("iss")))
        {
            throw new OidcError("validation", "the ID token was refused: issuer mismatch");
        }
        var audiences = Audiences(payload.GetValueOrDefault("aud"));
        if (!audiences.Contains(Convert.ToString(checks.GetValueOrDefault("clientId"))))
        {
            throw new OidcError("validation", "the ID token audience does not include this client");
        }
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;
        var tolerance = Number(checks.GetValueOrDefault("clockToleranceSec")) ?? 0;
        if (Number(payload.GetValueOrDefault("exp")) is not double exp) throw new OidcError("validation", "the ID token was refused: exp is missing");
        if (exp + tolerance < now) throw new OidcError("validation", "the ID token was refused: exp expired");
        if (Number(payload.GetValueOrDefault("nbf")) is double nbf && nbf - tolerance > now)
        {
            throw new OidcError("validation", "the ID token was refused: nbf is in the future");
        }
        if (Number(payload.GetValueOrDefault("iat")) is double issued && issued - tolerance > now)
        {
            throw new OidcError("validation", "the ID token was refused: iat is in the future");
        }
        if (checks.ContainsKey("maxIdTokenAgeSec") && checks.GetValueOrDefault("maxIdTokenAgeSec") != null)
        {
            if (Number(payload.GetValueOrDefault("iat")) is not double iat) throw new OidcError("validation", "the ID token was refused: iat is missing");
            var maxAge = Number(checks["maxIdTokenAgeSec"]) ?? 0;
            if ((now - iat) - tolerance > maxAge) throw new OidcError("validation", "the ID token was refused: iat is too old");
        }
        if (payload.GetValueOrDefault("sub") is not string sub || sub.Length == 0) throw new OidcError("validation", "the ID token has no sub");
        if (audiences.Count > 1 && Convert.ToString(checks.GetValueOrDefault("clientId")) != Convert.ToString(payload.GetValueOrDefault("azp")))
        {
            throw new OidcError("validation", "an ID token with several audiences must name this client as azp");
        }
        if (payload.ContainsKey("azp") && payload["azp"] != null && Convert.ToString(checks.GetValueOrDefault("clientId")) != Convert.ToString(payload["azp"]))
        {
            throw new OidcError("validation", "the ID token azp is " + payload["azp"] + ", not " + checks.GetValueOrDefault("clientId"));
        }
        if (checks.ContainsKey("nonce") && checks.GetValueOrDefault("nonce") != null)
        {
            if (payload.GetValueOrDefault("nonce") is not string nonce || !Same(nonce, Convert.ToString(checks["nonce"])!))
            {
                throw new OidcError("validation", "the ID token nonce does not match this sign-in");
            }
        }
        if (checks.ContainsKey("previousSub") && checks.GetValueOrDefault("previousSub") != null && Convert.ToString(checks["previousSub"]) != Convert.ToString(payload.GetValueOrDefault("sub")))
        {
            throw new OidcError("validation", "the refreshed ID token is for a different subject");
        }
        if (Config.Truthy(checks.GetValueOrDefault("accessToken"))) CheckHash(payload.GetValueOrDefault("at_hash"), Convert.ToString(checks["accessToken"])!, alg, "at_hash", strict);
        if (Config.Truthy(checks.GetValueOrDefault("code"))) CheckHash(payload.GetValueOrDefault("c_hash"), Convert.ToString(checks["code"])!, alg, "c_hash", false);
        if (checks.ContainsKey("maxAge") && checks.GetValueOrDefault("maxAge") != null)
        {
            if (Number(payload.GetValueOrDefault("auth_time")) is not double authTime)
            {
                throw new OidcError("validation", "max_age was requested and the ID token has no auth_time");
            }
            var maxAge = (long)(Number(checks["maxAge"]) ?? 0);
            if (authTime < (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0) - maxAge - tolerance)
            {
                throw new OidcError("validation", "the ID token auth_time is older than max_age");
            }
        }
        return payload;
    }

    public static List<Dictionary<string, object?>> FetchJwks(string jwksUri, IReadOnlyDictionary<string, string>? tls)
    {
        var answer = Http.Send(jwksUri, "GET", new Dictionary<string, string> { ["accept"] = "application/json" }, null, tls, "discovery");
        if (answer.Status != 200) throw new OidcError("discovery", "the JWKS at " + jwksUri + " answered " + answer.Status);
        object? body;
        try
        {
            body = Jsons.Read(answer.Body);
        }
        catch (Exception err)
        {
            throw new OidcError("discovery", "the JWKS at " + jwksUri + " is not JSON", err);
        }
        var doc = Jsons.Map(body);
        var keys = doc == null ? null : Jsons.List(doc.GetValueOrDefault("keys"));
        if (doc == null || keys == null) throw new OidcError("discovery", "the JWKS at " + jwksUri + " has no keys");
        var output = new List<Dictionary<string, object?>>();
        foreach (var key in keys)
        {
            var jwk = Jsons.Map(key);
            if (jwk != null) output.Add(jwk);
        }
        return output;
    }

    static void CheckHash(object? claim, string value, string alg, string name, bool required)
    {
        if (claim == null && required) throw new OidcError("validation", "the ID token has no " + name + ", and the token response carried an access token");
        if (claim == null) return;
        if (claim is not string text || !Same(text, HashClaim(value, alg)))
        {
            throw new OidcError("validation", "the ID token's " + name + " does not match");
        }
    }

    static bool SignatureOk(string token, string alg, List<Dictionary<string, object?>> jwks, string secret) =>
        SignatureVerifies(token, alg, jwks, Encoding.UTF8.GetBytes(secret));

    /// <summary>
    /// The ID token's signature check alone: HS* against the client secret's octets, every other
    /// algorithm against the provider's JWKS (a key of the right type, by kid when the header names
    /// one). <see cref="Validate"/> runs it before the claim checks.
    /// </summary>
    public static bool SignatureVerifies(string token, string alg, IReadOnlyList<Dictionary<string, object?>> jwks, byte[] secret)
    {
        var parts = token.Split('.');
        if (parts.Length != 3) throw new OidcError("signature", "the ID token is not a compact JWS: not a compact JWS");
        byte[] signature;
        try
        {
            // Every segment strictly, before either provider sees the token.
            Codec.B64UrlDecode(parts[0], "header");
            Codec.B64UrlDecode(parts[1], "payload");
            signature = Codec.B64UrlDecode(parts[2], "signature");
        }
        catch (Exception err)
        {
            throw new OidcError("signature", "the ID token is not a compact JWS: " + err.Message, err);
        }
        if (alg.StartsWith("HS", StringComparison.Ordinal))
        {
            // RFC 7518 section 3.2: the key must be at least the hash's size. Checked before the MAC.
            var minimum = JwsCrypto.HmacMinimumSecret(alg);
            if (minimum > 0 && secret.Length < minimum)
            {
                throw new OidcError("signature", "the ID token was refused: the client secret is " + secret.Length + " octets; " + alg + " needs at least " + minimum + " (RFC 7518 section 3.2)");
            }
            return JoseProviders.VerifyHmacCompact(token, alg, secret);
        }
        var header = Part(token, 0);
        var kid = header.GetValueOrDefault("kid") as string;
        var keys = Candidates(jwks, alg, kid);
        if (keys.Count == 0) throw new OidcError("signature", "signature verification failed: no applicable key");
        // The key rules stay here, above both providers; JsonWebTokenHandler then parses and
        // verifies the token with the keys that pass them (JoseProviders, AlgorithmTable).
        var fitting = keys
            .Select(jwk => (Func<string, string?>)(name => jwk.GetValueOrDefault(name) as string))
            .Where(member => SignatureAlgorithms.JwkFits(alg, member, signature))
            .ToList();
        return JoseProviders.VerifyCompact(token, alg, fitting) >= 0;
    }

    static List<Dictionary<string, object?>> Candidates(IReadOnlyList<Dictionary<string, object?>> jwks, string alg, string? kid)
    {
        var spec = JwsCrypto.Alg(alg);
        var found = new List<Dictionary<string, object?>>();
        if (spec == null) return found;
        foreach (var jwk in jwks)
        {
            if (kid != null && !kid.Equals(jwk.GetValueOrDefault("kid"))) continue;
            if (!spec[0].Equals(jwk.GetValueOrDefault("kty"))) continue;
            if (jwk.GetValueOrDefault("use") != null && !Equals(jwk["use"], "sig")) continue;
            if (jwk.GetValueOrDefault("alg") != null && !Equals(jwk["alg"], alg)) continue;
            found.Add(jwk);
        }
        return found;
    }

    static Dictionary<string, object?> Part(string? token, int index)
    {
        var parts = token == null ? Array.Empty<string>() : token.Split('.');
        if (parts.Length != 3 || parts[0].Length == 0 || parts[1].Length == 0 || parts[2].Length == 0)
        {
            throw new OidcError("signature", "the ID token is not a compact JWS: not a compact JWS");
        }
        try
        {
            var parsed = Jsons.Read(Encoding.UTF8.GetString(Codec.B64UrlDecode(parts[index], index == 0 ? "header" : "payload")));
            return Jsons.Map(parsed) ?? throw new OidcError("signature", "the ID token is not a compact JWS: not a JSON object");
        }
        catch (OidcError)
        {
            throw;
        }
        catch (Exception err)
        {
            throw new OidcError("signature", "the ID token is not a compact JWS: " + err.Message, err);
        }
    }

    static List<string> Audiences(object? aud)
    {
        if (Jsons.List(aud) is { } items) return items.Select(item => Convert.ToString(item) ?? "").ToList();
        return new List<string> { aud == null ? "" : Convert.ToString(aud)! };
    }

    static List<string> Strings(object? value)
    {
        var output = new List<string>();
        if (Jsons.List(value) is { } items) foreach (var item in items) output.Add(Convert.ToString(item) ?? "");
        return output;
    }

    static List<Dictionary<string, object?>> Maps(object? value)
    {
        var output = new List<Dictionary<string, object?>>();
        if (Jsons.List(value) is { } items)
        {
            foreach (var item in items)
            {
                var map = Jsons.Map(item);
                if (map != null) output.Add(map);
            }
        }
        return output;
    }

    static bool Same(string left, string right)
    {
        var a = Encoding.UTF8.GetBytes(left);
        var b = Encoding.UTF8.GetBytes(right);
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }

    static double? Number(object? value) => value is byte or short or int or long or float or double or decimal ? Config.AsDouble(value) : null;
}
