// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace IyaSec.Oidc.Tests;

/// <summary>
/// The algorithm table (<see cref="AlgorithmTable"/>): every algorithm the library verifies, signs
/// or decrypts has exactly one row, the Iya rows are the migration checklist, base64url segments
/// are decoded strictly on both providers, and the providers share their process-wide state
/// safely when Standard and Iya algorithms run at once.
/// </summary>
public class CryptoProviderTests
{
    static readonly string Vectors = Path.Combine(AppContext.BaseDirectory, "vectors", "jws");
    static readonly string JweDir = Path.Combine(AppContext.BaseDirectory, "outbound", "jwe");

    /// <summary>
    /// The Iya rows, each with what it waits for. Moving one to a standard library is flipping its
    /// row in AlgorithmTable and deleting its line here; adding one is adding both.
    /// </summary>
    static readonly string[] Checklist =
    {
        "jws ES256K", "jws EdDSA", "jws Ed25519",
        "jws ML-DSA-44", "jws ML-DSA-65", "jws ML-DSA-87", "jws SLH-DSA-SHA2-128s", "jws SLH-DSA-SHAKE-128s",
        "jws ML-DSA-44-ES256", "jws ML-DSA-65-ES256", "jws ML-DSA-65-ES384", "jws ML-DSA-87-ES384",
        "jws ML-DSA-44-Ed25519", "jws ML-DSA-65-Ed25519", "jws ML-DSA-87-Ed448",
        "jwe-alg ML-KEM-512", "jwe-alg ML-KEM-768", "jwe-alg ML-KEM-1024",
        "jwe-alg ML-KEM-512+A128KW", "jwe-alg ML-KEM-768+A192KW", "jwe-alg ML-KEM-1024+A256KW",
        "jwe-alg HPKE-0", "jwe-alg HPKE-1", "jwe-alg HPKE-2", "jwe-alg HPKE-3", "jwe-alg HPKE-4", "jwe-alg HPKE-5",
        "jwe-alg HPKE-6", "jwe-alg HPKE-7", "jwe-alg HPKE-8", "jwe-alg HPKE-9", "jwe-alg HPKE-10", "jwe-alg HPKE-11",
        "jwe-alg HPKE-12", "jwe-alg HPKE-13", "jwe-alg HPKE-14", "jwe-alg HPKE-15", "jwe-alg HPKE-16",
        "jwe-alg HPKE-0-KE", "jwe-alg HPKE-1-KE", "jwe-alg HPKE-2-KE", "jwe-alg HPKE-3-KE", "jwe-alg HPKE-5-KE",
        "jwe-alg HPKE-7-KE", "jwe-alg HPKE-8-KE", "jwe-alg HPKE-9-KE", "jwe-alg HPKE-10-KE", "jwe-alg HPKE-11-KE",
        "jwe-alg HPKE-12-KE", "jwe-alg HPKE-13-KE", "jwe-alg HPKE-14-KE", "jwe-alg HPKE-15-KE", "jwe-alg HPKE-16-KE",
    };

    [Fact]
    public void TheIyaRowsAreTheChecklistAndEachSaysWhatItWaitsFor()
    {
        var iya = AlgorithmTable.Rows.Where(row => row.Provider == CryptoProvider.Iya).Select(row => row.Kind + " " + row.Id).OrderBy(x => x, StringComparer.Ordinal);
        Assert.Equal(Checklist.OrderBy(x => x, StringComparer.Ordinal), iya);
        Assert.All(AlgorithmTable.Rows, row => Assert.Equal(row.Provider == CryptoProvider.Iya, !string.IsNullOrEmpty(row.MovesWhen)));
        Assert.Equal(AlgorithmTable.Rows.Count, AlgorithmTable.Rows.Select(row => (row.Kind, row.Id)).Distinct().Count());
    }

    [Fact]
    public void EveryAlgorithmTheLibraryUsesHasARow()
    {
        Assert.All(SignatureAlgorithms.Jws, alg => Assert.True(AlgorithmTable.Has(AlgorithmTable.Jws, alg), alg));
        Assert.All(JwsSigningKey.Offered, alg => Assert.True(AlgorithmTable.Has(AlgorithmTable.Jws, alg), alg));
        Assert.All(new[] { "HS256", "HS384", "HS512" }, alg => Assert.Equal(CryptoProvider.Standard, AlgorithmTable.Of(AlgorithmTable.Jws, alg)));
        Assert.All(JweDecryptor.Algorithms, alg => Assert.True(AlgorithmTable.Has(AlgorithmTable.JweAlg, alg), alg));
        Assert.All(JweDecryptor.GcmEncryptions.Concat(JweDecryptor.CbcEncryptions), enc => Assert.Equal(CryptoProvider.Standard, AlgorithmTable.Of(AlgorithmTable.JweEnc, enc)));
        Assert.Equal(JweDecryptor.Algorithms.Count, AlgorithmTable.Rows.Count(row => row.Kind == AlgorithmTable.JweAlg));
    }

    /// <summary>
    /// The key rules hold in every provider entry point, not only above them: RS256 with an RSA
    /// key of 1024 bits neither verifies nor signs, where the same check with 2048 bits does.
    /// </summary>
    [Fact]
    public void TheProvidersApplyTheKeyRulesThemselves() => ProviderFixtures.KeyRulesHold();

    /// <summary>
    /// Base64url segments are decoded strictly (RFC 7515 section 2): a last character whose unused
    /// bits are not zero names the same octets, and is refused for Standard and Iya rows alike, in
    /// a SET, an ID token (HS* too) and every part of a JWE.
    /// </summary>
    [Theory]
    // RS256 and ES256 are Standard rows. RS256-2048 is signed here (see Load): every segment of
    // the RS256 vectors (RSA-3072) is a multiple of four long, so it has no unused bits to alter.
    [InlineData("RS256-2048")]
    [InlineData("ES256")]
    [InlineData("HS256")]
    [InlineData("EdDSA-ed25519")]
    [InlineData("ML-DSA-44")]
    public void Base64UrlSegmentsAreDecodedStrictlyInAJws(string name)
    {
        var vector = Load(name);
        var keys = Keys(vector);
        var token = (string)vector["token"]!;
        var alg = (string)vector["alg"]!;
        var hmac = alg.StartsWith("HS", StringComparison.Ordinal);
        var secret = hmac ? Codec.B64UrlDecode((string)vector["jwks"]!["keys"]![0]!["k"]!, "k") : Array.Empty<byte>();
        Assert.True(IdToken.SignatureVerifies(token, alg, keys, secret));
        if (!hmac) SecEvent.VerifyCompactJws(token, keys);
        var parts = token.Split('.');
        // A segment whose length is a multiple of four has no unused bits (an RSA-3072 signature).
        var tried = 0;
        for (var index = 0; index < 3; index++)
        {
            var altered = NonCanonical(parts[index]);
            if (altered == null) continue;
            tried++;
            var copy = (string[])parts.Clone();
            copy[index] = altered;
            var bad = string.Join('.', copy);
            if (!hmac)
            {
                var err = Assert.Throws<OidcError>(() => SecEvent.VerifyCompactJws(bad, keys));
                Assert.Contains("not base64url", err.Message);
            }
            // The ID token's check too, for the header, the payload and the signature alike.
            Assert.ThrowsAny<Exception>(() =>
            {
                if (!IdToken.SignatureVerifies(bad, alg, keys, secret)) throw new OidcError("signature", "refused");
            });
        }
        Assert.True(tried > 0);
        // The header and payload again, re-signed over the altered text, so that only the strict
        // decoding can refuse them (for the two tokens whose key is at hand: HS256, RS256-2048).
        var input = parts[0] + "." + parts[1];
        if (Resign(vector, alg, secret, input) is { } same)
        {
            var control = input + "." + same;
            Assert.True(IdToken.SignatureVerifies(control, alg, keys, secret));
            var resigned = 0;
            for (var index = 0; index < 2; index++)
            {
                // A segment with no unused bits gets a padding character instead, which is not base64url either.
                var altered = NonCanonical(parts[index]) ?? parts[index] + "=";
                resigned++;
                var copy = (string[])parts.Clone();
                copy[index] = altered;
                var alteredInput = copy[0] + "." + copy[1];
                var bad = alteredInput + "." + Resign(vector, alg, secret, alteredInput);
                var err = Assert.ThrowsAny<Exception>(() =>
                {
                    if (!IdToken.SignatureVerifies(bad, alg, keys, secret)) throw new OidcError("signature", "refused");
                });
                Assert.Contains("not base64url", err.Message);
                if (!hmac) Assert.Contains("not base64url", Assert.Throws<OidcError>(() => SecEvent.VerifyCompactJws(bad, keys)).Message);
            }
            Assert.True(resigned > 0);
        }
        else
        {
            Assert.DoesNotContain(name, new[] { "HS256", "RS256-2048" });
        }
        // A JWK member that is not canonical base64url is not a key: one whose last character has
        // unused bits set, and one with padding (which covers a member whose length is a multiple of four).
        if (!hmac)
        {
            var members = (string)keys[0]["kty"]! switch
            {
                "RSA" => new[] { "n", "e" },
                "EC" => new[] { "x", "y" },
                "OKP" => new[] { "x" },
                "AKP" => new[] { "pub" },
                _ => Array.Empty<string>(),
            };
            Assert.NotEmpty(members);
            foreach (var member in members)
            {
                var value = (string)keys[0][member]!;
                foreach (var altered in new[] { NonCanonical(value), value + "=" }.Where(item => item != null))
                {
                    var copy = keys.Select(key => new Dictionary<string, object?>(key)).ToList();
                    copy[0][member] = altered;
                    Assert.False(IdToken.SignatureVerifies(token, alg, copy, secret), member + " " + altered);
                    Assert.Throws<OidcError>(() => SecEvent.VerifyCompactJws(token, copy));
                }
            }
        }
    }

    [Theory]
    [InlineData("RSA-OAEP-256__A256GCM.json")]
    [InlineData("ECDH-ES__A256GCM.json")]
    [InlineData("ML-KEM-768__A256GCM.json")]
    [InlineData("HPKE-0.json")]
    public void Base64UrlSegmentsAreDecodedStrictlyInAJwe(string file)
    {
        var vector = JsonNode.Parse(File.ReadAllText(Path.Combine(JweDir, file)))!.AsObject();
        var decryptor = new JweDecryptor(new[] { vector["recipient_private_jwk"]!.AsObject() }, true);
        var jwe = (string)vector["jwe"]!;
        Assert.Equal((string)vector["plaintext"]!, Encoding.UTF8.GetString(decryptor.Decrypt(jwe)));
        var parts = jwe.Split('.');
        var tried = 0;
        for (var index = 0; index < 5; index++)
        {
            var altered = NonCanonical(parts[index]);
            if (altered == null) continue;
            tried++;
            var copy = (string[])parts.Clone();
            copy[index] = altered;
            var err = Assert.Throws<JweException>(() => decryptor.Decrypt(string.Join('.', copy)));
            Assert.Equal(JweException.Uniform, err.Message);
        }
        Assert.True(tried > 0);
    }

    /// <summary>
    /// Microsoft.IdentityModel's factory, jose-jwt's settings and the BouncyCastle code are shared
    /// by the process: many threads, released together, verify JWS of Standard and Iya rows and
    /// decrypt JWE of both, each getting its own verdict.
    /// </summary>
    [Fact]
    public void StandardAndIyaAlgorithmsRunTogether()
    {
        var jws = new[] { "RS256", "PS256", "ES256", "ES512", "HS256", "ES256K", "EdDSA-ed25519", "EdDSA-ed448", "ML-DSA-44", "SLH-DSA-SHA2-128s", "ML-DSA-44-ES256-draft07" }
            .SelectMany(name => new[] { (name + ".json", true), (name + "--sig-flipped.json", false) })
            .Select(item => (Node: JsonNode.Parse(File.ReadAllText(Path.Combine(Vectors, item.Item1)))!.AsObject(), Valid: item.Item2))
            .ToList();
        var jwe = new[] { "RSA-OAEP-256__A256GCM", "RSA-OAEP-256__A128CBC-HS256", "ECDH-ES__A256GCM", "ECDH-ES+A128KW__A256GCM", "ML-KEM-768__A256GCM", "ML-KEM-512+A128KW__A256GCM", "HPKE-0", "HPKE-0-KE__A256GCM" }
            .SelectMany(name => new[] { (name + ".json", true), (name + "--wrong-key.json", false) })
            .Select(item => (Node: JsonNode.Parse(File.ReadAllText(Path.Combine(JweDir, item.Item1)))!.AsObject(), Valid: item.Item2))
            .ToList();
        var work = jws.Count + jwe.Count;
        const int threads = 8;
        using var barrier = new Barrier(threads);
        var errors = new List<string>();
        var running = Enumerable.Range(0, threads).Select(t => new Thread(() =>
        {
            barrier.SignalAndWait();
            for (var step = 0; step < work; step++)
            {
                var index = (step + t * 5) % work;
                try
                {
                    if (index < jws.Count)
                    {
                        var (node, valid) = jws[index];
                        var alg = (string)node["alg"]!;
                        var secret = alg.StartsWith("HS", StringComparison.Ordinal) ? Codec.B64UrlDecode((string)node["jwks"]!["keys"]![0]!["k"]!, "k") : Array.Empty<byte>();
                        var ok = Accepts(() =>
                        {
                            if (!IdToken.SignatureVerifies((string)node["token"]!, alg, Keys(node), secret)) throw new OidcError("signature", "refused");
                        });
                        if (ok != valid) lock (errors) errors.Add("jws " + alg + " " + valid);
                    }
                    else
                    {
                        var (node, valid) = jwe[index - jws.Count];
                        var decryptor = new JweDecryptor(new[] { node["recipient_private_jwk"]!.AsObject() }, true);
                        var ok = Accepts(() => decryptor.Decrypt((string)node["jwe"]!));
                        if (ok != valid) lock (errors) errors.Add("jwe " + node["alg"] + " " + valid);
                    }
                }
                catch (Exception err)
                {
                    lock (errors) errors.Add(err.GetType().Name + ": " + err.Message);
                }
            }
        })).ToList();
        running.ForEach(thread => thread.Start());
        running.ForEach(thread => thread.Join());
        Assert.Empty(errors);
    }

    static List<Dictionary<string, object?>> Keys(JsonObject vector) =>
        Jsons.List(Jsons.Read(vector["jwks"]!["keys"]!.ToJsonString()))!.Select(key => Jsons.Map(key)!).ToList();

    /// <summary>
    /// An interop vector by name, or <c>RS256-2048</c>: an RS256 token signed here with a fresh
    /// RSA-2048 key, in the vectors' shape. Its 256-octet signature is 342 characters long, so its
    /// last character has unused bits; so does the 2048-bit modulus in its JWK.
    /// </summary>
    static JsonObject Load(string name)
    {
        if (name != "RS256-2048") return JsonNode.Parse(File.ReadAllText(Path.Combine(Vectors, name + ".json")))!.AsObject();
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var key = rsa.ExportParameters(false);
        static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var input = B64(System.Text.Encoding.UTF8.GetBytes("{\"alg\":\"RS256\",\"kid\":\"rs-2048\"}")) + "." +
            B64(System.Text.Encoding.UTF8.GetBytes("{\"iss\":\"https://issuer.example\",\"jti\":\"rs-2048\"}"));
        var signature = rsa.SignData(System.Text.Encoding.ASCII.GetBytes(input), System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
        return new JsonObject
        {
            ["private_pkcs8"] = Convert.ToBase64String(rsa.ExportPkcs8PrivateKey()),
            ["alg"] = "RS256",
            ["token"] = input + "." + B64(signature),
            ["jwks"] = new JsonObject
            {
                ["keys"] = new JsonArray(new JsonObject { ["kty"] = "RSA", ["kid"] = "rs-2048", ["n"] = B64(key.Modulus!), ["e"] = B64(key.Exponent!) }),
            },
        };
    }

    /// <summary>
    /// A fresh signature over <paramref name="input"/>, base64url, when the key is at hand: the HS256
    /// vector's secret, or RS256-2048's private key; otherwise null.
    /// </summary>
    static string? Resign(JsonObject vector, string alg, byte[] secret, string input)
    {
        static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var data = System.Text.Encoding.ASCII.GetBytes(input);
        if (alg == "HS256") return B64(System.Security.Cryptography.HMACSHA256.HashData(secret, data));
        if (alg == "RS256" && vector["private_pkcs8"] is { } pkcs8)
        {
            using var rsa = System.Security.Cryptography.RSA.Create();
            rsa.ImportPkcs8PrivateKey(Convert.FromBase64String((string)pkcs8!), out _);
            return B64(rsa.SignData(data, System.Security.Cryptography.HashAlgorithmName.SHA256, System.Security.Cryptography.RSASignaturePadding.Pkcs1));
        }
        return null;
    }

    /// <summary>The segment with its last character's unused low bit set, or null when it has no unused bits.</summary>
    internal static string? NonCanonical(string segment)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        if (segment.Length % 4 == 0) return null;
        return segment[..^1] + alphabet[alphabet.IndexOf(segment[^1]) ^ 1];
    }

    static bool Accepts(Action call)
    {
        try
        {
            call();
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }
}
