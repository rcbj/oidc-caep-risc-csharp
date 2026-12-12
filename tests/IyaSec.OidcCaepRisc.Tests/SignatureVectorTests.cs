// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace IyaSec.Oidc.Tests;

/// <summary>
/// The interop vectors in vectors/ (see vectors/README.md). Every valid JWS verifies through the
/// Security Event Token receiver (SecEvent.VerifyCompactJws) and through the ID token's signature
/// check (IdToken.SignatureVerifies, HS* with the shared secret); every invalid one is refused.
/// Every algorithm the library lists must have a vector that verifies.
/// </summary>
public class SignatureVectorTests
{
    static readonly string Dir = Path.Combine(AppContext.BaseDirectory, "vectors");

    static JsonObject Vector(string file) => JsonNode.Parse(File.ReadAllText(Path.Combine(Dir, file)))!.AsObject();

    static IEnumerable<JsonObject> Index(string kind) =>
        JsonNode.Parse(File.ReadAllText(Path.Combine(Dir, "index.json")))!["vectors"]!.AsArray()
            .Select(item => item!.AsObject())
            .Where(item => (string?)item["kind"] == kind);

    public static IEnumerable<object[]> JwsFiles() => Index("jws").Select(item => new object[] { (string)item["file"]! });

    static List<Dictionary<string, object?>> Keys(JsonObject vector) =>
        Jsons.List(Jsons.Read(vector["jwks"]!["keys"]!.ToJsonString()))!.Select(key => Jsons.Map(key)!).ToList();

    static byte[] Secret(JsonObject vector) => Codec.B64UrlDecode((string)vector["jwks"]!["keys"]![0]!["k"]!, "k");

    [Fact]
    public void TheVectorsAreAllPresent()
    {
        Assert.Equal(146, Index("jws").Count());
        Assert.All(Index("jws"), item => Assert.True(File.Exists(Path.Combine(Dir, (string)item["file"]!)), (string)item["file"]!));
    }

    [Theory]
    [MemberData(nameof(JwsFiles))]
    public void EveryJwsVectorGetsItsVerdictAsAnIdToken(string file)
    {
        var vector = Vector(file);
        var alg = (string)vector["alg"]!;
        var token = (string)vector["token"]!;
        var valid = (string)vector["expect"]! == "valid";
        var secret = alg.StartsWith("HS", StringComparison.Ordinal) ? Secret(vector) : Array.Empty<byte>();
        Assert.Equal(valid, IdToken.SignatureVerifies(token, alg, Keys(vector), secret));
    }

    [Theory]
    [MemberData(nameof(JwsFiles))]
    public void EveryJwsVectorGetsItsVerdictAsASecurityEventToken(string file)
    {
        var vector = Vector(file);
        var alg = (string)vector["alg"]!;
        var token = (string)vector["token"]!;
        if (alg.StartsWith("HS", StringComparison.Ordinal))
        {
            // A transmitter signs a SET with its private key; a shared secret is never accepted.
            var refused = Assert.Throws<OidcError>(() => SecEvent.VerifyCompactJws(token, Keys(vector)));
            Assert.Equal("signature", refused.Code);
            Assert.Contains("which this receiver does not verify", refused.Message);
            return;
        }
        if ((string)vector["expect"]! == "valid")
        {
            var verified = SecEvent.VerifyCompactJws(token, Keys(vector));
            var payload = (Dictionary<string, object?>)verified["payload"]!;
            Assert.Equal((string)vector["payload"]!["jti"]!, payload["jti"]);
            return;
        }
        var err = Assert.Throws<OidcError>(() => SecEvent.VerifyCompactJws(token, Keys(vector)));
        Assert.Equal("signature", err.Code);
        Assert.Contains("does not verify against the transmitter's keys", err.Message);
    }

    [Fact]
    public void EveryListedAlgorithmHasAVectorThatVerifies()
    {
        var proven = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in Index("jws").Where(item => (string?)item["expect"] == "valid"))
        {
            var vector = Vector((string)item["file"]!);
            var alg = (string)vector["alg"]!;
            var secret = alg.StartsWith("HS", StringComparison.Ordinal) ? Secret(vector) : Array.Empty<byte>();
            Assert.True(IdToken.SignatureVerifies((string)vector["token"]!, alg, Keys(vector), secret), alg);
            if (!alg.StartsWith("HS", StringComparison.Ordinal)) SecEvent.VerifyCompactJws((string)vector["token"]!, Keys(vector));
            proven.Add(alg);
        }
        // iya-sts never emits the RFC 9864 name in a JWS; other issuers may, so it is proven with a key made here.
        var (token, members) = SignFresh("Ed25519");
        var jwk = Jwk(members);
        Assert.True(IdToken.SignatureVerifies(token, "Ed25519", new[] { jwk }, Array.Empty<byte>()));
        SecEvent.VerifyCompactJws(token, new[] { jwk });
        proven.Add("Ed25519");
        Assert.All(JwsCrypto.Supported, alg => Assert.Contains(alg, proven));
        Assert.All(new[] { "HS256", "HS384", "HS512" }, alg => Assert.Contains(alg, proven));
    }

    static string HmacToken(string alg, byte[] secret)
    {
        static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var input = B64(Encoding.UTF8.GetBytes("{\"alg\":\"" + alg + "\",\"typ\":\"JWT\"}")) + "." + B64(Encoding.UTF8.GetBytes("{\"sub\":\"user-1\"}"));
        var data = Encoding.ASCII.GetBytes(input);
        var mac = alg switch
        {
            "HS384" => System.Security.Cryptography.HMACSHA384.HashData(secret, data),
            "HS512" => System.Security.Cryptography.HMACSHA512.HashData(secret, data),
            _ => System.Security.Cryptography.HMACSHA256.HashData(secret, data),
        };
        return input + "." + B64(mac);
    }

    /// <summary>RFC 7518 section 3.2: an HMAC key at least the hash's size, refused before the MAC is computed.</summary>
    [Theory]
    [InlineData("HS256", 32)]
    [InlineData("HS384", 48)]
    [InlineData("HS512", 64)]
    public void HmacRefusesASecretShorterThanTheHash(string alg, int minimum)
    {
        var shortSecret = Encoding.UTF8.GetBytes(new string('s', minimum - 1));
        var err = Assert.Throws<OidcError>(() => IdToken.SignatureVerifies(HmacToken(alg, shortSecret), alg, Array.Empty<Dictionary<string, object?>>(), shortSecret));
        Assert.Equal("signature", err.Code);
        Assert.Contains("the client secret is " + (minimum - 1) + " octets; " + alg + " needs at least " + minimum + " (RFC 7518 section 3.2)", err.Message);
        Assert.False(JwsCrypto.VerifyHmac(shortSecret, alg, Encoding.ASCII.GetBytes("a.b"), new byte[minimum]));

        var exact = Encoding.UTF8.GetBytes(new string('s', minimum));
        Assert.True(IdToken.SignatureVerifies(HmacToken(alg, exact), alg, Array.Empty<Dictionary<string, object?>>(), exact));
        Assert.Equal(minimum, JwsCrypto.HmacMinimumSecret(alg));
    }

    [Fact]
    public void HmacSecretLengthCountsOctetsNotCharacters()
    {
        // 16 two-octet characters: 32 octets, enough for HS256 although only 16 characters long.
        var secret = Encoding.UTF8.GetBytes(new string('\u00e9', 16));
        Assert.Equal(32, secret.Length);
        Assert.True(IdToken.SignatureVerifies(HmacToken("HS256", secret), "HS256", Array.Empty<Dictionary<string, object?>>(), secret));
    }

    [Fact]
    public void ValidateRefusesAnHmacIdTokenWithAShortClientSecret()
    {
        var secret = new string('s', 31);
        var checks = new Dictionary<string, object?>
        {
            ["clientSecret"] = secret,
            ["algorithms"] = new List<object?> { "HS256" },
            ["jwks"] = new List<object?>(),
        };
        var err = Assert.ThrowsAny<OidcError>(() => IdToken.Validate(HmacToken("HS256", Encoding.UTF8.GetBytes(secret)), checks));
        Assert.Contains("HS256 needs at least 32", err.Message);
    }

    [Fact]
    public void EveryListedAlgorithmCanBeAcceptedForIdTokens()
    {
        var advertised = JwsCrypto.Supported.Concat(new[] { "HS256", "HS384", "HS512" }).Cast<object?>().ToList();
        var wanted = advertised.Select(alg => (string)alg!).ToList();
        Assert.Equal(wanted, Discovery.IdTokenAlgorithms(advertised, null, wanted));
    }

    /// <summary>
    /// at_hash / c_hash per algorithm, iya-sts's table (SPEC addendum). The expected values were
    /// computed apart from this library (Python hashlib) for the access token of OIDC Core A.3.
    /// </summary>
    [Theory]
    [InlineData("RS256", "wfgvmE9VxjAudsl9lc6TqA")]
    [InlineData("PS256", "wfgvmE9VxjAudsl9lc6TqA")]
    [InlineData("ES256", "wfgvmE9VxjAudsl9lc6TqA")]
    [InlineData("HS256", "wfgvmE9VxjAudsl9lc6TqA")]
    [InlineData("ES256K", "wfgvmE9VxjAudsl9lc6TqA")]
    [InlineData("RS384", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz")]
    [InlineData("PS384", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz")]
    [InlineData("ES384", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz")]
    [InlineData("HS384", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz")]
    [InlineData("RS512", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog")]
    [InlineData("PS512", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog")]
    [InlineData("ES512", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog")]
    [InlineData("HS512", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog")]
    [InlineData("EdDSA", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog")]
    [InlineData("Ed25519", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog")]
    [InlineData("ML-DSA-44", "wfgvmE9VxjAudsl9lc6TqA")]
    [InlineData("ML-DSA-65", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz")]
    [InlineData("ML-DSA-87", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog")]
    [InlineData("SLH-DSA-SHA2-128s", "wfgvmE9VxjAudsl9lc6TqA")]
    [InlineData("SLH-DSA-SHAKE-128s", "wfgvmE9VxjAudsl9lc6TqA")]
    [InlineData("ML-DSA-44-ES256", "wfgvmE9VxjAudsl9lc6TqA")]
    [InlineData("ML-DSA-65-ES256", "wfgvmE9VxjAudsl9lc6TqA")]
    [InlineData("ML-DSA-65-ES384", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz")]
    [InlineData("ML-DSA-87-ES384", "phZaPQJosyg-qi-OIYyQ3xJB9wsHYEEz")]
    [InlineData("ML-DSA-44-Ed25519", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog")]
    [InlineData("ML-DSA-65-Ed25519", "8xltSlOGYrWy8W9yNvRlEth1i_bXW-JROWPLvCv5zog")]
    [InlineData("ML-DSA-87-Ed448", "ACuRpk9jl5IEa3yqpBCNNOCpBEI7qjud6mc80cs6vWX2fcqpsk8RozYBKTUuSS6SqJhw302xFZeM")]
    [InlineData("unlisted-alg", "wfgvmE9VxjAudsl9lc6TqA")]
    public void AtHashUsesTheHashOfTheAlgorithmTable(string alg, string expected)
    {
        Assert.Equal(expected, IdToken.HashClaim("dNZX1hEZ9wBCzNL40Upu646bdzQA", alg));
    }

    [Fact]
    public void EveryListedAlgorithmHasAnAtHashRow()
    {
        Assert.All(JwsCrypto.Supported.Concat(new[] { "HS256", "HS384", "HS512" }), alg =>
            Assert.True(IdToken.ClaimHash(alg) is "SHA-256" or "SHA-384" or "SHA-512" or "SHAKE256-114", alg));
        Assert.Equal("SHAKE256-114", IdToken.ClaimHash("ML-DSA-87-Ed448"));
    }

    [Fact]
    public void EdDsaVerifiesBothCurvesAndTheCurveMustMatchTheKey()
    {
        foreach (var (file, other) in new[] { ("jws/EdDSA-ed448.json", "Ed25519"), ("jws/EdDSA-ed25519.json", "Ed448") })
        {
            var vector = Vector(file);
            var token = (string)vector["token"]!;
            Assert.True(IdToken.SignatureVerifies(token, "EdDSA", Keys(vector), Array.Empty<byte>()));
            var relabelled = Keys(vector).Select(key => new Dictionary<string, object?>(key) { ["crv"] = other }).ToList();
            Assert.False(IdToken.SignatureVerifies(token, "EdDSA", relabelled, Array.Empty<byte>()));
            Assert.Throws<OidcError>(() => SecEvent.VerifyCompactJws(token, relabelled));
        }
    }

    [Fact]
    public void AnAkpKeyIsBoundToItsAlgorithm()
    {
        var vector = Vector("jws/ML-DSA-65.json");
        var unbound = Keys(vector).Select(key => { var copy = new Dictionary<string, object?>(key); copy.Remove("alg"); return copy; }).ToList();
        Assert.False(IdToken.SignatureVerifies((string)vector["token"]!, "ML-DSA-65", unbound, Array.Empty<byte>()));
    }

    [Fact]
    public void CompositeMessageRepresentativesMatchTheVectors()
    {
        foreach (var item in Index("jws").Where(item => (string?)item["case"] == "valid"))
        {
            var vector = Vector((string)item["file"]!);
            if (vector["composite"] is not JsonObject composite) continue;
            var token = (string)vector["token"]!;
            var input = Encoding.ASCII.GetBytes(token[..token.LastIndexOf('.')]);
            var built = SignatureAlgorithms.CompositeMessage((string)vector["alg"]!, input)!;
            Assert.Equal((string)composite["message_representative_hex"]!, Codec.Hex(built));
        }
    }

    [Theory]
    [MemberData(nameof(RoundTripAlgorithms))]
    public void ASignatureMadeHereVerifiesAndAnAlteredOneDoesNot(string name)
    {
        var (token, jwk) = SignFresh(name);
        var verified = SecEvent.VerifyCompactJws(token, new[] { Jwk(jwk) });
        Assert.Equal("round-trip-" + name, ((Dictionary<string, object?>)verified["payload"]!)["jti"]);
        var at = token.LastIndexOf('.') + 2;
        var altered = token[..at] + (token[at] == 'A' ? 'B' : 'A') + token[(at + 1)..];
        Assert.Throws<OidcError>(() => SecEvent.VerifyCompactJws(altered, new[] { Jwk(jwk) }));
    }

    static Dictionary<string, object?> Jwk(Dictionary<string, string> members) => members.ToDictionary(item => item.Key, item => (object?)item.Value);

    /// <summary>Algorithms the tests can sign with here (the platform, or BouncyCastle), for round trips.</summary>
    public static IEnumerable<object[]> RoundTripAlgorithms() => new[]
    {
        "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512",
        "EdDSA/Ed25519", "EdDSA/Ed448", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s",
    }.Select(alg => new object[] { alg });

    /// <summary>A fresh key, a SET signed with it, and its public JWK (members as strings).</summary>
    static (string Token, Dictionary<string, string> Jwk) SignFresh(string name)
    {
        var parts = name.Split('/');
        var alg = parts[0];
        var jwk = new Dictionary<string, string> { ["kid"] = "round-trip", ["use"] = "sig" };
        Func<byte[], byte[]> sign;
        static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        static System.Security.Cryptography.HashAlgorithmName Sha(string alg) => alg[^3..] switch
        {
            "384" => System.Security.Cryptography.HashAlgorithmName.SHA384,
            "512" => System.Security.Cryptography.HashAlgorithmName.SHA512,
            _ => System.Security.Cryptography.HashAlgorithmName.SHA256,
        };
        if (alg.StartsWith("RS", StringComparison.Ordinal) || alg.StartsWith("PS", StringComparison.Ordinal))
        {
            var rsa = System.Security.Cryptography.RSA.Create(2048);
            var p = rsa.ExportParameters(false);
            jwk["kty"] = "RSA"; jwk["n"] = B64(p.Modulus!); jwk["e"] = B64(p.Exponent!);
            var padding = alg[0] == 'P' ? System.Security.Cryptography.RSASignaturePadding.Pss : System.Security.Cryptography.RSASignaturePadding.Pkcs1;
            sign = data => rsa.SignData(data, Sha(alg), padding);
        }
        else if (alg.StartsWith("ES", StringComparison.Ordinal))
        {
            var (curve, crv) = alg switch
            {
                "ES384" => (System.Security.Cryptography.ECCurve.NamedCurves.nistP384, "P-384"),
                "ES512" => (System.Security.Cryptography.ECCurve.NamedCurves.nistP521, "P-521"),
                _ => (System.Security.Cryptography.ECCurve.NamedCurves.nistP256, "P-256"),
            };
            var ec = System.Security.Cryptography.ECDsa.Create(curve);
            var p = ec.ExportParameters(false);
            jwk["kty"] = "EC"; jwk["crv"] = crv; jwk["x"] = B64(p.Q.X!); jwk["y"] = B64(p.Q.Y!);
            sign = data => ec.SignData(data, Sha(alg), System.Security.Cryptography.DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        else if (alg is "EdDSA" or "Ed25519")
        {
            jwk["kty"] = "OKP";
            Org.BouncyCastle.Crypto.ISigner signer;
            if (parts.Length > 1 && parts[1] == "Ed448")
            {
                var key = new Org.BouncyCastle.Crypto.Parameters.Ed448PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
                jwk["crv"] = "Ed448"; jwk["x"] = B64(key.GeneratePublicKey().GetEncoded());
                signer = new Org.BouncyCastle.Crypto.Signers.Ed448Signer(Array.Empty<byte>());
                signer.Init(true, key);
            }
            else
            {
                var key = new Org.BouncyCastle.Crypto.Parameters.Ed25519PrivateKeyParameters(new Org.BouncyCastle.Security.SecureRandom());
                jwk["crv"] = "Ed25519"; jwk["x"] = B64(key.GeneratePublicKey().GetEncoded());
                signer = new Org.BouncyCastle.Crypto.Signers.Ed25519Signer();
                signer.Init(true, key);
            }
            sign = data => { signer.BlockUpdate(data, 0, data.Length); return signer.GenerateSignature(); };
        }
        else if (alg.StartsWith("ML-DSA", StringComparison.Ordinal))
        {
            var parameters = alg switch
            {
                "ML-DSA-65" => Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_65,
                "ML-DSA-87" => Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_87,
                _ => Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_44,
            };
            var generator = new Org.BouncyCastle.Crypto.Generators.MLDsaKeyPairGenerator();
            generator.Init(new Org.BouncyCastle.Crypto.Parameters.MLDsaKeyGenerationParameters(new Org.BouncyCastle.Security.SecureRandom(), parameters));
            var pair = generator.GenerateKeyPair();
            jwk["kty"] = "AKP"; jwk["alg"] = alg; jwk["pub"] = B64(((Org.BouncyCastle.Crypto.Parameters.MLDsaPublicKeyParameters)pair.Public).GetEncoded());
            var signer = new Org.BouncyCastle.Crypto.Signers.MLDsaSigner(parameters, false);
            signer.Init(true, pair.Private);
            sign = data => { signer.BlockUpdate(data, 0, data.Length); return signer.GenerateSignature(); };
        }
        else
        {
            var parameters = Org.BouncyCastle.Crypto.Parameters.SlhDsaParameters.slh_dsa_sha2_128s;
            var generator = new Org.BouncyCastle.Crypto.Generators.SlhDsaKeyPairGenerator();
            generator.Init(new Org.BouncyCastle.Crypto.Parameters.SlhDsaKeyGenerationParameters(new Org.BouncyCastle.Security.SecureRandom(), parameters));
            var pair = generator.GenerateKeyPair();
            jwk["kty"] = "AKP"; jwk["alg"] = alg; jwk["pub"] = B64(((Org.BouncyCastle.Crypto.Parameters.SlhDsaPublicKeyParameters)pair.Public).GetEncoded());
            var signer = new Org.BouncyCastle.Crypto.Signers.SlhDsaSigner(parameters, false);
            signer.Init(true, pair.Private);
            sign = data => { signer.BlockUpdate(data, 0, data.Length); return signer.GenerateSignature(); };
        }
        var header = B64(System.Text.Encoding.UTF8.GetBytes("{\"alg\":\"" + alg + "\",\"kid\":\"round-trip\",\"typ\":\"secevent+jwt\"}"));
        var payload = B64(System.Text.Encoding.UTF8.GetBytes("{\"jti\":\"round-trip-" + name + "\"}"));
        var input = System.Text.Encoding.ASCII.GetBytes(header + "." + payload);
        return (header + "." + payload + "." + B64(sign(input)), jwk);
    }
}
