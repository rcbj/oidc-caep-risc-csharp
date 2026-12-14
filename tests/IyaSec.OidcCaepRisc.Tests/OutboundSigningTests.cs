// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using IyaSec.Oidc;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Xunit;

namespace IyaSec.OidcCaepRisc.Tests;

/// <summary>
/// DPoP proofs and private_key_jwt client assertions sign with every algorithm
/// <see cref="JwsSigningKey.Offered"/> lists (DPoP: all but EdDSA on Ed448, refused until
/// rcbj/iya-sts#2708), from a PEM key and from a JWK, and the library's own verifier accepts every
/// signature. With OUTBOUND_ARTIFACTS set to a directory, each artifact is also written there in
/// the input format of the iya-sts outbound harness (sig-interop-vectors/outbound/tools/sts-verify.mjs).
/// </summary>
public class OutboundSigningTests
{
    const string Issuer = "https://as.example.test";
    const string TokenEndpoint = Issuer + "/oauth2/token";
    const string ClientId = "outbound-client";

    public static IEnumerable<object[]> OfferedAlgorithms() => JwsSigningKey.Offered.Select(alg => new object[] { alg });

    static (string Text, JwsSigningKey Key) KeyFor(string alg, bool jwk)
    {
        var key = alg == "Ed448" ? JwsSigningKey.Generate("Ed448") : JwsSigningKey.Generate(alg);
        return (jwk ? key.PrivateJwk().ToJsonString() : key.ExportPkcs8Pem(), key);
    }

    static JsonObject Part(string compact, int index) =>
        JsonNode.Parse(Encoding.UTF8.GetString(Codec.B64UrlDecode(compact.Split('.')[index], "part")))!.AsObject();

    static bool Verifies(string compact, JsonObject jwk)
    {
        var parts = compact.Split('.');
        var alg = (string)Part(compact, 0)["alg"]!;
        return SignatureAlgorithms.VerifyJws(alg, name => jwk[name] is JsonValue v && v.TryGetValue<string>(out var t) ? t : null,
            Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Codec.B64UrlDecode(parts[2], "signature"));
    }

    // ------------------------------------------------------------------ DPoP

    [Theory]
    [MemberData(nameof(OfferedAlgorithms))]
    public void DpopSignsWithEveryOfferedAlgorithm(string alg)
    {
        foreach (var asJwk in new[] { false, true })
        {
            var (text, generated) = KeyFor(alg, asJwk);
            using var signer = new Dpop(text, generated.Kty == "RSA" ? alg : null, null);
            Assert.Equal(alg, signer.ProofAlgorithm);
            var proof = signer.Proof("post", TokenEndpoint + "?x=1", asJwk ? "access-token-1" : null);
            var header = Part(proof, 0);
            var payload = Part(proof, 1);
            Assert.Equal("dpop+jwt", (string)header["typ"]!);
            Assert.Equal(alg, (string)header["alg"]!);
            var jwk = header["jwk"]!.AsObject();
            Assert.Null(jwk["d"]);
            Assert.Null(jwk["priv"]);
            Assert.True(Verifies(proof, jwk), alg + " DPoP proof does not verify");
            Assert.Equal(generated.Thumbprint(), signer.Thumbprint);
            Assert.Equal(TokenEndpoint, (string)payload["htu"]!);
            if (asJwk) Assert.Equal(Codec.B64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes("access-token-1"))), (string)payload["ath"]!);
            if (!asJwk)
                Artifacts.Write("dpop--" + alg, new JsonObject
                {
                    ["kind"] = "dpop", ["alg"] = alg, ["proof"] = proof, ["htm"] = "POST", ["htu"] = TokenEndpoint,
                    ["now"] = (long)payload["iat"]!, ["expect"] = "accepted",
                }, alg);
        }
    }

    [Fact]
    public void DpopWithAnEd448KeyIsRefusedNamingTheIyaStsIssue()
    {
        var err = Assert.Throws<OidcError>(() => new Dpop(JwsSigningKey.Generate("Ed448").ExportPkcs8Pem(), null, null));
        Assert.Equal("config", err.Code);
        Assert.Contains("rcbj/iya-sts#2708", err.Message);
    }

    [Fact]
    public void DpopAlgMustFitTheKeyAndTheProviderList()
    {
        var pem = JwsSigningKey.Generate("ES256").ExportPkcs8Pem();
        Assert.Equal("config", Assert.Throws<OidcError>(() => new Dpop(pem, "PS256", null)).Code);
        var advertised = Assert.Throws<OidcError>(() => new Dpop(null, "ML-DSA-65", new[] { "ES256" }));
        Assert.Equal("discovery", advertised.Code);
        Assert.Equal("ML-DSA-65", new Dpop(null, "ML-DSA-65", new[] { "ES256", "ML-DSA-65" }).ProofAlgorithm);
        var rsa = JwsSigningKey.Generate("RS256").ExportPkcs8Pem();
        Assert.Equal("PS256", new Dpop(rsa, null, new[] { "ES256", "PS256" }).ProofAlgorithm);
    }

    // ------------------------------------------------------------------ client assertions

    [Theory]
    [MemberData(nameof(OfferedAlgorithms))]
    public void ClientAssertionSignsWithEveryOfferedAlgorithm(string alg)
    {
        foreach (var asJwk in new[] { false, true })
        {
            var (text, generated) = KeyFor(alg, asJwk);
            var config = new Dictionary<string, object?> { ["tokenEndpointAuthMethod"] = "private_key_jwt", ["clientId"] = ClientId };
            var body = new Dictionary<string, object?>();
            ClientAuth.Apply(config, JwsSigningKey.Parse(text), alg, body, new Dictionary<string, string>(), Issuer);
            var assertion = (string)body["client_assertion"]!;
            Assert.Equal(alg, (string)Part(assertion, 0)["alg"]!);
            var claims = Part(assertion, 1);
            Assert.Equal(ClientId, (string)claims["iss"]!);
            Assert.Equal(Issuer, (string)claims["aud"]!);
            var jwk = generated.PublicJwk();
            Assert.True(Verifies(assertion, jwk), alg + " client assertion does not verify");
            if (!asJwk)
            {
                var file = new JsonObject
                {
                    ["kind"] = "client_assertion", ["alg"] = alg, ["assertion"] = assertion, ["client_id"] = ClientId,
                    ["client_jwks"] = new JsonObject { ["keys"] = new JsonArray(jwk.DeepClone()) },
                    ["audiences"] = new JsonArray(Issuer, TokenEndpoint), ["now"] = (long)claims["iat"]!, ["expect"] = "accepted",
                };
                Artifacts.Write("client-assertion--" + alg, file, alg);
            }
        }
    }

    [Fact]
    public void ClientAssertionSignsEdDsaOnEd448()
    {
        var key = JwsSigningKey.Generate("Ed448");
        var body = new Dictionary<string, object?>();
        ClientAuth.Apply(new Dictionary<string, object?> { ["tokenEndpointAuthMethod"] = "private_key_jwt", ["clientId"] = ClientId }, key, "EdDSA", body, new Dictionary<string, string>(), Issuer);
        var assertion = (string)body["client_assertion"]!;
        Assert.Equal(114, Codec.B64UrlDecode(assertion.Split('.')[2], "s").Length);
        Assert.True(Verifies(assertion, key.PublicJwk()));
        Artifacts.Write("client-assertion--EdDSA-Ed448", new JsonObject
        {
            ["kind"] = "client_assertion", ["alg"] = "EdDSA", ["assertion"] = assertion, ["client_id"] = ClientId,
            ["client_jwks"] = new JsonObject { ["keys"] = new JsonArray(key.PublicJwk()) },
            ["audiences"] = new JsonArray(Issuer, TokenEndpoint), ["now"] = (long)Part(assertion, 1)["iat"]!, ["expect"] = "accepted",
        }, "EdDSA");
    }

    [Fact]
    public void EveryOfferedAlgorithmIsOneTheLibraryVerifies()
    {
        Assert.Equal(23, JwsSigningKey.Offered.Count);
        foreach (var alg in JwsSigningKey.Offered) Assert.Contains(alg, SignatureAlgorithms.Jws);
        Assert.Equal(JwsSigningKey.Offered, OfferedAlgorithms().Select(row => (string)row[0]));
    }

    // ------------------------------------------------------------------ key loading (relying party)

    static Dictionary<string, object?> JwtConfig(string keyText, string? alg, List<object?>? advertised)
    {
        var metadata = new Dictionary<string, object?>
        {
            ["issuer"] = "https://op.example",
            ["authorization_endpoint"] = "https://op.example/authorize",
            ["token_endpoint"] = "https://op.example/token",
            ["jwks_uri"] = "https://op.example/jwks",
            ["response_types_supported"] = new List<object?> { "code" },
            ["subject_types_supported"] = new List<object?> { "public" },
            ["id_token_signing_alg_values_supported"] = new List<object?> { "RS256" },
        };
        if (advertised != null) metadata["token_endpoint_auth_signing_alg_values_supported"] = advertised;
        var config = new Dictionary<string, object?>
        {
            ["metadata"] = metadata, ["clientId"] = ClientId, ["tokenEndpointAuthMethod"] = "private_key_jwt",
            ["privateKeyPem"] = keyText, ["redirectUri"] = "https://app.example/callback", ["dpop"] = "never",
        };
        if (alg != null) config["privateKeyAlg"] = alg;
        return config;
    }

    [Fact]
    public void PrivateKeyAlgDefaultsFromTheKeyAndAcceptsEdDsaAsJavaDoes()
    {
        Assert.Equal("RS256", RelyingParty.Create(JwtConfig(JwsSigningKey.Generate("RS256").ExportPkcs8Pem(), null, null)).ClientAssertionAlgorithm);
        Assert.Equal("ES384", RelyingParty.Create(JwtConfig(JwsSigningKey.Generate("ES384").ExportPkcs8Pem(), null, null)).ClientAssertionAlgorithm);
        var ed = Keys(new Ed25519PrivateKeyParameters(new SecureRandom()));
        Assert.Equal("EdDSA", RelyingParty.Create(JwtConfig(ed, "EdDSA", null)).ClientAssertionAlgorithm);
        Assert.Equal("ML-DSA-44", RelyingParty.Create(JwtConfig(JwsSigningKey.Generate("ML-DSA-44").PrivateJwk().ToJsonString(), null, null)).ClientAssertionAlgorithm);
    }

    [Fact]
    public void PrivateKeyAlgIsCheckedAgainstTheProvidersList()
    {
        var rsa = JwsSigningKey.Generate("RS256").ExportPkcs8Pem();
        var refused = Assert.Throws<OidcError>(() => RelyingParty.Create(JwtConfig(rsa, "RS256", new List<object?> { "PS256", "ES256" })));
        Assert.Equal("discovery", refused.Code);
        Assert.Contains("not one the provider advertises", refused.Message);
        Assert.Equal("PS256", RelyingParty.Create(JwtConfig(rsa, null, new List<object?> { "PS256", "ES256" })).ClientAssertionAlgorithm);
        var mismatch = Assert.Throws<OidcError>(() => RelyingParty.Create(JwtConfig(rsa, "ES256", null)));
        Assert.Equal("config", mismatch.Code);
        Assert.Contains("does not fit the RSA-3072 key", mismatch.Message);
    }

    [Fact]
    public void ACurveIsNamedByItsOidNotItsSize()
    {
        using var k1 = ECDsa.Create(ECCurve.CreateFromFriendlyName("secP256k1"));
        var pem = k1.ExportPkcs8PrivateKeyPem();
        Assert.Equal("ES256K", RelyingParty.Create(JwtConfig(pem, null, null)).ClientAssertionAlgorithm);
        Assert.Equal("config", Assert.Throws<OidcError>(() => RelyingParty.Create(JwtConfig(pem, "ES256", null))).Code);
        using var signer = new Dpop(pem, null, null);
        Assert.Equal("ES256K", signer.ProofAlgorithm);
        Assert.Equal("secp256k1", signer.PublicJwk["crv"]);
        using var brainpool = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);
        var err = Assert.Throws<OidcError>(() => RelyingParty.Create(JwtConfig(brainpool.ExportPkcs8PrivateKeyPem(), null, null)));
        Assert.Contains("brainpoolP256r1 is not one this library signs with", err.Message);
        Assert.Contains("brainpoolP256r1", Assert.Throws<OidcError>(() => new Dpop(brainpool.ExportPkcs8PrivateKeyPem(), null, null)).Message);
    }

    [Fact]
    public void AnRsaKeyUnder2048BitsIsRefused()
    {
        using var small = RSA.Create(1024);
        var err = Assert.Throws<OidcError>(() => RelyingParty.Create(JwtConfig(small.ExportPkcs8PrivateKeyPem(), null, null)));
        Assert.Contains("the RSA key has 1024 bits; at least 2048 are required", err.Message);
        Assert.Contains("at least 2048", Assert.Throws<OidcError>(() => new Dpop(small.ExportPkcs8PrivateKeyPem(), null, null)).Message);
        Assert.Contains("at least 2048", Assert.Throws<OidcError>(() => JwsCrypto.LoadPrivateKey(small.ExportPkcs8PrivateKeyPem(), "RS256")).Message);
    }

    [Fact]
    public void AnXdhKeyIsNotASigningKey()
    {
        var pem = Keys(new X25519PrivateKeyParameters(new SecureRandom()));
        Assert.Contains("not a signing key", Assert.Throws<OidcError>(() => RelyingParty.Create(JwtConfig(pem, null, null))).Message);
    }

    static string Keys(Org.BouncyCastle.Crypto.AsymmetricKeyParameter key) =>
        "-----BEGIN PRIVATE KEY-----\n" + Convert.ToBase64String(PrivateKeyInfoFactory.CreatePrivateKeyInfo(key).GetEncoded()) + "\n-----END PRIVATE KEY-----\n";
}

/// <summary>Writes harness input files when OUTBOUND_ARTIFACTS names a directory.</summary>
static class Artifacts
{
    public static void Write(string name, JsonObject file, string alg)
    {
        var dir = Environment.GetEnvironmentVariable("OUTBOUND_ARTIFACTS");
        if (string.IsNullOrEmpty(dir)) return;
        Directory.CreateDirectory(dir);
        file["producer"] = "oidc-caep-risc-csharp";
        // In product mode iya-sts takes ES256K only where the realm lists it (OUTBOUND_SPEC.md section 2).
        if (alg == "ES256K")
        {
            file.Remove("expect");
            file["expect_by_mode"] = new JsonObject { ["development"] = "accepted", ["product"] = "refused" };
        }
        File.WriteAllText(Path.Combine(dir, name + ".json"), file.ToJsonString());
    }
}
