// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using IyaSec.Oidc;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace IyaSec.OidcCaepRisc.Tests;

/// <summary>
/// Encrypted (nested) ID Tokens and UserInfo responses through the relying party: the stub
/// provider signs, then encrypts to the client's published key (a test-side ML-KEM-768 or
/// RSA-OAEP-256 encryptor written from draft-ietf-jose-pqc-kem-05 and RFC 7516), and the relying
/// party decrypts with <c>encryptionKeys</c> and verifies the inner JWS with its normal checks.
/// </summary>
public class JweRelyingPartyTests : IClassFixture<ProviderFixture>
{
    readonly ProviderFixture fx;

    public JweRelyingPartyTests(ProviderFixture fixture)
    {
        fx = fixture;
        fx.State.Reset();
    }

    Dictionary<string, object?> ConfigMap(object? encryptionKeys) => new()
    {
        ["metadataUrl"] = fx.State.Url + "/.well-known/openid-configuration",
        ["clientId"] = ProviderFixture.Client,
        ["clientSecret"] = ProviderFixture.Secret,
        ["redirectUri"] = "http://127.0.0.1/callback",
        ["scopes"] = ProviderFixture.Scopes,
        ["allowInsecure"] = true,
        ["dpop"] = "never",
        ["encryptionKeys"] = encryptionKeys,
    };

    static string Jwks(params JsonObject[] keys) => new JsonObject { ["keys"] = new JsonArray(keys.Select(k => (JsonNode)k.DeepClone()).ToArray()) }.ToJsonString();

    RelyingParty.Login SignIn(RelyingParty rp)
    {
        var request = rp.Authorize();
        using var client = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false });
        using var response = client.GetAsync(request.Url).GetAwaiter().GetResult();
        var location = response.Headers.Location!;
        return rp.Complete(ProviderFixture.Form(location.Query.TrimStart('?')), request, null);
    }

    [Theory]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-768+A192KW")]
    [InlineData("RSA-OAEP-256")]
    public void AnEncryptedIdTokenAndUserInfoAreDecryptedAndVerified(string alg)
    {
        var key = RelyingParty.GenerateEncryptionKey(alg, "client-enc-1");
        var published = JweDecryptor.PublicOf(key);
        fx.State.Encrypt = token => TestJwe.Encrypt(token, published, alg, "A256GCM");
        var rp = RelyingParty.Create(ConfigMap(Jwks(key)));
        var login = SignIn(rp);
        Assert.Equal("user-1", login.Subject);
        fx.State.UserInfoJwt = true;
        Assert.Equal("user-1", rp.UserInfo(login.AccessToken, "user-1")["sub"]);
    }

    [Fact]
    public void AnEncryptedTokenWithoutEncryptionKeysIsRefused()
    {
        var key = RelyingParty.GenerateEncryptionKey("ML-KEM-768", "k");
        fx.State.Encrypt = token => TestJwe.Encrypt(token, JweDecryptor.PublicOf(key), "ML-KEM-768", "A256GCM");
        var err = Assert.Throws<OidcError>(() => SignIn(RelyingParty.Create(ConfigMap(null))));
        Assert.Equal("validation", err.Code);
        Assert.Contains("no encryptionKeys are configured", err.Message);
    }

    [Fact]
    public void EveryDecryptionFailureIsTheSameError()
    {
        var mine = RelyingParty.GenerateEncryptionKey("ML-KEM-768", "k");
        var other = RelyingParty.GenerateEncryptionKey("ML-KEM-768", "k");
        fx.State.Encrypt = token => TestJwe.Encrypt(token, JweDecryptor.PublicOf(other), "ML-KEM-768", "A256GCM");
        var wrongKey = Assert.Throws<OidcError>(() => SignIn(RelyingParty.Create(ConfigMap(Jwks(mine)))));
        fx.State.Encrypt = token => Tamper(TestJwe.Encrypt(token, JweDecryptor.PublicOf(mine), "ML-KEM-768", "A256GCM"));
        var tampered = Assert.Throws<OidcError>(() => SignIn(RelyingParty.Create(ConfigMap(Jwks(mine)))));
        Assert.Equal(JweException.Uniform, wrongKey.Message);
        Assert.Equal(wrongKey.Message, tampered.Message);
        Assert.Equal("validation", tampered.Code);
    }

    [Fact]
    public void AnUnsignedInnerTokenIsRefused()
    {
        var key = RelyingParty.GenerateEncryptionKey("RSA-OAEP-256", "k");
        fx.State.Encrypt = token =>
        {
            var parts = token.Split('.');
            var none = Codec.B64UrlEncode(Encoding.UTF8.GetBytes("{\"alg\":\"none\",\"typ\":\"JWT\"}"));
            return TestJwe.Encrypt(none + "." + parts[1] + ".", JweDecryptor.PublicOf(key), "RSA-OAEP-256", "A256GCM");
        };
        var err = Assert.Throws<OidcError>(() => SignIn(RelyingParty.Create(ConfigMap(Jwks(key)))));
        Assert.Contains("does not hold a signed JWT", err.Message);
    }

    [Fact]
    public void AnInnerTokenWithABadSignatureIsRefusedByTheNormalCheck()
    {
        var key = RelyingParty.GenerateEncryptionKey("ML-KEM-512", "k");
        fx.State.Corrupt = true;
        fx.State.Encrypt = token => TestJwe.Encrypt(token, JweDecryptor.PublicOf(key), "ML-KEM-512", "A128GCM");
        var err = Assert.Throws<OidcError>(() => SignIn(RelyingParty.Create(ConfigMap(Jwks(key)))));
        Assert.Equal("signature", err.Code);
    }

    [Fact]
    public void EncryptionJwksPublishesOnlyPublicKeys()
    {
        var keys = JweDecryptor.Algorithms.Select((alg, i) => RelyingParty.GenerateEncryptionKey(alg, "k" + i)).ToArray();
        var rp = RelyingParty.Create(ConfigMap(Jwks(keys)));
        var set = rp.EncryptionJwks()!["keys"]!.AsArray();
        Assert.Equal(keys.Length, set.Count);
        foreach (var item in set)
        {
            var jwk = item!.AsObject();
            Assert.Equal("enc", (string)jwk["use"]!);
            Assert.NotNull(jwk["kid"]);
            Assert.Null(jwk["d"]);
            Assert.Null(jwk["priv"]);
            Assert.Null(jwk["p"]);
        }
        Assert.Null(RelyingParty.Create(ConfigMap(null)).EncryptionJwks());
    }

    [Fact]
    public void EveryGeneratedKeyServesItsAlgorithm()
    {
        foreach (var alg in JweDecryptor.Algorithms)
        {
            var key = RelyingParty.GenerateEncryptionKey(alg, "k");
            Assert.Contains(alg, new JweDecryptor(new[] { key }, false).AlgorithmsForKeys());
        }
        // A generated ML-KEM key round-trips through an independent encryptor.
        var mlkem = RelyingParty.GenerateEncryptionKey("ML-KEM-1024+A256KW", "k");
        var jwe = TestJwe.Encrypt("a.b.c", JweDecryptor.PublicOf(mlkem), "ML-KEM-1024+A256KW", "A128GCM");
        Assert.Equal("a.b.c", Encoding.UTF8.GetString(new JweDecryptor(new[] { mlkem }, false).Decrypt(jwe)));
    }

    [Fact]
    public void BadEncryptionKeysAreRefusedAtCreation()
    {
        using var small = RSA.Create(1024);
        var p = small.ExportParameters(true);
        var weak = new JsonObject
        {
            ["kty"] = "RSA", ["n"] = Codec.B64UrlEncode(p.Modulus!), ["e"] = Codec.B64UrlEncode(p.Exponent!), ["d"] = Codec.B64UrlEncode(p.D!),
            ["p"] = Codec.B64UrlEncode(p.P!), ["q"] = Codec.B64UrlEncode(p.Q!), ["dp"] = Codec.B64UrlEncode(p.DP!), ["dq"] = Codec.B64UrlEncode(p.DQ!), ["qi"] = Codec.B64UrlEncode(p.InverseQ!),
        };
        Assert.Contains("at least 2048 bits", Assert.Throws<OidcError>(() => RelyingParty.Create(ConfigMap(Jwks(weak)))).Message);
        var noAlg = RelyingParty.GenerateEncryptionKey("ML-KEM-768", "k");
        noAlg.Remove("alg");
        Assert.Contains("must name its ML-KEM", Assert.Throws<OidcError>(() => RelyingParty.Create(ConfigMap(Jwks(noAlg)))).Message);
        Assert.Contains("allowCbcJwe must be true or false", Assert.Throws<OidcError>(() => RelyingParty.Create(new Dictionary<string, object?>(ConfigMap(null)) { ["allowCbcJwe"] = "yes" })).Message);
    }

    static string Tamper(string jwe)
    {
        var parts = jwe.Split('.');
        var tag = Codec.B64UrlDecode(parts[4], "tag");
        tag[0] ^= 1;
        parts[4] = Codec.B64UrlEncode(tag);
        return string.Join(".", parts);
    }
}

/// <summary>A test-side JWE encryptor (RSA-OAEP-256, ML-KEM direct and +AxxxKW; AxxxGCM).</summary>
static class TestJwe
{
    public static string Encrypt(string plaintext, JsonObject recipient, string alg, string enc)
    {
        var cekLength = enc switch { "A128GCM" => 16, "A192GCM" => 24, _ => 32 };
        var header = new JsonObject { ["alg"] = alg, ["enc"] = enc, ["typ"] = "JWT", ["cty"] = "JWT", ["kid"] = (string?)recipient["kid"] };
        byte[] cek, encryptedKey;
        if (alg == "RSA-OAEP-256")
        {
            cek = RandomNumberGenerator.GetBytes(cekLength);
            using var rsa = RSA.Create(new RSAParameters
            {
                Modulus = Codec.B64UrlDecode((string)recipient["n"]!, "n"), Exponent = Codec.B64UrlDecode((string)recipient["e"]!, "e"),
            });
            encryptedKey = rsa.Encrypt(cek, RSAEncryptionPadding.OaepSHA256);
        }
        else
        {
            var name = alg.Split('+')[0];
            var parameters = name switch { "ML-KEM-512" => MLKemParameters.ml_kem_512, "ML-KEM-768" => MLKemParameters.ml_kem_768, _ => MLKemParameters.ml_kem_1024 };
            var pub = MLKemPublicKeyParameters.FromEncoding(parameters, Codec.B64UrlDecode((string)recipient["pub"]!, "pub"));
            var encapsulator = new MLKemEncapsulator(parameters);
            encapsulator.Init(pub);
            var ct = new byte[encapsulator.EncapsulationLength];
            var ss = new byte[encapsulator.SecretLength];
            encapsulator.Encapsulate(ct, 0, ct.Length, ss, 0, ss.Length);
            header["ek"] = Codec.B64UrlEncode(ct);
            if (!alg.Contains('+'))
            {
                cek = Kmac(ss, enc, cekLength);
                encryptedKey = Array.Empty<byte>();
            }
            else
            {
                var kekLength = alg.EndsWith("A128KW") ? 16 : alg.EndsWith("A192KW") ? 24 : 32;
                cek = RandomNumberGenerator.GetBytes(cekLength);
                var wrap = new Org.BouncyCastle.Crypto.Engines.AesWrapEngine();
                wrap.Init(true, new KeyParameter(Kmac(ss, alg, kekLength)));
                encryptedKey = wrap.Wrap(cek, 0, cek.Length);
            }
        }
        var protectedHeader = Codec.B64UrlEncode(Encoding.UTF8.GetBytes(header.ToJsonString()));
        var iv = RandomNumberGenerator.GetBytes(12);
        var plain = Encoding.UTF8.GetBytes(plaintext);
        var cipher = new byte[plain.Length];
        var tag = new byte[16];
        using (var gcm = new AesGcm(cek, 16)) gcm.Encrypt(iv, plain, cipher, tag, Encoding.ASCII.GetBytes(protectedHeader));
        return string.Join(".", protectedHeader, Codec.B64UrlEncode(encryptedKey), Codec.B64UrlEncode(iv), Codec.B64UrlEncode(cipher), Codec.B64UrlEncode(tag));
    }

    // KMAC256(SS, uint32be(len(id)) || id || uint32be(L*8), L, S = ""), written apart from the library's.
    static byte[] Kmac(byte[] ss, string id, int length)
    {
        var idBytes = Encoding.ASCII.GetBytes(id);
        var x = new byte[4 + idBytes.Length + 4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(x, (uint)idBytes.Length);
        idBytes.CopyTo(x, 4);
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(x.AsSpan(4 + idBytes.Length), (uint)(length * 8));
        var kmac = new Org.BouncyCastle.Crypto.Macs.KMac(256, null);
        kmac.Init(new KeyParameter(ss));
        kmac.BlockUpdate(x, 0, x.Length);
        var output = new byte[length];
        kmac.OutputFinal(output, 0, length);
        return output;
    }
}
