// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace IyaSec.Oidc;

/// <summary>The one error every JWE decryption failure raises (no padding or key oracle).</summary>
public sealed class JweException : Exception
{
    /// <summary>The uniform message.</summary>
    public const string Uniform = "the encrypted token could not be decrypted";

    public JweException() : base(Uniform) { }
}

/// <summary>
/// Compact JWE decryption (RFC 7516) for what iya-sts encrypts to a client: ID Tokens, Logout
/// Tokens and UserInfo. Key management: RSA-OAEP-256; ECDH-ES and ECDH-ES+A128KW/A192KW/A256KW
/// (P-256/384/521); ML-KEM-512/768/1024 direct and ML-KEM-512+A128KW, ML-KEM-768+A192KW,
/// ML-KEM-1024+A256KW (draft-ietf-jose-pqc-kem-05, KMAC256 KDF); HPKE-0 to HPKE-16 Integrated and
/// HPKE-n-KE (draft-ietf-jose-hpke-encrypt-22; HPKE-4-KE and HPKE-6-KE do not exist). Content:
/// A128GCM, A192GCM, A256GCM; A128CBC-HS256, A192CBC-HS384, A256CBC-HS512 only when CBC is allowed.
/// Refused: RSA1_5, RSA-OAEP (SHA-1), dir, symmetric and PBES2 key management, zip, crit.
/// Every failure is the same <see cref="JweException"/>. jose-jwt parses and decrypts every JWE
/// but HPKE Integrated; the post-quantum key management is ours, plugged into it
/// (<see cref="AlgorithmTable"/> says which is which).
/// </summary>
public sealed class JweDecryptor
{
    /// <summary>Every JWE alg this library decrypts.</summary>
    public static readonly IReadOnlyList<string> Algorithms = new[]
    {
        "RSA-OAEP-256", "ECDH-ES", "ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW",
        "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-KEM-512+A128KW", "ML-KEM-768+A192KW", "ML-KEM-1024+A256KW",
        "HPKE-0", "HPKE-1", "HPKE-2", "HPKE-3", "HPKE-4", "HPKE-5", "HPKE-6", "HPKE-7", "HPKE-8", "HPKE-9",
        "HPKE-10", "HPKE-11", "HPKE-12", "HPKE-13", "HPKE-14", "HPKE-15", "HPKE-16",
        "HPKE-0-KE", "HPKE-1-KE", "HPKE-2-KE", "HPKE-3-KE", "HPKE-5-KE", "HPKE-7-KE", "HPKE-8-KE", "HPKE-9-KE",
        "HPKE-10-KE", "HPKE-11-KE", "HPKE-12-KE", "HPKE-13-KE", "HPKE-14-KE", "HPKE-15-KE", "HPKE-16-KE",
    };

    /// <summary>The GCM content encryptions, always accepted.</summary>
    public static readonly IReadOnlyList<string> GcmEncryptions = new[] { "A128GCM", "A192GCM", "A256GCM" };

    /// <summary>The CBC-HMAC content encryptions, accepted only when CBC is allowed.</summary>
    public static readonly IReadOnlyList<string> CbcEncryptions = new[] { "A128CBC-HS256", "A192CBC-HS384", "A256CBC-HS512" };

    readonly List<JsonObject> keys;
    readonly bool allowCbc;

    /// <param name="privateJwks">The client's private encryption JWKs (RSA, EC, OKP X25519/X448, AKP).</param>
    /// <param name="allowCbc">Whether A*CBC-HS* content encryption is accepted (off by default).</param>
    public JweDecryptor(IEnumerable<JsonObject> privateJwks, bool allowCbc)
    {
        keys = privateJwks.Select(k => k.DeepClone().AsObject()).ToList();
        this.allowCbc = allowCbc;
        foreach (var key in keys) Check(key);
    }

    /// <summary>The content encryptions accepted with the current setting.</summary>
    public IReadOnlyList<string> Encryptions => allowCbc ? GcmEncryptions.Concat(CbcEncryptions).ToList() : GcmEncryptions;

    /// <summary>The JWE algs these keys can decrypt.</summary>
    public IReadOnlyList<string> AlgorithmsForKeys() => Algorithms.Where(alg => keys.Any(k => Fits(k, alg))).ToList();

    /// <summary>True when <paramref name="token"/> has the five segments of a compact JWE.</summary>
    public static bool IsJwe(string? token) => token != null && token.Count(c => c == '.') == 4;

    /// <summary>The public JWK Set of these keys (use enc, kid, alg where the key names one), for registration.</summary>
    public JsonObject PublicJwks() => new() { ["keys"] = new JsonArray(keys.Select(k => (JsonNode)PublicOf(k)).ToArray()) };

    /// <summary>The public half of a private encryption JWK.</summary>
    public static JsonObject PublicOf(JsonObject key)
    {
        var output = new JsonObject();
        foreach (var name in new[] { "kty", "crv", "alg", "use", "kid", "n", "e", "x", "y", "pub" })
            if (key[name] != null) output[name] = key[name]!.DeepClone();
        output["use"] = "enc";
        return output;
    }

    /// <summary>The decrypted plaintext octets of a compact JWE. Throws <see cref="JweException"/>.</summary>
    public byte[] Decrypt(string compact)
    {
        try
        {
            var result = DecryptCore(compact);
            if (result != null) return result;
        }
        catch (JweException) { }
        catch (Exception) { }
        throw new JweException();
    }

    /// <summary>The protected header of a compact JWE, or null.</summary>
    public static JsonObject? Header(string compact)
    {
        try
        {
            var first = compact.Split('.')[0];
            return JsonNode.Parse(Encoding.UTF8.GetString(B64(first)!)) as JsonObject;
        }
        catch (Exception) { return null; }
    }

    byte[]? DecryptCore(string compact)
    {
        var parts = compact.Split('.');
        if (parts.Length != 5) return null;
        var header = Header(compact);
        if (header == null) return null;
        var alg = Str(header, "alg");
        var enc = Str(header, "enc");
        if (alg == null || !Algorithms.Contains(alg)) return null;
        if (header.ContainsKey("zip") || header.ContainsKey("crit")) return null;
        var encryptedKey = B64(parts[1]);
        var iv = B64(parts[2]);
        var ciphertext = B64(parts[3]);
        var tag = B64(parts[4]);
        if (encryptedKey == null || iv == null || ciphertext == null || tag == null) return null;
        var aad = Encoding.ASCII.GetBytes(parts[0]);
        var integrated = Integrated(alg);
        if (integrated)
        {
            if (enc != null || iv.Length != 0 || tag.Length != 0) return null;
        }
        else if (enc == null || !Encryptions.Contains(enc)) return null;

        var kid = Str(header, "kid");
        var candidates = keys.Where(k => Fits(k, alg)).OrderBy(k => kid != null && Str(k, "kid") == kid ? 0 : 1).ToList();
        foreach (var key in candidates)
        {
            try
            {
                if (integrated)
                {
                    var suite = Hpke.Suite(alg);
                    var plain = Hpke.Open(suite, key, encryptedKey, Array.Empty<byte>(), aad, ciphertext);
                    if (plain != null) return plain;
                    continue;
                }
                var plaintext = ThroughJoseJwt(compact, alg, enc!, header, key, encryptedKey, iv, tag);
                if (plaintext != null) return plaintext;
            }
            catch (Exception) { }
        }
        return null;
    }

    // ------------------------------------------------------------------ key management

    /// <summary>
    /// jose-jwt parses the compact JWE, unwraps the content key and decrypts the content (A*GCM,
    /// A*CBC-HS*): itself for the Standard rows of <see cref="AlgorithmTable"/> (RSA-OAEP-256,
    /// ECDH-ES and ECDH-ES+A*KW on P-256/384/521), and through <see cref="IyaKeyManagement"/>, our
    /// key management registered with it, for ML-KEM and HPKE-n-KE. The checks above jose-jwt are
    /// this library's policy and stay here: the algorithm lists, the IV and tag sizes, the epk on
    /// the key's own curve, an empty encrypted key for ECDH-ES, strict base64url everywhere.
    /// </summary>
    static byte[]? ThroughJoseJwt(string compact, string alg, string enc, JsonObject header, JsonObject key, byte[] encryptedKey, byte[] iv, byte[] tag)
    {
        if (enc.EndsWith("GCM", StringComparison.Ordinal) ? iv.Length != 12 || tag.Length != 16 : iv.Length != 16 || tag.Length != CekLength(enc) / 2) return null;
        object management;
        if (AlgorithmTable.Of(AlgorithmTable.JweAlg, alg) == CryptoProvider.Iya)
        {
            management = new IyaKek(alg, enc, header, key);
        }
        else if (alg == "RSA-OAEP-256")
        {
            management = RsaOf(key);
        }
        else
        {
            var epk = header["epk"] as JsonObject;
            if (epk == null || Str(epk, "kty") != "EC" || Str(epk, "crv") != Str(key, "crv")) return null;
            if (B64(Str(epk, "x")) == null || B64(Str(epk, "y")) == null) return null;
            if (header.ContainsKey("apu") && B64(Str(header, "apu")) == null) return null;
            if (header.ContainsKey("apv") && B64(Str(header, "apv")) == null) return null;
            if (alg == "ECDH-ES" && encryptedKey.Length != 0) return null;
            management = ECDiffieHellman.Create(new ECParameters
            {
                Curve = NistCurve(Str(key, "crv")!), D = B64(Str(key, "d"))!, Q = new ECPoint { X = B64(Str(key, "x"))!, Y = B64(Str(key, "y"))! },
            });
        }
        try
        {
            return Jose.JWE.Decrypt(compact, management, alg, enc, JoseSettings.Value).PlaintextBytes;
        }
        finally
        {
            (management as IDisposable)?.Dispose();
        }
    }

    /// <summary>
    /// jose-jwt's settings, built once and never changed: its defaults, less every key management
    /// this library refuses (RSA1_5, RSA-OAEP with SHA-1, the other OAEP hashes, dir, AES and
    /// AES-GCM key wrap, PBES2) and compression, plus <see cref="IyaKeyManagement"/> for the Iya rows.
    /// Lazy (thread-safe, built once): <see cref="AlgorithmTable"/> reads <see cref="Algorithms"/>
    /// while it is built, so neither may need the other in its static initialiser.
    /// </summary>
    static readonly Lazy<Jose.JwtSettings> JoseSettings = new(BuildSettings, LazyThreadSafetyMode.ExecutionAndPublication);

    /// <summary>HPKE Integrated Encryption: the HPKE ciphertext is the JWE ciphertext, with no enc.</summary>
    internal static bool Integrated(string alg) => alg.StartsWith("HPKE-", StringComparison.Ordinal) && !alg.EndsWith("-KE", StringComparison.Ordinal);

    static Jose.JwtSettings BuildSettings()
    {
        var settings = new Jose.JwtSettings();
        foreach (var refused in new[]
        {
            "RSA1_5", "RSA-OAEP", "RSA-OAEP-384", "RSA-OAEP-512", "dir", "A128KW", "A192KW", "A256KW",
            "A128GCMKW", "A192GCMKW", "A256GCMKW", "PBES2-HS256+A128KW", "PBES2-HS384+A192KW", "PBES2-HS512+A256KW",
        })
            settings.DeregisterJwa(refused);
        settings.DeregisterCompression("DEF");
        // HPKE Integrated (no enc, no content key) never reaches jose-jwt; every other Iya row is ours inside it.
        foreach (var row in AlgorithmTable.Rows.Where(row => row.Kind == AlgorithmTable.JweAlg && row.Provider == CryptoProvider.Iya && !Integrated(row.Id)))
            settings.RegisterJwa(row.Id, new IyaKeyManagement());
        return settings;
    }

    /// <summary>What <see cref="IyaKeyManagement"/> is handed for one key: the key and the header as this library parsed it.</summary>
    sealed record IyaKek(string Alg, string Enc, JsonObject Header, JsonObject Key);

    /// <summary>
    /// ML-KEM and HPKE-n-KE key management, this library's own code, as a jose-jwt
    /// <see cref="Jose.IKeyManagement"/>: jose-jwt decrypts the content with the key it returns.
    /// Decryption only.
    /// </summary>
    sealed class IyaKeyManagement : Jose.IKeyManagement
    {
        public byte[][] WrapNewKey(int cekSizeBits, object key, IDictionary<string, object> header) => throw new NotSupportedException("decryption only");

        public byte[] WrapKey(byte[] cek, object key, IDictionary<string, object> header) => throw new NotSupportedException("decryption only");

        public byte[] Unwrap(byte[] encryptedCek, object key, int cekSizeBits, IDictionary<string, object> header)
        {
            var kek = (IyaKek)key;
            var cek = ContentKey(kek.Alg, kek.Enc, kek.Header, kek.Key, encryptedCek);
            if (cek == null || cek.Length * 8 != cekSizeBits) throw new ArgumentException("the content key could not be unwrapped");
            return cek;
        }
    }

    /// <summary>The content key for ML-KEM (direct or with AES key wrap) and HPKE-n-KE; null when it cannot be had.</summary>
    static byte[]? ContentKey(string alg, string enc, JsonObject header, JsonObject key, byte[] encryptedKey)
    {
        var cekLength = CekLength(enc);
        if (alg.StartsWith("ML-KEM-", StringComparison.Ordinal))
        {
            var ek = B64(Str(header, "ek"));
            if (ek == null) return null;
            var ss = MlKem.Decapsulate(key, alg.Split('+')[0], ek);
            if (ss == null) return null;
            if (!alg.Contains('+'))
            {
                if (encryptedKey.Length != 0) return null;
                return KmacKdf(ss, enc, cekLength);
            }
            var kekLength = alg.EndsWith("A128KW") ? 16 : alg.EndsWith("A192KW") ? 24 : 32;
            var kek = KmacKdf(ss, alg, kekLength);
            var unwrapped = AesKwUnwrap(kek, encryptedKey);
            return unwrapped.Length == cekLength ? unwrapped : null;
        }
        if (alg.StartsWith("HPKE-", StringComparison.Ordinal) && alg.EndsWith("-KE", StringComparison.Ordinal))
        {
            var ek = B64(Str(header, "ek"));
            if (ek == null) return null;
            var info = Encoding.ASCII.GetBytes("JOSE-HPKE rcpt").Concat(new byte[] { 0xFF }).Concat(Encoding.ASCII.GetBytes(enc)).Concat(new byte[] { 0xFF }).ToArray();
            var cek = Hpke.Open(Hpke.Suite(alg[..^3]), key, ek, info, Array.Empty<byte>(), encryptedKey);
            return cek != null && cek.Length == cekLength ? cek : null;
        }
        return null;
    }

    /// <summary>
    /// The ML-KEM key derivation of draft-ietf-jose-pqc-kem-05 as iya-sts applies it:
    /// KMAC256(key = SS, X = uint32be(len(AlgorithmID)) || AlgorithmID || uint32be(L * 8), L, S = "").
    /// </summary>
    public static byte[] KmacKdf(byte[] sharedSecret, string algorithmId, int length)
    {
        var x = LengthPrefixed(Encoding.ASCII.GetBytes(algorithmId)).Concat(UInt32(length * 8)).ToArray();
        var kmac = new KMac(256, Array.Empty<byte>());
        kmac.Init(new KeyParameter(sharedSecret));
        kmac.BlockUpdate(x, 0, x.Length);
        var output = new byte[length];
        kmac.OutputFinal(output, 0, length);
        return output;
    }

    static byte[] AesKwUnwrap(byte[] kek, byte[] wrapped)
    {
        var engine = new AesWrapEngine();
        engine.Init(false, new KeyParameter(kek));
        return engine.Unwrap(wrapped, 0, wrapped.Length);
    }

    // ------------------------------------------------------------------ content

    static int CekLength(string enc) => enc switch
    {
        "A128GCM" => 16,
        "A192GCM" => 24,
        "A256GCM" => 32,
        "A128CBC-HS256" => 32,
        "A192CBC-HS384" => 48,
        "A256CBC-HS512" => 64,
        _ => throw new ArgumentException(enc),
    };

    // ------------------------------------------------------------------ keys

    /// <summary>Whether a key can serve <paramref name="alg"/>: use absent or enc, the right type, and its alg (if any) equal.</summary>
    static bool Fits(JsonObject key, string alg)
    {
        var use = Str(key, "use");
        if (use != null && use != "enc") return false;
        var keyAlg = Str(key, "alg");
        var kty = Str(key, "kty");
        if (alg == "RSA-OAEP-256") return kty == "RSA" && (keyAlg == null || keyAlg == alg);
        if (alg.StartsWith("ECDH-ES", StringComparison.Ordinal))
            return kty == "EC" && Str(key, "crv") is "P-256" or "P-384" or "P-521" && (keyAlg == null || keyAlg == alg);
        if (alg.StartsWith("ML-KEM-", StringComparison.Ordinal)) return kty == "AKP" && keyAlg == alg;
        var suiteName = alg.EndsWith("-KE", StringComparison.Ordinal) ? alg[..^3] : alg;
        var suite = Hpke.Suite(suiteName);
        if (keyAlg != null && keyAlg != alg) return false;
        return suite.KeyType switch
        {
            "AKP" => kty == "AKP" && keyAlg == alg,
            "EC" => kty == "EC" && Str(key, "crv") == suite.Curve,
            _ => kty == "OKP" && Str(key, "crv") == suite.Curve,
        };
    }

    static void Check(JsonObject key)
    {
        var kty = Str(key, "kty");
        if (kty == "RSA")
        {
            using var rsa = RsaOf(key);
            if (rsa.KeySize < 2048) throw new ArgumentException("an RSA encryption key must have at least 2048 bits, not " + rsa.KeySize);
            return;
        }
        if (kty == "EC")
        {
            var crv = Str(key, "crv");
            if (crv is not ("P-256" or "P-384" or "P-521")) throw new ArgumentException("an EC encryption key must be on P-256, P-384 or P-521, not " + crv);
            if (Str(key, "d") == null) throw new ArgumentException("an encryption key must be a private JWK (d)");
            return;
        }
        if (kty == "OKP")
        {
            var crv = Str(key, "crv");
            if (crv is not ("X25519" or "X448")) throw new ArgumentException("an OKP encryption key must be X25519 or X448, not " + crv);
            if (Str(key, "d") == null) throw new ArgumentException("an encryption key must be a private JWK (d)");
            return;
        }
        if (kty == "AKP")
        {
            var alg = Str(key, "alg");
            if (alg == null || !Algorithms.Contains(alg) || !(alg.StartsWith("ML-KEM", StringComparison.Ordinal) || Hpke.Suite(alg.EndsWith("-KE") ? alg[..^3] : alg).KeyType == "AKP"))
                throw new ArgumentException("an AKP encryption key must name its ML-KEM or post-quantum HPKE alg, not " + (alg ?? "(none)"));
            if (Str(key, "priv") == null) throw new ArgumentException("an encryption key must be a private JWK (priv)");
            return;
        }
        throw new ArgumentException("a " + (kty ?? "(no kty)") + " JWK is not an encryption key this library uses");
    }

    static RSA RsaOf(JsonObject key)
    {
        var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters
        {
            Modulus = Unsigned(B64(Str(key, "n"))!), Exponent = Unsigned(B64(Str(key, "e"))!), D = B64(Str(key, "d"))!,
            P = B64(Str(key, "p"))!, Q = B64(Str(key, "q"))!, DP = B64(Str(key, "dp"))!, DQ = B64(Str(key, "dq"))!, InverseQ = B64(Str(key, "qi"))!,
        });
        return rsa;
    }

    // ------------------------------------------------------------------ key generation

    /// <summary>
    /// A new private encryption JWK for <paramref name="alg"/> (use enc, the kid given, and the alg
    /// for AKP and HPKE keys): RSA-3072 for RSA-OAEP-256, P-256 for ECDH-ES*, an AKP ML-KEM key
    /// (priv = 64-octet d || z seed), or the HPKE suite's key (AKP priv = 32-octet seed for X-Wing
    /// and the ML-KEM/ECDH hybrids).
    /// </summary>
    public static JsonObject GenerateKey(string alg, string kid)
    {
        JsonObject key;
        if (alg == "RSA-OAEP-256")
        {
            using var rsa = RSA.Create(3072);
            var p = rsa.ExportParameters(true);
            key = new JsonObject
            {
                ["kty"] = "RSA", ["n"] = B64(p.Modulus!), ["e"] = B64(p.Exponent!), ["d"] = B64(p.D!), ["p"] = B64(p.P!), ["q"] = B64(p.Q!),
                ["dp"] = B64(p.DP!), ["dq"] = B64(p.DQ!), ["qi"] = B64(p.InverseQ!), ["alg"] = alg,
            };
        }
        else if (alg.StartsWith("ECDH-ES", StringComparison.Ordinal)) key = EcKey("P-256", alg);
        else if (alg.StartsWith("ML-KEM-", StringComparison.Ordinal))
        {
            var seed = RandomNumberGenerator.GetBytes(64);
            key = new JsonObject { ["kty"] = "AKP", ["alg"] = alg, ["pub"] = B64(MlKem.PublicFromSeed(alg.Split('+')[0], seed)), ["priv"] = B64(seed) };
        }
        else if (Algorithms.Contains(alg))
        {
            var suite = Hpke.Suite(alg.EndsWith("-KE", StringComparison.Ordinal) ? alg[..^3] : alg);
            key = suite.KeyType switch
            {
                "EC" => EcKey(suite.Curve!, alg),
                "OKP" => Hpke.GenerateOkp(suite.Curve!, alg),
                _ => Hpke.GenerateAkp(suite, alg),
            };
        }
        else throw new ArgumentException("this library does not decrypt " + alg);
        key["use"] = "enc";
        key["kid"] = kid;
        return key;
    }

    static JsonObject EcKey(string crv, string alg)
    {
        using var ec = ECDiffieHellman.Create(NistCurve(crv));
        var p = ec.ExportParameters(true);
        var key = new JsonObject { ["kty"] = "EC", ["crv"] = crv, ["x"] = B64(p.Q.X!), ["y"] = B64(p.Q.Y!), ["d"] = B64(p.D!) };
        if (alg.StartsWith("HPKE", StringComparison.Ordinal)) key["alg"] = alg;
        return key;
    }

    // ------------------------------------------------------------------ helpers

    internal static ECCurve NistCurve(string crv) => crv switch
    {
        "P-256" => ECCurve.NamedCurves.nistP256,
        "P-384" => ECCurve.NamedCurves.nistP384,
        "P-521" => ECCurve.NamedCurves.nistP521,
        _ => throw new ArgumentException(crv),
    };

    internal static string? Str(JsonObject obj, string name) => obj[name] is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    internal static byte[]? B64(string? text) => SignatureAlgorithms.B64Url(text);

    internal static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static byte[] UInt32(int value)
    {
        var output = new byte[4];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(output, (uint)value);
        return output;
    }

    static byte[] LengthPrefixed(byte[] value) => UInt32(value.Length).Concat(value).ToArray();

    static byte[] Unsigned(byte[] raw)
    {
        var start = 0;
        while (start < raw.Length - 1 && raw[start] == 0) start++;
        return start == 0 ? raw : raw[start..];
    }
}

/// <summary>ML-KEM (FIPS 203) keys from the 64-octet d || z seed, through BouncyCastle.</summary>
static class MlKem
{
    internal static MLKemParameters Parameters(string name) => name switch
    {
        "ML-KEM-512" => MLKemParameters.ml_kem_512,
        "ML-KEM-768" => MLKemParameters.ml_kem_768,
        "ML-KEM-1024" => MLKemParameters.ml_kem_1024,
        _ => throw new ArgumentException(name),
    };

    internal static int CiphertextLength(string name) => name switch { "ML-KEM-512" => 768, "ML-KEM-768" => 1088, _ => 1568 };

    internal static byte[] PublicFromSeed(string name, byte[] seed) =>
        MLKemPrivateKeyParameters.FromSeed(Parameters(name), seed).GetPublicKeyEncoded();

    /// <summary>The 32-octet shared secret, from a JWK whose priv is the seed and whose pub must match it.</summary>
    internal static byte[]? Decapsulate(JsonObject key, string name, byte[] ciphertext)
    {
        var seed = JweDecryptor.B64(JweDecryptor.Str(key, "priv"));
        if (seed == null || seed.Length != 64) return null;
        var priv = MLKemPrivateKeyParameters.FromSeed(Parameters(name), seed);
        var pub = JweDecryptor.B64(JweDecryptor.Str(key, "pub"));
        if (pub != null && !pub.AsSpan().SequenceEqual(priv.GetPublicKeyEncoded())) return null;
        return Decapsulate(priv, ciphertext);
    }

    internal static byte[]? Decapsulate(MLKemPrivateKeyParameters priv, byte[] ciphertext)
    {
        if (ciphertext.Length != CiphertextLength(priv.Parameters.Name)) return null;
        var decapsulator = new MLKemDecapsulator(priv.Parameters);
        decapsulator.Init(priv);
        var secret = new byte[decapsulator.SecretLength];
        decapsulator.Decapsulate(ciphertext, 0, ciphertext.Length, secret, 0, secret.Length);
        return secret;
    }
}

/// <summary>
/// HPKE (RFC 9180) base-mode Open, for the JOSE suites of draft-ietf-jose-hpke-encrypt-22: DHKEM on
/// P-256/384/521, X25519 and X448 with HKDF (two-stage key schedule), and ML-KEM-512/768/1024,
/// X-Wing and the MLKEM768-P256 / MLKEM1024-P384 hybrids with the one-stage SHAKE256 KDF of
/// draft-ietf-hpke-pq. AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305.
/// </summary>
static class Hpke
{
    internal sealed record SuiteSpec(string Name, int Kem, int Kdf, int Aead, string KeyType, string? Curve);

    static readonly Dictionary<string, SuiteSpec> Suites = new(StringComparer.Ordinal)
    {
        ["HPKE-0"] = new("HPKE-0", 0x0010, 0x0001, 0x0001, "EC", "P-256"),
        ["HPKE-1"] = new("HPKE-1", 0x0011, 0x0002, 0x0002, "EC", "P-384"),
        ["HPKE-2"] = new("HPKE-2", 0x0012, 0x0003, 0x0002, "EC", "P-521"),
        ["HPKE-3"] = new("HPKE-3", 0x0020, 0x0001, 0x0001, "OKP", "X25519"),
        ["HPKE-4"] = new("HPKE-4", 0x0020, 0x0001, 0x0003, "OKP", "X25519"),
        ["HPKE-5"] = new("HPKE-5", 0x0021, 0x0003, 0x0002, "OKP", "X448"),
        ["HPKE-6"] = new("HPKE-6", 0x0021, 0x0003, 0x0003, "OKP", "X448"),
        ["HPKE-7"] = new("HPKE-7", 0x0010, 0x0001, 0x0002, "EC", "P-256"),
        ["HPKE-8"] = new("HPKE-8", 0x0050, 0x0011, 0x0002, "AKP", null),
        ["HPKE-9"] = new("HPKE-9", 0x0050, 0x0011, 0x0003, "AKP", null),
        ["HPKE-10"] = new("HPKE-10", 0x647a, 0x0011, 0x0002, "AKP", null),
        ["HPKE-11"] = new("HPKE-11", 0x647a, 0x0011, 0x0003, "AKP", null),
        ["HPKE-12"] = new("HPKE-12", 0x0051, 0x0011, 0x0002, "AKP", null),
        ["HPKE-13"] = new("HPKE-13", 0x0051, 0x0011, 0x0003, "AKP", null),
        ["HPKE-14"] = new("HPKE-14", 0x0040, 0x0011, 0x0001, "AKP", null),
        ["HPKE-15"] = new("HPKE-15", 0x0041, 0x0011, 0x0002, "AKP", null),
        ["HPKE-16"] = new("HPKE-16", 0x0042, 0x0011, 0x0002, "AKP", null),
    };

    internal static SuiteSpec Suite(string name) => Suites.TryGetValue(name, out var suite) ? suite : throw new ArgumentException(name);

    static readonly byte[] Version = Encoding.ASCII.GetBytes("HPKE-v1");
    static readonly byte[] XWingLabel = { 0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c };

    /// <summary>The plaintext, or null when the ciphertext does not open.</summary>
    internal static byte[]? Open(SuiteSpec suite, JsonObject key, byte[] enc, byte[] info, byte[] aad, byte[] ciphertext)
    {
        var shared = Decap(suite, key, enc);
        if (shared == null) return null;
        var (aeadKey, nonce) = KeySchedule(suite, shared, info);
        if (ciphertext.Length < 16) return null;
        var body = ciphertext[..^16];
        var tag = ciphertext[^16..];
        var plain = new byte[body.Length];
        if (suite.Aead == 0x0003)
        {
            using var chacha = new ChaCha20Poly1305(aeadKey);
            chacha.Decrypt(nonce, body, tag, plain, aad);
        }
        else
        {
            using var gcm = new AesGcm(aeadKey, 16);
            gcm.Decrypt(nonce, body, tag, plain, aad);
        }
        return plain;
    }

    // ------------------------------------------------------------------ KEMs

    static byte[]? Decap(SuiteSpec suite, JsonObject key, byte[] enc)
    {
        switch (suite.Kem)
        {
            case 0x0010:
            case 0x0011:
            case 0x0012:
                return DhkemNist(suite, key, enc);
            case 0x0020:
            case 0x0021:
                return DhkemX(suite, key, enc);
            case 0x0040:
            case 0x0041:
            case 0x0042:
                return MlKem.Decapsulate(key, suite.Kem == 0x0040 ? "ML-KEM-512" : suite.Kem == 0x0041 ? "ML-KEM-768" : "ML-KEM-1024", enc);
            case 0x647a:
                return XWing(key, enc);
            case 0x0050:
            case 0x0051:
                return NistHybrid(suite.Kem, key, enc);
        }
        return null;
    }

    static (string Curve, int Nsecret, int Npk, string Hash) NistKem(int kem) => kem switch
    {
        0x0010 => ("P-256", 32, 65, "SHA256"),
        0x0011 => ("P-384", 48, 97, "SHA384"),
        _ => ("P-521", 64, 133, "SHA512"),
    };

    static byte[]? DhkemNist(SuiteSpec suite, JsonObject key, byte[] enc)
    {
        var (curve, nsecret, npk, hash) = NistKem(suite.Kem);
        if (enc.Length != npk || enc[0] != 0x04) return null;
        var field = (npk - 1) / 2;
        var ecCurve = JweDecryptor.NistCurve(curve);
        var x = JweDecryptor.B64(JweDecryptor.Str(key, "x"))!;
        var y = JweDecryptor.B64(JweDecryptor.Str(key, "y"))!;
        using var mine = ECDiffieHellman.Create(new ECParameters
        {
            Curve = ecCurve, D = JweDecryptor.B64(JweDecryptor.Str(key, "d"))!, Q = new ECPoint { X = x, Y = y },
        });
        using var theirs = ECDiffieHellman.Create(new ECParameters { Curve = ecCurve, Q = new ECPoint { X = enc[1..(1 + field)], Y = enc[(1 + field)..] } });
        var dh = mine.DeriveRawSecretAgreement(theirs.PublicKey);
        var pkRm = new byte[] { 0x04 }.Concat(x).Concat(y).ToArray();
        return ExtractAndExpand(suite.Kem, hash, dh, enc.Concat(pkRm).ToArray(), nsecret);
    }

    static byte[]? DhkemX(SuiteSpec suite, JsonObject key, byte[] enc)
    {
        var d = JweDecryptor.B64(JweDecryptor.Str(key, "d"))!;
        byte[] dh, pkRm;
        if (suite.Kem == 0x0020)
        {
            if (enc.Length != 32) return null;
            var priv = new X25519PrivateKeyParameters(d);
            dh = new byte[32];
            var agreement = new X25519Agreement();
            agreement.Init(priv);
            agreement.CalculateAgreement(new X25519PublicKeyParameters(enc), dh, 0);
            pkRm = priv.GeneratePublicKey().GetEncoded();
        }
        else
        {
            if (enc.Length != 56) return null;
            var priv = new X448PrivateKeyParameters(d);
            dh = new byte[56];
            var agreement = new X448Agreement();
            agreement.Init(priv);
            agreement.CalculateAgreement(new X448PublicKeyParameters(enc), dh, 0);
            pkRm = priv.GeneratePublicKey().GetEncoded();
        }
        if (dh.All(b => b == 0)) return null;
        return ExtractAndExpand(suite.Kem, suite.Kem == 0x0020 ? "SHA256" : "SHA512", dh, enc.Concat(pkRm).ToArray(), suite.Kem == 0x0020 ? 32 : 64);
    }

    /// <summary>DHKEM's ExtractAndExpand (RFC 9180 section 4.1), with the KEM's suite_id.</summary>
    static byte[] ExtractAndExpand(int kem, string hash, byte[] dh, byte[] kemContext, int nsecret)
    {
        var suiteId = Encoding.ASCII.GetBytes("KEM").Concat(Two(kem)).ToArray();
        var name = new HashAlgorithmName(hash);
        var prk = HKDF.Extract(name, Labeled(suiteId, "eae_prk", dh), Array.Empty<byte>());
        return HKDF.Expand(name, prk, nsecret, Two(nsecret).Concat(Labeled(suiteId, "shared_secret", kemContext)).ToArray());
    }

    static byte[]? XWing(JsonObject key, byte[] enc)
    {
        var seed = JweDecryptor.B64(JweDecryptor.Str(key, "priv"));
        if (seed == null || seed.Length != 32 || enc.Length != 1120) return null;
        var expanded = Shake256(seed, 96);
        var ml = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, expanded[..64]);
        var skX = new X25519PrivateKeyParameters(expanded[64..96]);
        var pkX = skX.GeneratePublicKey().GetEncoded();
        var pub = JweDecryptor.B64(JweDecryptor.Str(key, "pub"));
        if (pub != null && !pub.AsSpan().SequenceEqual(ml.GetPublicKeyEncoded().Concat(pkX).ToArray())) return null;
        var ctM = enc[..1088];
        var ctX = enc[1088..];
        var ssM = MlKem.Decapsulate(ml, ctM)!;
        var ssX = new byte[32];
        var agreement = new X25519Agreement();
        agreement.Init(skX);
        agreement.CalculateAgreement(new X25519PublicKeyParameters(ctX), ssX, 0);
        return Sha3_256(ssM.Concat(ssX).Concat(ctX).Concat(pkX).Concat(XWingLabel).ToArray());
    }

    static byte[]? NistHybrid(int kem, JsonObject key, byte[] enc)
    {
        var seed = JweDecryptor.B64(JweDecryptor.Str(key, "priv"));
        if (seed == null || seed.Length != 32) return null;
        var p256 = kem == 0x0050;
        var mlName = p256 ? "ML-KEM-768" : "ML-KEM-1024";
        var curve = p256 ? "P-256" : "P-384";
        var nseed = p256 ? 128 : 48;
        var field = p256 ? 32 : 48;
        var (ml, scalar) = HybridKeys(seed, mlName, curve, nseed, field);
        if (scalar == null) return null;
        using var mine = ECDiffieHellman.Create(new ECParameters { Curve = JweDecryptor.NistCurve(curve), D = scalar });
        var q = mine.ExportParameters(false).Q;
        var ekT = new byte[] { 0x04 }.Concat(q.X!).Concat(q.Y!).ToArray();
        var pub = JweDecryptor.B64(JweDecryptor.Str(key, "pub"));
        if (pub != null && !pub.AsSpan().SequenceEqual(ml.GetPublicKeyEncoded().Concat(ekT).ToArray())) return null;
        var ctLength = MlKem.CiphertextLength(mlName);
        if (enc.Length != ctLength + 1 + 2 * field) return null;
        var ctPq = enc[..ctLength];
        var ctT = enc[ctLength..];
        if (ctT[0] != 0x04) return null;
        var ssPq = MlKem.Decapsulate(ml, ctPq)!;
        using var theirs = ECDiffieHellman.Create(new ECParameters
        {
            Curve = JweDecryptor.NistCurve(curve), Q = new ECPoint { X = ctT[1..(1 + field)], Y = ctT[(1 + field)..] },
        });
        var ssT = mine.DeriveRawSecretAgreement(theirs.PublicKey);
        var label = Encoding.ASCII.GetBytes(p256 ? "MLKEM768-P256" : "MLKEM1024-P384");
        return Sha3_256(ssPq.Concat(ssT).Concat(ctT).Concat(ekT).Concat(label).ToArray());
    }

    /// <summary>
    /// The hybrid's two private keys from its 32-octet seed: SHAKE256(seed) gives 64 + Nseed
    /// octets; the first 64 are ML-KEM's d || z; the rest give the EC scalar (P-256: the first of
    /// four 32-octet windows that is a valid scalar; P-384: the 48 octets).
    /// </summary>
    internal static (MLKemPrivateKeyParameters Ml, byte[]? Scalar) HybridKeys(byte[] seed, string mlName, string curve, int nseed, int field)
    {
        var expanded = Shake256(seed, 64 + nseed);
        var ml = MLKemPrivateKeyParameters.FromSeed(MlKem.Parameters(mlName), expanded[..64]);
        var order = new Org.BouncyCastle.Math.BigInteger(1, curve == "P-256"
            ? Convert.FromHexString("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551")
            : Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973"));
        var rest = expanded[64..];
        for (var at = 0; at + field <= rest.Length; at += field)
        {
            var candidate = new Org.BouncyCastle.Math.BigInteger(1, rest[at..(at + field)]);
            if (candidate.SignValue > 0 && candidate.CompareTo(order) < 0) return (ml, rest[at..(at + field)]);
        }
        return (ml, null);
    }

    // ------------------------------------------------------------------ key schedule

    static (byte[] Key, byte[] Nonce) KeySchedule(SuiteSpec suite, byte[] shared, byte[] info)
    {
        var suiteId = Encoding.ASCII.GetBytes("HPKE").Concat(Two(suite.Kem)).Concat(Two(suite.Kdf)).Concat(Two(suite.Aead)).ToArray();
        var nk = suite.Aead == 0x0001 ? 16 : 32;
        const int nn = 12;
        var mode = new byte[] { 0x00 };
        if (suite.Kdf == 0x0011)
        {
            // One-stage KDF (draft-ietf-hpke-pq, RFC 9180bis): LabeledDerive over the length-prefixed
            // psk (empty) and shared secret, with context = mode || psk_id || info, length-prefixed.
            const int nh = 64;
            var secrets = TwoPrefixed(Array.Empty<byte>()).Concat(TwoPrefixed(shared)).ToArray();
            var context = mode.Concat(TwoPrefixed(Array.Empty<byte>())).Concat(TwoPrefixed(info)).ToArray();
            var secret = LabeledDerive(suiteId, secrets, "secret", context, nk + nn + nh);
            return (secret[..nk], secret[nk..(nk + nn)]);
        }
        var name = suite.Kdf switch { 0x0001 => HashAlgorithmName.SHA256, 0x0002 => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };
        var pskIdHash = HKDF.Extract(name, Labeled(suiteId, "psk_id_hash", Array.Empty<byte>()), Array.Empty<byte>());
        var infoHash = HKDF.Extract(name, Labeled(suiteId, "info_hash", info), Array.Empty<byte>());
        var keyScheduleContext = mode.Concat(pskIdHash).Concat(infoHash).ToArray();
        var prk = HKDF.Extract(name, Labeled(suiteId, "secret", Array.Empty<byte>()), shared);
        var key = HKDF.Expand(name, prk, nk, Two(nk).Concat(Labeled(suiteId, "key", keyScheduleContext)).ToArray());
        var nonce = HKDF.Expand(name, prk, nn, Two(nn).Concat(Labeled(suiteId, "base_nonce", keyScheduleContext)).ToArray());
        return (key, nonce);
    }

    static byte[] LabeledDerive(byte[] suiteId, byte[] ikm, string label, byte[] context, int length)
    {
        var input = ikm.Concat(Version).Concat(suiteId).Concat(TwoPrefixed(Encoding.ASCII.GetBytes(label))).Concat(Two(length)).Concat(context).ToArray();
        return Shake256(input, length);
    }

    /// <summary>"HPKE-v1" || suite_id || label || value (RFC 9180 LabeledExtract's IKM / LabeledExpand's info tail).</summary>
    static byte[] Labeled(byte[] suiteId, string label, byte[] value) =>
        Version.Concat(suiteId).Concat(Encoding.ASCII.GetBytes(label)).Concat(value).ToArray();

    static byte[] Two(int value) => new[] { (byte)(value >> 8), (byte)value };

    static byte[] TwoPrefixed(byte[] value) => Two(value.Length).Concat(value).ToArray();

    internal static byte[] Shake256(byte[] input, int length)
    {
        var shake = new ShakeDigest(256);
        shake.BlockUpdate(input, 0, input.Length);
        var output = new byte[length];
        shake.OutputFinal(output, 0, length);
        return output;
    }

    static byte[] Sha3_256(byte[] input)
    {
        var digest = new Sha3Digest(256);
        digest.BlockUpdate(input, 0, input.Length);
        var output = new byte[32];
        digest.DoFinal(output, 0);
        return output;
    }

    // ------------------------------------------------------------------ key generation

    internal static JsonObject GenerateOkp(string crv, string alg)
    {
        var random = new SecureRandom();
        byte[] d, x;
        if (crv == "X25519")
        {
            var priv = new X25519PrivateKeyParameters(random);
            d = priv.GetEncoded();
            x = priv.GeneratePublicKey().GetEncoded();
        }
        else
        {
            var priv = new X448PrivateKeyParameters(random);
            d = priv.GetEncoded();
            x = priv.GeneratePublicKey().GetEncoded();
        }
        return new JsonObject { ["kty"] = "OKP", ["crv"] = crv, ["x"] = JweDecryptor.B64(x), ["d"] = JweDecryptor.B64(d), ["alg"] = alg };
    }

    internal static JsonObject GenerateAkp(SuiteSpec suite, string alg)
    {
        byte[] seed, pub;
        switch (suite.Kem)
        {
            case 0x0040:
            case 0x0041:
            case 0x0042:
                seed = RandomNumberGenerator.GetBytes(64);
                pub = MlKem.PublicFromSeed(suite.Kem == 0x0040 ? "ML-KEM-512" : suite.Kem == 0x0041 ? "ML-KEM-768" : "ML-KEM-1024", seed);
                break;
            case 0x647a:
            {
                seed = RandomNumberGenerator.GetBytes(32);
                var expanded = Shake256(seed, 96);
                pub = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, expanded[..64]).GetPublicKeyEncoded()
                    .Concat(new X25519PrivateKeyParameters(expanded[64..96]).GeneratePublicKey().GetEncoded()).ToArray();
                break;
            }
            default:
            {
                var p256 = suite.Kem == 0x0050;
                byte[]? scalar;
                MLKemPrivateKeyParameters ml;
                do
                {
                    seed = RandomNumberGenerator.GetBytes(32);
                    (ml, scalar) = HybridKeys(seed, p256 ? "ML-KEM-768" : "ML-KEM-1024", p256 ? "P-256" : "P-384", p256 ? 128 : 48, p256 ? 32 : 48);
                } while (scalar == null);
                using var ec = ECDiffieHellman.Create(new ECParameters { Curve = JweDecryptor.NistCurve(p256 ? "P-256" : "P-384"), D = scalar });
                var q = ec.ExportParameters(false).Q;
                pub = ml.GetPublicKeyEncoded().Concat(new byte[] { 0x04 }).Concat(q.X!).Concat(q.Y!).ToArray();
                break;
            }
        }
        return new JsonObject { ["kty"] = "AKP", ["alg"] = alg, ["pub"] = JweDecryptor.B64(pub), ["priv"] = JweDecryptor.B64(seed) };
    }
}
