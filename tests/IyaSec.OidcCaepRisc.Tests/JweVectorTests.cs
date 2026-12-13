// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace IyaSec.Oidc.Tests;

/// <summary>
/// The outbound JWE vectors in outbound/jwe (made by iya-sts's encryption code; see
/// outbound/README.md): every valid one decrypts to its plaintext, every --wrong-key one fails
/// with the one uniform error, and every alg and enc the decryptor accepts has a vector that
/// decrypts.
/// </summary>
public class JweVectorTests
{
    static readonly string Dir = Path.Combine(AppContext.BaseDirectory, "outbound", "jwe");

    public static IEnumerable<object[]> Files() =>
        Directory.GetFiles(Dir, "*.json").Select(Path.GetFileName).OrderBy(f => f, StringComparer.Ordinal).Select(f => new object[] { f! });

    static JsonObject Vector(string file) => JsonNode.Parse(File.ReadAllText(Path.Combine(Dir, file)))!.AsObject();

    // CBC vectors carry expect_by_mode (product opens them only with crypto.allowCbcJwe); with CBC
    // allowed here, as with that setting, they must decrypt.
    static string Expect(JsonObject vector) => (string?)vector["expect"] ?? (string)vector["expect_by_mode"]!["development"]!;

    static JweDecryptor For(JsonObject vector, bool allowCbc = true) =>
        new(new[] { vector["recipient_private_jwk"]!.AsObject() }, allowCbc);

    [Theory]
    [MemberData(nameof(Files))]
    public void EveryVectorGetsItsVerdict(string file)
    {
        var vector = Vector(file);
        var jwe = (string)vector["jwe"]!;
        if (Expect(vector) == "decrypts")
        {
            var plain = For(vector).Decrypt(jwe);
            Assert.Equal((string)vector["plaintext"]!, Encoding.UTF8.GetString(plain));
            return;
        }
        var err = Assert.Throws<JweException>(() => For(vector).Decrypt(jwe));
        Assert.Equal(JweException.Uniform, err.Message);
    }

    [Fact]
    public void EveryAcceptedAlgAndEncHasAVectorThatDecrypts()
    {
        var algs = new HashSet<string>(StringComparer.Ordinal);
        var encs = new HashSet<string>(StringComparer.Ordinal);
        foreach (var row in Files())
        {
            var vector = Vector((string)row[0]);
            if (Expect(vector) != "decrypts") continue;
            For(vector).Decrypt((string)vector["jwe"]!);
            algs.Add((string)vector["alg"]!);
            if (vector["enc"] is JsonValue enc) encs.Add((string)enc!);
        }
        Assert.Empty(JweDecryptor.Algorithms.Except(algs));
        Assert.Empty(JweDecryptor.GcmEncryptions.Concat(JweDecryptor.CbcEncryptions).Except(encs));
        Assert.Equal(66, Files().Count(row => Expect(Vector((string)row[0])) == "decrypts"));
    }

    [Fact]
    public void CbcIsRefusedUnlessAllowed()
    {
        var vector = Vector("ML-KEM-768__A128CBC-HS256.json");
        Assert.Equal(JweException.Uniform, Assert.Throws<JweException>(() => For(vector, allowCbc: false).Decrypt((string)vector["jwe"]!)).Message);
        For(vector, allowCbc: true).Decrypt((string)vector["jwe"]!);
    }

    [Theory]
    [InlineData("ML-KEM-768__A256GCM.json")]
    [InlineData("ML-KEM-768+A192KW__A256GCM.json")]
    public void TheKmacKdfMatchesTheIntermediateValues(string file)
    {
        var vector = Vector(file);
        var mid = vector["intermediate"]!;
        var ss = Convert.FromHexString((string)mid["kem_shared_secret_hex"]!);
        var length = (int)mid["kmac_output_octets"]!;
        var alg = (string)vector["alg"]!;
        var id = alg.Contains('+') ? alg : (string)vector["enc"]!;
        Assert.Equal((string)mid["derived_key_hex"]!, Convert.ToHexString(JweDecryptor.KmacKdf(ss, id, length)).ToLowerInvariant());
    }
}
