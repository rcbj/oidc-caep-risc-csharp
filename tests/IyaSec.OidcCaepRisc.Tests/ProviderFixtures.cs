// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

using System.Security.Cryptography;
using System.Text;
using IyaSec.Oidc;
using Xunit;

namespace IyaSec.Oidc.Tests;

/// <summary>Fixtures and checks the provider tests share.</summary>
static class ProviderFixtures
{
    static string B64(byte[] data) => Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>
    /// The key rules hold in every JoseProviders entry point, not only in the callers above them:
    /// RS256 with an RSA key of 1024 bits neither verifies nor signs where 2048 bits does, an
    /// algorithm with no row signs nothing, HS512 needs a 64-octet secret (in both HMAC methods), and ES256 needs a P-256 key.
    /// </summary>
    internal static void KeyRulesHold()
    {
        foreach (var (bits, fits) in new[] { (1024, false), (2048, true) })
        {
            using var rsa = RSA.Create(bits);
            var key = rsa.ExportParameters(false);
            var members = new Dictionary<string, string> { ["kty"] = "RSA", ["n"] = B64(key.Modulus!), ["e"] = B64(key.Exponent!) };
            Func<string, string?> member = name => members.GetValueOrDefault(name);
            var input = B64(Encoding.UTF8.GetBytes("{\"alg\":\"RS256\"}")) + "." + B64(Encoding.UTF8.GetBytes("{\"n\":1}"));
            var signature = rsa.SignData(Encoding.ASCII.GetBytes(input), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            Assert.Equal(fits, JoseProviders.VerifyRaw("RS256", member, Encoding.ASCII.GetBytes(input), signature));
            Assert.Equal(fits, JoseProviders.VerifyCompact(input + "." + B64(signature), "RS256", new[] { member }) == 0);
            if (fits) Assert.NotNull(JoseProviders.SignStandard("RS256", rsa, new byte[] { 1 }));
            else Assert.Throws<ArgumentException>(() => JoseProviders.SignStandard("RS256", rsa, new byte[] { 1 }));
            Assert.Equal(fits, JoseProviders.VerifyStandard("RS256", rsa, Encoding.ASCII.GetBytes(input), signature));
        }
        using (var anyKey = RSA.Create(2048))
            Assert.Null(JoseProviders.SignStandard("no-such-alg", anyKey, new byte[] { 1 }));
        var data = Encoding.ASCII.GetBytes("header.payload");
        foreach (var (length, fits) in new[] { (32, false), (64, true) })
        {
            var secret = new byte[length];
            RandomNumberGenerator.Fill(secret);
            Assert.Equal(fits, JoseProviders.VerifyHmacRaw("HS512", secret, data, HMACSHA512.HashData(secret, data)));
            var compact = B64(Encoding.UTF8.GetBytes("{\"alg\":\"HS512\"}")) + "." + B64(Encoding.UTF8.GetBytes("{\"n\":1}"));
            var mac = HMACSHA512.HashData(secret, Encoding.ASCII.GetBytes(compact));
            Assert.Equal(fits, JoseProviders.VerifyHmacCompact(compact + "." + B64(mac), "HS512", secret));
        }
        using var k1 = ECDsa.Create(ECCurve.CreateFromValue("1.3.132.0.10"));
        Assert.False(JoseProviders.VerifyStandard("ES256", k1, data, k1.SignData(data, HashAlgorithmName.SHA256)));
        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.True(JoseProviders.VerifyStandard("ES256", p256, data, p256.SignData(data, HashAlgorithmName.SHA256)));
    }
}
