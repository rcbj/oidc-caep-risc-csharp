// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#nullable enable

namespace IyaSec.Oidc;

/// <summary>Who implements an algorithm: a maintained standard library, or this library's own code.</summary>
internal enum CryptoProvider
{
    /// <summary>The standard library the row names does the cryptography.</summary>
    Standard,

    /// <summary>This library's own code does it, because no released standard library supports it yet.</summary>
    Iya,
}

/// <summary>
/// One algorithm: its kind (<see cref="AlgorithmTable.Jws"/>, ...), its identifier (a JWS alg, a
/// JWE alg or enc), its provider, what implements it, and, for an Iya row, what has to be
/// released before it can move to a standard library.
/// </summary>
internal sealed record AlgorithmRow(string Kind, string Id, CryptoProvider Provider, string Implementation, string? MovesWhen);

/// <summary>
/// The algorithm table: the ONE place a provider is chosen for every algorithm this library
/// verifies, signs or decrypts. <see cref="JoseProviders"/> (JWS) and <see cref="JweDecryptor"/>
/// (JWE) read it. Moving an algorithm to the standard library is changing its row from
/// <see cref="CryptoProvider.Iya"/> to <see cref="CryptoProvider.Standard"/>; the tests list every
/// Iya row with what it waits for. Which algorithms are accepted at all is unchanged
/// (<see cref="SignatureAlgorithms"/>, <see cref="JweDecryptor.Algorithms"/>); this table only
/// says who does them.
/// </summary>
internal static class AlgorithmTable
{
    public const string Jws = "jws";
    public const string JweAlg = "jwe-alg";
    public const string JweEnc = "jwe-enc";

    const string IdentityModel = "Microsoft.IdentityModel.JsonWebTokens 8.26.0 (JsonWebTokenHandler)";
    const string IdentityModelCustom = "JsonWebTokenHandler parses; our SignatureProvider (CustomCryptoProvider) over BouncyCastle";
    const string JoseJwt = "jose-jwt 5.4.0 (JWE.Decrypt)";
    const string JoseJwtCustom = "jose-jwt parses and decrypts the content; our IKeyManagement (RegisterJwa) over BouncyCastle";
    const string Own = "this library's HPKE over BouncyCastle and .NET (jose-jwt cannot hold a JWE without enc)";
    const string NoEdDsa = "a Microsoft.IdentityModel release with EdDSA (RFC 8037) on every OS .NET 10 runs on; 8.26.0 has none";
    const string NoK1 = "a Microsoft.IdentityModel release with ES256K (RFC 8812); 8.26.0 has none";
    const string NoMlDsa = "a Microsoft.IdentityModel release that verifies ML-DSA (RFC 9964) AKP keys without OpenSSL 3.5; 8.26.0 has none";
    const string NoSlhDsa = "a Microsoft.IdentityModel release with SLH-DSA once the JOSE name is registered; 8.26.0 has none";
    const string NoComposite = "a Microsoft.IdentityModel release with draft-ietf-jose-pq-composite-sigs once it is an RFC; 8.26.0 has none";
    const string NoMlKem = "a jose-jwt release with draft-ietf-jose-pqc-kem (ML-KEM, KMAC KDF); 5.4.0 has none";
    const string NoHpke = "a jose-jwt release with draft-ietf-jose-hpke-encrypt once it is an RFC; 5.4.0 has none";

    static AlgorithmRow S(string kind, string id, string implementation) => new(kind, id, CryptoProvider.Standard, implementation, null);

    static AlgorithmRow I(string kind, string id, string implementation, string movesWhen) => new(kind, id, CryptoProvider.Iya, implementation, movesWhen);

    /// <summary>Every row. An identifier appears once per kind.</summary>
    public static readonly IReadOnlyList<AlgorithmRow> Rows = Build();

    static IReadOnlyList<AlgorithmRow> Build()
    {
        var rows = new List<AlgorithmRow>
        {
            S(Jws, "RS256", IdentityModel), S(Jws, "RS384", IdentityModel), S(Jws, "RS512", IdentityModel),
            S(Jws, "PS256", IdentityModel), S(Jws, "PS384", IdentityModel), S(Jws, "PS512", IdentityModel),
            S(Jws, "ES256", IdentityModel), S(Jws, "ES384", IdentityModel), S(Jws, "ES512", IdentityModel),
            S(Jws, "HS256", IdentityModel), S(Jws, "HS384", IdentityModel), S(Jws, "HS512", IdentityModel),
            I(Jws, "ES256K", IdentityModelCustom, NoK1),
            I(Jws, "EdDSA", IdentityModelCustom, NoEdDsa),
            I(Jws, "Ed25519", IdentityModelCustom, NoEdDsa),
            I(Jws, "ML-DSA-44", IdentityModelCustom, NoMlDsa),
            I(Jws, "ML-DSA-65", IdentityModelCustom, NoMlDsa),
            I(Jws, "ML-DSA-87", IdentityModelCustom, NoMlDsa),
            I(Jws, "SLH-DSA-SHA2-128s", IdentityModelCustom, NoSlhDsa),
            I(Jws, "SLH-DSA-SHAKE-128s", IdentityModelCustom, NoSlhDsa),
            I(Jws, "ML-DSA-44-ES256", IdentityModelCustom, NoComposite),
            I(Jws, "ML-DSA-65-ES256", IdentityModelCustom, NoComposite),
            I(Jws, "ML-DSA-65-ES384", IdentityModelCustom, NoComposite),
            I(Jws, "ML-DSA-87-ES384", IdentityModelCustom, NoComposite),
            I(Jws, "ML-DSA-44-Ed25519", IdentityModelCustom, NoComposite),
            I(Jws, "ML-DSA-65-Ed25519", IdentityModelCustom, NoComposite),
            I(Jws, "ML-DSA-87-Ed448", IdentityModelCustom, NoComposite),

            S(JweAlg, "RSA-OAEP-256", JoseJwt),
            S(JweAlg, "ECDH-ES", JoseJwt + " on P-256, P-384, P-521"),
            S(JweAlg, "ECDH-ES+A128KW", JoseJwt + " on P-256, P-384, P-521"),
            S(JweAlg, "ECDH-ES+A192KW", JoseJwt + " on P-256, P-384, P-521"),
            S(JweAlg, "ECDH-ES+A256KW", JoseJwt + " on P-256, P-384, P-521"),

            S(JweEnc, "A128GCM", JoseJwt), S(JweEnc, "A192GCM", JoseJwt), S(JweEnc, "A256GCM", JoseJwt),
            S(JweEnc, "A128CBC-HS256", JoseJwt + ", only when CBC is allowed"),
            S(JweEnc, "A192CBC-HS384", JoseJwt + ", only when CBC is allowed"),
            S(JweEnc, "A256CBC-HS512", JoseJwt + ", only when CBC is allowed"),
        };
        foreach (var alg in new[] { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-KEM-512+A128KW", "ML-KEM-768+A192KW", "ML-KEM-1024+A256KW" })
            rows.Add(I(JweAlg, alg, JoseJwtCustom, NoMlKem));
        foreach (var alg in JweDecryptorAlgorithms.Where(alg => alg.StartsWith("HPKE-", StringComparison.Ordinal)))
            rows.Add(alg.EndsWith("-KE", StringComparison.Ordinal) ? I(JweAlg, alg, JoseJwtCustom, NoHpke) : I(JweAlg, alg, Own, NoHpke));
        return rows;
    }

    // The HPKE names, as JweDecryptor lists them (read here so the two lists cannot drift).
    static IEnumerable<string> JweDecryptorAlgorithms => JweDecryptor.Algorithms;

    static readonly Dictionary<(string, string), AlgorithmRow> ById = Rows.ToDictionary(row => (row.Kind, row.Id));

    /// <summary>True when the table has a row for <paramref name="id"/> of <paramref name="kind"/>.</summary>
    public static bool Has(string kind, string? id) => id != null && ById.ContainsKey((kind, id));

    /// <summary>The provider of <paramref name="id"/>; throws for an identifier with no row (a programming error).</summary>
    public static CryptoProvider Of(string kind, string id) =>
        ById.TryGetValue((kind, id), out var row) ? row.Provider : throw new KeyNotFoundException("no " + kind + " row for " + id);
}
