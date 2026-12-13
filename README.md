# oidc-caep-risc-csharp

A confidential OpenID Connect relying party for a traditional .NET application, and a CAEP and RISC receiver on one Shared Signals poll stream. Authorization Code with PKCE (S256) is required. Client authentication is `client_secret_basic`, `client_secret_post`, or `private_key_jwt`. A public client (`tokenEndpointAuthMethod` `"none"`) is refused. The algorithms it verifies are listed under [Signature algorithms](#signature-algorithms).

JSON configuration keys match the Python library `oidc-caep-risc`. `signals` omitted or `true` keeps CAEP and RISC on. `signals: false` does not start the receiver, does not require transmitter metadata, and drops `ssf.read` and `ssf.manage` from the scope list after the default scopes are applied. `DEFAULT_SCOPES` still names those two scopes. The shipped demo leaves `signals` on (the key is omitted).

The license is MIT. Package id: `IyaSec.OidcCaepRisc`. A pull request merged into `main` publishes the package to nuget.org after the test workflow succeeds on that commit. A direct push does not. The key comes from nuget.org Trusted Publishing (`NuGet/login` trades the workflow's GitHub OIDC token for a one-hour API key); the `NUGET_USER` repository secret is the nuget.org profile name that owns the policy for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published.

## Usage

```bash
dotnet add package IyaSec.OidcCaepRisc
```

```csharp
var rp = IyaSec.Oidc.RelyingParty.FromFile("oidc.json");
var request = rp.Authorize();
// redirect the browser to request.Url; keep State, Nonce, and CodeVerifier
var who = rp.Complete(query, request);
```

Tokens stay in this process. Keep the transaction until the browser returns. The transaction also carries the requested `AcrValues`.

`tlsCa` names the iya-sts TLS listener CA trust chain for every back-channel request. A certificate the platform already trusts, or one that chains to `tlsCa`, is accepted only when it names the host in the URL: a DNS name must match a DNS SAN and an IP literal such as `127.0.0.1` an IP address SAN. A certificate that chains to `tlsCa` but names another host is refused.

## Client profile settings

These defaults apply whether the configuration is read from a file (`RelyingParty.FromFile`, `Config.ResolveConfig`) or built in code and given to `RelyingParty.Create` (`Config.ApplyDefaults` is the one place they are set).

| Setting | Default | Meaning |
|---|---|---|
| `par` | `auto` | `auto` pushes the authorization request when the provider has a PAR endpoint, `always` requires one (creation fails without it), `never` does not push. When discovery says `require_pushed_authorization_requests: true`, `never` fails at creation and `auto` always pushes. |
| `dpop` | `auto` | DPoP (RFC 9449). `auto` uses it when the provider's `dpop_signing_alg_values_supported` lists the proof algorithm (ES256 for the generated key); `always` fails at creation otherwise; `never` sends no proofs. A configured `dpopKey` or `dpopAlg` the provider does not list fails at creation. |
| `dpopKey` | none | A PEM private key or private JWK (inline, `file:`, `env:`, or a path) for the DPoP proofs, for an application that runs several processes. Without it the key pair is generated when the relying party is created and held in memory only. Any key type of [Signed by the library](#signed-by-the-library) except Ed448 (rcbj/iya-sts#2708). |
| `dpopAlg` | `ES256` | The DPoP proof algorithm: the generated key's algorithm, or one the `dpopKey` can sign (e.g. `PS256` for an RSA key). |
| `privateKeyAlg` | the key's | The `private_key_jwt` algorithm; must fit `privateKey` (PEM or private JWK) and, when the provider lists them, be in `token_endpoint_auth_signing_alg_values_supported`. Without it: `RS256` for RSA, the curve's `ES*`, `EdDSA`, or the AKP key's `alg` (the first the provider lists). |
| `encryptionKeys` | none | The private JWKs (a JWK Set or list; inline, a path, `file:` or `env:`) that decrypt encrypted ID Tokens and UserInfo ([Encryption algorithms](#encryption-algorithms)). |
| `allowCbcJwe` | `false` | Accept `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` content encryption (mirrors iya-sts `crypto.allowCbcJwe`). |
| `idTokenSigningAlgs` | `["RS256"]` | The ID token algorithms accepted, intersected with the provider's `id_token_signing_alg_values_supported`; creation fails when the intersection is empty. `none` is never accepted. A symmetric algorithm (HS256, HS384, HS512) is accepted only when named here, and the client secret must then be at least 32, 48 or 64 octets (RFC 7518 section 3.2). |
| `idTokenSignedResponseAlg` | none | Pins one algorithm; the provider must advertise it. |
| `requireIdTokenTypAndAtHash` | `true` | The ID token header must carry `typ` `JWT` or `application/jwt`, and when the token response carries an access token the ID token must carry a matching `at_hash`. `false` checks each only when present. |
| `acrValues` | none | `acr_values` (a string or a list) sent on every authorization request; `AuthorizeOptions.AcrValues` overrides it per request. When `acr_values` was sent, the code exchange's ID token must carry an `acr` that is one of them. The refresh path does not re-check `acr`. |
| `clockToleranceSec` | 30 | Clock skew for `exp`, `nbf`, `iat`, and `auth_time`. An `iat` more than this in the future is refused. |
| `maxIdTokenAgeSec` | 600 | The oldest `iat` accepted. |

`redirectUri`, `postLogoutRedirectUri`, and a per-request `AuthorizeOptions.RedirectUri` must be https, or http on a loopback host (`localhost`, `127.0.0.1`, `[::1]`). `allowInsecure` does not relax this; it only lets the provider's own endpoints use http.

## Signature algorithms

### Verified

Every signature the library checks goes through one verifier: ID Tokens and signed UserInfo (`IdToken`), and Security Event Tokens (`SecEvent`). Its list is `SignatureAlgorithms.Jws` plus, for ID Tokens only, the three HMAC algorithms.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | RSASSA-PKCS1-v1_5, SHA-256 | Security Event Tokens, ID Tokens, signed UserInfo | RSA key, 2048 bits or more |
| `RS384` | RSASSA-PKCS1-v1_5, SHA-384 | Security Event Tokens, ID Tokens, signed UserInfo | RSA key, 2048 bits or more |
| `RS512` | RSASSA-PKCS1-v1_5, SHA-512 | Security Event Tokens, ID Tokens, signed UserInfo | RSA key, 2048 bits or more |
| `PS256` | RSASSA-PSS, SHA-256 | Security Event Tokens, ID Tokens, signed UserInfo | RSA key, 2048 bits or more |
| `PS384` | RSASSA-PSS, SHA-384 | Security Event Tokens, ID Tokens, signed UserInfo | RSA key, 2048 bits or more |
| `PS512` | RSASSA-PSS, SHA-512 | Security Event Tokens, ID Tokens, signed UserInfo | RSA key, 2048 bits or more |
| `ES256` | ECDSA P-256, SHA-256 | Security Event Tokens, ID Tokens, signed UserInfo | EC key, `crv` P-256 |
| `ES384` | ECDSA P-384, SHA-384 | Security Event Tokens, ID Tokens, signed UserInfo | EC key, `crv` P-384 |
| `ES512` | ECDSA P-521, SHA-512 | Security Event Tokens, ID Tokens, signed UserInfo | EC key, `crv` P-521 |
| `ES256K` | ECDSA secp256k1, SHA-256 (RFC 8812) | Security Event Tokens, ID Tokens, signed UserInfo | EC key, `crv` secp256k1; BouncyCastle |
| `EdDSA` | EdDSA (RFC 8037) | Security Event Tokens, ID Tokens, signed UserInfo | Ed25519 and Ed448: the key's `crv` decides and must be the curve of the key used; BouncyCastle |
| `Ed25519` | EdDSA on Ed25519 (RFC 9864) | Security Event Tokens, ID Tokens, signed UserInfo | OKP key, `crv` Ed25519; BouncyCastle |
| `ML-DSA-44` | ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens, ID Tokens, signed UserInfo | `AKP` key whose `alg` is ML-DSA-44; BouncyCastle |
| `ML-DSA-65` | ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens, ID Tokens, signed UserInfo | `AKP` key whose `alg` is ML-DSA-65; BouncyCastle |
| `ML-DSA-87` | ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens, ID Tokens, signed UserInfo | `AKP` key whose `alg` is ML-DSA-87; BouncyCastle |
| `SLH-DSA-SHA2-128s` | SLH-DSA (FIPS 205) | Security Event Tokens, ID Tokens, signed UserInfo | `AKP` key; BouncyCastle |
| `SLH-DSA-SHAKE-128s` | SLH-DSA (FIPS 205) | Security Event Tokens, ID Tokens, signed UserInfo | `AKP` key; BouncyCastle |
| `ML-DSA-44-ES256` | Composite ML-DSA + ECDSA P-256 | Security Event Tokens, ID Tokens, signed UserInfo | draft name; -07 and -03 encodings |
| `ML-DSA-65-ES256` | Composite ML-DSA + ECDSA P-256 | Security Event Tokens, ID Tokens, signed UserInfo | draft name; -07 and -03 encodings |
| `ML-DSA-65-ES384` | Composite ML-DSA + ECDSA P-384 | Security Event Tokens, ID Tokens, signed UserInfo | draft name; -07 and -03 encodings |
| `ML-DSA-87-ES384` | Composite ML-DSA + ECDSA P-384 | Security Event Tokens, ID Tokens, signed UserInfo | draft name; -07 and -03 encodings |
| `ML-DSA-44-Ed25519` | Composite ML-DSA + Ed25519 | Security Event Tokens, ID Tokens, signed UserInfo | draft name; -07 and -03 encodings |
| `ML-DSA-65-Ed25519` | Composite ML-DSA + Ed25519 | Security Event Tokens, ID Tokens, signed UserInfo | -03 name |
| `ML-DSA-87-Ed448` | Composite ML-DSA + Ed448 | Security Event Tokens, ID Tokens, signed UserInfo | -03 name |
| `HS256` | HMAC SHA-256 | ID Tokens, signed UserInfo | only when `idTokenSigningAlgs` names it; client secret at least 32 octets |
| `HS384` | HMAC SHA-384 | ID Tokens, signed UserInfo | only when `idTokenSigningAlgs` names it; client secret at least 48 octets |
| `HS512` | HMAC SHA-512 | ID Tokens, signed UserInfo | only when `idTokenSigningAlgs` names it; client secret at least 64 octets |

- **Composites** (draft-ietf-jose-pq-composite-sigs): the -07 and the -03 ECDSA encodings are both accepted, and both halves must verify. ML-DSA-65-Ed25519 and ML-DSA-87-Ed448 are -03 names. ML-DSA-44, ML-DSA-65 and ML-DSA-87 are registered (RFC 9964); the composite names are draft names.
- **Keys**: the algorithm comes from this list and the key, never from the token alone. The key is chosen by `kid` when the header names one and must fit the algorithm: the RSA `kty`, the EC `crv`, the OKP `crv`, an `AKP` key's `alg`. RSA keys under 2048 bits are refused.
- **Refused**: `none`, any algorithm not in the table, and HS256/HS384/HS512 on a Security Event Token (a transmitter signs with its private key). An ID Token algorithm is also accepted only when `idTokenSigningAlgs` allows it and the provider advertises it.
- **HMAC client secret**: for HS256, HS384 and HS512 the client secret is the key and must be at least the hash's size in octets: 32, 48 or 64 (RFC 7518 section 3.2). The length counted is the secret's UTF-8 octets. A shorter one refuses every HMAC ID Token before the MAC is computed, with "the client secret is N octets; HS256 needs at least 32 (RFC 7518 section 3.2)". A client registered with a shorter secret needs a new one from the provider.
- **`at_hash` and `c_hash`** use iya-sts's hash per algorithm (`IdToken.ClaimHash`), an explicit table: SHA-256 for RS256, PS256, ES256, HS256, ES256K, ML-DSA-44, SLH-DSA-SHA2-128s, SLH-DSA-SHAKE-128s, ML-DSA-44-ES256 and ML-DSA-65-ES256; SHA-384 for RS384, PS384, ES384, HS384, ML-DSA-65, ML-DSA-65-ES384 and ML-DSA-87-ES384; SHA-512 for RS512, PS512, ES512, HS512, EdDSA (both curves), Ed25519, ML-DSA-87, ML-DSA-44-Ed25519 and ML-DSA-65-Ed25519; SHAKE256 with 114 octets of output for ML-DSA-87-Ed448; SHA-256 for anything else.
- **Runtime**: .NET 10 (`net10.0`). RSA, ECDSA on the NIST curves and HMAC use .NET's own cryptography. Ed25519, Ed448, secp256k1, ML-DSA and SLH-DSA use [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography) 2.7.0 (MIT): .NET 10 has no EdDSA, its `MLDsa` needs OpenSSL 3.5 or a recent Windows build (`MLDsa.IsSupported` is false on Ubuntu 24.04's OpenSSL 3.0 and on macOS), and its `SlhDsa` is still `[Experimental]` (SYSLIB5006).
- **Interop**: `tests/IyaSec.OidcCaepRisc.Tests/vectors` holds vectors produced by iya-sts's own signer (see its README). `SignatureVectorTests` runs every one through the ID Token check and the Security Event Token check, and `EveryListedAlgorithmHasAVectorThatVerifies` fails when an allowed algorithm has no passing vector. Client assertions (`private_key_jwt`) are signed with RS*, PS* or ES256/384/512.

### Signed by the library

Both signers are `JwsSigningKey` (`JwsSigningKey.cs`, the same file in the four C# libraries), which signs in exactly the formats the verifier above checks. The algorithm comes from the key; the option for it (`dpopAlg`, `privateKeyAlg`) chooses among the algorithms the key can sign (only an RSA key has more than one) and is checked against the key, and against the provider's advertised list when it publishes one, when the relying party is created.

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| DPoP proofs (RFC 9449; `Dpop.Proof`): on every PAR and token request, and with `ath` on `ResourceRequest`, `UserInfo` and the Shared Signals transmitter calls | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` (RSA-PSS: MGF1 with the same hash, salt = hash length), `ES256`, `ES384`, `ES512`, `ES256K` (`r \|\| s`), `EdDSA` (Ed25519 only: an Ed448 key is refused, naming rcbj/iya-sts#2708, because iya-sts refuses an Ed448 DPoP proof), `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` | `ES256` (a P-256 key generated at creation); with `dpopKey`, the key's algorithm | generated for `dpopAlg` (default `ES256`; RSA keys 3072 bits), or `dpopKey`: PEM: PKCS#8 (`PRIVATE KEY`: RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA, and the composites under their RFC 10073 OIDs), SEC 1, PKCS#1; or a private JWK (RSA, EC, OKP, AKP with `priv`: the 32-octet ML-DSA seed, the 64-octet SLH-DSA key, or the composite's ML-DSA seed then its traditional key). RSA ≥ 2048 bits; the EC curve is read from its OID (P-256, P-384, P-521, secp256k1; brainpool and every other curve refused); X25519/X448 refused | `dpop` `auto` (used when the provider's `dpop_signing_alg_values_supported` lists the key's algorithm; a configured `dpopKey`/`dpopAlg` the provider does not list is an error), `always`, `never`; `dpopKey`, `dpopAlg`. Header `typ` `dpop+jwt`, `alg`, `jwk` (public members only; AKP `alg`/`pub`); claims `jti` (32 random bytes), `htm`, `htu`, `iat`, `nonce` when the origin gave one, `ath` with an access token. `dpop_jkt` is the RFC 7638 thumbprint (AKP: over `alg`, `kty`, `pub`) |
| `private_key_jwt` client assertion (RFC 7523; `ClientAuth.Apply`): on the token request and the PAR request | `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512` (RSA-PSS: MGF1 with the same hash, salt = hash length), `ES256`, `ES384`, `ES512`, `ES256K` (`r \|\| s`), `EdDSA` (Ed25519 or Ed448), `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`, `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed448` | the key's: `RS256` (RSA), `ES256`/`ES384`/`ES512`/`ES256K` by curve, `EdDSA`, the AKP key's `alg`; when the provider lists `token_endpoint_auth_signing_alg_values_supported`, the first of the key's algorithms on that list | PEM: PKCS#8 (`PRIVATE KEY`: RSA, EC, Ed25519, Ed448, ML-DSA, SLH-DSA, and the composites under their RFC 10073 OIDs), SEC 1, PKCS#1; or a private JWK (RSA, EC, OKP, AKP with `priv`: the 32-octet ML-DSA seed, the 64-octet SLH-DSA key, or the composite's ML-DSA seed then its traditional key). RSA ≥ 2048 bits; the EC curve is read from its OID (P-256, P-384, P-521, secp256k1; brainpool and every other curve refused); X25519/X448 refused | `tokenEndpointAuthMethod` `private_key_jwt`, `privateKey` (PEM or private JWK) and `privateKeyAlg` (optional; must fit the key and, when the provider lists them, be in `token_endpoint_auth_signing_alg_values_supported`). Header `alg`, `typ` `JWT` (no `kid`); claims `iss` = `sub` = `clientId`, `aud` = the provider's `issuer`, `jti` (random GUID), `iat`, `exp` = `iat` + 60 |

- Composites: `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384` and `ML-DSA-87-ES384` are signed in the draft-ietf-jose-pq-composite-sigs-07 encoding (the published key ends in the `0x04 || x || y` point, the ECDSA half is DER); `ML-DSA-44-Ed25519` is the same in -03 and -07; `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names. ML-DSA and SLH-DSA are pure, with an empty context, and hedged.
- In product mode iya-sts accepts `ES256K` only where the realm lists it, and wants RSA keys of 3072 bits (`keys.peerRsaMinBits`).
- Tested by `OutboundSigningTests`: DPoP proofs and client assertions sign with every algorithm in `JwsSigningKey.Offered`, from PEM and from a JWK, and the library's verifier accepts each; `EveryOfferedAlgorithmIsOneTheLibraryVerifies` fails if an offered algorithm is not tested. With `OUTBOUND_ARTIFACTS=<dir>` the test writes every proof and assertion in the input format of the iya-sts outbound harness (`sig-interop-vectors/outbound/tools/sts-verify.mjs`, image `iya-sts:outbound-5a5d6aa`); its result on this library: all 23 DPoP proofs and all 24 client assertions (EdDSA on Ed25519 and Ed448) are accepted in development; in product every one is accepted except `ES256K` (refused unless the realm lists it).
- The runtime: RSA and NIST-curve ECDSA use .NET's `System.Security.Cryptography`; ES256K, EdDSA, ML-DSA, SLH-DSA and the composites use BouncyCastle.Cryptography 2.7.0 (MIT).
- The library signs no request object: with PAR the authorization parameters are posted as a form and the browser gets only `client_id` and `request_uri`; without PAR they go in the query string. `client_secret_basic` and `client_secret_post` send the secret and sign nothing.
- The embedded PEP (a `pep` section) signs its own RFC 7523 assertion and DPoP proofs in the optional `IyaSec.IyaPep` package, not here: `ES256` for its P-256 key, `RS256` for an RSA key of 2048 bits or more, from `pep.assertionKey`, which must not be the `private_key_jwt` key, the DPoP key or `ssf.clientKey` ([docs/remote-pep.md](docs/remote-pep.md)).

## Encryption algorithms

The library decrypts; it encrypts nothing. With `encryptionKeys` configured it accepts an encrypted (nested: signed, then encrypted) ID Token or UserInfo response (`application/jwt`) from the provider: `JweDecryptor` (`Jwe.cs`) opens the JWE with the client's private key, the plaintext must be a signed compact JWS, and that JWS is then validated exactly like an unencrypted one (signature by the allow-list above, `iss`, `aud`, `nonce`, `at_hash`, ...). An unsigned inner token is refused. Without `encryptionKeys` an encrypted token is refused (`the provider sent an encrypted token, and no encryptionKeys are configured`). Every decryption failure, whatever its cause (wrong key, bad tag, bad padding, bad header), is the same error, `the encrypted token could not be decrypted`.

| What | Key management (`alg`) | Content encryption (`enc`) | Refused | Config |
|---|---|---|---|---|
| JWE ID Token and UserInfo **to** the client (RFC 7516 compact; `RelyingParty.ReadIdToken` → `JweDecryptor.Decrypt`) | Classical: `RSA-OAEP-256` (RSA ≥ 2048), `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (P-256/384/521, Concat KDF). Post-quantum: `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (direct), `ML-KEM-512+A128KW`, `ML-KEM-768+A192KW`, `ML-KEM-1024+A256KW` (draft-ietf-jose-pqc-kem-05: header `ek`, KMAC256 key derivation, AlgorithmID = `enc` for direct and `alg` for key wrap; the key's `priv` is the 64-octet `d \|\| z` seed). HPKE (draft-ietf-jose-hpke-encrypt-22), Integrated and Key Encryption: `HPKE-0` … `HPKE-16` and `HPKE-0-KE`, `HPKE-1-KE`, `HPKE-2-KE`, `HPKE-3-KE`, `HPKE-5-KE`, `HPKE-7-KE` … `HPKE-16-KE` — DHKEM P-256/384/521, X25519, X448 (HKDF); X-Wing (`HPKE-10`/`-11`); MLKEM768-P256 (`HPKE-8`/`-9`) and MLKEM1024-P384 (`HPKE-12`/`-13`) hybrids; ML-KEM-512/768/1024 (`HPKE-14`/`-15`/`-16`), with the SHAKE256 one-stage KDF; AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 | `A128GCM`, `A192GCM`, `A256GCM`; `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` only with `allowCbcJwe` (MAC checked first, in constant time). Integrated HPKE has no `enc` | `RSA1_5`, `RSA-OAEP` (SHA-1), `dir`, `A*KW`, `A*GCMKW`, `PBES2-*`, `zip`, `crit`, CBC unless allowed, an EC key off P-256/384/521, an AKP key whose `alg` is not the JWE's | `encryptionKeys` (a JWK Set or list of private JWKs, inline, as a path, `file:` or `env:`), `allowCbcJwe` (default `false`) |

**Every HPKE suite iya-sts offers is supported** (HPKE-4-KE and HPKE-6-KE do not exist in draft -22); none is left out. The hybrid suites (HPKE-8 to -13) follow expired individual drafts and are checked only against iya-sts's own vectors.

**Keys and registration.** A key is chosen as iya-sts chooses it: `use` absent or `enc`, a type that fits the `alg`, and for AKP (ML-KEM and post-quantum HPKE) keys an `alg` equal to the JWE's; the header `kid` is tried first. Publish one key per alg. `RelyingParty.GenerateEncryptionKey(alg, kid)` makes a private JWK for any alg above (RSA-3072, P-256, X25519/X448, or an AKP key), and `rp.EncryptionJwks()` returns the public JWK Set (`use` `enc`, `kid`, and the `alg` of AKP and HPKE keys) to register as the client's `jwks` (or serve at its `jwks_uri`). On iya-sts, register `id_token_encrypted_response_alg`/`id_token_encrypted_response_enc` (the library takes no back-channel Logout Token) and `userinfo_encrypted_response_alg`/`userinfo_encrypted_response_enc`. **The ML-KEM and HPKE algs need `keys.offerKemEncryption` on in the realm** (it is off by default: until then iya-sts neither advertises nor accepts them); CBC needs `crypto.allowCbcJwe` in product.

**Tests:** `JweVectorTests` decrypts every vector in `tests/IyaSec.OidcCaepRisc.Tests/outbound/jwe` (made by iya-sts's encryption code: 66 valid, every alg and enc above, including a nested ML-DSA-65 ID Token in X-Wing) and requires every `--wrong-key` vector to fail with the uniform error, and fails if an accepted alg or enc has no vector that decrypts; `JweRelyingPartyTests` runs encrypted ID Tokens and UserInfo through the relying party.

The session token cache (`MemorySessionTokenStore`, `ISessionTokenStore`) holds tokens in memory, unencrypted; a store you supply is yours to protect. TLS is .NET's (`Http`).

**Other cryptography:** PKCE `S256` (`Codec.CodeChallengeS256`; the provider must advertise `S256` when it lists methods); `state`, `nonce`, the code verifier, the session handle and DPoP `jti` are 32 bytes from `RandomNumberGenerator` (`Codec.RandomToken`); DPoP `ath` and the `dpop_jkt` RFC 7638 SHA-256 JWK thumbprint; `at_hash`/`c_hash` as above (`IdToken.ClaimHash`); HMAC ID token verification with the client secret, compared with `CryptographicOperations.FixedTimeEquals`.

## Embedded PEP

A `pep` object turns on the embedded iya-sts PEP (`IyaSec.IyaPep` 0.1.0). It is off when the section is absent. `name` and `assertionKey` are required. `mode` is `local` (the default) or `central`. `pdpUrl` defaults to the issuer and `application` to `clientId`. Only a Permit is HTTP 200; every PEP failure is 403. The assertion key is a key of its own: `SigningKey.PemThumbprint` must differ from the `private_key_jwt` key, the DPoP key, and the Shared Signals TLS client key. Mutual-TLS client certificates are not sent. `rp.Decide`, `rp.DecideSession`, and `rp.Stop` are the host's calls. `docs/remote-pep.md` is the full account.

**The PEP is optional, as the Rust crate's `pep` feature.** A plain `dotnet build` has none, needs no package that nuget.org lacks, and refuses a `pep` section when the relying party is created (`RelyingParty.PepNotBuilt`). `-p:IyaPep=true` builds it in. `IyaSec.IyaPep` is pinned to the `iya-pep-csharp` commit in `iya-pep.commit`, never a branch. `scripts/pack_iya_pep.sh iya-pep.commit /nupkg` packs it into `/nupkg`, and `nuget.config` lets that package come only from there. The test image, the demo image and `publish.yml` all build this way. The released `IyaSec.OidcCaepRisc` package is built with the PEP and carries `IyaSec.IyaPep.dll` itself rather than depending on a package no feed serves. Without the PEP, `rp.Decide`, `rp.DecideSession` and `rp.Pep()` do not exist.

`python3 scripts/configure_iya_sts.py --pep` registers the demo's PEP (a bare `--pep` is local). `GET /attribute-protected` and `GET /orders/42` are 401 when signed out, then 200 or 403. The header links those pages. The signed-in name is the UserInfo username.

### DPoP

When DPoP is in use, a proof (`typ` `dpop+jwt`, the public `jwk`, `jti`, `htm`, `htu` without query or fragment, `iat`) goes on every PAR request and every token request (code, refresh, client credentials), and `dpop_jkt` (the key's RFC 7638 thumbprint) goes on the authorization request (in the PAR body when PAR is used). The token response's `token_type` must then be `DPoP`; without a proof it must be `Bearer`. A 400 `use_dpop_nonce` from the authorization server, or a 401 with `WWW-Authenticate: DPoP error="use_dpop_nonce"` from a resource server, is retried once with the nonce the response gave, and the latest nonce per origin is sent on the next proof.

`rp.ResourceRequest(method, url, headers, body, accessToken)` calls a resource server with the token: `Authorization: DPoP` and a proof carrying `ath` when DPoP is in use, `Authorization: Bearer` otherwise. `rp.UserInfo` uses it. `SignalsReceiver.New(...).WithRelyingParty(rp)` calls the SSF transmitter with the relying party's client-credentials token for `ssf.manage` through the same path, so every transmitter call carries a proof when the token is DPoP-bound. `rp.UsesDpop` and `rp.DpopSigner` say whether and with which key.

### Session token cache

`rp.Complete(query, request, sessionId)` keeps the sign-in's tokens in `rp.SessionStore` under `sessionId`, or under a new handle when none is given (`login.SessionId` either way). `rp.SessionAccessToken(sessionId)` returns a valid access token: the cached one while it has more than 30 seconds left, otherwise one obtained with the refresh token (with a DPoP proof when DPoP is in use), and the cache is updated. An unknown session, an expired one with no refresh token, or a failed refresh removes the entry and throws `OidcError` with code `session`. `rp.RemoveSession(sessionId)` clears an entry; a receiver built `WithRelyingParty(rp)` also clears the entries of sessions it ends (a CAEP `session-revoked`) and of `Untrack`. The default store is `MemorySessionTokenStore`; set `rp.SessionStore` to an `ISessionTokenStore` of your own for a store shared across processes.

## Thread safety

Build **one `RelyingParty` and one `SignalsReceiver` per process** and share them across every request thread. Each user's state is keyed by your session id, never held in the shared objects.

| Object | Shared across threads? | |
|---|---|---|
| `RelyingParty` | Yes | `Authorize`, `Complete`, `SessionAccessToken`, `RemoveSession`, `Refresh`, `ClientCredentials`, `UserInfo`, `Decide` and `DecideSession` may run at once. An authorization code is accepted once, whichever thread presents it. |
| `SessionAccessToken` | Yes | One refresh per session is in flight; the other callers wait and get the refreshed token, so a provider that rotates refresh tokens never signs a user out. A refresh never writes back a session removed while it ran. |
| `SessionIndex` | Yes | Every member takes one lock. |
| `MemorySessionTokenStore` | Yes | Per process. Several processes need a shared `ISessionTokenStore`; refreshes are then single-flight per process, and a refresh that loses to another process keeps that process's tokens. |
| `SignalsReceiver` | Yes | `Track`, `Untrack`, `On`, `PollOnce`, `Start` and `Stop` may run at once. Concurrent `Start` calls start one poll thread; a `Stop` during `Start` wins. |
| `Http` | Yes | One shared client, plus one per `tlsCa` and host, reused for every call. `Send` blocks the calling thread for the exchange (the `RelyingParty` API is synchronous); `SendAsync` holds no thread. In ASP.NET Core, call the synchronous API from a handler that may block, or wrap it in `Task.Run`. |
| `Transaction`, `Login` | No | Values for one sign-in. Keep a transaction per browser (in its session), not in a shared field. |

## The iya-sts trust chain (`tlsCa`)

`tlsCa` in `demo/oidc.json` (default `generated/idp-ca.pem`, relative to `demo/`) names the iya-sts TLS listener CA trust chain. The install script, `python3 scripts/configure_iya_sts.py`, fetches the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root; the chain the handshake presents when that is missing), writes it to that file, and prints the path, the anchor's subject and its SHA-256. The library reads every PEM block of the file as its trust store.

The demo image carries that file from build time: `COPY demo demo` takes it in, and `.dockerignore` admits it and nothing else under `demo/generated` (the client secret and a generated test-user password stay out). Build the demo image after the install script has run, and rebuild it after re-running the install script against a different iya-sts. A build without the file (CI, a fresh clone) still succeeds. At start the container refreshes the file from iya-sts and keeps the built-in one when that fails; `TLS_CA_REFRESH=0` turns the refresh off.

The install script never prints a generated test-user password: it writes it to `demo/generated/<user>.password` (mode 0600) and prints only that path. The client secret is `demo/generated/client-secret` (mode 0600), mounted into the demo container, never built into the image; it is never printed, and `--dry-run`'s plan does not hold it.

## Tests

```bash
docker build --target test .
```

The suite runs in a container.

The tests build an in-process stub provider and a stub transmitter. They do not need a live iya-sts.

`python3 scripts/live_iya_sts.py` is the live half. It starts iya-sts when `IYA_STS_URL` is unset, runs the install script in a copy of the repository (which writes the client secret and the trust chain into that copy's `demo/generated`), then builds the demo image, checks that the image holds the saved chain and no client secret, and runs it with only the client secret mounted and `TLS_CA_REFRESH=0`. It then signs in, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. The nightly workflow runs the unit suite and this script. `.github/workflows/nightly.yml` runs at 07:34 UTC (`34 7 * * *`) and on `workflow_dispatch`. `IYA_STS_IMAGE` starts a fresh container from an image already built; without it or `IYA_STS_URL` the script clones and builds iya-sts `main`. `LIVE_STS_PORT` defaults to 18524 and `LIVE_DEMO_PORT` to 18624; the script refuses 3000, 8081, and 18481 through 18495. Registration runs `scripts/configure_iya_sts.py` with the host's stdlib python3, never dotnet. Always use a fresh iya-sts: a second registration of the same client fails.

## Layout

| Path | What it is |
|---|---|
| `src/IyaSec.OidcCaepRisc` | The library, package `IyaSec.OidcCaepRisc`, namespace `IyaSec.Oidc`. |
| `tests/IyaSec.OidcCaepRisc.Tests` | `dotnet test` ports of the Python relying-party and Shared Signals tests. |
| `demo` | `demo/Program.cs`. Config is `demo/oidc.json`. |
| `scripts/configure_iya_sts.py` | Registers the confidential client on iya-sts. Loopback redirects follow the running container's `PORT`, then the shell `PORT`. |
| `scripts/live_iya_sts.py` | The live sign-in against iya-sts, separate from the unit suite. |
| `Dockerfile`, `docker-compose.yml` | The demo image. Compose uses host networking. |

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

`PORT` defaults to 3000. A loopback redirect and post-logout URL follow `PORT`. Any other host is left as written. An explicit `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL.

```sh
docker compose up --build
```

`GET /healthz` returns `ok`. `GET /` is the page. `GET /login` starts `Authorize` and redirects (`prompt` on the query is passed to `Authorize`). `GET /callback` completes the code exchange. `POST /logout` signs the local session out. `GET /attribute-protected` and `GET /orders/42` (and `POST /orders/42`) ask the PEP: 401 when signed out, 403 when no decision can be asked, otherwise the decision's status. The header links `/`, `/attribute-protected`, and `/orders/42`, and a signed-in page names the UserInfo username. `GET /live-status` is JSON for the sign-in and the Shared Signals events this process has accepted. It does not include tokens. It reports `dpop`, and, when a PEP is configured, `pep` without the assertion key. The demo passes its local session id to `Complete`, reads the access token with `SessionAccessToken` (and calls UserInfo with it) on `GET /`, removes it on sign-out, and builds the receiver `WithRelyingParty`. Shutdown stops the PEP. The install script registers the client with `id_token_signed_response_alg` RS256 (`oauthIdTokenSignedResponseAlg`). `--pep` adds the PEP's account, key, catalogue row, and policy.

`docker-compose.yml` sets `network_mode: host`. The image sets `ENV PORT=3000`. The health check calls `http://127.0.0.1:${PORT}/healthz`. The running container's `PORT` wins over the shell's when `scripts/configure_iya_sts.py` registers the application.

Demo JSON uses `file:` and the configuration's own placeholders. It does not contain a generated secret or key.
