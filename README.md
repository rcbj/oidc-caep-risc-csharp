# oidc-caep-risc-csharp

A confidential OpenID Connect relying party for a traditional .NET application, and a CAEP and RISC receiver on one Shared Signals poll stream. Authorization Code with PKCE (S256) is required. Client authentication is `client_secret_basic`, `client_secret_post`, or `private_key_jwt`. A public client (`tokenEndpointAuthMethod` `"none"`) is refused. The algorithms it verifies are listed under [Signature algorithms](docs/algorithms.md#signature-algorithms).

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
| `dpopKey` | none | A PEM private key or private JWK (inline, `file:`, `env:`, or a path) for the DPoP proofs, for an application that runs several processes. Without it the key pair is generated when the relying party is created and held in memory only. Any key type of [Signed by the library](docs/algorithms.md#signed-by-the-library) except Ed448 (rcbj/iya-sts#2708). |
| `dpopAlg` | `ES256` | The DPoP proof algorithm: the generated key's algorithm, or one the `dpopKey` can sign (e.g. `PS256` for an RSA key). Post-quantum proofs make large headers: see [Request size](docs/algorithms.md#request-size-with-post-quantum-dpop). |
| `privateKeyAlg` | the key's | The `private_key_jwt` algorithm; must fit `privateKey` (PEM or private JWK) and, when the provider lists them, be in `token_endpoint_auth_signing_alg_values_supported`. Without it: `RS256` for RSA, the curve's `ES*`, `EdDSA`, or the AKP key's `alg` (the first the provider lists). |
| `encryptionKeys` | none | The private JWKs (a JWK Set or list; inline, a path, `file:` or `env:`) that decrypt encrypted ID Tokens and UserInfo ([Encryption algorithms](docs/algorithms.md#encryption-algorithms)). |
| `allowCbcJwe` | `false` | Accept `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` content encryption (mirrors iya-sts `crypto.allowCbcJwe`). |
| `idTokenSigningAlgs` | `["RS256"]` | The ID token algorithms accepted, intersected with the provider's `id_token_signing_alg_values_supported`; creation fails when the intersection is empty. `none` is never accepted. A symmetric algorithm (HS256, HS384, HS512) is accepted only when named here, and the client secret must then be at least 32, 48 or 64 octets (RFC 7518 section 3.2). |
| `idTokenSignedResponseAlg` | none | Pins one algorithm; the provider must advertise it. |
| `requireIdTokenTypAndAtHash` | `true` | The ID token header must carry `typ` `JWT` or `application/jwt`, and when the token response carries an access token the ID token must carry a matching `at_hash`. `false` checks each only when present. |
| `acrValues` | none | `acr_values` (a string or a list) sent on every authorization request; `AuthorizeOptions.AcrValues` overrides it per request. When `acr_values` was sent, the code exchange's ID token must carry an `acr` that is one of them. The refresh path does not re-check `acr`. |
| `clockToleranceSec` | 30 | Clock skew for `exp`, `nbf`, `iat`, and `auth_time`. An `iat` more than this in the future is refused. |
| `maxIdTokenAgeSec` | 600 | The oldest `iat` accepted. |

`redirectUri`, `postLogoutRedirectUri`, and a per-request `AuthorizeOptions.RedirectUri` must be https, or http on a loopback host (`localhost`, `127.0.0.1`, `[::1]`). `allowInsecure` does not relax this; it only lets the provider's own endpoints use http.

## Signature and encryption algorithms

What this library verifies, what it signs, and what it encrypts or decrypts is in [Signature and encryption algorithms](docs/algorithms.md).

## Embedded PEP

A `pep` object turns on the embedded iya-sts PEP (`IyaSec.IyaPep` 0.1.0). It is off when the section is absent. `name` and `assertionKey` are required. `mode` is `local` (the default) or `central`. `pdpUrl` defaults to the issuer and `application` to `clientId`. Only a Permit is HTTP 200; every PEP failure is 403. The assertion key is a key of its own: `SigningKey.PemThumbprint` must differ from the `private_key_jwt` key, the DPoP key, and the Shared Signals TLS client key. Mutual-TLS client certificates are not sent. `rp.Decide`, `rp.DecideSession`, and `rp.Stop` are the host's calls. `docs/remote-pep.md` is the full account.

**The PEP is optional, as the Rust crate's `pep` feature.** A plain `dotnet build` has none, needs no package that nuget.org lacks, and refuses a `pep` section when the relying party is created (`RelyingParty.PepNotBuilt`). `-p:IyaPep=true` builds it in. `IyaSec.IyaPep` is pinned to the `iya-pep-csharp` commit in `iya-pep.commit`, never a branch. `scripts/pack_iya_pep.sh iya-pep.commit /nupkg` packs it into `/nupkg`, and `nuget.config` lets that package come only from there. The test image, the demo image and `publish.yml` all build this way. The released `IyaSec.OidcCaepRisc` package is built with the PEP and carries `IyaSec.IyaPep.dll` itself rather than depending on a package no feed serves. Without the PEP, `rp.Decide`, `rp.DecideSession` and `rp.Pep()` do not exist.

`python3 scripts/configure_iya_sts.py --pep` registers the demo's PEP (a bare `--pep` is local). `GET /attribute-protected` and `GET /orders/42` are 401 when signed out, then 200 or 403. The header links those pages. The signed-in name is the UserInfo username.

### DPoP

When DPoP is in use, a proof (`typ` `dpop+jwt`, the public `jwk`, `jti`, `htm`, `htu` without query or fragment, `iat`) goes on every PAR request and every token request (code, refresh, client credentials), and `dpop_jkt` (the key's RFC 7638 thumbprint) goes on the authorization request (in the PAR body when PAR is used). The token response's `token_type` must then be `DPoP`; without a proof it must be `Bearer`. A 400 `use_dpop_nonce` from the authorization server, or a 401 with `WWW-Authenticate: DPoP error="use_dpop_nonce"` from a resource server, is retried once with the nonce the response gave, and the latest nonce per origin is sent on the next proof.

`rp.ResourceRequest(method, url, headers, body, accessToken)` calls a resource server with the token: `Authorization: DPoP` and a proof carrying `ath` when DPoP is in use, `Authorization: Bearer` otherwise. `rp.UserInfo` uses it. `SignalsReceiver.New(...).WithRelyingParty(rp)` calls the SSF transmitter with the relying party's client-credentials token for `ssf.manage` through the same path, so every transmitter call carries a proof when the token is DPoP-bound. `rp.UsesDpop` and `rp.DpopSigner` say whether and with which key.

### Session token cache

`rp.Complete(query, request, sessionId)` keeps the sign-in's tokens in `rp.SessionStore` under `sessionId`, or under a new handle when none is given (`login.SessionId` either way). `rp.SessionAccessToken(sessionId)` returns a valid access token: the cached one while it has more than 30 seconds left, otherwise one obtained with the refresh token (with a DPoP proof when DPoP is in use), and the cache is updated. An unknown session, an expired one with no refresh token, or a failed refresh removes the entry and throws `OidcError` with code `session`. `rp.SessionTokensFor(sessionId)` reads the kept tokens; `rp.RemoveSession(sessionId)` clears an entry; a receiver built `WithRelyingParty(rp)` also clears the entries of sessions it ends and of `Untrack`, and removes the cached tokens every CAEP or RISC event in `SignalsReceiver.TokenRemovingEvents` names, in every process sharing the store.

The default store, `MemorySessionTokenStore`, encrypts every entry (AES-256-GCM, a random key held only in memory), keys it by an HMAC of the session id, and checks an idle timeout (24 hours) and an absolute lifetime (30 days) at read (`tokenCache.idleTimeoutSec`, `tokenCache.absoluteLifetimeSec`, `0` for off). For a store shared across processes, give `rp.SessionStore` a `ProtectedSessionTokenStore` over your own `ITokenCacheStore`, with a key provider to encrypt it. [The session token cache](docs/token-cache.md) lists every option and default.

## Thread safety

Build **one `RelyingParty` and one `SignalsReceiver` per process** and share them across every request thread. Each user's state is keyed by your session id, never held in the shared objects.

| Object | Shared across threads? | |
|---|---|---|
| `RelyingParty` | Yes | `Authorize`, `Complete`, `SessionAccessToken`, `RemoveSession`, `Refresh`, `ClientCredentials`, `UserInfo`, `Decide` and `DecideSession` may run at once. An authorization code is accepted once, whichever thread presents it. |
| `SessionAccessToken` | Yes | One refresh per session is in flight; the other callers wait and get the refreshed token, so a provider that rotates refresh tokens never signs a user out. A refresh never writes back a session removed while it ran. |
| `SessionIndex` | Yes | Every member takes one lock. |
| `MemorySessionTokenStore` | Yes | Per process. Several processes need a `ProtectedSessionTokenStore` over a shared `ITokenCacheStore`; refreshes are then single-flight per process, written back by compare-and-set, and a refresh that loses to another process keeps that process's tokens. |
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
| `scripts/configure_iya_sts.py` | Registers the confidential client on iya-sts. Loopback redirects follow the running container's `PORT`, then the shell `PORT`. Each `/admin-api` operation the index (`GET /admin-api`) marks for a transaction (`roles/add-member`, `users/set-password`) is sent with an `Iya-Transaction-ID`, created just before with the script's own token and used once, so the script runs against a product-mode iya-sts (`transactions.enforce` on). An iya-sts that cannot create one for a program (before rcbj/iya-sts#2761) gets the call without it; if that call is then refused with `transaction_required`, the script stops and says to run a newer iya-sts or set the realm's `transactions.enforce` to `warn`. The identifier is never printed. |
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
