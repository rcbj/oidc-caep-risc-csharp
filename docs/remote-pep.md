<!-- SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC -->
<!-- SPDX-License-Identifier: MIT -->

# The embedded PEP

A `pep` section makes this relying party an embedded policy enforcement point for one iya-sts application. The PEP itself is the package `IyaSec.IyaPep` 0.1.0 (namespace `IyaSec.IyaPep`). This library only wires it: OpenID Connect uses the provider's issuer and this client's `clientId`, and `IyaSec.IyaPep` asks the PDP and evaluates.

## Building with the PEP

The PEP is optional, as the Rust crate's `pep` feature is:

- **A plain build has no PEP.** `dotnet build` needs nothing beyond nuget.org. A configuration with a `pep` section is refused when the relying party is created: `pep is configured, and this build has no embedded PEP (build IyaSec.OidcCaepRisc with -p:IyaPep=true; see docs/remote-pep.md)`. A `pep: null` is no section. `RelyingParty.PepBuilt` says which build this is.
- **`-p:IyaPep=true` builds it in** (the `IYA_PEP` constant, `Directory.Build.props`), against `IyaSec.IyaPep` packed from [iya-pep-csharp](https://github.com/rcbj/iya-pep-csharp) at the commit `iya-pep.commit` names. The pin is a full SHA, never a branch.

  ```sh
  sh scripts/pack_iya_pep.sh iya-pep.commit /nupkg
  dotnet build -p:IyaPep=true
  ```

  `nuget.config` lets `IyaSec.IyaPep` come only from `/nupkg`, never from nuget.org.
- **The images and the release build with it.** The test image runs the suite twice: with the PEP, where none of its tests is skipped, and then without it, where a `pep` section must be refused. The demo image is built with the PEP. `publish.yml` packs `IyaSec.IyaPep` the same way and packs this library with `-p:IyaPep=true`. The package carries `IyaSec.IyaPep.dll` in its own `lib` folder rather than depending on a package nuget.org does not serve.

The section is off unless it is present. JSON members are camelCase. An unknown member is refused (`pep.<name> is not a setting`). `name` and `assertionKey` are required. `pdpUrl` defaults to the provider's issuer. `application` defaults to `clientId`.

| Member | Default | Meaning |
|---|---|---|
| `name` | required | The PEP's service account, 1–128 characters of `[A-Za-z0-9._-]`. |
| `assertionKey` | required | The PEP's own private key file. |
| `mode` | `local` | `local` pulls the application's policies and decides in process. `central` asks `POST /access/v1/evaluation`. |
| `clientId` | `sts-remote-pep` | The client id of the PEP's token. |
| `pdpUrl` | the issuer | The iya-sts origin the PEP calls. |
| `application` | `clientId` | The application the PEP is bound to. |
| `pollIntervalMs` | 15000 | How often a local PEP pulls policies. |
| `fallbackPollMs` | 300000 | The pull interval when policy events are excluded. |
| `heartbeatIntervalMs` | 30000 | How often the PEP tells the PDP it is alive. |
| `decisionRecords` | true | Decision records are queued for the PDP. |
| `permitCacheMs` | 0, at most 60000 | A central PEP may cache a Permit this long. Forbidden in `local`. |
| `permitCacheMaxEntries` | 10000, from 1 to 1000000 | The most Permits the central cache holds; the least recently used is evicted first, and expired ones are swept. |
| `signals` | this library's `signals` | When false, the PEP polls for policy changes itself. |
| `timeoutMs` | 10000, at least 100 | The PDP call timeout. |
| `tlsCa` | this library's PEM `tlsCa`, when the section omits it | Trust for the PDP. A path is not copied; inline PEM is. |

Only a Permit is HTTP 200. Every other decision, including no policy, an unreachable PDP, a bad answer, and an engine fault, is 403. Those failures are Unavailable, never a Permit. `Decision.HttpStatus` is that rule. A missing sign-in is Deny (`no signed-in session`) and the PDP is not asked. No `pep` section is Unavailable (`no pep section is configured`).

## Three keys

OpenID Connect already has a `private_key_jwt` key and may have a DPoP key. Shared Signals may have a TLS client key (`ssf.clientKey`). The PEP needs a fourth-distinct assertion key: its thumbprint, `SigningKey.PemThumbprint` (RFC 7638), must not equal any of those three. This library does not invent a thumbprint and does not send a mutual-TLS client certificate. A shared key is refused before the PEP is started:

- `pep.assertionKey is the private_key_jwt key; the PEP needs a key of its own`
- `pep.assertionKey is the DPoP key; the PEP needs a key of its own`
- `pep.assertionKey is the Shared Signals TLS client key; the PEP needs a key of its own`

## Asking

```csharp
var decision = rp.Decide(login, IyaSec.IyaPep.Access.Of("read", "order", "42"), userinfo);
if (decision.HttpStatus == 200) { /* Permit */ }
```

`rp.DecideSession(sessionId, access, userinfo)` uses the sign-in `Complete` remembered. UserInfo is laid over the ID token's claims. The subject id stays `username`, else `preferred_username`, else `sub`. `rp.Stop()` stops the PEP's background thread.

## Shared Signals

When the mode is `local`, or `permitCacheMs` is greater than zero, the receiver asks for `urn:iya:sts:secevent:event-type:pep-policies-changed` and reports the stream: requested, excluded, or down. A poll failure is down. With `signals` false the PEP still polls on its own. Add Subject and Remove Subject are on unless `ssf.addSubjects` is false. The person is added at sign-in (`verified` true) and removed when their last sign-in ends. A refusal is logged once and the sign-in still succeeds. The application itself is added as `{"format":"opaque","id":"<application>"}` when the receiver starts, and it is never removed. A central PEP with no permit cache does not name the application.

## The demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Request verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.

`python3 scripts/configure_iya_sts.py --pep` (a bare `--pep` is local; `--pep central` is the other mode) creates the service account `pep-oidc-caep-risc-csharp-demo`, a P-256 key at `generated/pep-key.pem` (mode 0600, never printed), a certificate request whose subject is `CN=pep-oidc-caep-risc-csharp-demo`, the catalogue row `subject.acr` = `urn:example:acr`, and the application's own policy. `GET /orders/42` needs a sign-in with an acr. `POST /orders/42` is denied. `GET /attribute-protected` needs the directory attribute `attr1` = `abc123`. Both are 401 when signed out. The navigation links `/`, `/attribute-protected`, and `/orders/42`. The page shows the UserInfo username, not `sub`.

`GET /live-status` adds `username`, `sub`, `acr`, `tokenType`, and `pep` (no key and no token). It still reports `dpop`.
