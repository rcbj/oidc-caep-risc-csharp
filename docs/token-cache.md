<!-- SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC -->
<!-- SPDX-License-Identifier: MIT -->

# The session token cache

`rp.Complete(query, request, sessionId)` keeps a sign-in's tokens (access token, refresh token, ID token, subject, provider session id, email) in `rp.SessionStore`, and `rp.SessionAccessToken(sessionId)` reads them, refreshing when needed. Nothing that was cached before is dropped. This page lists how that cache is protected and every option, with its default.

**A fresh install needs nothing new.** With only the relying party's own configuration, every protection marked *on* below works without an external service, package, key or setting. Everything marked *off* is turned on by one option.

## Defaults

| Feature | Default | Option |
|---|---|---|
| Encrypted entries in the library's in-memory store | **on**: AES-256-GCM, a random 32-byte key generated when the store is built, held only in this process's memory (pinned, never exported, never logged) | none needed |
| Hashed slot keys | **on**: HMAC-SHA-256 of the session id under the key provider's index key; SHA-256 for a store with no key provider | none |
| Idle timeout | **on**, 24 hours | `tokenCache.idleTimeoutSec` (`0` turns it off) |
| Absolute lifetime | **on**, 30 days | `tokenCache.absoluteLifetimeSec` (`0` turns it off) |
| Bound of the in-memory store | 100 000 sessions; at the insert an expired session is dropped first, otherwise the oldest added; a dropped session leaves the indexes too, and the indexes themselves are never dropped | `tokenCache.maxSessions` |
| Sessions per subject | at most 256 per subject; a new sign-in beyond that ends the subject's oldest session, with a log line (lists by email address or provider session are not capped) | `tokenCache.maxSessionsPerSubject` (`0` for no cap) |
| Single-flight refresh and compare-and-set write-back | **on** in the built-in stores | none |
| Redaction of tokens and keys in `ToString` | **on** | none |
| Wiping of key and plaintext buffers | **on** | none |
| Removal of cached tokens on Shared Signals events | **on once a receiver is configured** with `SignalsReceiver.New(...).WithRelyingParty(rp)`; no receiver, nothing changes | `WithRelyingParty` |
| Key provider for a shared or persistent store | **off**: an application store without one keeps its entries unencrypted, and one warning is written | `new ProtectedSessionTokenStore(store, keys)` |
| Process hardening (core dumps off, locked key pages) | **off** | `TokenCacheHardening.DisableCoreDumps()`, `new MemoryCacheKeyProvider(lockMemory: true)` |
| DPoP | unchanged: `auto` (used when the provider advertises it), as before | `dpop`: `auto`, `always`, `never` |

```json
{ "tokenCache": { "idleTimeoutSec": 86400, "absoluteLifetimeSec": 2592000, "maxSessions": 100000, "maxSessionsPerSubject": 256 } }
```

## Encrypted entries

Every entry is an envelope, `{"v":1,"kid":"…","nonce":"…","ct":"…"}`: AES-256-GCM from .NET's `System.Security.Cryptography.AesGcm` (16-byte tag at the end of `ct`), a fresh 12-byte random nonce per write, both base64url. The additional authenticated data is the UTF-8 of `iya-token-cache/v1`, the store namespace (`oidc-session` or `oidc-index`), the hashed slot key and the key id, each preceded by its four-byte big-endian length, so an entry copied to another slot, namespace or key id does not open. An entry that does not authenticate under a key the provider holds, or is a plaintext entry from before the upgrade, is read as **no session** (the person signs in again) and deleted. An entry that names a key this process does not hold, or whose key the provider failed to give (it threw), is read as no session **and left in place**: it may be another process's, written under a key this one has not been given yet, and a key service being down is no reason to sign anybody out. Neither is ever an error the application must handle.

## Key providers

`ICacheKeyProvider` has `Current()` (the key id and 32-byte key new entries are written with), `ById(kid)` (the key an entry was written with) and `IndexKey()` (the stable HMAC key of the slot keys).

* `MemoryCacheKeyProvider` is the default of the in-memory store. What it encrypted cannot be read by another process or after a restart, which is right for memory. `Dispose()` wipes it.
* `StaticCacheKeyProvider(currentKid, keys, indexKey)` takes keys from the application's configuration. Rotate by adding a key and naming it current: entries are written with the current key and read by their own `kid`, so the old ones stay readable until they expire. **With more than one key, `indexKey` is required** and must be the same in every process: derived from whichever key is current, it would differ between the processes that have switched and those that have not, and a revocation in one half would miss the sessions of the other. With a single key it may be left out (it is derived from that key).
* **Rotating the index key itself renames every slot**: the sessions and index entries under the old one are orphaned (no one finds them; a store-side time to live, below, removes them), and everyone signs in again. **Change the index key in every process at once** (stop the fleet, or switch it with one configuration change): processes with different index keys name the same session differently, and an event received by one misses the sessions written by the other. The index seal key follows the provider's index key as soon as it changes.
* `DelegateCacheKeyProvider(current, byId, indexKey)` takes three callbacks, typically over a KMS client the application owns. The library depends on no KMS.

**Rotate in two steps** when several processes share a store: first give every process the new key (as a key it reads), then make it current. A process asked to read an entry under a key it does not hold leaves the entry alone, so nothing is lost in between, but it cannot read that session either. The secondary indexes are sealed under a key derived from the index key, not under the current key, so every process keeps reading and updating them through a rotation.

## A store shared between processes

Implement `ITokenCacheStore` (`Get`, `Set`, `Remove`, and `CompareAndSet(slot, expected, next)`, ideally atomic: Redis `WATCH`/`MULTI` or a script, SQL `UPDATE … WHERE value = @expected`) over your store, and give the relying party a protected store over it:

```csharp
var keys = new StaticCacheKeyProvider("k1", new Dictionary<string, byte[]> { ["k1"] = key32 }, indexKey32);
rp.SessionStore = new ProtectedSessionTokenStore(new MyRedisTokenCacheStore(redis), keys);
```

Without a key provider the entries stay unencrypted JSON (one warning names this option). The library depends on no store client. The default `CompareAndSet` of `ITokenCacheStore` is a get-check-set, which is **not atomic**; override it (and `AtomicCompareAndSet`) when the store can do better.

**Give a shared store a store-side time to live.** Lifetimes are checked at every read, but an entry nobody reads again is never read; implement `Set(slot, entry, expiresAt)` and `CompareAndSet(slot, expected, next, expiresAt)` (Redis `PX`, an expiry column the database sweeps), which the protected store calls with each session's idle or absolute expiry, whichever is sooner. The defaults ignore the time. The library's memory store uses it to drop expired entries first at its bound.

An `ISessionTokenStore` of the application's own that is not a `ProtectedSessionTokenStore` still works as before, unencrypted, with one warning, except that the relying party now keys it by `TokenCacheSlots.Sha256(sessionId)` instead of the raw session id, checks its lifetimes at read, and compares-and-sets with the interface's default get-check-set. Read through `rp.SessionTokensFor(sessionId)`, which works whatever the store.

**Upgrading changes slot keys**, so the sessions held in a persistent store sign in once again.

**Release note: an application's own `ISessionTokenStore` is now keyed by a hash.** The relying party gives it `TokenCacheSlots.Sha256(sessionId)` instead of the session id, so a store that looks sessions up by id elsewhere (an admin page, a sign-out of its own) must hash the id the same way, or read through `rp.SessionTokensFor(sessionId)` and `rp.RemoveSession(sessionId)`. Its `SessionTokens.Version` is now a random number per write, not a counter.

## Hashed slot keys

A store is never keyed by a raw session id, subject, provider session id or email: a session's slot is `base64url(HMAC-SHA-256(indexKey, sessionId))` (SHA-256 without a key provider), and the secondary indexes (by subject, by provider session, by email) are `idx.<kind>.` and the same hash of the kind and value. The index entries are themselves sealed and hold only slot keys. A slot leaves an index only when its session goes (removal, expiry, the bound) or no longer matches; an index is never cut short to make room, so an event always finds every live session it names. The relying party's own record of a sign-in for `DecideSession` is kept without its tokens, under the SHA-256 of the session id; `RemoveSessionsOf` drops the matching records of this process.

## Removal on Shared Signals events

A receiver built `WithRelyingParty(rp)` removes the cached tokens of the sessions an event names, through `rp.SessionStore`, so every process sharing that store sees it. **Whether the session itself ends is still the receiver's `WithEndOn` list, as before**: for an event in that list the cache entry is removed, and `rp.DecideSession` denies the session in every process sharing the store; for any other event in the table only the tokens are taken out of the entry (the next `SessionAccessToken` finds none and the person signs in again), and decisions are unchanged.

| Event | What is removed |
|---|---|
| CAEP `session-revoked` | the provider session (`sid`) when the subject names one, otherwise every session of the subject |
| CAEP `credential-change`, `token-claims-change` | every session of the subject (the next request signs in again) |
| RISC `sessions-revoked`, `account-disabled`, `account-purged`, `credential-compromise`, `identifier-changed` | every session of the subject (by `sub` and by email) |

The receiver's other behaviour is unchanged: the sessions it tracks still end through `onEndSessions` for the events in `WithEndOn`. `SignalsReceiver.TokenRemovingEvents` is the list; `rp.RemoveSessionsOf(subject, sid, email, endSessions)` does the same for an application (`endSessions` is `true` by default).

**A removal is all or nothing per session, and a failure is retried.** The indexes are read, not emptied: each session is removed first, and only then taken out of the lists it was found in. A successful removal leaves every list it was found in. An entry that is not authentic under a key this process holds is deleted. An entry under a key this process does not hold yet (a rotation in progress) is never deleted within the redelivery window: the pass fails and the event is delivered again. Every sign-in carries a marker, a random number set when it is first written and kept by every touch, refresh and re-seal, and kept beside the entry under the index key, which every process holds. An event's first failure captures each list it read (by person, provider session or address): the entries on it this process cannot open, with their markers. The capture belongs to that event alone, and is forgotten only when one of that event's passes succeeds or its retry is dropped; another event's pass neither uses nor clears it. Past the window, the retry deletes such an entry unopened, by compare-and-set, only if the event's capture holds it with the same marker. An entry the capture does not hold, or holds with another marker, is a newer sign-in: it is kept, and that is not a failure. A list the event's first failure could not read is captured by the first pass that reads it. In every other case (no capture for the event, one lost to the bound of 10,000 events, or a list read and not captured) the unreadable entries are kept, with one log line. A retry is dropped, with one log line, once it can no longer cover a live session: 15 minutes plus the absolute lifetime plus 60 seconds after its first failure (30 days plus 60 seconds when the absolute lifetime is off). An entry written by an earlier version of this library has no marker and is not deleted unopened. So an event is never acknowledged while the session survives in another process, and a newer sign-in is never removed blind. When a session cannot be removed, the event is neither acknowledged nor refused: the transmitter delivers it again, and the removal is tried again. A pass goes on past a session it cannot remove and fails once at the end. A retried removal that succeeds also ends the tracked sessions it names (with the same cut-off), sends Remove Subject, and tells `onEndSessions`, whose signal carries `retried: true`. `rp.RemoveSession` (a sign-out) never fails: a store or key failure is logged and the sign-in is forgotten in this process. When the receiver ends several sessions one by one and one of them fails, the application's `onEndSessions` is told about those already ended (they have left the index, so a redelivery would not name them), and the event is then left for redelivery.

**Redelivery is bounded.** An event whose removal keeps failing is left unacknowledged for 15 minutes from its first failure; after that it is refused, its removals are kept on a local list (at most 10,000; the oldest dropped with a log line) and retried at every poll, at most 100 of them or 2 seconds per poll, in rotation (a removal tried, whether it failed or not, goes to the back); the first time a poll's budget runs out with removals still waiting, one line is logged. When one event of a SET fails, the events after it in that SET have not run; each is treated as if it had failed with none of its lists read, so past the window its first readable listing decides. The first failures are remembered for at most 10,000 events; one forgotten that way that fails again is past its window, never given a fresh one. An event whose `iat` is more than 15 minutes old is past its window too. A retried removal ends only sessions created at or before the earlier of the event's `iat` (its arrival when it has none) and its first failure, plus 60 seconds, so a person who signed in again afterwards keeps that session. A session's creation time is its sign-in, kept through refreshes and sealed in the record; a session whose creation time is unknown is removed.

**The library's removals come before the application's callback.** The sessions are ended first; an `onEndSessions` or handler that throws is logged, and the event is still acknowledged. A session is listed before it is written, and a write whose listing cannot be made fails (it is never in the store unfindable).

A removal and a refresh racing in two processes cannot bring a session back: the removal compares-and-sets against the entry it read, and reads again when a refresh wrote in between; a refresh compares-and-sets against the version it read, and a version is a fresh random number at every write (53 bits, so it survives a store that reads JSON numbers as doubles), so a session removed and signed in again under the same id is never overwritten by the refresh of the old one. An application store that does not implement `ISessionTokenStore.RemoveMatching` removes nothing this way (the tracked sessions still end).

## Lifetimes

Each entry carries `CreatedAt` and `LastUsedAt`. Both are checked at every read, an expired entry is deleted and read as no session, and no timer runs. `LastUsedAt` is written back at most once a minute, by compare-and-set against the entry read, so reads stay cheap and a touch never overwrites a refresh. The size bound stays at the insert.

## Refresh

One refresh per session at a time inside a process; concurrent callers wait for its result. The refreshed tokens are written by compare-and-set against the version that was read, so a session removed while the refresh ran (sign-out, a Shared Signals event, another process) stays removed. When the provider answers `invalid_grant`, the store is read again (once more after 250 ms): if another process already rotated the refresh token, its tokens are used; otherwise the entry is deleted and the person signs in again.

## Redaction and wiping

`SessionTokens`, `RelyingParty.Login`, `RelyingParty.Credentials`, `RelyingParty.Transaction`, the key providers and the stores override `ToString` (and `SessionTokens` its debugger display) so no token, refresh token, state, nonce, code verifier or key is printed; no log line or error message carries one. Key arrays and the plaintext buffers of every seal and open are wiped with `CryptographicOperations.ZeroMemory`. .NET strings cannot be wiped, and tokens are strings in the public API: a token's characters stay in memory until the garbage collector reuses them.

## Process hardening (opt-in)

The library never changes the host process by itself. `TokenCacheHardening.DisableCoreDumps()` turns core dumps off (Linux `prctl(PR_SET_DUMPABLE, 0)` and `setrlimit(RLIMIT_CORE, 0)`; macOS `setrlimit`; nothing on Windows) and returns whether it could. **It cannot be undone**: it lowers the hard `RLIMIT_CORE` limit to 0 as well, which an unprivileged process cannot raise again, and child processes inherit it. `new MemoryCacheKeyProvider(lockMemory: true)` asks for the key pages to be locked in memory (`mlock`, best effort).

**A sign-out never fails on a key problem.** `RemoveSession` (and the store's `Remove`) deletes the slot without decrypting it; when the entry cannot be opened, its index listings are left stale, and later removals skip them.

**An address is used only when verified.** A session is listed under its email address, in the store and in the receiver's index, only when the ID Token says `email_verified` is the boolean `true`, and an event naming an address matches a sign-in by it only then.

**An account-wide event that names only a provider session** ends every session of the people who own that provider session's sessions, and that provider session's own sessions. A bare opaque subject names the person, never a session. Only session-revoked narrows to the session it names.

**A session's creation time is its sign-in.** It is set at the first write and kept by every later one, including refreshes; an entry written without one keeps it unknown (and is covered by every cut-off). The receiver's index records when a session was first tracked the same way.
