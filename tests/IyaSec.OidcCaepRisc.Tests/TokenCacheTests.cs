// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text;
using IyaSec.Oidc;
#if IYA_PEP
using IyaSec.IyaPep;
#endif
using Xunit;

namespace IyaSec.OidcCaepRisc.Tests;

/// <summary>
/// The token cache's protection (docs/token-cache.md): encrypted envelopes, key providers and
/// rotation, hashed slot keys, lifetimes at read, compare-and-set, redaction, and the defaults
/// with every opt-in option off.
/// </summary>
public class TokenCacheTests
{
    internal static SessionTokens Tokens(string subject, string? sid = null, string? email = null, string access = "at-secret-value") => new()
    {
        Subject = subject, Sid = sid, Email = email, AccessToken = access, TokenType = "Bearer",
        RefreshToken = "rt-secret-value", IdToken = "id-secret-value", ExpiresAt = DateTime.UtcNow.AddMinutes(5),
    };

    internal static byte[] Key(byte fill) => Enumerable.Repeat(fill, 32).ToArray();

    /// <summary>A store that counts its writes and can be looked into.</summary>
    sealed class Recording : ITokenCacheStore
    {
        public readonly MemoryTokenCacheStore Inner = new();
        public readonly Dictionary<string, string> Seen = new();
        public int Writes;

        public string? Get(string slot) => Inner.Get(slot);

        public void Set(string slot, string entry)
        {
            Interlocked.Increment(ref Writes);
            lock (Seen) Seen[slot] = entry;
            Inner.Set(slot, entry);
        }

        public void Remove(string slot) => Inner.Remove(slot);

        public bool CompareAndSet(string slot, string? expected, string? next)
        {
            var swapped = Inner.CompareAndSet(slot, expected, next);
            if (swapped && next != null)
            {
                Interlocked.Increment(ref Writes);
                lock (Seen) Seen[slot] = next;
            }
            return swapped;
        }

        public bool AtomicCompareAndSet => true;
    }

    [Fact]
    public void TheDefaultStoreEncryptsWithAMemoryKeyAndHashesItsSlots()
    {
        var backend = new Recording();
        var store = new ProtectedSessionTokenStore(backend, new MemoryCacheKeyProvider());
        Assert.True(store.Encrypted);
        store.Set("session-raw-id", Tokens("alice", "sid-a", "alice@example.com"));
        Assert.NotEmpty(backend.Seen);
        foreach (var entry in backend.Seen)
        {
            Assert.DoesNotContain("session-raw-id", entry.Key);
            Assert.DoesNotContain("alice", entry.Key);
            Assert.DoesNotContain("at-secret-value", entry.Value);
            Assert.DoesNotContain("rt-secret-value", entry.Value);
            Assert.DoesNotContain("alice", entry.Value);
            // A session under the memory key; an index under the key derived from the index key.
            Assert.StartsWith(entry.Key.StartsWith("idx.") ? "{\"v\":1,\"kid\":\"idx\"" : "{\"v\":1,\"kid\":\"mem-", entry.Value);
        }
        Assert.Equal("at-secret-value", store.Get("session-raw-id")!.AccessToken);
        Assert.True(new MemorySessionTokenStore().Encrypted);
        // Another store over the same backend has its own random key: it cannot
        // read the entry, and treats it as no session.
        Assert.Null(new ProtectedSessionTokenStore(backend.Inner).Get("session-raw-id"));
    }

    [Fact]
    public void TheRelyingPartyDefaultIsTheEncryptedMemoryStore()
    {
        // No tokenCache section and no key provider: the library's own store,
        // encrypted, with the default lifetimes.
        var store = new MemorySessionTokenStore();
        Assert.Equal(TimeSpan.FromHours(24), store.Options.IdleTimeout);
        Assert.Equal(TimeSpan.FromDays(30), store.Options.AbsoluteLifetime);
        var defaults = Config.ApplyDefaults(new Dictionary<string, object?>
        {
            ["clientId"] = "c", ["redirectUri"] = "https://app.example/cb",
        });
        var section = Assert.IsType<Dictionary<string, object?>>(defaults["tokenCache"]);
        Assert.Equal(86_400L, Convert.ToInt64(section["idleTimeoutSec"]));
        Assert.Equal(2_592_000L, Convert.ToInt64(section["absoluteLifetimeSec"]));
        Assert.Equal("auto", defaults["dpop"]);
        Assert.Throws<OidcError>(() => Config.ApplyDefaults(new Dictionary<string, object?>
        {
            ["clientId"] = "c", ["redirectUri"] = "https://app.example/cb", ["tokenCache"] = new Dictionary<string, object?> { ["idleTimeoutSec"] = -1 },
        }));
    }

    [Fact]
    public void ASharedStoreWithAKeyProviderIsReadByEveryProcessAndRotates()
    {
        var shared = new MemoryTokenCacheStore();
        var index = Key(9);
        var first = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider("k1", new Dictionary<string, byte[]> { ["k1"] = Key(1) }, index));
        var second = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider("k1", new Dictionary<string, byte[]> { ["k1"] = Key(1) }, index));
        first.Set("s1", Tokens("alice"));
        Assert.Equal("at-secret-value", second.Get("s1")!.AccessToken);
        // Rotation: k2 writes, k1 still reads.
        var rotated = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider("k2", new Dictionary<string, byte[]> { ["k1"] = Key(1), ["k2"] = Key(2) }, index));
        Assert.Equal("alice", rotated.Get("s1")!.Subject);
        rotated.Set("s2", Tokens("bob"));
        Assert.Equal("bob", rotated.Get("s2")!.Subject);
        // A process that dropped k1 reads the old entry as no session, and
        // leaves it for the processes that still hold k1.
        var dropped = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider("k2", new Dictionary<string, byte[]> { ["k2"] = Key(2) }, index));
        Assert.Null(dropped.Get("s1"));
        Assert.Equal("alice", first.Get("s1")!.Subject);
        Assert.Equal("bob", dropped.Get("s2")!.Subject);
    }

    [Fact]
    public void AnEntryUnderAKeyThisProcessLacksIsKeptOnReadAndEndedByARevocation()
    {
        var shared = new MemoryTokenCacheStore();
        var index = Key(9);
        // A has rotated to k2; B has not been given k2 yet.
        var aKeys = new StaticCacheKeyProvider("k2", new Dictionary<string, byte[]> { ["k1"] = Key(1), ["k2"] = Key(2) }, index);
        var a = new ProtectedSessionTokenStore(shared, aKeys);
        var b = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider("k1", new Dictionary<string, byte[]> { ["k1"] = Key(1) }, index));
        a.Set("s", Tokens("alice", "sid-a", "alice@example.com"));
        var count = shared.Count;
        // A read in B is a miss, and the entry stays for A.
        Assert.Null(b.Get("s"));
        Assert.Equal(count, shared.Count);
        Assert.Equal("alice", a.Get("s")!.Subject);
        // Within the redelivery window a revocation B receives fails, every
        // time (the event is delivered again), and deletes nothing.
        Assert.Throws<InvalidOperationException>(() => b.RemoveMatchingFor("e-alice", "alice", null, null, true, null));
        Assert.Throws<InvalidOperationException>(() => b.RemoveMatchingFor("e-alice", "alice", null, null, true, null));
        Assert.NotNull(a.Get("s"));
        // A refresh in A changes the bytes, not the sign-in marker.
        var cutoff = DateTime.UtcNow.AddMinutes(1);
        var held = a.Get("s")!;
        var before = shared.Get(TokenCacheSlots.Session(aKeys, "s"));
        var refreshed = held.Copy();
        refreshed.AccessToken = "at-refreshed";
        Assert.True(a.CompareAndSet("s", held.Version, refreshed));
        Assert.NotEqual(before, shared.Get(TokenCacheSlots.Session(aKeys, "s")));
        // Past the window, the retry deletes it unopened: it still carries the
        // marker recorded at the first failure.
        Assert.Equal(1, b.RemoveMatchingFor("e-alice", "alice", null, null, true, cutoff));
        Assert.Null(a.Get("s"));
        // A newer sign-in under the same slot carries a new marker: kept, and
        // the retry keeps failing until it opens here.
        a.Set("r", Tokens("rita"));
        Assert.Throws<InvalidOperationException>(() => b.RemoveMatchingFor("e-rita", "rita", null, null, true, null));
        a.Set("r", Tokens("rita", "sid-r2"));
        Assert.Equal(0, b.RemoveMatchingFor("e-rita", "rita", null, null, true, cutoff));
        Assert.NotNull(a.Get("r"));
        // What stays is the session's listings under its provider session and
        // address, which a removal by them would skip as stale.
        Assert.Equal(0, a.RemoveMatching(null, "sid-a", "alice@example.com"));
        // Both processes list into the same indexes, whichever key they write with.
        a.Set("t", Tokens("carol"));
        b.Set("u", Tokens("carol"));
        // B ends the one it can read, and fails for the other.
        Assert.Throws<InvalidOperationException>(() => b.RemoveMatching("carol", null, null));
        Assert.Equal(1, a.RemoveMatching("carol", null, null));
        Assert.Null(a.Get("t"));
        Assert.Null(b.Get("u"));
    }

    [Fact]
    public void ALaterEventThatFailsInTheWindowCapturesItsListsAndANewerSignInIsKept()
    {
        var shared = new MemoryTokenCacheStore();
        var index = Key(9);
        var a = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider("k2", new Dictionary<string, byte[]> { ["k1"] = Key(1), ["k2"] = Key(2) }, index));
        var b = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider("k1", new Dictionary<string, byte[]> { ["k1"] = Key(1) }, index));
        a.Set("vic-old", Tokens("vic"));
        // An earlier event of its SET failed, so this one starts with its list unread.
        b.NoteUnread("e-later", "vic", null, null);
        Assert.Equal(1, b.CaptureCount);
        // Redelivered within the window, it runs, cannot open vic-old, and
        // captures vic's list as it reads it now.
        Assert.Throws<InvalidOperationException>(() => b.RemoveMatchingFor("e-later", "vic", null, null, true, null));
        Assert.Equal(1, b.CaptureCount);
        // A sign-in made after that is on the list too, unreadable as well.
        a.Set("vic-new", Tokens("vic"));
        // Past the window the captured entry goes and the newer one stays.
        Assert.Equal(1, b.RemoveMatchingFor("e-later", "vic", null, null, true, DateTime.UtcNow.AddMinutes(1)));
        Assert.Null(a.Get("vic-old"));
        Assert.NotNull(a.Get("vic-new"));
        Assert.Equal(0, b.CaptureCount);
    }

    [Fact]
    public void PastTheWindowASignInTheFirstFailureDidNotListIsKept()
    {
        var shared = new MemoryTokenCacheStore();
        var index = Key(9);
        var a = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider("k2", new Dictionary<string, byte[]> { ["k1"] = Key(1), ["k2"] = Key(2) }, index));
        var warned = new List<string>();
        var b = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider("k1", new Dictionary<string, byte[]> { ["k1"] = Key(1) }, index), null,
            line => { lock (warned) warned.Add(line); });
        a.Set("old", Tokens("nina"));
        // The first failure reads nina's list: it holds "old".
        Assert.Throws<InvalidOperationException>(() => b.RemoveMatchingFor("e-nina", "nina", null, null, true, null));
        // A sign-in after it is on the list, but was not on it then.
        a.Set("new", Tokens("nina"));
        // Another event that succeeds does not wipe this one's capture, and
        // an event with no capture of its own keeps what it cannot read.
        Assert.Equal(0, b.RemoveMatchingFor("e-other", null, null, "nobody@example.com", true, null));
        Assert.Equal(0, b.RemoveMatchingFor("e-uncaptured", "nina", null, null, true, DateTime.UtcNow.AddMinutes(1)));
        Assert.NotNull(a.Get("old"));
        lock (warned) Assert.Single(warned, line => line.Contains("cannot read"));
        Assert.Equal(1, b.RemoveMatchingFor("e-nina", "nina", null, null, true, DateTime.UtcNow.AddMinutes(1)));
        // A capture forgotten leaves the order as well, so nothing accumulates.
        Assert.Equal(0, b.CaptureCount);
        for (var i = 0; i < 100; i++)
        {
            b.NoteUnread("e-" + i, "nobody-" + i, null, null);
            b.ForgetCapture("e-" + i);
        }
        Assert.Equal(0, b.CaptureCount);
        Assert.Null(a.Get("old"));
        Assert.NotNull(a.Get("new"));
    }

    [Fact]
    public void PastTheWindowAListTheFirstFailureCouldNotReadIsCapturedByTheFirstPassThatReadsIt()
    {
        var shared = new MemoryTokenCacheStore();
        var index = Key(9);
        var a = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider("k2", new Dictionary<string, byte[]> { ["k1"] = Key(1), ["k2"] = Key(2) }, index));
        var lacksIndex = 1;
        var held = new StaticCacheKeyProvider("k1", new Dictionary<string, byte[]> { ["k1"] = Key(1) }, index);
        var keys = new DelegateCacheKeyProvider(held.Current, held.ById, () =>
        {
            if (Volatile.Read(ref lacksIndex) == 1) throw new TimeoutException("the key service is down");
            return held.IndexKey();
        });
        a.Set("ola", Tokens("olga"));
        var b = new ProtectedSessionTokenStore(shared, keys);
        var cutoff = DateTime.UtcNow.AddMinutes(1);
        // Nothing could be read: nothing is captured, and the retry stays pending.
        Assert.ThrowsAny<Exception>(() => b.RemoveMatchingFor("e-olga", "olga", null, null, true, null));
        Assert.ThrowsAny<Exception>(() => b.RemoveMatchingFor("e-olga", "olga", null, null, true, cutoff));
        Assert.NotNull(a.Get("ola"));
        // The first pass that reads the list captures it.
        Volatile.Write(ref lacksIndex, 0);
        Assert.Equal(1, b.RemoveMatchingFor("e-olga", "olga", null, null, true, cutoff));
        Assert.Null(a.Get("ola"));
    }

    [Fact]
    public void AKeyProviderThatThrowsLeavesTheEntryInPlace()
    {
        var shared = new MemoryTokenCacheStore();
        var good = new StaticCacheKeyProvider(Key(4));
        var writer = new ProtectedSessionTokenStore(shared, good);
        writer.Set("s", Tokens("alice", "sid-a"));
        var count = shared.Count;
        var failing = new DelegateCacheKeyProvider(good.Current, _ => throw new TimeoutException("the key service is down"), good.IndexKey);
        var reader = new ProtectedSessionTokenStore(shared, failing);
        Assert.Null(reader.Get("s"));
        Assert.Equal(count, shared.Count);
        Assert.Equal("alice", writer.Get("s")!.Subject);
        // A tag that does not authenticate under a key that is held is still deleted.
        var slot = TokenCacheSlots.Session(good, "s");
        var raw = shared.Get(slot)!;
        var forged = raw.Replace("\"ct\":\"", "\"ct\":\"AAAA");
        shared.Set(slot, forged);
        Assert.Null(writer.Get("s"));
        Assert.Null(shared.Get(slot));
    }

    [Fact]
    public void ALegacyPlaintextEntryUnderAKeyIsNoSessionAndIsDeleted()
    {
        var shared = new MemoryTokenCacheStore();
        var warnings = new List<string>();
        var plain = new ProtectedSessionTokenStore(new Recording { }, null, null, warnings.Add);
        Assert.False(plain.Encrypted);
        Assert.Single(warnings);
        Assert.Contains("key provider", warnings[0]);
        var plainShared = new ProtectedSessionTokenStore(new Wrapper(shared), null, null, _ => { });
        plainShared.Set("s1", Tokens("alice"));
        Assert.Equal("alice", plainShared.Get("s1")!.Subject);
        var keyed = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider(Key(3)));
        Assert.Null(keyed.Get("s1"));
        // The hashed slots differ (SHA-256 against HMAC), so put the legacy
        // entry where the keyed store looks.
        shared.Set(TokenCacheSlots.Session(new StaticCacheKeyProvider(Key(3)), "s1"), "{\"sub\":\"alice\",\"at\":\"x\"}");
        Assert.Null(keyed.Get("s1"));
        Assert.Null(shared.Get(TokenCacheSlots.Session(new StaticCacheKeyProvider(Key(3)), "s1")));
    }

    /// <summary>An application's store: not the library's memory store, so no key is invented for it.</summary>
    sealed class Wrapper : ITokenCacheStore
    {
        readonly ITokenCacheStore inner;
        public Wrapper(ITokenCacheStore inner) => this.inner = inner;
        public string? Get(string slot) => inner.Get(slot);
        public void Set(string slot, string entry) => inner.Set(slot, entry);
        public void Remove(string slot) => inner.Remove(slot);
    }

    [Fact]
    public void LifetimesAreCheckedAtReadAndZeroTurnsOneOff()
    {
        var idle = new ProtectedSessionTokenStore(new MemoryTokenCacheStore(), null, new TokenCacheOptions { IdleTimeout = TimeSpan.FromMilliseconds(150), TouchInterval = TimeSpan.FromHours(1) });
        idle.Set("s", Tokens("alice"));
        Assert.NotNull(idle.Get("s"));
        Thread.Sleep(250);
        Assert.Null(idle.Get("s"));
        var absolute = new ProtectedSessionTokenStore(new MemoryTokenCacheStore(), null, new TokenCacheOptions { IdleTimeout = TimeSpan.Zero, AbsoluteLifetime = TimeSpan.FromMilliseconds(300), TouchInterval = TimeSpan.Zero });
        absolute.Set("s", Tokens("alice"));
        for (var i = 0; i < 2; i++)
        {
            Thread.Sleep(50);
            Assert.NotNull(absolute.Get("s"));
        }
        Thread.Sleep(300);
        Assert.Null(absolute.Get("s"));
        var off = new ProtectedSessionTokenStore(new MemoryTokenCacheStore(), null, new TokenCacheOptions { IdleTimeout = TimeSpan.Zero, AbsoluteLifetime = TimeSpan.Zero });
        var old = Tokens("alice");
        old.CreatedAt = DateTime.UtcNow.AddYears(-1);
        off.Set("s", old);
        Assert.NotNull(off.Get("s"));
    }

    [Fact]
    public void LastUsedIsWrittenBackAtMostOncePerInterval()
    {
        var backend = new Recording();
        var store = new ProtectedSessionTokenStore(backend, null, new TokenCacheOptions { TouchInterval = TimeSpan.FromMinutes(1) });
        store.Set("s", Tokens("alice"));
        var after = backend.Writes;
        for (var i = 0; i < 50; i++) Assert.NotNull(store.Get("s"));
        Assert.Equal(after, backend.Writes);
        var eager = new ProtectedSessionTokenStore(backend.Inner, null, new TokenCacheOptions { TouchInterval = TimeSpan.Zero });
        eager.Set("t", Tokens("bob"));
        var first = eager.Get("t")!.LastUsedAt;
        Thread.Sleep(20);
        Assert.True(eager.Get("t")!.LastUsedAt >= first);
    }

    [Fact]
    public void CompareAndSetIsAgainstTheVersionRead()
    {
        var store = new MemorySessionTokenStore();
        store.Set("s", Tokens("alice"));
        var held = store.Get("s")!;
        Assert.False(store.CompareAndSet("s", held.Version + 5, Tokens("alice", access: "x")));
        Assert.True(store.CompareAndSet("s", held.Version, Tokens("alice", access: "new")));
        Assert.Equal("new", store.Get("s")!.AccessToken);
        var next = store.Get("s")!.Version;
        Assert.NotEqual(held.Version, next);
        Assert.Equal(held.CreatedAt, store.Get("s")!.CreatedAt);
        Assert.False(store.CompareAndSet("s", held.Version, null));
        Assert.True(store.CompareAndSet("s", next, null));
        Assert.Null(store.Get("s"));
        Assert.False(store.CompareAndSet("s", next, Tokens("alice")));
        Assert.Null(store.Get("s"));
    }

    [Fact]
    public void ARefreshHoldingAVersionNeverOverwritesASignInAgainUnderTheSameId()
    {
        var store = new MemorySessionTokenStore();
        store.Set("s", Tokens("alice", "sid-1"));
        // A refresh reads the session...
        var held = store.Get("s")!;
        // ...it is revoked, and the person signs in again under the same id...
        Assert.Equal(1, store.RemoveMatching("alice", null, null));
        store.Set("s", Tokens("alice", "sid-2", access: "the-new-sign-in"));
        // ...and the refresh's write-back of the revoked tokens fails.
        Assert.False(store.CompareAndSet("s", held.Version, Tokens("alice", "sid-1", access: "the-revoked-one")));
        Assert.Equal("the-new-sign-in", store.Get("s")!.AccessToken);
        Assert.Equal("sid-2", store.Get("s")!.Sid);
    }

    /// <summary>A shared store that runs one action right before the next removal by compare-and-set.</summary>
    sealed class BeforeRemoval : ITokenCacheStore
    {
        public readonly MemoryTokenCacheStore Inner = new();
        public Action? Next;

        public string? Get(string slot) => Inner.Get(slot);
        public void Set(string slot, string entry) => Inner.Set(slot, entry);
        public void Remove(string slot) => Inner.Remove(slot);

        public bool CompareAndSet(string slot, string? expected, string? next)
        {
            if (next == null && expected != null && !slot.StartsWith("idx.", StringComparison.Ordinal))
            {
                var run = Interlocked.Exchange(ref Next, null);
                run?.Invoke();
            }
            return Inner.CompareAndSet(slot, expected, next);
        }

        public bool AtomicCompareAndSet => true;
    }

    [Fact]
    public void Concurrency_a_revocation_racing_a_write_back_still_removes_the_session()
    {
        var keys = new StaticCacheKeyProvider(Key(6));
        var shared = new BeforeRemoval();
        var revoker = new ProtectedSessionTokenStore(shared, keys);
        var refresher = new ProtectedSessionTokenStore(shared, keys);
        refresher.Set("s", Tokens("alice", "sid-a", "alice@example.com"));
        var held = refresher.Get("s")!;
        var wroteBack = false;
        using var barrier = new Barrier(2);
        // In exactly this order: the revocation takes the index and reads the
        // session; the refresh writes its new tokens back; the revocation's
        // compare-and-set then fails, and it must read again.
        shared.Next = () =>
        {
            var writeBack = new Thread(() =>
            {
                barrier.SignalAndWait();
                wroteBack = refresher.CompareAndSet("s", held.Version, Tokens("alice", "sid-a", "alice@example.com", access: "refreshed"));
            });
            writeBack.Start();
            barrier.SignalAndWait();
            Assert.True(writeBack.Join(TimeSpan.FromSeconds(10)));
        };
        Assert.Equal(1, revoker.RemoveMatching("alice", null, null));
        Assert.True(wroteBack);
        Assert.Null(revoker.Get("s"));
        Assert.Null(refresher.Get("s"));
        // Nothing is left indexed (and nothing alive unindexed).
        Assert.Equal(0, shared.Inner.Count);
    }

    [Fact]
    public void AnEventThatDoesNotEndSessionsTakesOnlyTheTokens()
    {
        var store = new MemorySessionTokenStore();
        store.Set("s", Tokens("alice", "sid-a"));
        store.Set("t", Tokens("bob"));
        Assert.Equal(1, store.RemoveMatching("alice", null, null, endSessions: false));
        var kept = store.Get("s")!;
        Assert.Equal("", kept.AccessToken);
        Assert.Null(kept.RefreshToken);
        Assert.Equal("sid-a", kept.Sid);
        Assert.Equal("at-secret-value", store.Get("t")!.AccessToken);
        // Still indexed: a later ending event finds it.
        Assert.Equal(1, store.RemoveMatching(null, "sid-a", null));
        Assert.Null(store.Get("s"));
    }

    [Fact]
    public void TheBoundDropsSessionsInInsertionOrderAndUnindexesThem()
    {
        var store = new MemorySessionTokenStore(3);
        for (var i = 0; i < 5; i++) store.Set("s" + i, Tokens("p" + i));
        Assert.Null(store.Get("s0"));
        Assert.Null(store.Get("s1"));
        Assert.NotNull(store.Get("s2"));
        Assert.NotNull(store.Get("s4"));
        // An update keeps an entry's place.
        store.Set("s2", Tokens("p2", access: "again"));
        store.Set("s5", Tokens("p5"));
        Assert.Null(store.Get("s2"));
        Assert.NotNull(store.Get("s3"));
        // The dropped sessions left the indexes; the live ones are all still there.
        Assert.Equal(0, store.RemoveMatching("p0", null, null));
        for (var i = 3; i < 6; i++) Assert.Equal(1, store.RemoveMatching("p" + i, null, null));
        var indexes = (ITokenCacheStore)typeof(ProtectedSessionTokenStore)
            .GetField("indexes", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .GetValue(store)!;
        Assert.Equal(0, Assert.IsType<MemoryTokenCacheStore>(indexes).Count);
    }

    [Fact]
    public void ABoundedSharedMemoryStoreNeverDropsAnIndexEntry()
    {
        var shared = new MemoryTokenCacheStore(2);
        var store = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider(Key(7)));
        for (var i = 0; i < 50; i++) store.Set("s" + i, Tokens("alice", "sid-" + i));
        Assert.NotNull(store.Get("s49"));
        Assert.Null(store.Get("s0"));
        Assert.Equal(2, store.RemoveMatching("alice", null, null));
        Assert.Equal(0, shared.Count);
    }

    [Fact]
    public void Concurrency_two_processes_compare_and_set_one_session_and_one_wins_each_round()
    {
        var shared = new MemoryTokenCacheStore();
        var keys = new StaticCacheKeyProvider(Key(5));
        var stores = new[] { new ProtectedSessionTokenStore(shared, keys), new ProtectedSessionTokenStore(shared, keys) };
        stores[0].Set("s", Tokens("alice"));
        const int Callers = 8;
        for (var round = 0; round < 50; round++)
        {
            var version = stores[1].Get("s")!.Version;
            var wins = 0;
            using var barrier = new Barrier(Callers);
            var threads = Enumerable.Range(0, Callers).Select(k => new Thread(() =>
            {
                barrier.SignalAndWait();
                if (stores[k % 2].CompareAndSet("s", version, Tokens("alice", access: "a-" + k))) Interlocked.Increment(ref wins);
            })).ToList();
            threads.ForEach(t => t.Start());
            threads.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(30))));
            Assert.Equal(1, wins);
            Assert.NotEqual(version, stores[0].Get("s")!.Version);
        }
    }

    [Fact]
    public void RemoveMatchingRemovesExactlyTheNamedSessionsInEveryProcess()
    {
        var shared = new MemoryTokenCacheStore();
        var keys = new StaticCacheKeyProvider(Key(6));
        var a = new ProtectedSessionTokenStore(shared, keys);
        var b = new ProtectedSessionTokenStore(shared, keys);
        a.Set("a1", Tokens("alice", "sid-a1", "Alice@Example.com"));
        b.Set("a2", Tokens("alice", "sid-a2", "alice@example.com"));
        a.Set("b1", Tokens("bob", "sid-b1", "bob@example.com"));
        Assert.Equal(1, b.RemoveMatching(null, "sid-a1", null));
        Assert.Null(a.Get("a1"));
        Assert.NotNull(a.Get("a2"));
        Assert.Equal(1, b.RemoveMatching(null, null, "ALICE@example.com"));
        Assert.Null(a.Get("a2"));
        a.Set("a3", Tokens("alice", "sid-a3"));
        a.Set("a4", Tokens("alice", "sid-a4"));
        Assert.Equal(2, b.RemoveMatching("alice", null, null));
        Assert.Null(b.Get("a3"));
        Assert.Null(b.Get("a4"));
        Assert.Equal("bob", b.Get("b1")!.Subject);
        Assert.Equal(0, a.RemoveMatching("nobody", "sid-none", "none@example.com"));
        // A slot that was signed in again by someone else is not removed by a stale index entry.
        a.Set("x", Tokens("carol", "sid-x"));
        a.Set("x", Tokens("dave", "sid-y"));
        Assert.Equal(0, b.RemoveMatching("carol", null, null));
        Assert.Equal("dave", a.Get("x")!.Subject);
    }

    [Fact]
    public void Concurrency_sessions_of_one_person_added_at_once_in_two_processes_are_all_indexed()
    {
        var shared = new MemoryTokenCacheStore();
        var keys = new StaticCacheKeyProvider(Key(10));
        var stores = new[] { new ProtectedSessionTokenStore(shared, keys), new ProtectedSessionTokenStore(shared, keys) };
        const int Callers = 8;
        for (var round = 0; round < 20; round++)
        {
            using var barrier = new Barrier(Callers);
            var threads = Enumerable.Range(0, Callers).Select(k => new Thread(() =>
            {
                barrier.SignalAndWait();
                stores[k % 2].Set("r" + round + "-" + k, Tokens("p" + round));
            })).ToList();
            threads.ForEach(t => t.Start());
            threads.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(30))));
            Assert.Equal(Callers, stores[round % 2].RemoveMatching("p" + round, null, null));
        }
    }

    /// <summary>A shared store whose removals of sessions, or whose index writes, can be made to fail.</summary>
    internal sealed class Failing : ITokenCacheStore
    {
        public readonly MemoryTokenCacheStore Inner = new();
        public volatile bool FailRemovals;
        public volatile bool FailIndexWrites;
        // A removal of this one slot fails.
        public volatile string? FailSlot;
        // Remove calls beyond this many throw.
        public int RemovesAllowed = int.MaxValue;

        public string? Get(string slot) => Inner.Get(slot);
        public void Set(string slot, string entry) => Inner.Set(slot, entry);

        public void Remove(string slot)
        {
            if (Interlocked.Decrement(ref RemovesAllowed) < 0) throw new IOException("the store is unavailable");
            Inner.Remove(slot);
        }

        public bool CompareAndSet(string slot, string? expected, string? next)
        {
            var index = slot.StartsWith("idx.", StringComparison.Ordinal);
            if (FailRemovals && !index && next == null) return false;
            if (next == null && slot == FailSlot) return false;
            if (FailIndexWrites && index) return false;
            return Inner.CompareAndSet(slot, expected, next);
        }

        public bool AtomicCompareAndSet => true;
    }

    [Fact]
    public void ARemovalThatFailsLeavesEverySessionFindableAndThrows()
    {
        var shared = new Failing();
        var store = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider(Key(11)));
        store.Set("s1", Tokens("alice", "sid-1"));
        store.Set("s2", Tokens("alice", "sid-2"));
        shared.FailRemovals = true;
        Assert.Throws<InvalidOperationException>(() => store.RemoveMatching("alice", null, null));
        Assert.NotNull(store.Get("s1"));
        // Nothing was taken out of the index: once the store behaves, the
        // same event finds both sessions.
        shared.FailRemovals = false;
        Assert.Equal(2, store.RemoveMatching("alice", null, null));
        Assert.Null(store.Get("s1"));
        Assert.Null(store.Get("s2"));
        Assert.Equal(0, shared.Inner.Count);
    }

    [Fact]
    public void ARemovalPassGoesOnPastASessionItCannotRemoveAndThrowsOnceAtTheEnd()
    {
        var shared = new Failing();
        var keys = new StaticCacheKeyProvider(Key(31));
        var store = new ProtectedSessionTokenStore(shared, keys);
        store.Set("lee-1", Tokens("lee"));
        store.Set("lee-2", Tokens("lee"));
        store.Set("lee-3", Tokens("lee"));
        shared.FailSlot = TokenCacheSlots.Session(keys, "lee-2");
        Assert.Throws<InvalidOperationException>(() => store.RemoveMatching("lee", null, null));
        Assert.Null(store.Get("lee-1"));
        Assert.NotNull(store.Get("lee-2"));
        Assert.Null(store.Get("lee-3"));
        shared.FailSlot = null;
        Assert.Equal(1, store.RemoveMatching("lee", null, null));
    }

    [Fact]
    public void AnEntryNotAuthenticUnderAHeldKeyIsDeletedByARemoval()
    {
        var shared = new MemoryTokenCacheStore();
        var keys = new StaticCacheKeyProvider(Key(32));
        var store = new ProtectedSessionTokenStore(shared, keys);
        store.Set("bad", Tokens("bea"));
        var slot = TokenCacheSlots.Session(keys, "bad");
        var raw = shared.Get(slot)!;
        var ct = System.Text.Json.JsonDocument.Parse(raw).RootElement.GetProperty("ct").GetString()!;
        var flipped = (ct[0] == 'A' ? "B" : "A") + ct[1..];
        shared.Set(slot, raw.Replace(ct, flipped));
        Assert.Equal(1, store.RemoveMatching("bea", null, null));
        Assert.Null(shared.Get(slot));
    }

    [Fact]
    public void OnlyASubjectsListIsCappedAndAnEvictionIsLogged()
    {
        var lines = new List<string>();
        var store = new ProtectedSessionTokenStore(new MemoryTokenCacheStore(), new StaticCacheKeyProvider(Key(33)),
            new TokenCacheOptions { MaxSessionsPerSubject = 2 }, line => lines.Add(line));
        // Five people sharing an address and a provider session: none ended.
        for (var i = 0; i < 5; i++) store.Set("shared-" + i, Tokens("person-" + i, "sid-shared", "team@example.com"));
        for (var i = 0; i < 5; i++) Assert.NotNull(store.Get("shared-" + i));
        Assert.DoesNotContain(lines, line => line.Contains("maxSessionsPerSubject", StringComparison.Ordinal));
        // One subject past its cap: its oldest ends, with a log line.
        for (var i = 0; i < 3; i++) store.Set("mine-" + i, Tokens("me"));
        Assert.Null(store.Get("mine-0"));
        Assert.Contains(lines, line => line.Contains("maxSessionsPerSubject", StringComparison.Ordinal));
    }

    [Fact]
    public void AnUnknownCreationTimeStaysUnknownThroughARefresh()
    {
        var shared = new MemoryTokenCacheStore();
        var keys = new StaticCacheKeyProvider(Key(34));
        var store = new ProtectedSessionTokenStore(shared, keys);
        store.Set("old", Tokens("ola"));
        var slot = TokenCacheSlots.Session(keys, "old");
        var json = System.Text.Json.Nodes.JsonNode.Parse(store.Get("old")!.ToJson())!.AsObject();
        json.Remove("createdAt");
        shared.Set(slot, TokenCacheEnvelope.Seal(keys, "oidc-session", slot, Encoding.UTF8.GetBytes(json.ToJsonString())));
        var held = store.Get("old")!;
        Assert.Equal(default, held.CreatedAt);
        var next = held.Copy();
        next.AccessToken = "at-refreshed";
        Assert.True(store.CompareAndSet("old", held.Version, next));
        Assert.Equal(default, store.Get("old")!.CreatedAt);
        // A first write is stamped.
        store.Set("new", Tokens("nia"));
        Assert.NotEqual(default, store.Get("new")!.CreatedAt);
    }

    [Fact]
    public void ASessionIsListedBeforeItIsWrittenAndAFailedListingWritesNothing()
    {
        var shared = new Failing();
        var store = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider(Key(12)));
        shared.FailIndexWrites = true;
        Assert.Throws<InvalidOperationException>(() => store.Set("s", Tokens("alice")));
        Assert.Null(store.Get("s"));
        shared.FailIndexWrites = false;
        store.Set("s", Tokens("alice"));
        var held = store.Get("s")!;
        shared.FailIndexWrites = true;
        Assert.Throws<InvalidOperationException>(() => store.CompareAndSet("s", held.Version, Tokens("alice", "sid-new")));
        shared.FailIndexWrites = false;
        Assert.Equal(held.Version, store.Get("s")!.Version);
    }

    [Fact]
    public void VersionsAreRandomAndExactInADouble()
    {
        var seen = new HashSet<long>();
        for (var i = 0; i < 2000; i++)
        {
            var version = SessionTokens.NewVersion();
            Assert.InRange(version, 1, (1L << 53) - 1);
            Assert.Equal(version, (long)(double)version);
            seen.Add(version);
        }
        Assert.True(seen.Count > 1990);
    }

    [Fact]
    public void ASubjectHoldsAtMostItsCapOfSessionsAndTheOldestEnds()
    {
        var store = new MemorySessionTokenStore(1000, new TokenCacheOptions { MaxSessionsPerSubject = 3 });
        for (var i = 0; i < 5; i++) store.Set("s" + i, Tokens("alice", "sid-" + i));
        Assert.Null(store.Get("s0"));
        Assert.Null(store.Get("s1"));
        for (var i = 2; i < 5; i++) Assert.NotNull(store.Get("s" + i));
        Assert.Equal(3, store.RemoveMatching("alice", null, null));
        var unlimited = new MemorySessionTokenStore(1000, new TokenCacheOptions { MaxSessionsPerSubject = 0 });
        for (var i = 0; i < 300; i++) unlimited.Set("s" + i, Tokens("bob"));
        Assert.NotNull(unlimited.Get("s0"));
        Assert.Equal(256, new TokenCacheOptions().MaxSessionsPerSubject);
    }

    [Fact]
    public void TheIndexSealFollowsTheProvidersIndexKey()
    {
        var shared = new MemoryTokenCacheStore();
        var index = Key(20);
        var good = new StaticCacheKeyProvider(Key(21));
        var moving = new DelegateCacheKeyProvider(good.Current, good.ById, () => index);
        var a = new ProtectedSessionTokenStore(shared, moving);
        a.Set("s1", Tokens("carol"));
        // The index key changes (a rotation of it): what A lists from now on
        // is sealed under the new one, which another process holding only
        // the new index key reads.
        index = Key(22);
        a.Set("s2", Tokens("carol"));
        var b = new ProtectedSessionTokenStore(shared, new DelegateCacheKeyProvider(good.Current, good.ById, () => Key(22)));
        Assert.Equal(1, b.RemoveMatching("carol", null, null));
        Assert.Null(a.Get("s2"));
    }

    [Fact]
    public void NothingPrintsATokenOrAKey()
    {
        var tokens = Tokens("alice", "sid", "a@example.com");
        Assert.DoesNotContain("secret-value", tokens.ToString());
        var login = new RelyingParty.Login { Subject = "alice", AccessToken = "at-secret-value", IdToken = "id-secret-value", RefreshToken = "rt-secret-value", SessionId = "sess-secret-value" };
        Assert.DoesNotContain("secret-value", login.ToString());
        Assert.DoesNotContain("secret-value", new RelyingParty.Credentials { AccessToken = "at-secret-value" }.ToString());
        Assert.DoesNotContain("secret-value", new RelyingParty.Transaction { State = "st-secret-value", Nonce = "n-secret-value", CodeVerifier = "cv-secret-value" }.ToString());
        var memory = new MemoryCacheKeyProvider();
        var key = Convert.ToHexString(memory.Current().Key);
        Assert.DoesNotContain(key, memory.ToString(), StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("1111", new StaticCacheKeyProvider(Enumerable.Repeat((byte)0x11, 32).ToArray()).ToString());
        var store = new MemorySessionTokenStore();
        store.Set("s", tokens);
        Assert.DoesNotContain("secret-value", store.ToString());
        Assert.DoesNotContain("secret-value", new MemoryTokenCacheStore().ToString());
    }

}

/// <summary>
/// The relying party with the token cache: revocation on Shared Signals events through a store two
/// relying parties share, and refresh against a removal.
/// </summary>
[Collection("Concurrency")]
public class TokenCacheRelyingPartyTests : IClassFixture<ProviderFixture>, IClassFixture<TransmitterFixture>
{
    readonly ProviderFixture fx;
    readonly TransmitterFixture tx;

    public TokenCacheRelyingPartyTests(ProviderFixture provider, TransmitterFixture transmitter)
    {
        fx = provider;
        tx = transmitter;
        tx.Stub.AcceptedToken = "cc-token";
    }

    Dictionary<string, object?> ConfigMap() => new()
    {
        ["metadataUrl"] = fx.State.Url + "/.well-known/openid-configuration",
        ["clientId"] = ProviderFixture.Client,
        ["clientSecret"] = ProviderFixture.Secret,
        ["tokenEndpointAuthMethod"] = "client_secret_basic",
        ["redirectUri"] = "http://127.0.0.1/callback",
        ["scopes"] = ProviderFixture.Scopes,
        ["allowInsecure"] = true,
    };

    static Dictionary<string, string> Callback(string url)
    {
        using var client = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false });
        using var response = client.GetAsync(url).GetAwaiter().GetResult();
        return ProviderFixture.Form(new Uri(response.Headers.Location!.ToString()).Query.TrimStart('?'));
    }

    static RelyingParty.Login SignIn(RelyingParty rp, string user, string sessionId)
    {
        var request = rp.Authorize(new RelyingParty.AuthorizeOptions { LoginHint = user });
        return rp.Complete(Callback(request.Url!), request, sessionId);
    }

    void Reset()
    {
        lock (fx.State)
        {
            fx.State.Reset();
            fx.State.RotateRefresh = false;
            fx.State.TokenDelayMs = 0;
        }
    }

    (RelyingParty One, RelyingParty Two) SharedPair()
    {
        var shared = new MemoryTokenCacheStore();
        var keys = new StaticCacheKeyProvider(Enumerable.Repeat((byte)0x42, 32).ToArray());
        var one = RelyingParty.Create(ConfigMap());
        var two = RelyingParty.Create(ConfigMap());
        one.SessionStore = new ProtectedSessionTokenStore(shared, keys);
        two.SessionStore = new ProtectedSessionTokenStore(shared, keys);
        return (one, two);
    }

    static Dictionary<string, object?> Person(string issuer, string sub) =>
        new() { ["format"] = "iss_sub", ["iss"] = issuer, ["sub"] = sub };

    [Fact]
    public void TheDefaultRelyingPartyKeepsItsTokensEncryptedAndWorksWithEveryOptionOff()
    {
        Reset();
        var rp = RelyingParty.Create(ConfigMap());
        var store = Assert.IsType<MemorySessionTokenStore>(rp.SessionStore);
        Assert.True(store.Encrypted);
        var login = SignIn(rp, "plain-user", "plain-1");
        Assert.Equal(login.AccessToken, rp.SessionAccessToken("plain-1"));
        Assert.Equal("sid-plain-user", rp.SessionTokensFor("plain-1")!.Sid);
        // No receiver: nothing removes the session but sign-out.
        Assert.Equal(0, rp.RemoveSessionsOf("someone-else", null, null));
        Assert.NotNull(rp.SessionTokensFor("plain-1"));
        rp.RemoveSession("plain-1");
        Assert.Null(rp.SessionTokensFor("plain-1"));
    }

    [Fact]
    public void EachSharedSignalsEventRemovesExactlyTheNamedCachedTokensInEveryProcess()
    {
        Reset();
        var (one, two) = SharedPair();
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { })
            .WithRelyingParty(one)
            .WithEndOn(SignalsReceiver.TokenRemovingEvents)
            .WithPollIntervalMs(60_000)
            .WithLog(new Quiet())
            .Build();
        receiver.Start();
        receiver.Stop();
        var issuer = tx.Stub.BaseUrl;
        var cases = new (string Event, Func<string, Dictionary<string, object?>> Subject, bool OneSessionOnly)[]
        {
            (Events.Event["sessionRevoked"], user => new() { ["format"] = "complex", ["user"] = Person(issuer, user), ["session"] = new Dictionary<string, object?> { ["format"] = "opaque", ["id"] = "sid-" + user } }, true),
            (Events.Event["sessionRevoked"], user => Person(issuer, user), false),
            (Events.Event["credentialChange"], user => Person(issuer, user), false),
            (Events.Event["tokenClaimsChange"], user => Person(issuer, user), false),
            (Events.Event["sessionsRevoked"], user => Person(issuer, user), false),
            (Events.Event["accountDisabled"], user => Person(issuer, user), false),
            (Events.Event["accountPurged"], user => Person(issuer, user), false),
            (Events.Event["credentialCompromise"], user => Person(issuer, user), false),
            (Events.Event["identifierChanged"], user => new() { ["format"] = "email", ["email"] = user + "@example.com" }, false),
        };
        var n = 0;
        foreach (var (eventType, subject, oneOnly) in cases)
        {
            n += 1;
            var user = "ev-" + n;
            // Two sessions of the person (the second with the same provider
            // session hint, so it differs only by local id), one of another
            // person, all written by the OTHER relying party.
            SignIn(two, user, user + "-a");
            SignIn(two, "other-" + n, "other-" + n);
            var second = SignIn(two, user + "x", user + "-b");
            // Make the second session the same person with another provider session.
            var held = two.SessionTokensFor(user + "-b")!;
            held.Subject = user;
            held.Email = user + "@example.com";
            Assert.True(two.SessionStore.CompareAndSet(user + "-b", held.Version, held));
            Assert.Equal("sid-" + user + "x", two.SessionTokensFor(user + "-b")!.Sid);
            tx.Deliver(eventType, subject(user), null, tx.Signing);
            receiver.PollOnce();
            Assert.Null(two.SessionTokensFor(user + "-a"));
            if (oneOnly) Assert.NotNull(two.SessionTokensFor(user + "-b"));
            else Assert.Null(two.SessionTokensFor(user + "-b"));
            Assert.NotNull(two.SessionTokensFor("other-" + n));
            Assert.NotNull(second);
        }
        // An event the list does not name removes nothing.
        SignIn(two, "kept", "kept-1");
        tx.Deliver(Events.Event["assuranceLevelChange"], Person(issuer, "kept"), null, tx.Signing);
        receiver.PollOnce();
        Assert.NotNull(two.SessionTokensFor("kept-1"));
    }

    [Fact]
    public void AnEventOutsideTheEndOnListTakesOnlyTheTokensAndEndsNoSession()
    {
        Reset();
        var (one, two) = SharedPair();
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { })
            .WithRelyingParty(one)
            .WithEndOn(Array.Empty<string>())
            .WithPollIntervalMs(60_000)
            .WithLog(new Quiet())
            .Build();
        receiver.Start();
        receiver.Stop();
        SignIn(two, "cc-user", "cc-1");
        SignIn(two, "cc-other", "cc-2");
        tx.Deliver(Events.Event["credentialChange"], Person(tx.Stub.BaseUrl, "cc-user"), null, tx.Signing);
        receiver.PollOnce();
        // The session is kept in every process; its tokens are gone.
        var kept = two.SessionTokensFor("cc-1")!;
        Assert.Equal("", kept.AccessToken);
        Assert.Null(kept.RefreshToken);
        Assert.NotNull(one.SessionTokensFor("cc-1"));
        Assert.NotEqual("", two.SessionTokensFor("cc-2")!.AccessToken);
#if IYA_PEP
        // Decisions are unchanged: the session still reaches the PDP (here
        // no PEP is configured, so Unavailable rather than "no session").
        Assert.Equal(DecisionKind.Unavailable, two.DecideSession("cc-1", Access.Of("read", "order", "1")).Kind);
#endif
    }

#if IYA_PEP
    [Fact]
    public void ASessionEndedThroughTheSharedStoreIsDeniedInEveryProcess()
    {
        Reset();
        var (one, two) = SharedPair();
        SignIn(one, "pep-user", "pep-1");
        SignIn(one, "pep-other", "pep-2");
        var access = Access.Of("read", "order", "1");
        Assert.Equal(DecisionKind.Unavailable, one.DecideSession("pep-1", access).Kind);
        // The other process ends it through the store: this one denies.
        Assert.Equal(1, two.RemoveSessionsOf("pep-user", null, null));
        var denied = one.DecideSession("pep-1", access);
        Assert.Equal(DecisionKind.Deny, denied.Kind);
        Assert.Equal("no signed-in session", denied.Why);
        Assert.Equal(DecisionKind.Unavailable, one.DecideSession("pep-2", access).Kind);
        // A refresh that finds the session gone forgets it too.
        var held = one.SessionTokensFor("pep-2")!;
        Assert.True(two.SessionStore.CompareAndSet("pep-2", held.Version, null));
        Assert.Equal("session", Assert.Throws<OidcError>(() => one.SessionAccessToken("pep-2")).Code);
        Assert.Equal("no signed-in session", one.DecideSession("pep-2", access).Why);
    }
#endif

    [Fact]
    public void AnEventWhoseRemovalFailsIsNeitherAcknowledgedNorRefusedAndIsTriedAgain()
    {
        Reset();
        var shared = new TokenCacheTests.Failing();
        var keys = new StaticCacheKeyProvider(Enumerable.Repeat((byte)0x43, 32).ToArray());
        var rp = RelyingParty.Create(ConfigMap());
        rp.SessionStore = new ProtectedSessionTokenStore(shared, keys);
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { })
            .WithRelyingParty(rp)
            .WithEndOn(SignalsReceiver.TokenRemovingEvents)
            .WithPollIntervalMs(60_000)
            .WithLog(new Quiet())
            .Build();
        receiver.Start();
        receiver.Stop();
        SignIn(rp, "retry-user", "retry-1");
        shared.FailRemovals = true;
        var jti = tx.Deliver(Events.Event["sessionsRevoked"], Person(tx.Stub.BaseUrl, "retry-user"), null, tx.Signing);
        receiver.PollOnce();
        receiver.PollOnce();
        lock (tx.Stub) Assert.DoesNotContain(jti, tx.Stub.Acked);
        lock (tx.Stub) Assert.False(tx.Stub.Errs.ContainsKey(jti));
        Assert.NotNull(rp.SessionTokensFor("retry-1"));
        shared.FailRemovals = false;
        receiver.PollOnce();
        receiver.PollOnce();
        lock (tx.Stub) Assert.Contains(jti, tx.Stub.Acked);
        Assert.Null(rp.SessionTokensFor("retry-1"));
    }

    [Fact]
    public void ARemovalThatKeepsFailingIsRefusedAfterItsWindowAndRetriedLocally()
    {
        Reset();
        var shared = new TokenCacheTests.Failing();
        var keys = new StaticCacheKeyProvider(Enumerable.Repeat((byte)0x44, 32).ToArray());
        var rp = RelyingParty.Create(ConfigMap());
        rp.SessionStore = new ProtectedSessionTokenStore(shared, keys);
        var told = new List<(List<string> Ids, Dictionary<string, object?> Signal)>();
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (ids, signal) => { lock (told) told.Add((ids.ToList(), signal)); })
            .WithRelyingParty(rp)
            .WithEndOn(SignalsReceiver.TokenRemovingEvents)
            .WithPollIntervalMs(60_000)
            .WithLog(new Quiet())
            .Build();
        receiver.RedeliveryWindow = TimeSpan.Zero;
        receiver.Start();
        receiver.Stop();
        SignIn(rp, "window-user", "window-1");
        receiver.Track(new Dictionary<string, object?> { ["local_id"] = "window-1", ["person"] = "window-user" });
        shared.FailRemovals = true;
        var jti = tx.Deliver(Events.Event["accountDisabled"], Person(tx.Stub.BaseUrl, "window-user"), null, tx.Signing);
        // The first failure leaves it unacknowledged; past the window it is refused.
        receiver.PollOnce();
        lock (tx.Stub) Assert.False(tx.Stub.Errs.ContainsKey(jti));
        receiver.PollOnce();
        receiver.PollOnce();
        lock (tx.Stub) Assert.True(tx.Stub.Errs.ContainsKey(jti));
        lock (tx.Stub) Assert.DoesNotContain(jti, tx.Stub.Acked);
        Assert.Equal(1, receiver.RetryCount);
        Assert.NotNull(rp.SessionTokensFor("window-1"));
        // Retried at each poll; once the store behaves, the session goes.
        receiver.PollOnce();
        Assert.Equal(1, receiver.RetryCount);
        shared.FailRemovals = false;
        receiver.PollOnce();
        Assert.Equal(0, receiver.RetryCount);
        Assert.Null(rp.SessionTokensFor("window-1"));
        // The tracked session ends with it, and the application is told.
        var last = Assert.Single(told);
        Assert.Equal(new[] { "window-1" }, last.Ids);
        Assert.Equal(true, last.Signal["retried"]);
    }

    [Fact]
    public void InATwoEventSetWhoseFirstEventFailsTheSecondIsCapturedAtItsFirstReadableListing()
    {
        Reset();
        var shared = new MemoryTokenCacheStore();
        var index = TokenCacheTests.Key(9);
        var writer = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider("k2", new Dictionary<string, byte[]> { ["k1"] = TokenCacheTests.Key(1), ["k2"] = TokenCacheTests.Key(2) }, index));
        var store = new ProtectedSessionTokenStore(shared, new StaticCacheKeyProvider("k1", new Dictionary<string, byte[]> { ["k1"] = TokenCacheTests.Key(1) }, index));
        var rp = RelyingParty.Create(ConfigMap());
        rp.SessionStore = store;
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { })
            .WithRelyingParty(rp)
            .WithEndOn(SignalsReceiver.TokenRemovingEvents)
            .WithPollIntervalMs(60_000)
            .WithLog(new Quiet())
            .Build();
        receiver.RedeliveryWindow = TimeSpan.Zero;
        receiver.Start();
        receiver.Stop();
        // Both sessions are under a key this process does not hold.
        writer.Set("s-alpha", TokenCacheTests.Tokens("alpha"));
        writer.Set("s-beta", TokenCacheTests.Tokens("beta"));
        var jti = tx.DeliverEvents(new List<(string, Dictionary<string, object?>)>
        {
            (Events.Event["accountDisabled"], Person(tx.Stub.BaseUrl, "alpha")),
            (Events.Event["credentialCompromise"], Person(tx.Stub.BaseUrl, "beta")),
        }, tx.Signing);
        // The first event fails, so the second never runs its own pass.
        receiver.PollOnce();
        Assert.NotNull(writer.Get("s-beta"));
        // Past the window both are retried: the first by its capture, the
        // second by its first readable listing.
        receiver.PollOnce();
        receiver.PollOnce();
        lock (tx.Stub) Assert.True(tx.Stub.Errs.ContainsKey(jti));
        Assert.Null(writer.Get("s-alpha"));
        Assert.Null(writer.Get("s-beta"));
        Assert.Equal(0, receiver.RetryCount);
        Assert.Equal(0, store.CaptureCount);
        Assert.Equal(0, receiver.FailureOrderCount);
    }

    [Fact]
    public void ARetryDroppedAtTheBoundForgetsItsCapture()
    {
        Reset();
        var store = new ProtectedSessionTokenStore(new MemoryTokenCacheStore(), new StaticCacheKeyProvider(TokenCacheTests.Key(5)));
        var rp = RelyingParty.Create(ConfigMap());
        rp.SessionStore = store;
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { })
            .WithRelyingParty(rp)
            .WithPollIntervalMs(60_000)
            .WithLog(new Quiet())
            .Build();
        rp.NoteRemovalUnread("e-dropped", "dora", null, null);
        Assert.Equal(1, store.CaptureCount);
        var subject = new Dictionary<string, object?> { ["person"] = "dora" };
        var items = new List<SignalsReceiver.Retry> { new(Events.Event["accountDisabled"], subject, true, DateTime.UtcNow) { Key = "e-dropped" } };
        for (var i = 0; i < SignalsReceiver.RetryBound; i++) items.Add(new(Events.Event["accountDisabled"], subject, true, DateTime.UtcNow));
        receiver.KeepForRetry(items);
        Assert.Equal(SignalsReceiver.RetryBound, receiver.RetryCount);
        Assert.Equal(0, store.CaptureCount);
    }

    [Fact]
    public void ARetryPastItsDeadlineIsDroppedAndLoggedOnce()
    {
        Reset();
        var shared = new TokenCacheTests.Failing();
        var keys = new StaticCacheKeyProvider(Enumerable.Repeat((byte)0x46, 32).ToArray());
        var rp = RelyingParty.Create(ConfigMap());
        rp.SessionStore = new ProtectedSessionTokenStore(shared, keys);
        var warned = new Warnings();
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { })
            .WithRelyingParty(rp)
            .WithEndOn(SignalsReceiver.TokenRemovingEvents)
            .WithPollIntervalMs(60_000)
            .WithLog(warned)
            .Build();
        receiver.RedeliveryWindow = TimeSpan.Zero;
        receiver.RetryDeadlineOverride = TimeSpan.Zero;
        receiver.Start();
        receiver.Stop();
        SignIn(rp, "deadline-user", "deadline-1");
        shared.FailRemovals = true;
        var jti = tx.Deliver(Events.Event["accountDisabled"], Person(tx.Stub.BaseUrl, "deadline-user"), null, tx.Signing);
        receiver.PollOnce();
        receiver.PollOnce();
        receiver.PollOnce();
        lock (tx.Stub) Assert.True(tx.Stub.Errs.ContainsKey(jti));
        // Past its deadline the retry goes, with one line.
        Thread.Sleep(5);
        receiver.PollOnce();
        receiver.PollOnce();
        Assert.Equal(0, receiver.RetryCount);
        lock (warned) Assert.Single(warned.Lines, line => line.Contains("was dropped after"));
    }

    [Fact]
    public void ARetryDeadlineIsTheWindowPlusTheAbsoluteLifetimePlusSixtySeconds()
    {
        var withLifetime = ConfigMap();
        withLifetime["tokenCache"] = new Dictionary<string, object?> { ["absoluteLifetimeSec"] = 3600 };
        var rp = RelyingParty.Create(withLifetime);
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { }).WithRelyingParty(rp).WithLog(new Quiet()).Build();
        Assert.Equal(receiver.RedeliveryWindow + TimeSpan.FromHours(1) + TimeSpan.FromSeconds(60), receiver.RetryDeadline);
        var off = ConfigMap();
        off["tokenCache"] = new Dictionary<string, object?> { ["absoluteLifetimeSec"] = 0 };
        var unbounded = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { }).WithRelyingParty(RelyingParty.Create(off)).WithLog(new Quiet()).Build();
        Assert.Equal(unbounded.RedeliveryWindow + TimeSpan.FromDays(30) + TimeSpan.FromSeconds(60), unbounded.RetryDeadline);
    }

    sealed class Warnings : SignalsReceiver.Log
    {
        public readonly List<string> Lines = new();
        public void Info(string message) { }
        public void Warn(string message)
        {
            lock (this) Lines.Add(message);
        }
        public void Error(string message) { }
    }

    [Fact]
    public void ARetriedRemovalEndsOnlySessionsCreatedBeforeTheEventAndUnknownOnes()
    {
        var shared = new MemoryTokenCacheStore();
        var keys = new StaticCacheKeyProvider(TokenCacheTests.Key(30));
        var store = new ProtectedSessionTokenStore(shared, keys);
        var iat = DateTime.UtcNow.AddMinutes(-10);
        SessionTokens At(DateTime created)
        {
            var tokens = TokenCacheTests.Tokens("kim");
            tokens.CreatedAt = created;
            tokens.LastUsedAt = DateTime.UtcNow;
            return tokens;
        }
        store.Set("after-30s", At(iat.AddSeconds(30)));
        store.Set("after-120s", At(iat.AddSeconds(120)));
        store.Set("unknown", At(iat.AddSeconds(500)));
        // An entry from a writer that kept no creation time.
        var slot = TokenCacheSlots.Session(keys, "unknown");
        var held = store.Get("unknown")!;
        var json = System.Text.Json.Nodes.JsonNode.Parse(held.ToJson())!.AsObject();
        json.Remove("createdAt");
        shared.Set(slot, TokenCacheEnvelope.Seal(keys, "oidc-session", slot, Encoding.UTF8.GetBytes(json.ToJsonString())));
        Assert.Equal(default, store.Get("unknown")!.CreatedAt);
        Assert.Equal(2, store.RemoveMatching("kim", null, null, true, iat.AddSeconds(60)));
        Assert.Null(store.Get("after-30s"));
        Assert.NotNull(store.Get("after-120s"));
        Assert.Null(store.Get("unknown"));
        // The one kept is still listed: a later removal finds it.
        Assert.Equal(1, store.RemoveMatching("kim", null, null));
    }

    [Fact]
    public void TheLibraryEndsTheSessionsBeforeTheCallbackAndAThrowingCallbackStillAcknowledges()
    {
        Reset();
        var rp = RelyingParty.Create(ConfigMap());
        string? seenDuringCallback = "unset";
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) =>
            {
                seenDuringCallback = rp.SessionTokensFor("callback-1")?.Subject;
                throw new InvalidOperationException("the application failed");
            })
            .WithRelyingParty(rp)
            .WithEndOn(SignalsReceiver.TokenRemovingEvents)
            .WithPollIntervalMs(60_000)
            .WithLog(new Quiet())
            .Build();
        receiver.Start();
        receiver.Stop();
        SignIn(rp, "callback-user", "callback-1");
        receiver.Track(new Dictionary<string, object?> { ["local_id"] = "callback-1", ["person"] = "callback-user" });
        var jti = tx.Deliver(Events.Event["accountDisabled"], Person(tx.Stub.BaseUrl, "callback-user"), null, tx.Signing);
        receiver.PollOnce();
        receiver.PollOnce();
        Assert.Null(seenDuringCallback);
        Assert.Null(rp.SessionTokensFor("callback-1"));
        lock (tx.Stub) Assert.Contains(jti, tx.Stub.Acked);
    }

    [Fact]
    public void WhenTheSecondOfTwoSessionsCannotBeEndedTheCallbackHearsOfTheFirstAndTheSetComesBack()
    {
        Reset();
        var shared = new TokenCacheTests.Failing();
        var keys = new StaticCacheKeyProvider(Enumerable.Repeat((byte)0x45, 32).ToArray());
        var rp = RelyingParty.Create(ConfigMap());
        rp.SessionStore = new ProtectedSessionTokenStore(shared, keys);
        var told = new List<List<string>>();
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (ids, _) =>
            {
                lock (told) told.Add(ids.ToList());
                throw new InvalidOperationException("the application failed too");
            })
            .WithRelyingParty(rp)
            .WithEndOn(SignalsReceiver.TokenRemovingEvents)
            .WithPollIntervalMs(60_000)
            .WithLog(new Quiet())
            .Build();
        receiver.Start();
        receiver.Stop();
        // Signed in as another subject, so the store's own pass by subject
        // finds nothing and the receiver's tracked sessions are ended one by one.
        SignIn(rp, "pair-other", "pair-a");
        SignIn(rp, "pair-other", "pair-b");
        receiver.Track(new Dictionary<string, object?> { ["local_id"] = "pair-a", ["person"] = "pair-user" });
        receiver.Track(new Dictionary<string, object?> { ["local_id"] = "pair-b", ["person"] = "pair-user" });
        Interlocked.Exchange(ref shared.RemovesAllowed, 1);
        var jti = tx.Deliver(Events.Event["accountDisabled"], Person(tx.Stub.BaseUrl, "pair-user"), null, tx.Signing);
        receiver.PollOnce();
        receiver.PollOnce();
        var first = Assert.Single(told);
        var ended = Assert.Single(first);
        var other = ended == "pair-a" ? "pair-b" : "pair-a";
        Assert.Null(rp.SessionTokensFor(ended));
        Assert.NotNull(rp.SessionTokensFor(other));
        lock (tx.Stub) Assert.DoesNotContain(jti, tx.Stub.Acked);
        lock (tx.Stub) Assert.False(tx.Stub.Errs.ContainsKey(jti));
        // The redelivery names only the one still tracked.
        Interlocked.Exchange(ref shared.RemovesAllowed, int.MaxValue);
        receiver.PollOnce();
        receiver.PollOnce();
        Assert.Equal(2, told.Count);
        Assert.Equal(new[] { other }, told[1]);
        Assert.Null(rp.SessionTokensFor(other));
        lock (tx.Stub) Assert.Contains(jti, tx.Stub.Acked);
    }

    [Fact]
    public void ARetriedRemovalIsCutOffAtTheEarlierOfTheIatAndTheFirstFailure()
    {
        Reset();
        var shared = new TokenCacheTests.Failing();
        var keys = new StaticCacheKeyProvider(Enumerable.Repeat((byte)0x46, 32).ToArray());
        var store = new ProtectedSessionTokenStore(shared, keys);
        var rp = RelyingParty.Create(ConfigMap());
        rp.SessionStore = store;
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { })
            .WithRelyingParty(rp)
            .WithEndOn(SignalsReceiver.TokenRemovingEvents)
            .WithPollIntervalMs(60_000)
            .WithLog(new Quiet())
            .Build();
        receiver.RedeliveryWindow = TimeSpan.Zero;
        receiver.Start();
        receiver.Stop();
        var now = DateTime.UtcNow;
        SessionTokens At(DateTime created)
        {
            var tokens = new SessionTokens { Subject = "skew-user", AccessToken = "at", CreatedAt = created, LastUsedAt = DateTime.UtcNow };
            return tokens;
        }
        store.Set("early", At(now.AddMinutes(-1)));
        store.Set("later", At(now.AddMinutes(5)));
        shared.FailRemovals = true;
        // A transmitter whose clock is an hour ahead.
        tx.Deliver(Events.Event["accountDisabled"], Person(tx.Stub.BaseUrl, "skew-user"), null, tx.Signing, DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds());
        receiver.PollOnce();
        receiver.PollOnce();
        receiver.PollOnce();
        Assert.Equal(1, receiver.RetryCount);
        shared.FailRemovals = false;
        receiver.PollOnce();
        Assert.Equal(0, receiver.RetryCount);
        Assert.Null(store.Get("early"));
        // Signed in after the first failure (+60 s): kept, though before iat.
        Assert.NotNull(store.Get("later"));
    }

    sealed class Recording : SignalsReceiver.Log
    {
        public readonly List<string> Lines = new();

        public void Info(string message)
        {
        }

        public void Warn(string message)
        {
            lock (Lines) Lines.Add(message);
        }

        public void Error(string message)
        {
            lock (Lines) Lines.Add(message);
        }
    }

    /// <summary>An application's store whose removals by subject always fail.</summary>
    sealed class Unavailable : ISessionTokenStore
    {
        public SessionTokens? Get(string sessionId) => null;

        public void Set(string sessionId, SessionTokens tokens)
        {
        }

        public void Remove(string sessionId)
        {
        }

        public int RemoveMatching(string? subject, string? providerSession, string? email, bool endSessions = true) =>
            throw new IOException("the store is unavailable");
    }

    [Fact]
    public void AnEventForgottenByTheBoundedFailureMapIsPastItsWindowWhenItFailsAgain()
    {
        Reset();
        var rp = RelyingParty.Create(ConfigMap());
        rp.SessionStore = new Unavailable();
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { })
            .WithRelyingParty(rp)
            .WithEndOn(SignalsReceiver.TokenRemovingEvents)
            .WithPollIntervalMs(60_000)
            .WithLog(new Quiet())
            .Build();
        receiver.FailureBound = 1;
        receiver.Start();
        receiver.Stop();
        var one = tx.Deliver(Events.Event["accountDisabled"], Person(tx.Stub.BaseUrl, "cap-one"), null, tx.Signing);
        var two = tx.Deliver(Events.Event["accountDisabled"], Person(tx.Stub.BaseUrl, "cap-two"), null, tx.Signing);
        // Both fail within the window; the second's failure pushes the
        // first out of a map of one.
        receiver.PollOnce();
        lock (tx.Stub) Assert.False(tx.Stub.Errs.ContainsKey(one) || tx.Stub.Errs.ContainsKey(two));
        // Failing again, the one forgotten is past its window, never given a
        // fresh one; the other is still within its own.
        receiver.PollOnce();
        receiver.PollOnce();
        int refused;
        lock (tx.Stub) refused = (tx.Stub.Errs.ContainsKey(one) ? 1 : 0) + (tx.Stub.Errs.ContainsKey(two) ? 1 : 0);
        Assert.Equal(1, refused);
        Assert.Equal(1, receiver.RetryCount);
    }

    [Fact]
    public void ASetOlderThanTheWindowIsPastItOnItsFirstFailure()
    {
        Reset();
        var rp = RelyingParty.Create(ConfigMap());
        rp.SessionStore = new Unavailable();
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { })
            .WithRelyingParty(rp)
            .WithEndOn(SignalsReceiver.TokenRemovingEvents)
            .WithPollIntervalMs(60_000)
            .WithLog(new Quiet())
            .Build();
        receiver.Start();
        receiver.Stop();
        var old = tx.Deliver(Events.Event["accountDisabled"], Person(tx.Stub.BaseUrl, "old-set"), null, tx.Signing, DateTimeOffset.UtcNow.AddMinutes(-16).ToUnixTimeSeconds());
        var recent = tx.Deliver(Events.Event["accountDisabled"], Person(tx.Stub.BaseUrl, "recent-set"), null, tx.Signing, DateTimeOffset.UtcNow.AddMinutes(-14).ToUnixTimeSeconds());
        receiver.PollOnce();
        receiver.PollOnce();
        lock (tx.Stub) Assert.True(tx.Stub.Errs.ContainsKey(old));
        lock (tx.Stub) Assert.False(tx.Stub.Errs.ContainsKey(recent));
        Assert.Equal(1, receiver.RetryCount);
    }

    [Fact]
    public void EachPollRetriesAtMostItsBudgetInRotationAndLogsOnce()
    {
        Reset();
        var rp = RelyingParty.Create(ConfigMap());
        rp.SessionStore = new Unavailable();
        var log = new Recording();
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { })
            .WithRelyingParty(rp)
            .WithEndOn(SignalsReceiver.TokenRemovingEvents)
            .WithPollIntervalMs(60_000)
            .WithLog(log)
            .Build();
        receiver.Start();
        receiver.Stop();
        var subjects = Enumerable.Range(0, 150).Select(i => "budget-" + i).ToList();
        receiver.KeepForRetry(subjects.Select(who => new SignalsReceiver.Retry(
            Events.Event["accountDisabled"], new Dictionary<string, object?> { ["person"] = who }, true, DateTime.UtcNow)));
        receiver.PollOnce();
        var after = receiver.RetrySnapshot().Select(item => (string)item.Subject["person"]!).ToList();
        // 100 tried and failed, each moved to the back: the 101st is in front.
        Assert.Equal(150, after.Count);
        Assert.Equal(subjects.Skip(100).Concat(subjects.Take(100)), after);
        receiver.PollOnce();
        var again = receiver.RetrySnapshot().Select(item => (string)item.Subject["person"]!).ToList();
        Assert.Equal(subjects.Skip(50).Concat(subjects.Take(50)), again);
        lock (log.Lines) Assert.Single(log.Lines, line => line.Contains("retry budget", StringComparison.Ordinal));
    }

    [Fact]
    public void ASignOutNeverFailsOnAKeyProblemAndDeletesTheSlotUnopened()
    {
        var shared = new MemoryTokenCacheStore();
        var good = new StaticCacheKeyProvider(TokenCacheTests.Key(40));
        var writer = new ProtectedSessionTokenStore(shared, good);
        writer.Set("out-1", TokenCacheTests.Tokens("olga"));
        var broken = new DelegateCacheKeyProvider(good.Current, _ => throw new TimeoutException("the key service is down"), good.IndexKey);
        var rp = RelyingParty.Create(ConfigMap());
        rp.SessionStore = new ProtectedSessionTokenStore(shared, broken);
        rp.RemoveSession("out-1");
        Assert.Null(writer.Get("out-1"));
        // Its listing is stale, and a later removal skips it.
        Assert.Equal(0, writer.RemoveMatching("olga", null, null));
    }

    [Fact]
    public void ASignOutNeverThrowsWhenTheIndexKeyFails()
    {
        Reset();
        var good = new StaticCacheKeyProvider(TokenCacheTests.Key(41));
        var failing = false;
        var keys = new DelegateCacheKeyProvider(good.Current, good.ById, () => failing ? throw new TimeoutException("the key service is down") : good.IndexKey());
        var rp = RelyingParty.Create(ConfigMap());
        rp.SessionStore = new ProtectedSessionTokenStore(new MemoryTokenCacheStore(), keys);
        SignIn(rp, "ik-user", "ik-1");
        rp.RememberSession(new RelyingParty.Login { Subject = "ik-user", SessionId = "ik-1" });
        failing = true;
        rp.RemoveSession("ik-1");
        failing = false;
        // The sign-in this process decides on is forgotten all the same.
        var logins = (System.Collections.IDictionary)typeof(RelyingParty)
            .GetField("logins", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .GetValue(rp)!;
        Assert.False(logins.Contains(TokenCacheSlots.Sha256("ik-1")));
    }

    [Fact]
    public void AnUnverifiedAddressIsNotUsedToFindSessions()
    {
        Reset();
        var rp = RelyingParty.Create(ConfigMap());
        lock (fx.State) fx.State.EmailUnverified = true;
        SignIn(rp, "unv-user", "unv-1");
        Assert.Equal(0, rp.RemoveSessionsOf(null, null, "unv-user@example.com"));
        Assert.NotNull(rp.SessionTokensFor("unv-1"));
        // Nor this process's record of the sign-in, nor the session index.
        var logins = (System.Collections.IDictionary)typeof(RelyingParty)
            .GetField("logins", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .GetValue(rp)!;
        Assert.True(logins.Contains(TokenCacheSlots.Sha256("unv-1")));
        var unverified = new RelyingParty.Login { Subject = "unv-user", Email = "unv-user@example.com", Claims = new Dictionary<string, object?> { ["email_verified"] = false } };
        Assert.False(SessionIndex.TrackedFromLogin("unv-1", unverified, null).ContainsKey("email"));
        // Only the boolean true counts.
        var asString = new RelyingParty.Login { Subject = "s-user", Email = "s-user@example.com", Claims = new Dictionary<string, object?> { ["email_verified"] = "true" } };
        Assert.False(SessionIndex.TrackedFromLogin("s-1", asString, null).ContainsKey("email"));
        var asBoolean = new RelyingParty.Login { Subject = "b-user", Email = "b-user@example.com", Claims = new Dictionary<string, object?> { ["email_verified"] = true } };
        Assert.Equal("b-user@example.com", SessionIndex.TrackedFromLogin("b-1", asBoolean, null)["email"]);
        lock (fx.State) fx.State.EmailUnverified = false;
        SignIn(rp, "ver-user", "ver-1");
        Assert.Equal(1, rp.RemoveSessionsOf(null, null, "ver-user@example.com"));
        Assert.Null(rp.SessionTokensFor("ver-1"));
    }

    [Fact]
    public void AnEvictedSetWithoutIatIsCutOffAtItsFirstFailure()
    {
        Reset();
        var rp = RelyingParty.Create(ConfigMap());
        rp.SessionStore = new Unavailable();
        var receiver = SignalsReceiver.New(tx.Stub.BaseUrl, (_, _) => { })
            .WithRelyingParty(rp)
            .WithEndOn(SignalsReceiver.TokenRemovingEvents)
            .WithPollIntervalMs(60_000)
            .WithLog(new Quiet())
            .Build();
        receiver.FailureBound = 1;
        receiver.Start();
        receiver.Stop();
        tx.Deliver(Events.Event["accountDisabled"], Person(tx.Stub.BaseUrl, "noiat-one"), null, tx.Signing, null);
        tx.Deliver(Events.Event["accountDisabled"], Person(tx.Stub.BaseUrl, "noiat-two"), null, tx.Signing, null);
        var before = DateTime.UtcNow;
        receiver.PollOnce();
        var firstPass = DateTime.UtcNow;
        Thread.Sleep(2_000);
        receiver.PollOnce();
        receiver.PollOnce();
        var retry = Assert.Single(receiver.RetrySnapshot());
        // First failure + 60 s, not the later arrival + 60 s.
        Assert.InRange(retry.Cutoff, before.AddSeconds(60), firstPass.AddSeconds(60));
    }

    [Fact]
    public void TheSignInsRememberedForDecisionsAreBoundedOldestFirst()
    {
        var config = ConfigMap();
        config["tokenCache"] = new Dictionary<string, object?> { ["maxSessions"] = 3 };
        var rp = RelyingParty.Create(config);
        for (var i = 0; i < 6; i++) rp.RememberSession(new RelyingParty.Login { Subject = "p" + i, SessionId = "remembered-" + i });
        // Re-remembering one moves it to the back.
        rp.RememberSession(new RelyingParty.Login { Subject = "p3", SessionId = "remembered-3" });
        rp.RememberSession(new RelyingParty.Login { Subject = "p6", SessionId = "remembered-6" });
        var logins = (System.Collections.IDictionary)typeof(RelyingParty)
            .GetField("logins", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .GetValue(rp)!;
        var held = logins.Keys.Cast<string>().ToHashSet();
        Assert.Equal(new[] { 3, 5, 6 }.Select(i => TokenCacheSlots.Sha256("remembered-" + i)).ToHashSet(), held);
    }

#if IYA_PEP
    /// <summary>An application store that reads as empty for a while after a write (eventually consistent).</summary>
    sealed class Lagging : ISessionTokenStore
    {
        readonly Dictionary<string, SessionTokens> held = new();
        public volatile bool Lag;

        public SessionTokens? Get(string sessionId)
        {
            lock (held) return Lag ? null : held.GetValueOrDefault(sessionId)?.Copy();
        }

        public void Set(string sessionId, SessionTokens tokens)
        {
            lock (held) held[sessionId] = tokens.Copy();
        }

        public void Remove(string sessionId)
        {
            lock (held) held.Remove(sessionId);
        }
    }

    [Fact]
    public void ASessionCompleteStoredIsDeniedOnceTheStoreLosesItEvenIfTheStoreLaggedAtFirst()
    {
        Reset();
        var rp = RelyingParty.Create(ConfigMap());
        var store = new Lagging { Lag = true };
        rp.SessionStore = store;
        SignIn(rp, "lag-user", "lag-1");
        store.Lag = false;
        var access = Access.Of("read", "order", "1");
        Assert.Equal(DecisionKind.Unavailable, rp.DecideSession("lag-1", access).Kind);
        store.Remove(TokenCacheSlots.Sha256("lag-1"));
        Assert.Equal("no signed-in session", rp.DecideSession("lag-1", access).Why);
    }
#endif

    [Fact]
    public void Concurrency_a_refresh_never_resurrects_a_session_revoked_in_another_process()
    {
        Reset();
        for (var round = 0; round < 3; round++)
        {
            var (one, two) = SharedPair();
            var sessionId = "race-" + round;
            SignIn(one, "race-user-" + round, sessionId);
            var held = one.SessionTokensFor(sessionId)!;
            held.ExpiresAt = DateTime.UtcNow.AddSeconds(-5);
            Assert.True(one.SessionStore.CompareAndSet(sessionId, held.Version, held));
            lock (fx.State) fx.State.TokenDelayMs = 400;
            var refreshing = Task.Run(() =>
            {
                try
                {
                    return one.SessionAccessToken(sessionId);
                }
                catch (OidcError)
                {
                    return null;
                }
            });
            Thread.Sleep(150);
            Assert.Equal(1, two.RemoveSessionsOf("race-user-" + round, null, null));
            Assert.True(refreshing.Wait(TimeSpan.FromSeconds(10)));
            lock (fx.State) fx.State.TokenDelayMs = 0;
            Assert.Null(one.SessionTokensFor(sessionId));
            Assert.Null(two.SessionTokensFor(sessionId));
            Assert.Equal("session", Assert.Throws<OidcError>(() => one.SessionAccessToken(sessionId)).Code);
        }
    }

    [Fact]
    public void Concurrency_two_processes_refresh_one_session_and_both_keep_it()
    {
        Reset();
        lock (fx.State) fx.State.RotateRefresh = true;
        for (var round = 0; round < 5; round++)
        {
            var (one, two) = SharedPair();
            var sessionId = "both-" + round;
            SignIn(one, "both-user-" + round, sessionId);
            var held = one.SessionTokensFor(sessionId)!;
            held.ExpiresAt = DateTime.UtcNow.AddSeconds(-5);
            Assert.True(one.SessionStore.CompareAndSet(sessionId, held.Version, held));
            var parties = new[] { one, two };
            var results = new string?[8];
            using var barrier = new Barrier(results.Length);
            var threads = Enumerable.Range(0, results.Length).Select(k => new Thread(() =>
            {
                barrier.SignalAndWait();
                try
                {
                    results[k] = parties[k % 2].SessionAccessToken(sessionId);
                }
                catch (OidcError)
                {
                    results[k] = null;
                }
            })).ToList();
            threads.ForEach(t => t.Start());
            threads.ForEach(t => Assert.True(t.Join(TimeSpan.FromSeconds(30))));
            Assert.All(results, Assert.NotNull);
            Assert.NotNull(one.SessionTokensFor(sessionId));
        }
        lock (fx.State) fx.State.RotateRefresh = false;
    }

    sealed class Quiet : SignalsReceiver.Log
    {
        public void Info(string message) { }
        public void Warn(string message) { }
        public void Error(string message) { }
    }
}
