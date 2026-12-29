// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace IyaSec.Oidc;

/// <summary>
/// The tokens of one completed sign-in, kept under the application's session identifier.
/// <see cref="ToString"/> names no token.
/// </summary>
[DebuggerDisplay("{ToString(),nq}")]
public sealed class SessionTokens
{
    /// <summary>The ID token's <c>sub</c>; a refreshed ID token must name the same subject.</summary>
    public string Subject { get; set; } = "";
    /// <summary>The access token.</summary>
    public string AccessToken { get; set; } = "";
    /// <summary><c>Bearer</c>, or <c>DPoP</c> when the access token is bound to this relying party's DPoP key.</summary>
    public string TokenType { get; set; } = "";
    /// <summary>The refresh token, when the provider issued one.</summary>
    public string? RefreshToken { get; set; }
    /// <summary>The latest ID token.</summary>
    public string IdToken { get; set; } = "";
    /// <summary>When the access token expires (UTC), when the provider said.</summary>
    public DateTime? ExpiresAt { get; set; }
    /// <summary>The granted scope, when the provider said.</summary>
    public string? Scope { get; set; }
    /// <summary>The provider's session id (the ID token's <c>sid</c>), which a CAEP <c>session-revoked</c> names.</summary>
    public string? Sid { get; set; }
    /// <summary>The ID token's <c>email</c>, which a RISC event may name the person by.</summary>
    public string? Email { get; set; }
    /// <summary>When the sign-in was first kept (UTC). The absolute lifetime counts from here.</summary>
    public DateTime CreatedAt { get; set; }
    /// <summary>When the session was last read (UTC, written back at most once a minute). The idle timeout counts from here.</summary>
    public DateTime LastUsedAt { get; set; }
    /// <summary>The entry's version, raised by every write of new tokens; compare-and-set is against it.</summary>
    public long Version { get; set; }

    /// <summary>A copy.</summary>
    public SessionTokens Copy() => (SessionTokens)MemberwiseClone();

    /// <summary>Names the subject and the token type, never a token.</summary>
    public override string ToString() =>
        "SessionTokens(subject=" + Subject + ", tokenType=" + TokenType + ", accessToken=[redacted], refreshToken=" +
        (RefreshToken == null ? "none" : "[redacted]") + ", idToken=[redacted], version=" + Version + ")";

    internal byte[] ToJson()
    {
        using var buffer = new MemoryStream();
        using (var writer = new Utf8JsonWriter(buffer))
        {
            writer.WriteStartObject();
            writer.WriteString("sub", Subject);
            writer.WriteString("at", AccessToken);
            writer.WriteString("tt", TokenType);
            if (RefreshToken != null) writer.WriteString("rt", RefreshToken);
            writer.WriteString("it", IdToken);
            if (ExpiresAt != null) writer.WriteNumber("exp", Millis(ExpiresAt.Value));
            if (Scope != null) writer.WriteString("scope", Scope);
            if (Sid != null) writer.WriteString("sid", Sid);
            if (Email != null) writer.WriteString("email", Email);
            writer.WriteNumber("createdAt", Millis(CreatedAt));
            writer.WriteNumber("lastUsedAt", Millis(LastUsedAt));
            writer.WriteNumber("ver", Version);
            writer.WriteEndObject();
        }
        // The stream's own buffer is wiped; the caller wipes the copy.
        var output = buffer.ToArray();
        CryptographicOperations.ZeroMemory(buffer.GetBuffer());
        return output;
    }

    internal static SessionTokens? FromJson(ReadOnlySpan<byte> json)
    {
        try
        {
            var reader = new Utf8JsonReader(json);
            using var document = JsonDocument.ParseValue(ref reader);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            var tokens = new SessionTokens
            {
                Subject = Str(root, "sub") ?? "",
                AccessToken = Str(root, "at") ?? "",
                TokenType = Str(root, "tt") ?? "",
                RefreshToken = Str(root, "rt"),
                IdToken = Str(root, "it") ?? "",
                Scope = Str(root, "scope"),
                Sid = Str(root, "sid"),
                Email = Str(root, "email"),
            };
            if (Num(root, "exp") is long exp) tokens.ExpiresAt = DateTimeOffset.FromUnixTimeMilliseconds(exp).UtcDateTime;
            if (Num(root, "createdAt") is long created && created > 0) tokens.CreatedAt = DateTimeOffset.FromUnixTimeMilliseconds(created).UtcDateTime;
            if (Num(root, "lastUsedAt") is long used && used > 0) tokens.LastUsedAt = DateTimeOffset.FromUnixTimeMilliseconds(used).UtcDateTime;
            if (Num(root, "ver") is long ver) tokens.Version = ver;
            return tokens;
        }
        catch (JsonException)
        {
            return null;
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    static string? Str(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    static long? Num(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var n) ? n : null;

    static long Millis(DateTime value)
    {
        if (value == default) return 0;
        var utc = value.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(value, DateTimeKind.Utc) : value.ToUniversalTime();
        return new DateTimeOffset(utc).ToUnixTimeMilliseconds();
    }
}

/// <summary>
/// Where a relying party keeps sign-in tokens per session. The default is
/// <see cref="MemorySessionTokenStore"/>; an application that runs several processes gives the
/// relying party a <see cref="ProtectedSessionTokenStore"/> over its own
/// <see cref="ITokenCacheStore"/> (docs/token-cache.md). A store of the application's own that
/// implements only this interface still works: the relying party keys it by the SHA-256 of the
/// session id, keeps its entries as they are (unencrypted, with one warning), checks their
/// lifetimes at read, and compares-and-sets with a get-check-set that is not atomic.
/// </summary>
public interface ISessionTokenStore
{
    /// <summary>The tokens kept for a session, or null.</summary>
    SessionTokens? Get(string sessionId);

    /// <summary>Keeps (or replaces) the tokens for a session.</summary>
    void Set(string sessionId, SessionTokens tokens);

    /// <summary>Forgets a session's tokens. Removing an unknown session does nothing.</summary>
    void Remove(string sessionId);

    /// <summary>
    /// Replaces a session's tokens only when the entry is still at
    /// <paramref name="expectedVersion"/>; <paramref name="next"/> null removes it. True when the
    /// swap happened. The default is a get-check-set, which is NOT atomic; the library's stores
    /// override it.
    /// </summary>
    bool CompareAndSet(string sessionId, long expectedVersion, SessionTokens? next)
    {
        var current = Get(sessionId);
        if (current == null || current.Version != expectedVersion) return false;
        if (next == null) Remove(sessionId);
        else Set(sessionId, next);
        return true;
    }

    /// <summary>
    /// Removes every session of a subject, of a provider session, or of an email address, in
    /// every process sharing the store; the number removed. The default cannot find sessions
    /// that way and removes none.
    /// </summary>
    int RemoveMatching(string? subject, string? providerSession, string? email) => 0;
}

/// <summary>
/// A session token store whose entries are AES-256-GCM envelopes (<see cref="TokenCacheEnvelope"/>)
/// in an <see cref="ITokenCacheStore"/>, under HMAC-SHA-256 slot keys, with secondary indexes (by
/// subject, provider session and email, themselves hashed and sealed) so a Shared Signals event
/// removes the right entries in every process sharing the store. Idle and absolute lifetimes are
/// checked at every read; an entry that has expired, does not decrypt or does not authenticate is
/// deleted and read as no session.
/// <para>
/// Without a key provider: over the library's <see cref="MemoryTokenCacheStore"/> a random
/// in-memory key is generated (<see cref="MemoryCacheKeyProvider"/>); over any other store the
/// entries are kept unencrypted (JSON) and one warning is written, naming the key provider option.
/// </para>
/// </summary>
public class ProtectedSessionTokenStore : ISessionTokenStore
{
    const string SessionSpace = "oidc-session";
    const string IndexSpace = "oidc-index";
    const int MaxIndexed = 256;
    static int warned;

    readonly ITokenCacheStore backend;
    readonly ITokenCacheStore indexes;
    readonly ICacheKeyProvider? keys;
    readonly TokenCacheOptions options;

    /// <summary>
    /// A protected store over <paramref name="store"/>. <paramref name="keys"/> is the key provider
    /// (needed for an encrypted shared store; off unless given); <paramref name="options"/> the
    /// lifetimes; <paramref name="warn"/> where the one warning goes (standard error by default);
    /// <paramref name="indexStore"/> where the secondary indexes go (the same store by default).
    /// </summary>
    public ProtectedSessionTokenStore(ITokenCacheStore store, ICacheKeyProvider? keys = null, TokenCacheOptions? options = null,
        Action<string>? warn = null, ITokenCacheStore? indexStore = null)
    {
        backend = store ?? throw new ArgumentNullException(nameof(store));
        indexes = indexStore ?? store;
        this.options = options ?? new TokenCacheOptions();
        if (keys == null && store is MemoryTokenCacheStore) keys = new MemoryCacheKeyProvider();
        this.keys = keys;
        if (keys == null) Warn(warn, "token cache: the session store is not encrypted; give ProtectedSessionTokenStore a key provider (StaticCacheKeyProvider or DelegateCacheKeyProvider), see docs/token-cache.md");
    }

    /// <summary>True when entries are encrypted.</summary>
    public bool Encrypted => keys != null;

    /// <summary>The lifetimes this store checks.</summary>
    public TokenCacheOptions Options => options;

    /// <summary>Writes a warning once per process (or to <paramref name="warn"/> every time).</summary>
    internal static void Warn(Action<string>? warn, string message)
    {
        if (warn != null)
        {
            warn(message);
            return;
        }
        if (Interlocked.Exchange(ref warned, 1) == 0) Console.Error.WriteLine(message);
    }

    /// <inheritdoc />
    public SessionTokens? Get(string sessionId)
    {
        var slot = TokenCacheSlots.Session(keys, sessionId);
        var raw = backend.Get(slot);
        if (raw == null) return null;
        var tokens = Decode(slot, raw);
        if (tokens == null)
        {
            // Not ours, not authentic, or a legacy plaintext entry under a
            // key: no session, and the entry goes.
            backend.CompareAndSet(slot, raw, null);
            return null;
        }
        var now = DateTime.UtcNow;
        if (options.Expired(tokens.CreatedAt, tokens.LastUsedAt, now))
        {
            if (backend.CompareAndSet(slot, raw, null)) Unindex(slot, tokens);
            return null;
        }
        if (now - tokens.LastUsedAt >= options.TouchInterval)
        {
            // Written back by compare-and-set against what was read, so a
            // touch never overwrites a refresh or brings back a removal.
            tokens.LastUsedAt = now;
            backend.CompareAndSet(slot, raw, Encode(slot, tokens));
        }
        return tokens;
    }

    /// <inheritdoc />
    public void Set(string sessionId, SessionTokens tokens)
    {
        var slot = TokenCacheSlots.Session(keys, sessionId);
        var stored = Stamp(tokens, null);
        backend.Set(slot, Encode(slot, stored));
        Index(slot, stored);
    }

    /// <inheritdoc />
    public void Remove(string sessionId)
    {
        var slot = TokenCacheSlots.Session(keys, sessionId);
        var raw = backend.Get(slot);
        backend.Remove(slot);
        if (raw != null && Decode(slot, raw) is { } gone) Unindex(slot, gone);
    }

    /// <inheritdoc />
    public bool CompareAndSet(string sessionId, long expectedVersion, SessionTokens? next)
    {
        var slot = TokenCacheSlots.Session(keys, sessionId);
        for (var attempt = 0; attempt < 8; attempt++)
        {
            var raw = backend.Get(slot);
            if (raw == null) return false;
            var current = Decode(slot, raw);
            if (current == null || current.Version != expectedVersion) return false;
            if (next == null)
            {
                if (!backend.CompareAndSet(slot, raw, null)) continue;
                Unindex(slot, current);
                return true;
            }
            var stored = Stamp(next, current);
            // A raw entry that changed without a new version is a touch
            // (lastUsedAt): try again against it.
            if (!backend.CompareAndSet(slot, raw, Encode(slot, stored))) continue;
            if (current.Subject != stored.Subject || current.Sid != stored.Sid || current.Email != stored.Email) Unindex(slot, current);
            Index(slot, stored);
            return true;
        }
        return false;
    }

    /// <inheritdoc />
    public int RemoveMatching(string? subject, string? providerSession, string? email)
    {
        var slots = new HashSet<string>(StringComparer.Ordinal);
        if (!string.IsNullOrEmpty(subject)) slots.UnionWith(TakeIndex("sub", subject));
        if (!string.IsNullOrEmpty(providerSession)) slots.UnionWith(TakeIndex("sid", providerSession));
        if (!string.IsNullOrEmpty(email)) slots.UnionWith(TakeIndex("email", email.ToLowerInvariant()));
        var removed = 0;
        foreach (var slot in slots)
        {
            var raw = backend.Get(slot);
            if (raw == null) continue;
            var tokens = Decode(slot, raw);
            // Only what the event names: an index entry that is out of date
            // (the slot now holds another sign-in) removes nothing.
            if (tokens != null && !Matches(tokens, subject, providerSession, email)) continue;
            if (!backend.CompareAndSet(slot, raw, null)) continue;
            removed += 1;
            if (tokens != null) Unindex(slot, tokens);
        }
        return removed;
    }

    static bool Matches(SessionTokens tokens, string? subject, string? providerSession, string? email) =>
        (!string.IsNullOrEmpty(subject) && tokens.Subject == subject) ||
        (!string.IsNullOrEmpty(providerSession) && tokens.Sid == providerSession) ||
        (!string.IsNullOrEmpty(email) && string.Equals(tokens.Email, email, StringComparison.OrdinalIgnoreCase));

    static SessionTokens Stamp(SessionTokens tokens, SessionTokens? previous)
    {
        var now = DateTime.UtcNow;
        var stored = tokens.Copy();
        if (stored.CreatedAt == default) stored.CreatedAt = previous != null && previous.CreatedAt != default ? previous.CreatedAt : now;
        stored.LastUsedAt = now;
        if (previous != null) stored.Version = previous.Version + 1;
        else if (stored.Version <= 0) stored.Version = 1;
        return stored;
    }

    string Encode(string slot, SessionTokens tokens)
    {
        var json = tokens.ToJson();
        try
        {
            return keys == null ? Encoding.UTF8.GetString(json) : TokenCacheEnvelope.Seal(keys, SessionSpace, slot, json);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    SessionTokens? Decode(string slot, string raw)
    {
        var plain = keys == null ? Encoding.UTF8.GetBytes(raw) : TokenCacheEnvelope.Open(keys, SessionSpace, slot, raw);
        if (plain == null) return null;
        try
        {
            return SessionTokens.FromJson(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    void Index(string slot, SessionTokens tokens)
    {
        if (!string.IsNullOrEmpty(tokens.Subject)) AddToIndex("sub", tokens.Subject, slot);
        if (!string.IsNullOrEmpty(tokens.Sid)) AddToIndex("sid", tokens.Sid, slot);
        if (!string.IsNullOrEmpty(tokens.Email)) AddToIndex("email", tokens.Email.ToLowerInvariant(), slot);
    }

    void Unindex(string slot, SessionTokens tokens)
    {
        if (!string.IsNullOrEmpty(tokens.Subject)) RemoveFromIndex("sub", tokens.Subject, slot);
        if (!string.IsNullOrEmpty(tokens.Sid)) RemoveFromIndex("sid", tokens.Sid, slot);
        if (!string.IsNullOrEmpty(tokens.Email)) RemoveFromIndex("email", tokens.Email.ToLowerInvariant(), slot);
    }

    void AddToIndex(string kind, string value, string slot) => UpdateIndex(kind, value, list =>
    {
        if (list.Contains(slot)) return false;
        list.Add(slot);
        while (list.Count > MaxIndexed) list.RemoveAt(0);
        return true;
    });

    void RemoveFromIndex(string kind, string value, string slot) => UpdateIndex(kind, value, list => list.Remove(slot));

    List<string> TakeIndex(string kind, string value)
    {
        var taken = new List<string>();
        UpdateIndex(kind, value, list =>
        {
            taken = new List<string>(list);
            list.Clear();
            return taken.Count > 0;
        });
        return taken;
    }

    // A compare-and-set loop over one index entry, so two processes adding
    // sessions of one person at once both land.
    void UpdateIndex(string kind, string value, Func<List<string>, bool> change)
    {
        var slot = TokenCacheSlots.Index(keys, kind, value);
        for (var attempt = 0; attempt < 32; attempt++)
        {
            var raw = indexes.Get(slot);
            var list = raw == null ? new List<string>() : ReadIndex(slot, raw) ?? new List<string>();
            if (!change(list)) return;
            var next = list.Count == 0 ? null : WriteIndex(slot, list);
            if (indexes.CompareAndSet(slot, raw, next)) return;
        }
    }

    List<string>? ReadIndex(string slot, string raw)
    {
        var plain = keys == null ? Encoding.UTF8.GetBytes(raw) : TokenCacheEnvelope.Open(keys, IndexSpace, slot, raw);
        if (plain == null) return null;
        try
        {
            using var document = JsonDocument.Parse(plain);
            if (document.RootElement.ValueKind != JsonValueKind.Array) return null;
            return document.RootElement.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!).ToList();
        }
        catch (JsonException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    string WriteIndex(string slot, List<string> list)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(list);
        try
        {
            return keys == null ? Encoding.UTF8.GetString(json) : TokenCacheEnvelope.Seal(keys, IndexSpace, slot, json);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    /// <summary>Says whether it encrypts, never what it holds.</summary>
    public override string ToString() => GetType().Name + "(encrypted=" + Encrypted + ")";
}

/// <summary>
/// The default session token store: a <see cref="ProtectedSessionTokenStore"/> over a bounded
/// <see cref="MemoryTokenCacheStore"/> (oldest dropped first), encrypted with a random key held
/// only in this process's memory. Its secondary indexes are kept apart, so the bound counts
/// sessions.
/// </summary>
public sealed class MemorySessionTokenStore : ProtectedSessionTokenStore
{
    /// <summary>A store holding at most <paramref name="maxSessions"/> sessions.</summary>
    public MemorySessionTokenStore(int maxSessions = 100_000) : this(maxSessions, null) { }

    /// <summary>A store holding at most <paramref name="maxSessions"/> sessions, with these lifetimes.</summary>
    public MemorySessionTokenStore(int maxSessions, TokenCacheOptions? options)
        : base(new MemoryTokenCacheStore(Max(maxSessions)), null, options, null, new MemoryTokenCacheStore(Max(maxSessions) * 3)) { }

    static int Max(int maxSessions) => maxSessions <= 0 ? 100_000 : maxSessions;
}
