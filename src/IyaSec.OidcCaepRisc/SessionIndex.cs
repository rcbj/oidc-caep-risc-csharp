// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

namespace IyaSec.Oidc;

/// <summary>
/// Which local sessions belong to which person and which provider session. Safe
/// to share: request threads add and remove while the receiver's poll thread
/// finds, and every member takes one lock.
/// </summary>
public sealed class SessionIndex
{
    readonly object gate = new();
    readonly Dictionary<string, Dictionary<string, object?>> sessions = new();
    readonly int max;

    public SessionIndex(int maxSessions = 100_000)
    {
        max = maxSessions;
    }

    /// <summary>Stores the session. Returns the previous record for that local id, or null.</summary>
    public Dictionary<string, object?>? Add(IReadOnlyDictionary<string, object?> session)
    {
        lock (gate) return AddHeld(session);
    }

    Dictionary<string, object?>? AddHeld(IReadOnlyDictionary<string, object?> session)
    {
        var localId = Convert.ToString(session.GetValueOrDefault("local_id")) ?? "";
        Dictionary<string, object?>? previous = null;
        if (sessions.TryGetValue(localId, out var existing)) previous = Copy(existing);
        if (sessions.Count >= max && !sessions.ContainsKey(localId))
        {
            var now = NowSec();
            foreach (var key in sessions.Keys.ToList())
            {
                var expires = sessions[key].GetValueOrDefault("expires_at");
                if (expires != null && Stamp(expires) <= now) sessions.Remove(key);
            }
            while (sessions.Count >= max && sessions.Count > 0) sessions.Remove(sessions.Keys.First());
        }
        var stored = new Dictionary<string, object?>();
        foreach (var entry in session) stored[entry.Key] = entry.Value;
        // The sign-in time: when first tracked, kept when tracked again.
        if (stored.GetValueOrDefault("created_at") is not DateTime)
        {
            if (existing?.GetValueOrDefault("created_at") is DateTime kept) stored["created_at"] = kept;
            else if (existing == null) stored["created_at"] = DateTime.UtcNow;
            else stored.Remove("created_at");
        }
        if (stored.GetValueOrDefault("email") is string email) stored["email"] = email.ToLowerInvariant();
        sessions[localId] = stored;
        return previous;
    }

    /// <summary>Drops one local session and returns what it was, or null when it was not tracked.</summary>
    public Dictionary<string, object?>? Remove(string localId)
    {
        lock (gate)
        {
            if (!sessions.Remove(localId, out var gone)) return null;
            return Copy(gone);
        }
    }

    /// <summary>The number of sessions held, expired ones included.</summary>
    public int Count
    {
        get
        {
            lock (gate) return sessions.Count;
        }
    }

    /// <summary>Live sessions, oldest first. Expired ones are dropped.</summary>
    public List<Dictionary<string, object?>> Live()
    {
        lock (gate) return LiveHeld();
    }

    List<Dictionary<string, object?>> LiveHeld()
    {
        var now = NowSec();
        var output = new List<Dictionary<string, object?>>();
        foreach (var key in sessions.Keys.ToList())
        {
            if (!sessions.TryGetValue(key, out var value)) continue;
            var expires = value.GetValueOrDefault("expires_at");
            if (expires != null && Stamp(expires) <= now)
            {
                sessions.Remove(key);
                continue;
            }
            output.Add(Copy(value));
        }
        return output;
    }

    static Dictionary<string, object?> Copy(Dictionary<string, object?> session)
    {
        var copy = new Dictionary<string, object?>();
        foreach (var entry in session) copy[entry.Key] = entry.Value;
        return copy;
    }

    public List<string> ByPerson(string person) => Find(session => person.Equals(session.GetValueOrDefault("person")));

    public List<string> ByEmail(string email)
    {
        var wanted = email.ToLowerInvariant();
        return Find(session => wanted.Equals(session.GetValueOrDefault("email")));
    }

    public List<string> ByIdpSession(string idpSession) => Find(session => idpSession.Equals(session.GetValueOrDefault("idp_session")));

    /// <summary>
    /// Every session of the people who own this provider session's sessions; the provider
    /// session's own sessions when none has a known owner.
    /// </summary>
    internal List<string> ByOwnersOfIdpSession(string idpSession)
    {
        lock (gate)
        {
            var named = FindHeld(session => idpSession.Equals(session.GetValueOrDefault("idp_session")));
            var owners = new HashSet<string>(StringComparer.Ordinal);
            foreach (var localId in named)
            {
                if (sessions.TryGetValue(localId, out var held) && held.GetValueOrDefault("person") is string person && person.Length > 0) owners.Add(person);
            }
            // The provider session's own sessions too, so one with no known
            // owner still ends.
            if (owners.Count == 0) return named;
            var found = FindHeld(session => session.GetValueOrDefault("person") is string person && owners.Contains(person));
            foreach (var localId in named)
            {
                if (!found.Contains(localId)) found.Add(localId);
            }
            return found;
        }
    }

    /// <summary>When the local session was first tracked (its sign-in), or null when unknown.</summary>
    internal DateTime? CreatedAt(string localId)
    {
        lock (gate)
        {
            if (!sessions.TryGetValue(localId, out var held) || held.GetValueOrDefault("created_at") is not DateTime created) return null;
            return created;
        }
    }

    public static Dictionary<string, object?> TrackedFromLogin(string localId, RelyingParty.Login login, DateTime? expiresAt)
    {
        var session = new Dictionary<string, object?>
        {
            ["local_id"] = localId,
            ["person"] = login.Subject,
        };
        if (RelyingParty.VerifiedEmail(login) is string email) session["email"] = email;
        if (login.Sid != null) session["idp_session"] = login.Sid;
        if (expiresAt != null) session["expires_at"] = expiresAt;
        return session;
    }

    List<string> Find(Func<Dictionary<string, object?>, bool> match)
    {
        lock (gate) return FindHeld(match);
    }

    List<string> FindHeld(Func<Dictionary<string, object?>, bool> match)
    {
        var now = NowSec();
        var output = new List<string>();
        foreach (var key in sessions.Keys.ToList())
        {
            if (!sessions.TryGetValue(key, out var value)) continue;
            var expires = value.GetValueOrDefault("expires_at");
            if (expires != null && Stamp(expires) <= now)
            {
                sessions.Remove(key);
                continue;
            }
            if (match(value)) output.Add(key);
        }
        return output;
    }

    static double NowSec() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0;

    static double Stamp(object value)
    {
        if (value is DateTime date)
        {
            var specified = date.Kind == DateTimeKind.Unspecified ? DateTime.SpecifyKind(date, DateTimeKind.Utc) : date;
            return new DateTimeOffset(specified).ToUnixTimeMilliseconds() / 1000.0;
        }
        if (value is DateTimeOffset stamp) return stamp.ToUnixTimeMilliseconds() / 1000.0;
        if (value is byte or short or int or long or float or double or decimal) return Config.AsDouble(value);
        return double.Parse(Convert.ToString(value)!, System.Globalization.CultureInfo.InvariantCulture);
    }
}
