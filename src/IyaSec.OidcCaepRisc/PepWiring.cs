// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Compiled only with the embedded PEP (-p:IyaPep=true), as the Rust crate's
// `pep` feature.
#if IYA_PEP

using IyaSec.IyaPep;

namespace IyaSec.Oidc;

/// <summary>
/// The embedded iya-sts PEP. The PEP is <c>IyaSec.IyaPep</c>; this library only wires it.
/// A <c>pep</c> section is off unless present. <c>pdpUrl</c> defaults to the provider's issuer
/// and <c>application</c> to <c>clientId</c>. <c>signals</c> and a PEM <c>tlsCa</c> follow this
/// library unless the section names its own. The assertion key is compared with
/// <see cref="SigningKey.PemThumbprint"/> and must not be the <c>private_key_jwt</c> key, the DPoP
/// key, or the Shared Signals TLS client key.
/// </summary>
public static class PepWiring
{
    public const string OwnKey = "pep.assertionKey is the private_key_jwt key; the PEP needs a key of its own";
    public const string DpopKeyMessage = "pep.assertionKey is the DPoP key; the PEP needs a key of its own";
    public const string TlsKey = "pep.assertionKey is the Shared Signals TLS client key; the PEP needs a key of its own";

    /// <summary>The PEP for this configuration, or null when there is no pep section. Starts nothing.</summary>
    public static Pep? Build(IReadOnlyDictionary<string, object?> config, IReadOnlyDictionary<string, object?> metadata, Dpop? dpop)
    {
        if (!config.ContainsKey("pep") || config["pep"] == null) return null;
        var section = Jsons.Map(config["pep"]) ?? throw new OidcError("config", "pep must be an object");
        var given = new Dictionary<string, object?>(section);
        if (!given.ContainsKey("signals")) given["signals"] = config.GetValueOrDefault("signals") is not false;
        if (config.GetValueOrDefault("tlsCa") is string tls && tls.Contains("-----BEGIN", StringComparison.Ordinal) && !given.ContainsKey("tlsCa"))
        {
            given["tlsCa"] = tls;
        }
        var issuer = Text(metadata.GetValueOrDefault("issuer"));
        if (issuer.Length == 0) issuer = Text(config.GetValueOrDefault("issuer"));
        var clientId = Text(config.GetValueOrDefault("clientId"));
        Pep pep;
        try
        {
            var node = JNode.Parse(Jsons.Write(given)) ?? throw new OidcError("config", "pep must be an object");
            pep = Pep.Create(PepConfig.FromJson(node, issuer, clientId));
        }
        catch (OidcError)
        {
            throw;
        }
        catch (PepException err)
        {
            throw new OidcError("config", err.Detail, err);
        }
        catch (Exception err)
        {
            throw new OidcError("config", err.Message, err);
        }
        try
        {
            RefuseShared(pep, config, dpop);
        }
        catch
        {
            pep.Close();
            throw;
        }
        return pep;
    }

    public static bool WantsEvents(Pep? pep)
    {
        if (pep == null) return false;
        var pepConfig = pep.Config();
        return pepConfig.Mode == Mode.Local || pepConfig.PermitCacheMs > 0;
    }

    public static string ApplicationOf(Pep? pep) => pep == null ? "" : pep.Config().Application ?? "";

    /// <summary>username, else preferred_username, else sub. UserInfo is not an id.</summary>
    public static string SubjectId(RelyingParty.Login? login)
    {
        if (login == null) return "";
        if (login.Claims != null && login.Claims.TryGetValue("username", out var username) && username is string name && name.Length > 0)
        {
            return name;
        }
        if (!string.IsNullOrEmpty(login.PreferredUsername)) return login.PreferredUsername!;
        return login.Subject ?? "";
    }

    public static Subject SubjectWithUserinfo(RelyingParty.Login? login, IReadOnlyDictionary<string, object?>? userinfo)
    {
        return Subject.User(SubjectId(login), Properties(login, userinfo));
    }

    /// <summary><see cref="Pep.Status"/> as JSON-ready data. PEM and key material is left out. A thumbprint stays.</summary>
    public static Dictionary<string, object?>? StatusDict(Pep? pep)
    {
        if (pep == null) return null;
        var status = pep.Status();
        var raw = new Dictionary<string, object?>
        {
            ["name"] = status.Name,
            ["mode"] = status.Mode.AsString(),
            ["application"] = status.Application,
            ["registered"] = status.Registered,
            ["running"] = status.Running,
            ["holdsPolicy"] = status.HoldsPolicy,
            ["policyCount"] = status.PolicyCount,
            ["syncToken"] = status.SyncToken,
            ["decisions"] = status.Decisions,
            ["allowed"] = status.Allowed,
            ["refused"] = status.Refused,
            ["unavailable"] = status.Unavailable,
            ["undischargeable"] = status.Undischargeable,
            ["recordsQueued"] = status.RecordsQueued,
            ["keyThumbprint"] = status.KeyThumbprint,
            ["lastError"] = status.LastError,
            ["pdpUrl"] = status.PdpUrl,
            ["protocolVersion"] = status.ProtocolVersion,
            ["eventStream"] = status.EventStream.AsString(),
            ["catalogueToken"] = status.CatalogueToken,
            ["catalogueSubjectProperties"] = status.CatalogueSubjectProperties,
            ["pulls"] = status.Pulls,
            ["pullsChanged"] = status.PullsChanged,
            ["pullFailures"] = status.PullFailures,
            ["heartbeats"] = status.Heartbeats,
            ["heartbeatFailures"] = status.HeartbeatFailures,
            ["registrations"] = status.Registrations,
            ["eventsReceived"] = status.EventsReceived,
            ["eventsIgnored"] = status.EventsIgnored,
            ["recordsShipped"] = status.RecordsShipped,
            ["recordsDropped"] = status.RecordsDropped,
            ["permitCacheEntries"] = status.PermitCacheEntries,
            ["permitCacheHits"] = status.PermitCacheHits,
            ["meanDecisionMicros"] = status.MeanDecisionMicros,
            ["maxDecisionMicros"] = status.MaxDecisionMicros,
            ["uptimeMs"] = status.Uptime,
            ["sincePolicyUpdateMs"] = status.SincePolicyUpdate,
            ["sinceLastPullMs"] = status.SinceLastPull,
            ["untilNextPullMs"] = status.UntilNextPull,
            ["sinceLastHeartbeatMs"] = status.SinceLastHeartbeat,
            ["untilNextHeartbeatMs"] = status.UntilNextHeartbeat,
            ["sinceLastEventMs"] = status.SinceLastEvent,
        };
        return PublicOnly(raw);
    }

    static void RefuseShared(Pep pep, IReadOnlyDictionary<string, object?> config, Dpop? dpop)
    {
        var thumb = pep.KeyThumbprint();
        if (string.IsNullOrEmpty(thumb)) return;
        if (config.GetValueOrDefault("privateKeyPem") is string own && own.Trim().Length > 0 && SigningKey.PemThumbprint(own) == thumb)
        {
            throw new OidcError("config", OwnKey);
        }
        string? dpopPem = null;
        if (dpop != null)
        {
            try
            {
                dpopPem = dpop.ExportPkcs8Pem();
            }
            catch (Exception)
            {
                dpopPem = null;
            }
        }
        if (string.IsNullOrEmpty(dpopPem) && config.GetValueOrDefault("dpopKey") is string configured && configured.Length > 0)
        {
            dpopPem = configured;
        }
        if (!string.IsNullOrEmpty(dpopPem) && SigningKey.PemThumbprint(dpopPem) == thumb)
        {
            throw new OidcError("config", DpopKeyMessage);
        }
        var ssf = Jsons.Map(config.GetValueOrDefault("ssf"));
        if (ssf != null && ssf.GetValueOrDefault("clientKey") is string client && client.Length > 0 && SigningKey.PemThumbprint(client) == thumb)
        {
            throw new OidcError("config", TlsKey);
        }
    }

    static JNode Properties(RelyingParty.Login? login, IReadOnlyDictionary<string, object?>? userinfo)
    {
        var map = new Dictionary<string, object?>();
        if (login?.Claims != null)
        {
            foreach (var entry in login.Claims) map[entry.Key] = entry.Value;
        }
        if (userinfo != null)
        {
            foreach (var entry in userinfo) map[entry.Key] = entry.Value;
        }
        return JNode.Parse(Jsons.Write(map)) ?? JNode.Object();
    }

    static Dictionary<string, object?> PublicOnly(Dictionary<string, object?> value)
    {
        var output = new Dictionary<string, object?>();
        foreach (var entry in value)
        {
            if (Secret(entry.Key, entry.Value)) continue;
            output[entry.Key] = entry.Value;
        }
        return output;
    }

    static bool Secret(string key, object? value)
    {
        var name = key.ToLowerInvariant();
        if (name is not ("assertionkey" or "privatekey" or "secret" or "token" or "tlsca" or "pem")) return false;
        return value is string text && (text.Contains("-----BEGIN", StringComparison.Ordinal) || text.Length > 200);
    }

    static string Text(object? value) => value == null ? "" : Convert.ToString(value) ?? "";
}
#endif
