// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
#if IYA_PEP
using IyaSec.IyaPep;
#endif

namespace IyaSec.Oidc;

/// <summary>A confidential OpenID Connect relying party. Tokens stay in this process.</summary>
public sealed class RelyingParty
{
    static readonly string[] Front = { "access_token", "id_token", "refresh_token", "token_type" };

    readonly Dictionary<string, object?> config;
    readonly Dictionary<string, object?> metadata;
    readonly JwsSigningKey? key;
    readonly string assertionAlg;
    readonly JweDecryptor? decryptor;
    readonly Dpop? dpop;
#if IYA_PEP
    readonly Pep? pep;
#endif
    // DecideSession's record of each sign-in, and whether the token cache held
    // the session when it was remembered: one that did must still be there
    // (any process sharing the store may have removed it).
    readonly ConcurrentDictionary<string, (Login Login, bool Cached, long Stamp)> logins = new();
    // The order the records were remembered in (a re-remembered one gets a
    // new stamp and leaves a stale item, skipped): the bound drops the oldest,
    // which is also the first to pass the absolute lifetime, in constant time.
    readonly ConcurrentQueue<(string Slot, long Stamp)> remembered = new();
    long rememberStamp;
    readonly List<string> algorithms;
    // Published whole (never changed in place) and read once into a local.
    volatile List<Dictionary<string, object?>>? jwks;
    readonly object jwksGate = new();
    readonly Dictionary<string, long> usedCodes = new();
    volatile CachedCredentials? cached;
    readonly object credentialsGate = new();
    // A refresh and a sign-out of one session take the same lock, so at most
    // one refresh per session is in flight and a refresh never writes back a
    // session that was removed while it ran. Striped, so the locks are bounded.
    readonly object[] sessionGates = Enumerable.Range(0, 64).Select(_ => new object()).ToArray();

    object SessionGate(string sessionId) =>
        sessionGates[(StringComparer.Ordinal.GetHashCode(sessionId) & int.MaxValue) % sessionGates.Length];

#if IYA_PEP
    RelyingParty(Dictionary<string, object?> config, Dictionary<string, object?> metadata, (JwsSigningKey? Key, string Alg, JweDecryptor? Decryptor) keys, Dpop? dpop, Pep? pep)
#else
    RelyingParty(Dictionary<string, object?> config, Dictionary<string, object?> metadata, (JwsSigningKey? Key, string Alg, JweDecryptor? Decryptor) keys, Dpop? dpop)
#endif
    {
        this.config = config;
        this.metadata = metadata;
        key = keys.Key;
        assertionAlg = keys.Alg;
        decryptor = keys.Decryptor;
        this.dpop = dpop;
#if IYA_PEP
        this.pep = pep;
#endif
        cacheOptions = CacheOptionsOf(config);
        store = new MemorySessionTokenStore(cacheOptions.MaxSessions, cacheOptions);
        algorithms = Discovery.IdTokenAlgorithms(Jsons.List(metadata.GetValueOrDefault("id_token_signing_alg_values_supported")),
            config.GetValueOrDefault("idTokenSignedResponseAlg") == null ? null : Convert.ToString(config["idTokenSignedResponseAlg"]),
            Strings(config.GetValueOrDefault("idTokenSigningAlgs")));
    }

    public IReadOnlyDictionary<string, object?> ConfigMap => config;
    public IReadOnlyDictionary<string, object?> Metadata => metadata;

    /// <summary>The ID token signing algorithms this relying party accepts (the allow-list, narrowed to what the provider advertises).</summary>
    public IReadOnlyList<string> IdTokenSigningAlgorithms => algorithms;

    /// <summary>The DPoP signer, or null when this relying party sends no DPoP proofs (<c>dpop</c> <c>never</c>, or <c>auto</c> against a provider that does not advertise ES256).</summary>
    public Dpop? DpopSigner => dpop;

    /// <summary>True when every token request carries a DPoP proof and every access token is DPoP-bound.</summary>
    public bool UsesDpop => dpop != null;

    /// <summary>
    /// Where the tokens of completed sign-ins are kept, keyed by session identifier. The default
    /// is an in-memory store; replace it with a shared store when several processes serve one
    /// application.
    /// <para>
    /// The default is a <see cref="MemorySessionTokenStore"/>: entries encrypted with a random key
    /// held only in memory, slot keys hashed, the <c>tokenCache</c> lifetimes checked at read. A
    /// <see cref="ProtectedSessionTokenStore"/> the application builds (over its own
    /// <see cref="ITokenCacheStore"/> and, to encrypt, a key provider) is used as it is. Any other
    /// <see cref="ISessionTokenStore"/> is keyed by <see cref="TokenCacheSlots.Sha256"/> of the
    /// session id and keeps its entries unencrypted, with one warning (docs/token-cache.md).
    /// </para>
    /// </summary>
    public ISessionTokenStore SessionStore
    {
        get => store;
        set
        {
            store = value ?? throw new ArgumentNullException(nameof(value));
            if (value is not ProtectedSessionTokenStore)
            {
                ProtectedSessionTokenStore.Warn(null, "token cache: SessionStore is an ISessionTokenStore of the application's own and its entries are not encrypted; wrap an ITokenCacheStore in ProtectedSessionTokenStore with a key provider, see docs/token-cache.md");
            }
        }
    }

    volatile ISessionTokenStore store;
    readonly TokenCacheOptions cacheOptions;

    // The absolute lifetime of a cached session (zero: off), for the receiver's retry deadline.
    internal TimeSpan CacheAbsoluteLifetime => cacheOptions.AbsoluteLifetime;

    public static RelyingParty FromFile(string path) => Create(Config.ReadConfigFile(path));

    public static RelyingParty Create(Dictionary<string, object?>? config)
    {
        if (config == null) throw new OidcError("config", "the configuration must be a JSON object");
        config = Config.ApplyDefaults(config);
        var method = Convert.ToString(config.GetValueOrDefault("tokenEndpointAuthMethod"));
        if (method == "private_key_jwt" && !Text(config.GetValueOrDefault("privateKeyPem")))
        {
            throw new OidcError("config", "private_key_jwt needs a private key");
        }
        if (method != "private_key_jwt" && !Text(config.GetValueOrDefault("clientSecret")))
        {
            throw new OidcError("config", method + " needs a client secret");
        }
        var tls = TlsOf(config);
        if (config.GetValueOrDefault("allowInsecure") is not true)
        {
            var issuer = StringOrNull(config.GetValueOrDefault("issuer"));
            if (issuer != null && Discovery.Scheme(issuer) == "http")
            {
                throw new OidcError("config", "issuer must use https (set allowInsecure for a development provider)");
            }
        }
        Dictionary<string, object?>? metadata = Jsons.Map(config.GetValueOrDefault("metadata"));
        if (metadata == null)
        {
            if (!Text(config.GetValueOrDefault("metadataUrl"))) throw new OidcError("config", "metadataUrl or metadata is required");
            if (config.GetValueOrDefault("allowInsecure") is not true && Discovery.Scheme(Convert.ToString(config["metadataUrl"])) != "https")
            {
                throw new OidcError("config", "metadataUrl must use https (set allowInsecure for a development provider)");
            }
            metadata = Discovery.DiscoverProvider(Convert.ToString(config["metadataUrl"])!, tls);
        }
        if (config.GetValueOrDefault("allowInsecure") is not true)
        {
            foreach (var entry in metadata)
            {
                var http = entry.Value is string text && text.StartsWith("http:", StringComparison.Ordinal);
                if ((http && entry.Key.EndsWith("endpoint", StringComparison.Ordinal)) || (entry.Key == "jwks_uri" && http) || (entry.Key == "issuer" && http))
                {
                    throw new OidcError("discovery", entry.Key + " must use https: " + entry.Value);
                }
            }
        }
        var methods = Strings(metadata.GetValueOrDefault("token_endpoint_auth_methods_supported"));
        if (methods.Count > 0 && !methods.Contains(method)) throw new OidcError("discovery", "the provider does not advertise " + method);
        var challenges = Strings(metadata.GetValueOrDefault("code_challenge_methods_supported"));
        if (challenges.Count > 0 && !challenges.Contains("S256")) throw new OidcError("discovery", "the provider does not advertise PKCE S256");
        if (Convert.ToString(config["par"]) == "always" && !Text(metadata.GetValueOrDefault("pushed_authorization_request_endpoint")))
        {
            throw new OidcError("discovery", "par is always, and the provider has no pushed authorization endpoint");
        }
        if (metadata.GetValueOrDefault("require_pushed_authorization_requests") is true)
        {
            if (Convert.ToString(config["par"]) == "never")
            {
                throw new OidcError("config", "par is never, and the provider requires pushed authorization requests");
            }
            if (!Text(metadata.GetValueOrDefault("pushed_authorization_request_endpoint")))
            {
                throw new OidcError("discovery", "the provider requires pushed authorization requests and has no pushed_authorization_request_endpoint");
            }
        }
        Dpop? dpop = null;
#if IYA_PEP
        Pep? pep = null;
#else
        // Refused rather than ignored, as the Rust crate without its `pep`
        // feature: an application that asked for a PEP never runs without one.
        if (config.GetValueOrDefault("pep") != null)
        {
            throw new OidcError("config", PepNotBuilt);
        }
#endif
        try
        {
            dpop = DpopFor(config, metadata);
            var keys = (AssertionKey(config, metadata, out var assertionAlg), assertionAlg, Decryptor(config));
#if IYA_PEP
            pep = PepWiring.Build(config, metadata, dpop);
            var party = new RelyingParty(config, metadata, keys, dpop, pep);
            pep?.Start();
#else
            var party = new RelyingParty(config, metadata, keys, dpop);
#endif
            return party;
        }
        catch
        {
#if IYA_PEP
            try { pep?.Close(); } catch (Exception) { }
#endif
            dpop?.Dispose();
            throw;
        }
    }

    // The private_key_jwt key (PEM or private JWK) and its algorithm: privateKeyAlg when set (it
    // must fit the key), else the key's own (RS256 for RSA, the curve's ES*, EdDSA, the AKP alg);
    // either must be in token_endpoint_auth_signing_alg_values_supported when the provider lists it.
    static JwsSigningKey? AssertionKey(Dictionary<string, object?> config, Dictionary<string, object?> metadata, out string alg)
    {
        alg = "";
        if (!Text(config.GetValueOrDefault("privateKeyPem"))) return null;
        JwsSigningKey signer;
        try
        {
            signer = JwsSigningKey.Parse(Convert.ToString(config["privateKeyPem"])!);
        }
        catch (ArgumentException err)
        {
            throw new OidcError("config", "the private key could not be read: " + err.Message, err);
        }
        var requested = config.GetValueOrDefault("privateKeyAlg") as string;
        var advertised = metadata.ContainsKey("token_endpoint_auth_signing_alg_values_supported")
            ? Strings(metadata["token_endpoint_auth_signing_alg_values_supported"])
            : null;
        try
        {
            alg = signer.Choose(requested, advertised, "privateKeyAlg");
        }
        catch (ArgumentException err)
        {
            var mismatch = !string.IsNullOrEmpty(requested) && !signer.Algorithms.Contains(requested);
            throw new OidcError(mismatch ? "config" : "discovery", "the private key could not be used: " + err.Message, err);
        }
        return signer;
    }

    // The client's JWE decryption keys (encryptionKeys), or null when none are configured.
    static JweDecryptor? Decryptor(Dictionary<string, object?> config)
    {
        var raw = config.GetValueOrDefault("encryptionKeys");
        if (raw == null) return null;
        try
        {
            var node = System.Text.Json.Nodes.JsonNode.Parse(raw is string text ? text : Jsons.Write(raw));
            var list = node is System.Text.Json.Nodes.JsonObject set && set["keys"] is System.Text.Json.Nodes.JsonArray inSet ? inSet
                : node as System.Text.Json.Nodes.JsonArray ?? throw new ArgumentException("encryptionKeys must be a JWK Set or a list of private JWKs");
            var jwks = list.Select(item => item as System.Text.Json.Nodes.JsonObject ?? throw new ArgumentException("every encryption key must be a JWK object")).ToList();
            if (jwks.Count == 0) return null;
            return new JweDecryptor(jwks, config.GetValueOrDefault("allowCbcJwe") is true);
        }
        catch (OidcError) { throw; }
        catch (Exception err)
        {
            throw new OidcError("config", "encryptionKeys cannot be used: " + err.Message, err);
        }
    }

    /// <summary>
    /// The client's public encryption keys as a JWK Set (each with <c>use</c> <c>enc</c>, its
    /// <c>kid</c> and, for AKP and HPKE keys, its <c>alg</c>), to register with the provider
    /// (<c>jwks</c> or <c>jwks_uri</c>); null when no <c>encryptionKeys</c> are configured.
    /// </summary>
    public System.Text.Json.Nodes.JsonObject? EncryptionJwks() => decryptor?.PublicJwks();

    /// <summary>
    /// A new private encryption JWK for a JWE alg (RSA-OAEP-256, ECDH-ES*, ML-KEM-*, HPKE-*), for
    /// <c>encryptionKeys</c>; publish its public half (<see cref="EncryptionJwks"/>).
    /// </summary>
    public static System.Text.Json.Nodes.JsonObject GenerateEncryptionKey(string alg, string kid) => JweDecryptor.GenerateKey(alg, kid);

    /// <summary>The algorithm the <c>private_key_jwt</c> assertion is signed with, or null for a client secret method.</summary>
    public string? ClientAssertionAlgorithm => key == null ? null : assertionAlg;

    // dpop auto: proofs when the provider advertises the key's algorithm (ES256 for the generated
    // key) in dpop_signing_alg_values_supported. always: creation fails when it does not. never: no proofs.
    static Dpop? DpopFor(Dictionary<string, object?> config, Dictionary<string, object?> metadata)
    {
        var mode = Convert.ToString(config["dpop"]);
        if (mode == "never") return null;
        var advertised = Strings(metadata.GetValueOrDefault("dpop_signing_alg_values_supported"));
        var keyText = config.GetValueOrDefault("dpopKey") as string;
        var alg = config.GetValueOrDefault("dpopAlg") as string;
        try
        {
            return new Dpop(keyText, alg, advertised);
        }
        catch (OidcError err) when (err.Code == "discovery")
        {
            // auto drops DPoP silently only for the default key against a provider that does not
            // list ES256; a configured dpopKey or dpopAlg the provider does not list is an error.
            var configured = !string.IsNullOrEmpty(keyText) || !string.IsNullOrEmpty(alg);
            if (mode != "always" && (!configured || advertised.Count == 0)) return null;
            if (mode != "always") throw;
            throw new OidcError("discovery", advertised.Count == 0
                ? "dpop is always, and the provider does not advertise dpop_signing_alg_values_supported"
                : "dpop is always, and " + err.Message);
        }
    }

    public Dictionary<string, string> Tls() => TlsOf(config);

    public Transaction Authorize(AuthorizeOptions? options = null)
    {
        var opts = options ?? new AuthorizeOptions();
        var redirectUri = opts.RedirectUri != null
            ? Config.CheckRedirectUri(opts.RedirectUri, "redirectUri")
            : Convert.ToString(config["redirectUri"])!;
        var acrValues = Text(opts.AcrValues) ? opts.AcrValues!.Trim() : StringOrNull(config.GetValueOrDefault("acrValues"));
        var scope = opts.Scope ?? Convert.ToString(config["scopes"])!;
        var state = Codec.RandomToken();
        var nonce = Codec.RandomToken();
        var verifier = Codec.RandomToken();
        var parameters = new Dictionary<string, string>
        {
            ["response_type"] = "code",
            ["client_id"] = Convert.ToString(config["clientId"])!,
            ["redirect_uri"] = redirectUri,
            ["scope"] = scope,
            ["state"] = state,
            ["nonce"] = nonce,
            ["code_challenge"] = Codec.CodeChallengeS256(verifier),
            ["code_challenge_method"] = "S256",
        };
        if (Text(opts.Prompt)) parameters["prompt"] = opts.Prompt!;
        if (Text(opts.LoginHint)) parameters["login_hint"] = opts.LoginHint!;
        if (opts.MaxAge != null) parameters["max_age"] = Convert.ToString(opts.MaxAge, System.Globalization.CultureInfo.InvariantCulture)!;
        if (Text(acrValues)) parameters["acr_values"] = acrValues!;
        if (dpop != null) parameters["dpop_jkt"] = dpop.Thumbprint;
        var transaction = new Transaction
        {
            State = state,
            Nonce = nonce,
            CodeVerifier = verifier,
            RedirectUri = redirectUri,
            MaxAge = opts.MaxAge,
            ExpectedSub = Text(opts.ExpectedSub) ? opts.ExpectedSub : null,
            AcrValues = Text(acrValues) ? acrValues : null,
        };
        var par = StringOrNull(metadata.GetValueOrDefault("pushed_authorization_request_endpoint"));
        var mode = Convert.ToString(config.GetValueOrDefault("par"));
        var required = metadata.GetValueOrDefault("require_pushed_authorization_requests") is true;
        var usePar = mode == "always" || (mode == "auto" && (par != null || required));
        if (mode == "always" && par == null) throw new OidcError("discovery", "par is always, and the provider has no pushed authorization endpoint");
        if (usePar && par != null)
        {
            var pushed = Form(par, parameters.ToDictionary(pair => pair.Key, pair => (object?)pair.Value));
            if (pushed.GetValueOrDefault("request_uri") is not string uri || uri.Length == 0)
            {
                throw new OidcError("protocol", "the pushed authorization response has no request_uri");
            }
            transaction.Url = WithQuery(Convert.ToString(metadata["authorization_endpoint"])!, new Dictionary<string, string>
            {
                ["client_id"] = Convert.ToString(config["clientId"])!,
                ["request_uri"] = uri,
            });
            return transaction;
        }
        transaction.Url = WithQuery(Convert.ToString(metadata["authorization_endpoint"])!, parameters);
        return transaction;
    }

    /// <summary>
    /// Completes a sign-in: checks the callback against the transaction, exchanges the code, and
    /// validates the ID token. The tokens are kept in <see cref="SessionStore"/> under
    /// <paramref name="sessionId"/>, or under a new handle when none is given; either way the key
    /// is <see cref="Login.SessionId"/>.
    /// </summary>
    public Login Complete(IReadOnlyDictionary<string, string>? callback, Transaction? transaction, string? sessionId = null)
    {
        if (callback != null)
        {
            foreach (var name in Front)
            {
                if (callback.TryGetValue(name, out var present) && present != null)
                {
                    throw new OidcError("validation", name + " was returned on the redirect, and a code-flow client refuses it");
                }
            }
        }
        if (callback != null && callback.ContainsKey("error"))
        {
            callback.TryGetValue("error_description", out var description);
            callback.TryGetValue("error", out var error);
            var message = string.IsNullOrEmpty(description) ? error ?? "" : error + ": " + description;
            throw new OidcError("protocol", message, null, error);
        }
        var state = callback != null && callback.TryGetValue("state", out var got) ? got : "";
        if (transaction == null || !Text(transaction.State) || !Same(state, transaction.State))
        {
            throw new OidcError("validation", "the callback state does not match this sign-in");
        }
        if (callback != null && callback.TryGetValue("iss", out var iss) && iss != null && Convert.ToString(metadata["issuer"]) != iss)
        {
            throw new OidcError("validation", "iss mismatch in the callback: " + iss);
        }
        if ((callback == null || !callback.ContainsKey("iss") || callback["iss"] == null) && metadata.GetValueOrDefault("authorization_response_iss_parameter_supported") is true)
        {
            throw new OidcError("validation", "iss is missing from the callback, and the provider requires it");
        }
        var code = callback != null && callback.TryGetValue("code", out var rawCode) ? rawCode : null;
        if (string.IsNullOrEmpty(code)) throw new OidcError("validation", "the callback has no code");
        RememberCode(code);
        var body = new Dictionary<string, object?>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = transaction.RedirectUri,
            ["code_verifier"] = transaction.CodeVerifier,
        };
        var tokens = Token(body);
        if (tokens.GetValueOrDefault("id_token") is not string) throw new OidcError("protocol", "the token response has no id_token");
        var extra = new Dictionary<string, object?>
        {
            ["nonce"] = transaction.Nonce,
            ["accessToken"] = tokens["access_token"],
            ["code"] = code,
        };
        if (transaction.MaxAge != null) extra["maxAge"] = transaction.MaxAge;
        var claims = ReadIdToken(Convert.ToString(tokens["id_token"])!, extra);
        if (Text(transaction.ExpectedSub) && transaction.ExpectedSub != Convert.ToString(claims.GetValueOrDefault("sub")))
        {
            throw new OidcError("validation", "the provider signed in a different account from the one requested");
        }
        if (Text(transaction.AcrValues))
        {
            var requested = transaction.AcrValues!.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (claims.GetValueOrDefault("acr") is not string acr || acr.Length == 0)
            {
                throw new OidcError("validation", "acr_values was requested and the ID token has no acr");
            }
            if (!requested.Contains(acr, StringComparer.Ordinal))
            {
                throw new OidcError("validation", "the ID token acr " + acr + " is not one of the requested values");
            }
        }
        var login = LoginFrom(tokens, claims);
        login.SessionId = Text(sessionId) ? sessionId! : Codec.RandomToken();
        var kept = Held(login);
        kept.CreatedAt = DateTime.UtcNow;
        kept.LastUsedAt = kept.CreatedAt;
        kept.Version = SessionTokens.NewVersion();
        lock (SessionGate(login.SessionId)) store.Set(Slot(login.SessionId), kept);
        Remember(login, true);
        return login;
    }

    /// <summary>
    /// A valid access token for a session: the cached one while it has more than 30 seconds
    /// left, otherwise one obtained with the session's refresh token (with a DPoP proof when DPoP
    /// is in use), and the cache is updated. A session that is unknown, has expired with no
    /// refresh token, or whose refresh fails is removed and refused (<see cref="OidcError"/> code
    /// <c>session</c>).
    /// </summary>
    public string SessionAccessToken(string sessionId)
    {
        var held = Read(sessionId) ?? throw Gone(sessionId, "there are no tokens for this session");
        if (Fresh(held)) return held.AccessToken;
        // Single flight per session: one caller refreshes, and the others wait
        // and then read what it stored. Without this, a provider that rotates
        // refresh tokens answers every caller but the first invalid_grant, and
        // each of those would sign the person out.
        lock (SessionGate(sessionId))
        {
            held = Read(sessionId) ?? throw Gone(sessionId, "there are no tokens for this session");
            if (Fresh(held)) return held.AccessToken;
            if (!Text(held.RefreshToken))
            {
                store.CompareAndSet(Slot(sessionId), held.Version, null);
                ForgetLogin(sessionId);
                throw new OidcError("session", "the session's access token has expired and there is no refresh token");
            }
            Login refreshed;
            try
            {
                refreshed = Refresh(held.RefreshToken, new Login
                {
                    Subject = held.Subject,
                    IdToken = held.IdToken,
                    TokenType = held.TokenType,
                    Scope = held.Scope,
                });
            }
            catch (OidcError err)
            {
                // Another process sharing the session store may have refreshed
                // with the same (now spent) refresh token: its tokens win, and
                // the session is kept. The store is read once again.
                var now = Read(sessionId);
                if (err.OauthError == "invalid_grant" && now != null && now.Version == held.Version)
                {
                    // The other process's answer may still be on its way to
                    // the store: one more read, a moment later.
                    Thread.Sleep(RotationGraceMs);
                    now = Read(sessionId);
                }
                if (now != null && now.Version != held.Version && now.RefreshToken != held.RefreshToken && Fresh(now)) return now.AccessToken;
                // Delete only the entry that was read: a newer one is another
                // process's, and it decides about that.
                if (!store.CompareAndSet(Slot(sessionId), held.Version, null) && now != null && Fresh(now)) return now.AccessToken;
                ForgetLogin(sessionId);
                throw new OidcError("session", "the session's tokens could not be refreshed: " + err.Message, err, err.OauthError);
            }
            if (!Text(refreshed.Subject)) refreshed.Subject = held.Subject;
            refreshed.SessionId = sessionId;
            var next = Held(refreshed);
            next.Sid ??= held.Sid;
            next.Email ??= held.Email;
            next.CreatedAt = held.CreatedAt;
            next.LastUsedAt = DateTime.UtcNow;
            next.Version = SessionTokens.NewVersion();
            // Compare-and-set against the version read: a session removed
            // while the refresh ran (sign-out, a Shared Signals event, another
            // process) stays removed, and a newer entry is not overwritten.
            if (!store.CompareAndSet(Slot(sessionId), held.Version, next))
            {
                var now = Read(sessionId) ?? throw Gone(sessionId, "the session ended while its tokens were refreshed");
                if (Fresh(now)) return now.AccessToken;
                throw new OidcError("session", "the session changed while its tokens were refreshed");
            }
            Remember(refreshed, true);
            return refreshed.AccessToken;
        }
    }

    // The session is gone from the store: DecideSession forgets it too.
    OidcError Gone(string sessionId, string message)
    {
        ForgetLogin(sessionId);
        return new OidcError("session", message);
    }

    /// <summary>
    /// The tokens kept for a session, or null when there is none (or it has expired: the
    /// <c>tokenCache</c> lifetimes are checked here, and an expired entry is removed). The
    /// relying party's own way to read <see cref="SessionStore"/>, whatever store it is.
    /// </summary>
    public SessionTokens? SessionTokensFor(string sessionId) => Read(sessionId);

    // How long a refresh answered invalid_grant waits before its last read of
    // the store, for another process's rotation to land.
    const int RotationGraceMs = 250;

    static bool Fresh(SessionTokens held) => held.ExpiresAt == null || held.ExpiresAt.Value > DateTime.UtcNow.AddSeconds(30);

    // The key a session is kept under: a protected store hashes it with its
    // own index key; any other store is given the SHA-256 of it.
    string Slot(string sessionId) => store is ProtectedSessionTokenStore ? sessionId : TokenCacheSlots.Sha256(sessionId);

    SessionTokens? Read(string sessionId)
    {
        var current = store;
        var slot = current is ProtectedSessionTokenStore ? sessionId : TokenCacheSlots.Sha256(sessionId);
        var held = current.Get(slot);
        if (held == null || current is ProtectedSessionTokenStore) return held;
        // An application's own store: the lifetimes and the touch are
        // checked here, the store's compare-and-set doing the write.
        var now = DateTime.UtcNow;
        if (cacheOptions.Expired(held.CreatedAt, held.LastUsedAt, now))
        {
            current.CompareAndSet(slot, held.Version, null);
            return null;
        }
        if (held.LastUsedAt != default && now - held.LastUsedAt >= cacheOptions.TouchInterval)
        {
            var touched = held.Copy();
            touched.LastUsedAt = now;
            current.CompareAndSet(slot, held.Version, touched);
        }
        return held;
    }

    /// <summary>Forgets a session's tokens and the sign-in <see cref="DecideSession"/> reads.</summary>
    /// <remarks>
    /// Never throws: a store or key-provider failure is logged, and the sign-in this process
    /// decides on is forgotten whatever happens (a sign-out never fails on a key problem).
    /// </remarks>
    public void RemoveSession(string sessionId)
    {
        lock (SessionGate(sessionId))
        {
            try
            {
                store.Remove(Slot(sessionId));
            }
            catch (Exception err)
            {
                Console.Error.WriteLine("token cache: removing a signed-out session from the store failed: " + err.Message);
            }
            finally
            {
                ForgetLogin(sessionId);
            }
        }
    }

    // Ends a session an event named: as RemoveSession, but a store failure is
    // thrown, so the event is not acknowledged and comes back. The sign-in in
    // this process is forgotten either way.
    internal void EndSession(string sessionId)
    {
        lock (SessionGate(sessionId))
        {
            try
            {
                store.Remove(Slot(sessionId));
            }
            finally
            {
                ForgetLogin(sessionId);
            }
        }
    }

    /// <summary>
    /// Removes the cached tokens of every session of a subject (<c>sub</c>), of a provider session
    /// (<c>sid</c>), or of an email address, in every process sharing <see cref="SessionStore"/>.
    /// With <paramref name="endSessions"/> (the default) the sessions end: their entries go, and
    /// <see cref="DecideSession"/> denies them in every process sharing the store. Without it only
    /// the tokens go: the session is kept, the next <see cref="SessionAccessToken"/> finds no
    /// tokens, and decisions are unchanged. The Shared Signals receiver calls it, ending sessions
    /// only for the events in its <c>WithEndOn</c> list; an application may too. A store of the
    /// application's own that does not implement <see cref="ISessionTokenStore.RemoveMatching"/>
    /// removes nothing here (the receiver still removes the sessions it tracks). Returns the
    /// number found.
    /// </summary>
    public int RemoveSessionsOf(string? subject, string? providerSession, string? email, bool endSessions = true) =>
        RemoveSessionsOf(subject, providerSession, email, endSessions, null);

    /// <summary>
    /// As <see cref="RemoveSessionsOf(string?, string?, string?, bool)"/>, but only sessions created
    /// at or before <paramref name="createdAtOrBefore"/> (an unknown creation time counts as covered).
    /// </summary>
    public int RemoveSessionsOf(string? subject, string? providerSession, string? email, bool endSessions, DateTime? createdAtOrBefore) =>
        RemoveSessionsOf(null, subject, providerSession, email, endSessions, createdAtOrBefore);

    // For one event of the Shared Signals receiver (eventKey: the SET's jti
    // and the event type), so the token store keeps what that event's first
    // failure captured (ProtectedSessionTokenStore.RemoveMatchingFor).
    internal int RemoveSessionsOf(string? eventKey, string? subject, string? providerSession, string? email, bool endSessions, DateTime? createdAtOrBefore)
    {
        var current = store;
        int Matching(bool ending) => current is ProtectedSessionTokenStore protectedStore ?
            protectedStore.RemoveMatchingFor(eventKey, subject, providerSession, email, ending, createdAtOrBefore) :
            current.RemoveMatching(subject, providerSession, email, ending, createdAtOrBefore);
        if (!endSessions) return Matching(false);
        // This process's own record of those sign-ins (DecideSession's) goes
        // too; another process's denies once the store's entry is gone.
        foreach (var entry in logins)
        {
            var login = entry.Value.Login;
            if ((!string.IsNullOrEmpty(subject) && login.Subject == subject) ||
                (!string.IsNullOrEmpty(providerSession) && login.Sid == providerSession) ||
                (!string.IsNullOrEmpty(email) && string.Equals(VerifiedEmail(login), email, StringComparison.OrdinalIgnoreCase)))
            {
                // With a cut-off, a cached sign-in is decided by the store's
                // entry (DecideSession denies once it is gone); one the cache
                // does not hold has no creation time, and is covered.
                if (createdAtOrBefore != null && entry.Value.Cached) continue;
                logins.TryRemove(entry.Key, out _);
            }
        }
        return Matching(true);
    }

    // Forgets what an event's failed removals captured, when the receiver
    // drops its retry.
    internal void ForgetRemovalCapture(string eventKey)
    {
        if (store is ProtectedSessionTokenStore protectedStore) protectedStore.ForgetCapture(eventKey);
    }

    // An event of a SET that failed before this event ran: its lists are
    // marked unread (ProtectedSessionTokenStore.NoteUnread).
    internal void NoteRemovalUnread(string eventKey, string? subject, string? providerSession, string? email)
    {
        if (store is ProtectedSessionTokenStore protectedStore) protectedStore.NoteUnread(eventKey, subject, providerSession, email);
    }

    static TokenCacheOptions CacheOptionsOf(IReadOnlyDictionary<string, object?> config)
    {
        var options = new TokenCacheOptions();
        var section = Jsons.Map(config.GetValueOrDefault("tokenCache"));
        if (section == null) return options;
        if (section.GetValueOrDefault("idleTimeoutSec") is { } idle) options.IdleTimeout = TimeSpan.FromSeconds(Config.AsDouble(idle));
        if (section.GetValueOrDefault("absoluteLifetimeSec") is { } absolute) options.AbsoluteLifetime = TimeSpan.FromSeconds(Config.AsDouble(absolute));
        if (section.GetValueOrDefault("maxSessions") is { } most) options.MaxSessions = (int)Config.AsDouble(most);
        if (section.GetValueOrDefault("maxSessionsPerSubject") is { } perSubject) options.MaxSessionsPerSubject = (int)Config.AsDouble(perSubject);
        return options;
    }

    /// <summary>
    /// The refusal of a <c>pep</c> section by a build without the embedded PEP
    /// (the Rust crate's <c>pep</c> feature is <c>-p:IyaPep=true</c> here).
    /// </summary>
    public const string PepNotBuilt = "pep is configured, and this build has no embedded PEP (build IyaSec.OidcCaepRisc with -p:IyaPep=true; see docs/remote-pep.md)";

    /// <summary>Whether this build carries the embedded PEP (<c>-p:IyaPep=true</c>).</summary>
#if IYA_PEP
    public const bool PepBuilt = true;
#else
    public const bool PepBuilt = false;
#endif

#if IYA_PEP
    /// <summary>The embedded PEP, or null when the configuration has no pep section.</summary>
    public Pep? Pep() => pep;

    /// <summary>
    /// Asks the PEP. No section is Unavailable (<c>no pep section is configured</c>), never a Permit.
    /// UserInfo is laid over the ID token claims; the subject id stays username, else
    /// preferred_username, else sub.
    /// </summary>
    public Decision Decide(Login? login, Access access, IReadOnlyDictionary<string, object?>? userinfo = null)
    {
        if (pep == null) return Decision.Unavailable("no pep section is configured");
        return pep.Decide(PepWiring.SubjectWithUserinfo(login, userinfo), access);
    }

    /// <summary>
    /// The decision for a remembered sign-in. A missing session is Deny (<c>no signed-in session</c>)
    /// and the PDP is not asked, including when no PEP is configured. A sign-in whose tokens the
    /// cache held is missing too once <see cref="SessionStore"/> no longer holds a live entry for
    /// it (removed by any process sharing the store, or past its lifetimes).
    /// </summary>
    public Decision DecideSession(string sessionId, Access access, IReadOnlyDictionary<string, object?>? userinfo = null)
    {
        if (string.IsNullOrEmpty(sessionId) || !logins.TryGetValue(TokenCacheSlots.Sha256(sessionId), out var held))
        {
            return Decision.Deny("no signed-in session");
        }
        if (held.Cached && Read(sessionId) == null)
        {
            ForgetLogin(sessionId);
            return Decision.Deny("no signed-in session");
        }
        return Decide(held.Login, access, userinfo);
    }
#endif

    /// <summary>Keeps a sign-in so <see cref="DecideSession"/> can find it. The session id is <see cref="Login.SessionId"/>.</summary>
    public void RememberSession(Login login)
    {
        if (string.IsNullOrEmpty(login.SessionId)) return;
        Remember(login, Read(login.SessionId) != null);
    }

    // cached: the token cache holds this session (Complete and a refresh
    // stored it), so DecideSession requires it to still be there.
    void Remember(Login login, bool cached)
    {
        if (string.IsNullOrEmpty(login.SessionId)) return;
        // Kept without its tokens (the token cache holds those, encrypted),
        // under the hash of the session id, and bounded like the cache.
        var kept = new Login
        {
            Subject = login.Subject,
            Issuer = login.Issuer,
            Claims = login.Claims,
            TokenType = login.TokenType,
            Email = login.Email,
            Name = login.Name,
            PreferredUsername = login.PreferredUsername,
            Sid = login.Sid,
            ExpiresAt = login.ExpiresAt,
            Scope = login.Scope,
            SessionId = login.SessionId,
        };
        var slot = TokenCacheSlots.Sha256(login.SessionId);
        var stamp = Interlocked.Increment(ref rememberStamp);
        logins[slot] = (kept, cached, stamp);
        remembered.Enqueue((slot, stamp));
        while (logins.Count > cacheOptions.MaxSessions && remembered.TryDequeue(out var oldest))
        {
            if (logins.TryGetValue(oldest.Slot, out var held) && held.Stamp == oldest.Stamp)
            {
                logins.TryRemove(new KeyValuePair<string, (Login, bool, long)>(oldest.Slot, held));
            }
        }
        if (remembered.Count > 2 * logins.Count + 1024)
        {
            lock (remembered)
            {
                var count = remembered.Count;
                for (var i = 0; i < count && remembered.TryDequeue(out var item); i++)
                {
                    if (logins.TryGetValue(item.Slot, out var held) && held.Stamp == item.Stamp) remembered.Enqueue(item);
                }
            }
        }
    }

    void ForgetLogin(string sessionId) => logins.TryRemove(TokenCacheSlots.Sha256(sessionId), out _);

    /// <summary>Stops the PEP's background thread. The DPoP key is left in place.</summary>
    public void Stop()
    {
#if IYA_PEP
        pep?.Stop();
#endif
    }

    /// <summary>
    /// One request to a resource server with an access token: <c>Authorization: DPoP</c> and a
    /// proof carrying <c>ath</c> when this relying party uses DPoP, otherwise
    /// <c>Authorization: Bearer</c>. A 401 with <c>WWW-Authenticate: DPoP error="use_dpop_nonce"</c>
    /// is retried once with the nonce the response gave.
    /// </summary>
    /// <param name="method">The HTTP method.</param>
    /// <param name="url">The resource URL.</param>
    /// <param name="headers">Other request headers (an Authorization or DPoP header here is replaced).</param>
    /// <param name="body">The request body, or null.</param>
    /// <param name="accessToken">The access token.</param>
    /// <param name="code">The <see cref="OidcError.Code"/> of a transport failure.</param>
    /// <param name="tls">The trust settings, or null for this relying party's own (<c>tlsCa</c>).</param>
    public Http.Result ResourceRequest(string method, string url, IReadOnlyDictionary<string, string>? headers, byte[]? body, string accessToken,
        string code = "protocol", IReadOnlyDictionary<string, string>? tls = null)
    {
        for (var attempt = 0; ; attempt++)
        {
            var sent = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (headers != null)
            {
                foreach (var entry in headers)
                {
                    if (entry.Key.Equals("authorization", StringComparison.OrdinalIgnoreCase) || entry.Key.Equals("dpop", StringComparison.OrdinalIgnoreCase)) continue;
                    sent[entry.Key] = entry.Value;
                }
            }
            if (dpop != null)
            {
                sent["authorization"] = "DPoP " + accessToken;
                sent["DPoP"] = dpop.Proof(method, url, accessToken);
            }
            else
            {
                sent["authorization"] = "Bearer " + accessToken;
            }
            var answer = Http.Send(url, method, sent, body, tls ?? Tls(), code);
            var nonce = dpop != null && dpop.Remember(url, answer);
            if (attempt == 0 && nonce && Dpop.ResourceAsksForNonce(answer)) continue;
            return answer;
        }
    }

    public Login Refresh(string? refreshToken, Login? previous, string? scope = null)
    {
        if (!Text(refreshToken)) throw new OidcError("protocol", "there is no refresh token");
        var body = new Dictionary<string, object?>
        {
            ["grant_type"] = "refresh_token",
            ["refresh_token"] = refreshToken,
        };
        if (Text(scope)) body["scope"] = scope;
        var tokens = Token(new Dictionary<string, object?>(body));
        var claims = previous?.Claims;
        var idToken = tokens.GetValueOrDefault("id_token") as string ?? previous?.IdToken;
        if (tokens.GetValueOrDefault("id_token") is string)
        {
            if (previous == null) throw new OidcError("validation", "the refresh returned an ID token and there is no previous sign-in to check it against");
            claims = ReadIdToken(Convert.ToString(tokens["id_token"])!, new Dictionary<string, object?>
            {
                ["accessToken"] = tokens["access_token"],
                ["previousSub"] = previous.Subject,
            });
            idToken = Convert.ToString(tokens["id_token"]);
        }
        if (claims == null || !Text(idToken))
        {
            throw new OidcError("protocol", "the refresh returned no ID token and no previous sign-in was given");
        }
        var merged = new Dictionary<string, object?>(tokens)
        {
            ["refresh_token"] = tokens.GetValueOrDefault("refresh_token") is string rotated ? rotated : refreshToken,
            ["id_token"] = idToken,
        };
        return LoginFrom(merged, claims);
    }

    public Credentials ClientCredentials(string scope = "ssf.manage")
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var current = cached;
        if (current != null && current.Scope == scope && current.Until > now) return current.Token;
        // One token request at a time; a caller that waited uses what the
        // first one minted.
        lock (credentialsGate)
        {
            current = cached;
            now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (current != null && current.Scope == scope && current.Until > now) return current.Token;
            var minted = CredentialsFrom(Token(new Dictionary<string, object?>
            {
                ["grant_type"] = "client_credentials",
                ["scope"] = scope,
            }));
            var until = minted.ExpiresAt != null ? new DateTimeOffset(minted.ExpiresAt.Value).ToUnixTimeMilliseconds() - 30_000 : now + 60_000;
            cached = new CachedCredentials(scope, minted, until);
            return minted;
        }
    }

    public Dictionary<string, object?> UserInfo(string accessToken, string? expectedSub)
    {
        if (!Text(expectedSub)) throw new OidcError("validation", "userinfo needs the subject to check the response against");
        if (!Text(metadata.GetValueOrDefault("userinfo_endpoint"))) throw new OidcError("discovery", "the provider has no userinfo_endpoint");
        var answer = ResourceRequest("GET", Convert.ToString(metadata["userinfo_endpoint"])!, new Dictionary<string, string>
        {
            ["accept"] = "application/json, application/jwt",
        }, null, accessToken, "protocol");
        if (answer.Status == 401) throw new OidcError("protocol", "userinfo refused the access token", null, "invalid_token");
        if (answer.Status != 200) throw new OidcError("protocol", "userinfo answered " + answer.Status);
        Dictionary<string, object?> claims;
        if (answer.ContentType.Contains("application/jwt", StringComparison.Ordinal))
        {
            claims = ReadIdToken(answer.Body.Trim(), new Dictionary<string, object?> { ["algorithms"] = algorithms, ["requireTypAndAtHash"] = false });
        }
        else
        {
            object? body;
            try
            {
                body = Jsons.Read(answer.Body);
            }
            catch (Exception err)
            {
                throw new OidcError("protocol", "userinfo did not answer JSON", err);
            }
            claims = Jsons.Map(body) ?? throw new OidcError("validation", "userinfo did not answer a JSON object");
        }
        if (expectedSub != Convert.ToString(claims.GetValueOrDefault("sub"))) throw new OidcError("validation", "userinfo sub does not match the ID token sub");
        return claims;
    }

    public string? EndSessionUrl(string? idToken, string? state, string? postLogoutRedirectUri = null, string? logoutHint = null)
    {
        if (!Text(metadata.GetValueOrDefault("end_session_endpoint"))) return null;
        var redirect = Text(postLogoutRedirectUri) ? postLogoutRedirectUri : StringOrNull(config.GetValueOrDefault("postLogoutRedirectUri"));
        var query = new Dictionary<string, string>();
        if (Text(idToken)) query["id_token_hint"] = idToken!;
        if (Text(redirect)) query["post_logout_redirect_uri"] = redirect!;
        query["client_id"] = Convert.ToString(config["clientId"])!;
        if (Text(logoutHint)) query["logout_hint"] = logoutHint!;
        if (Text(state)) query["state"] = state!;
        return WithQuery(Convert.ToString(metadata["end_session_endpoint"])!, query);
    }

    Dictionary<string, object?> ReadIdToken(string token, Dictionary<string, object?> extra)
    {
        if (JweDecryptor.IsJwe(token)) token = Decrypt(token);
        var checks = new Dictionary<string, object?>
        {
            ["issuer"] = metadata["issuer"],
            ["clientId"] = config["clientId"],
            ["algorithms"] = extra.GetValueOrDefault("algorithms") ?? algorithms,
            ["jwks"] = Keys(false),
            ["clockToleranceSec"] = config.GetValueOrDefault("clockToleranceSec"),
            ["maxIdTokenAgeSec"] = config.GetValueOrDefault("maxIdTokenAgeSec"),
            ["requireTypAndAtHash"] = config.GetValueOrDefault("requireIdTokenTypAndAtHash") is not false,
        };
        if (Text(config.GetValueOrDefault("clientSecret"))) checks["clientSecret"] = config["clientSecret"];
        foreach (var entry in extra)
        {
            if (entry.Key != "algorithms") checks[entry.Key] = entry.Value;
        }
        var used = (List<Dictionary<string, object?>>)checks["jwks"]!;
        try
        {
            return IdToken.Validate(token, checks);
        }
        catch (OidcError err)
        {
            if (err.Code != "signature") throw;
            checks["jwks"] = Keys(true, used);
            return IdToken.Validate(token, checks);
        }
    }

    // A nested JWT (OpenID Connect Core section 10.2, signed then encrypted): the JWE is opened
    // with encryptionKeys and its plaintext must be a signed compact JWS, which the caller then
    // validates like any ID token. Every decryption failure is one uniform error.
    string Decrypt(string token)
    {
        if (decryptor == null) throw new OidcError("validation", "the provider sent an encrypted token, and no encryptionKeys are configured");
        byte[] plain;
        try
        {
            plain = decryptor.Decrypt(token);
        }
        catch (JweException err)
        {
            throw new OidcError("validation", err.Message, err);
        }
        string inner;
        try
        {
            inner = new System.Text.UTF8Encoding(false, true).GetString(plain).Trim();
        }
        catch (Exception err)
        {
            throw new OidcError("validation", "the encrypted token does not hold a signed JWT", err);
        }
        var parts = inner.Split('.');
        if (parts.Length != 3 || parts[2].Length == 0) throw new OidcError("validation", "the encrypted token does not hold a signed JWT (an unsigned or encrypted inner token is refused)");
        return inner;
    }

    // The provider's keys, fetched once and shared. A forced refetch (an ID
    // token whose signature did not verify) is single-flight: callers that
    // saw the same stale set wait for one fetch, and one that arrives after
    // another thread already refetched uses that set.
    List<Dictionary<string, object?>> Keys(bool force, List<Dictionary<string, object?>>? stale = null)
    {
        var current = jwks;
        if (!force && current != null) return current;
        lock (jwksGate)
        {
            current = jwks;
            if (current != null && (!force || !ReferenceEquals(current, stale))) return current;
            var fetched = IdToken.FetchJwks(Convert.ToString(metadata["jwks_uri"])!, Tls());
            jwks = fetched;
            return fetched;
        }
    }

    Dictionary<string, object?> Token(Dictionary<string, object?> body)
    {
        var parsed = Form(Convert.ToString(metadata["token_endpoint"])!, body);
        if (parsed.GetValueOrDefault("access_token") is not string access || access.Length == 0)
        {
            throw new OidcError("protocol", "the token response has no access_token");
        }
        if (parsed.GetValueOrDefault("token_type") is not string tokenType || tokenType.Length == 0)
        {
            throw new OidcError("protocol", "the token response has no token_type");
        }
        // A proof was sent exactly when DPoP is in use, so the token must be DPoP-bound then, and
        // Bearer otherwise.
        var expected = dpop != null ? "DPoP" : "Bearer";
        if (!tokenType.Equals(expected, StringComparison.OrdinalIgnoreCase))
        {
            throw new OidcError("protocol", "the token response token_type is " + tokenType + ", and this client "
                + (dpop != null ? "sent a DPoP proof" : "sent no DPoP proof") + ", so it must be " + expected);
        }
        var output = new Dictionary<string, object?>
        {
            ["access_token"] = access,
            ["token_type"] = tokenType,
        };
        if (parsed.GetValueOrDefault("id_token") is string id) output["id_token"] = id;
        if (parsed.GetValueOrDefault("refresh_token") is string refresh) output["refresh_token"] = refresh;
        if (parsed.GetValueOrDefault("expires_in") is byte or short or int or long or float or double or decimal) output["expires_in"] = parsed["expires_in"];
        if (parsed.GetValueOrDefault("scope") is string scope) output["scope"] = scope;
        return output;
    }

    // A POST to the token or PAR endpoint, with a DPoP proof when DPoP is in use. A 400
    // use_dpop_nonce is retried once with the nonce the response gave (a fresh proof and a fresh
    // client assertion).
    Dictionary<string, object?> Form(string url, IDictionary<string, object?> body)
    {
        for (var attempt = 0; ; attempt++)
        {
            var (answer, doc) = FormOnce(url, body);
            var nonce = dpop != null && dpop.Remember(url, answer);
            if (attempt == 0 && nonce && answer.Status == 400 && Equals(doc.GetValueOrDefault("error"), "use_dpop_nonce")) continue;
            if (answer.Status != 200 && answer.Status != 201)
            {
                var oauth = doc.GetValueOrDefault("error") as string;
                var description = doc.GetValueOrDefault("error_description") as string ?? "";
                var message = url + " answered " + answer.Status;
                if (oauth != null) message += ": " + oauth;
                if (description.Length > 0) message += ": " + description;
                throw new OidcError("protocol", message, null, oauth);
            }
            return doc;
        }
    }

    (Http.Result Answer, Dictionary<string, object?> Doc) FormOnce(string url, IDictionary<string, object?> body)
    {
        var headers = new Dictionary<string, string>
        {
            ["accept"] = "application/json",
            ["content-type"] = "application/x-www-form-urlencoded",
        };
        var fields = new Dictionary<string, object?>(body);
        ClientAuth.Apply(config, key, assertionAlg, fields, headers, Convert.ToString(metadata["issuer"])!);
        if (dpop != null) headers["DPoP"] = dpop.Proof("POST", url);
        var answer = Http.Send(url, "POST", headers, Encoding.UTF8.GetBytes(Codec.FormBody(fields)), Tls(), "protocol");
        object? parsed;
        try
        {
            parsed = string.IsNullOrEmpty(answer.Body) ? new Dictionary<string, object?>() : Jsons.Read(answer.Body);
        }
        catch (Exception err)
        {
            throw new OidcError("protocol", url + " answered " + answer.Status + " with no JSON", err);
        }
        return (answer, Jsons.Map(parsed) ?? new Dictionary<string, object?>());
    }

    void RememberCode(string code)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var cutoff = now - 10 * 60;
        lock (usedCodes)
        {
            foreach (var key in usedCodes.Where(entry => entry.Value < cutoff).Select(entry => entry.Key).ToList()) usedCodes.Remove(key);
            var digest = Codec.Hex(Codec.Sha256(Encoding.UTF8.GetBytes(code)));
            if (usedCodes.ContainsKey(digest)) throw new OidcError("validation", "this authorization code was already used");
            usedCodes[digest] = now;
        }
    }

    static Login LoginFrom(Dictionary<string, object?> tokens, Dictionary<string, object?> claims)
    {
        var login = new Login
        {
            Subject = Convert.ToString(claims.GetValueOrDefault("sub")) ?? "",
            Issuer = Convert.ToString(claims.GetValueOrDefault("iss")) ?? "",
            Claims = claims,
            AccessToken = Convert.ToString(tokens.GetValueOrDefault("access_token")) ?? "",
            IdToken = tokens.GetValueOrDefault("id_token") as string ?? "",
            TokenType = Convert.ToString(tokens.GetValueOrDefault("token_type")) ?? "",
            Email = Claim(claims, "email"),
            Name = Claim(claims, "name"),
            PreferredUsername = Claim(claims, "preferred_username"),
            Sid = Claim(claims, "sid"),
        };
        if (tokens.GetValueOrDefault("refresh_token") is string refresh) login.RefreshToken = refresh;
        if (tokens.GetValueOrDefault("expires_in") is byte or short or int or long or float or double or decimal)
        {
            login.ExpiresAt = DateTime.UtcNow.AddSeconds(Config.AsDouble(tokens["expires_in"]));
        }
        if (tokens.GetValueOrDefault("scope") is string scope) login.Scope = scope;
        return login;
    }

    // The address is kept (and so indexed for an event naming it) only when
    // the provider says it is verified: an unverified address could name
    // someone else's sessions.
    internal static string? VerifiedEmail(Login login) =>
        login.Claims?.GetValueOrDefault("email_verified") is true ? login.Email : null;

    static SessionTokens Held(Login login) => new()
    {
        Sid = login.Sid,
        Email = VerifiedEmail(login),
        Subject = login.Subject,
        AccessToken = login.AccessToken,
        TokenType = login.TokenType,
        RefreshToken = login.RefreshToken,
        IdToken = login.IdToken,
        ExpiresAt = login.ExpiresAt,
        Scope = login.Scope,
    };

    static Credentials CredentialsFrom(Dictionary<string, object?> tokens)
    {
        var output = new Credentials
        {
            AccessToken = Convert.ToString(tokens.GetValueOrDefault("access_token")) ?? "",
            TokenType = Convert.ToString(tokens.GetValueOrDefault("token_type")) ?? "",
        };
        if (tokens.GetValueOrDefault("expires_in") is byte or short or int or long or float or double or decimal)
        {
            output.ExpiresAt = DateTime.UtcNow.AddSeconds(Config.AsDouble(tokens["expires_in"]));
        }
        if (tokens.GetValueOrDefault("scope") is string scope) output.Scope = scope;
        return output;
    }

    static string WithQuery(string baseUrl, IDictionary<string, string> parameters)
    {
        var uri = new Uri(baseUrl);
        var path = string.IsNullOrEmpty(uri.AbsolutePath) ? "/" : uri.AbsolutePath;
        var pairs = parameters.Select(pair => new KeyValuePair<string, object?>(pair.Key, pair.Value));
        return uri.GetComponents(UriComponents.SchemeAndServer, UriFormat.SafeUnescaped) + path + "?" + Codec.FormBody(pairs);
    }

    static Dictionary<string, string> TlsOf(IReadOnlyDictionary<string, object?> config)
    {
        if (!Text(config.GetValueOrDefault("tlsCa"))) return new Dictionary<string, string>();
        return new Dictionary<string, string> { ["ca"] = Convert.ToString(config["tlsCa"])! };
    }

    static string? Claim(Dictionary<string, object?> claims, string name)
    {
        return claims.GetValueOrDefault(name) is string text && text.Length > 0 ? text : null;
    }

    static bool Same(string? left, string? right)
    {
        if (left == null || right == null) return false;
        var a = Encoding.UTF8.GetBytes(left);
        var b = Encoding.UTF8.GetBytes(right);
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }

    static bool Text(object? value) => value is string text && text.Length > 0;

    static string? StringOrNull(object? value) => value is string text && text.Length > 0 ? text : null;

    static List<string> Strings(object? value)
    {
        var output = new List<string>();
        if (Jsons.List(value) is { } items) foreach (var item in items) output.Add(Convert.ToString(item) ?? "");
        return output;
    }

    sealed record CachedCredentials(string Scope, Credentials Token, long Until);

    public sealed class Transaction
    {
        public string? Url { get; set; }
        public string? State { get; set; }
        public string? Nonce { get; set; }
        public string? CodeVerifier { get; set; }
        public string? RedirectUri { get; set; }
        public int? MaxAge { get; set; }
        public string? ExpectedSub { get; set; }
        /// <summary>The <c>acr_values</c> requested (space-separated); the ID token's <c>acr</c> must be one of them.</summary>
        public string? AcrValues { get; set; }

        /// <summary>Names no state, nonce or code verifier.</summary>
        public override string ToString() => "Transaction(redirectUri=" + RedirectUri + ", state=[redacted], nonce=[redacted], codeVerifier=[redacted])";
    }

    public sealed class AuthorizeOptions
    {
        public string? RedirectUri { get; set; }
        public string? Scope { get; set; }
        public string? Prompt { get; set; }
        public string? LoginHint { get; set; }
        public int? MaxAge { get; set; }
        public string? AcrValues { get; set; }
        public string? ExpectedSub { get; set; }
    }

    public sealed class Login
    {
        public string Subject { get; set; } = "";
        public string Issuer { get; set; } = "";
        public Dictionary<string, object?> Claims { get; set; } = new();
        public string AccessToken { get; set; } = "";
        public string IdToken { get; set; } = "";
        public string TokenType { get; set; } = "";
        public string? Email { get; set; }
        public string? Name { get; set; }
        public string? PreferredUsername { get; set; }
        public string? Sid { get; set; }
        public string? RefreshToken { get; set; }
        public DateTime? ExpiresAt { get; set; }
        public string? Scope { get; set; }
        /// <summary>The key the sign-in's tokens are kept under in <see cref="SessionStore"/>.</summary>
        public string SessionId { get; set; } = "";

        /// <summary>Names the subject, never a token or the session id.</summary>
        public override string ToString() =>
            "Login(subject=" + Subject + ", tokenType=" + TokenType + ", accessToken=[redacted], idToken=[redacted], refreshToken=" +
            (RefreshToken == null ? "none" : "[redacted]") + ")";
    }

    public sealed class Credentials
    {
        public string AccessToken { get; set; } = "";
        public string TokenType { get; set; } = "";
        public DateTime? ExpiresAt { get; set; }
        public string? Scope { get; set; }

        /// <summary>Names the token type and scope, never the token.</summary>
        public override string ToString() => "Credentials(tokenType=" + TokenType + ", scope=" + Scope + ", accessToken=[redacted])";
    }
}
