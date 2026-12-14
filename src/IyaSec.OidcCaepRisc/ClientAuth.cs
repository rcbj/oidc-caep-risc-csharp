// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text;

namespace IyaSec.Oidc;

/// <summary>Client authentication on a token or pushed-authorization request.</summary>
public static class ClientAuth
{
    /// <summary>
    /// Client authentication with a <see cref="JwsSigningKey"/>: <c>private_key_jwt</c> signs the
    /// assertion with <paramref name="alg"/> (chosen at creation from the key, <c>privateKeyAlg</c>
    /// and the provider's <c>token_endpoint_auth_signing_alg_values_supported</c>).
    /// </summary>
    public static void Apply(IReadOnlyDictionary<string, object?> config, JwsSigningKey? key, string alg, IDictionary<string, object?> body, IDictionary<string, string> headers, string audience)
    {
        if (Convert.ToString(config["tokenEndpointAuthMethod"]) != "private_key_jwt")
        {
            Apply(config, (JwsCrypto.Material?)null, body, headers, audience);
            return;
        }
        if (key == null) throw new OidcError("config", "private_key_jwt has no signing key");
        var clientId = Convert.ToString(config["clientId"])!;
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var header = new System.Text.Json.Nodes.JsonObject { ["alg"] = alg, ["typ"] = "JWT" };
        var payload = new Dictionary<string, object?>
        {
            ["iss"] = clientId,
            ["sub"] = clientId,
            ["aud"] = audience,
            ["jti"] = Guid.NewGuid().ToString(),
            ["iat"] = now,
            ["exp"] = now + 60,
        };
        string assertion;
        try
        {
            assertion = key.SignCompact(alg, header, Encoding.UTF8.GetBytes(Jsons.Write(payload)));
        }
        catch (ArgumentException err)
        {
            throw new OidcError("protocol", "the client assertion could not be signed: " + err.Message, err);
        }
        body["client_id"] = clientId;
        body["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
        body["client_assertion"] = assertion;
    }

    public static void Apply(IReadOnlyDictionary<string, object?> config, JwsCrypto.Material? key, IDictionary<string, object?> body, IDictionary<string, string> headers, string audience)
    {
        var method = Convert.ToString(config["tokenEndpointAuthMethod"]);
        var clientId = Convert.ToString(config["clientId"])!;
        if (method == "client_secret_basic")
        {
            var secret = config.GetValueOrDefault("clientSecret") == null ? "" : Convert.ToString(config["clientSecret"])!;
            var raw = Codec.FormEncode(clientId) + ":" + Codec.FormEncode(secret);
            headers["authorization"] = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(raw));
            return;
        }
        if (method == "client_secret_post")
        {
            body["client_id"] = clientId;
            body["client_secret"] = config.GetValueOrDefault("clientSecret") == null ? "" : Convert.ToString(config["clientSecret"])!;
            return;
        }
        if (key == null) throw new OidcError("config", "private_key_jwt has no signing key");
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var alg = config.GetValueOrDefault("privateKeyAlg") == null || Convert.ToString(config["privateKeyAlg"])!.Length == 0
            ? "RS256" : Convert.ToString(config["privateKeyAlg"])!;
        var header = new Dictionary<string, object?> { ["alg"] = alg, ["typ"] = "JWT" };
        var payload = new Dictionary<string, object?>
        {
            ["iss"] = clientId,
            ["sub"] = clientId,
            ["aud"] = audience,
            ["jti"] = Guid.NewGuid().ToString(),
            ["iat"] = now,
            ["exp"] = now + 60,
        };
        body["client_id"] = clientId;
        body["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
        body["client_assertion"] = JwsCrypto.SignCompact(header, payload, key, alg);
    }
}
