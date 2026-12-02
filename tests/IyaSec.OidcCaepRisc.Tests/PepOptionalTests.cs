// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

using System.Text.RegularExpressions;
using IyaSec.Oidc;
using Xunit;

namespace IyaSec.OidcCaepRisc.Tests;

/// <summary>
/// The embedded PEP is optional and pinned, as the Rust crate's `pep` feature:
/// a plain build has none and refuses a pep section, -p:IyaPep=true builds it
/// in from the commit iya-pep.commit names, and a release builds it the way
/// the images do.
/// </summary>
public class PepOptionalTests
{
#if IYA_PEP
    /// <summary>The PEP run of the suite really has the PEP, so its tests are not quietly compiled out.</summary>
    [Fact]
    public void ThePepRunIsBuiltWithThePep()
    {
        Assert.True(RelyingParty.PepBuilt);
    }
#else
    [Fact]
    public void APepSectionIsRefusedWithoutThePep()
    {
        Assert.False(RelyingParty.PepBuilt);
        var config = Config();
        config["pep"] = new Dictionary<string, object?> { ["name"] = "pep-demo", ["assertionKey"] = "/k.pem" };
        var refused = Assert.Throws<OidcError>(() => RelyingParty.Create(config));
        Assert.Equal("config", refused.Code);
        Assert.Equal(RelyingParty.PepNotBuilt, refused.Message);
        Assert.Contains("-p:IyaPep=true", refused.Message);
        var nulled = Config();
        nulled["pep"] = null;
        RelyingParty.Create(nulled).Stop();
        RelyingParty.Create(Config()).Stop();
    }

    static Dictionary<string, object?> Config() => new()
    {
        ["metadata"] = new Dictionary<string, object?>
        {
            ["issuer"] = "https://op.example",
            ["authorization_endpoint"] = "https://op.example/authorize",
            ["token_endpoint"] = "https://op.example/token",
            ["jwks_uri"] = "https://op.example/jwks",
            ["response_types_supported"] = new List<object?> { "code" },
            ["subject_types_supported"] = new List<object?> { "public" },
            ["id_token_signing_alg_values_supported"] = new List<object?> { "RS256" },
        },
        ["clientId"] = "demo-client",
        ["clientSecret"] = "secret",
        ["redirectUri"] = "http://127.0.0.1/callback",
        ["signals"] = false,
        ["allowInsecure"] = true,
    };
#endif

    [Fact]
    public void ThePinIsACommitAndEveryBuildPacksFromIt()
    {
        var root = Root();
        var pin = File.ReadAllText(Path.Combine(root, "iya-pep.commit")).Trim();
        Assert.Matches(new Regex("^[0-9a-f]{40}$"), pin);
        var dockerfile = File.ReadAllText(Path.Combine(root, "Dockerfile"));
        var publish = File.ReadAllText(Path.Combine(root, ".github", "workflows", "publish.yml"));
        Assert.Contains("pack_iya_pep.sh /pep/iya-pep.commit /nupkg", dockerfile);
        Assert.Contains("-p:IyaPep=true", dockerfile);
        Assert.Contains("pack_iya_pep.sh iya-pep.commit /nupkg", publish);
        Assert.Contains("-p:IyaPep=true", publish);
        // A pin that moved by itself would not be a pin: no build clones a branch.
        Assert.DoesNotContain("git clone", dockerfile);
        Assert.DoesNotContain("git clone", publish);
        var library = File.ReadAllText(Path.Combine(root, "src", "IyaSec.OidcCaepRisc", "IyaSec.OidcCaepRisc.csproj"));
        Assert.Contains("Condition=\"'$(IyaPep)' == 'true'\"", library);
        Assert.Contains("PrivateAssets=\"all\"", library);
    }

    static string Root()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "iya-pep.commit"))) return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("iya-pep.commit not found above " + AppContext.BaseDirectory);
    }
}
