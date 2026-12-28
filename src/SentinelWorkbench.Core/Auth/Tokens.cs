using System.Buffers.Text;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;

namespace SentinelWorkbench.Auth;

public sealed record AccessToken(string Value, DateTimeOffset ExpiresOn);

public interface ITokenSource
{
    /// <summary>Human-readable name of where the token for this resource comes from.</summary>
    string Describe(ApiResource resource);

    Task<AccessToken> GetTokenAsync(ApiResource resource, CancellationToken cancellationToken);

    /// <summary>Told when an API refused a token, so that a kept one can be replaced.</summary>
    void Refused(ApiResource resource)
    {
    }
}

/// <summary>Raised when no usable token could be obtained, as opposed to an API rejecting a token.</summary>
public sealed class AuthException(string message, string? fix = null, Exception? inner = null) : WorkbenchException(message, inner, fix)
{
    /// <summary>True when the person has to do something in an interactive sign-in for this API, such as multi-factor authentication.</summary>
    public bool NeedsPerson { get; init; }

    /// <summary>What Entra ID wants to have sent with that sign-in, or null.</summary>
    public string? Claims { get; init; }
}

/// <summary>
/// Claims read from an access token for diagnostics only. The signature is not checked, and nothing in this
/// tool grants access based on these values.
/// </summary>
public sealed record TokenClaims(
    string? AppId,
    string? AppName,
    string? User,
    string? TenantId,
    IReadOnlyList<string> Scopes,
    IReadOnlyList<string> Roles)
{
    public const string AzureCliAppId = "04b07795-8ddb-461a-bbee-02f9e1bf7b46";

    /// <summary>App-only tokens carry application permissions in "roles" and have no "scp" claim.</summary>
    public bool IsAppOnly => Scopes.Count == 0 && User is null;

    public bool IsAzureCli => string.Equals(AppId, AzureCliAppId, StringComparison.OrdinalIgnoreCase);

    public IReadOnlyList<string> Permissions => IsAppOnly ? Roles : Scopes;

    public bool HasAny(IEnumerable<string> permissions) =>
        permissions.Any(p => Permissions.Contains(p, StringComparer.OrdinalIgnoreCase));

    public static TokenClaims? TryParse(string token)
    {
        var parts = token.Split('.');
        if (parts.Length != 3)
        {
            return null;
        }

        try
        {
            var payload = JsonNode.Parse(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(parts[1])));
            return new TokenClaims(
                payload.Str("appid") ?? payload.Str("azp"),
                payload.Str("app_displayname"),
                payload.Str("upn") ?? payload.Str("preferred_username") ?? payload.Str("unique_name"),
                payload.Str("tid"),
                (payload.Str("scp") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries),
                payload.Strings("roles"));
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            return null;
        }
    }
}
