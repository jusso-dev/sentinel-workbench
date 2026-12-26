using SentinelWorkbench.Common;

namespace SentinelWorkbench.Auth;

/// <summary>Reuses the existing "az login" session. Nothing is stored by this tool.</summary>
public sealed class AzureCliTokenSource(IProcessRunner processes, string? tenantId) : ITokenSource
{
    public string Describe(ApiResource resource) => "Azure CLI";

    public async Task<AccessToken> GetTokenAsync(ApiResource resource, CancellationToken cancellationToken)
    {
        List<string> arguments = ["account", "get-access-token", "--resource", Endpoints.Audience(resource), "--output", "json", "--only-show-errors"];
        if (tenantId is not null)
        {
            arguments.AddRange(["--tenant", tenantId]);
        }

        var result = await processes.RunAsync("az", arguments, null, TimeSpan.FromSeconds(45), cancellationToken)
            ?? throw new AuthException(
                "The Azure CLI (az) was not found on PATH.",
                "Install the Azure CLI and run 'az login', or sign in with 'sentinel-workbench auth login --client-id <app id>'.");

        if (result.ExitCode != 0)
        {
            var error = result.Error.Trim();
            throw new AuthException(
                $"The Azure CLI could not issue a token for {Endpoints.Audience(resource)}: {FirstLine(error)}",
                error.Contains("az login", StringComparison.OrdinalIgnoreCase) || error.Contains("AADSTS", StringComparison.Ordinal)
                    ? $"Run 'az login{(tenantId is null ? "" : " --tenant " + tenantId)}' and try again."
                    : null);
        }

        var json = JsonNodes.ParseObject(result.OutputText, "The Azure CLI token response");
        var token = json.Str("accessToken") ?? throw new AuthException("The Azure CLI response did not contain an access token.");
        var expires = json.Int("expires_on") is { } epoch
            ? DateTimeOffset.FromUnixTimeSeconds(epoch)
            : DateTimeOffset.UtcNow.AddMinutes(5);
        return new AccessToken(token, expires);
    }

    private static string FirstLine(string text) => text.Split('\n', 2)[0].Trim();
}
