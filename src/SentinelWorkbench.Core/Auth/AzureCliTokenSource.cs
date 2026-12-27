using SentinelWorkbench.Common;
using SentinelWorkbench.Http;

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
            var login = $"az login{(tenantId is null ? "" : " --tenant " + tenantId)}";
            throw new AuthException(
                $"The Azure CLI could not issue a token for {Endpoints.Audience(resource)}: {Cause(error)}",
                // Conditional Access is checked for each API, and without a scope the CLI only signs in to Azure itself.
                EntraTokenClient.NeedsPerson(error) ? $"Entra ID wants another step for this API, such as multi-factor authentication. Run '{login} --scope {EntraTokenClient.Scope(resource)}' and try again."
                    : error.Contains("az login", StringComparison.OrdinalIgnoreCase) || error.Contains("AADSTS", StringComparison.Ordinal) ? $"Run '{login}' and try again."
                    : error.Contains("Max retries exceeded", StringComparison.Ordinal) ? "The Azure CLI could not reach Entra ID. Check your network and proxy settings, then try again."
                    : null);
        }

        var json = JsonNodes.ParseObject(result.OutputText, "The Azure CLI token response");
        var token = json.Str("accessToken") ?? throw new AuthException("The Azure CLI response did not contain an access token.");
        var expires = json.Int("expires_on") is { } epoch
            ? DateTimeOffset.FromUnixTimeSeconds(epoch)
            : DateTimeOffset.UtcNow.AddMinutes(5);
        return new AccessToken(token, expires);
    }

    /// <summary>When the CLI crashes, its first line only announces a traceback. The error itself is on the second.</summary>
    private static string Cause(string error)
    {
        var lines = error.Split('\n', 3, StringSplitOptions.TrimEntries);
        var line = lines.Length > 1 && lines[0].Contains("traceback", StringComparison.OrdinalIgnoreCase) ? lines[1] : lines[0];
        return ConnectionFailure.WithoutCredentials(line.StartsWith("ERROR: ", StringComparison.Ordinal) ? line["ERROR: ".Length..] : line);
    }
}
