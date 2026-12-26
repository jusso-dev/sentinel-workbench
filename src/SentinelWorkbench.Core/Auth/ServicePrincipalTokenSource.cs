using System.Net.Http.Headers;
using SentinelWorkbench.Common;

namespace SentinelWorkbench.Auth;

/// <summary>Client credentials flow with a client secret.</summary>
public sealed class ClientSecretTokenSource(EntraTokenClient entra, string clientId, string clientSecret) : ITokenSource
{
    public string Describe(ApiResource resource) => "service principal (client secret)";

    public async Task<AccessToken> GetTokenAsync(ApiResource resource, CancellationToken cancellationToken) =>
        entra.ReadToken(await entra.RequestTokenAsync(new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_secret"] = clientSecret,
            ["scope"] = EntraTokenClient.Scope(resource),
        }, cancellationToken));
}

/// <summary>Client credentials flow with a workload identity (OIDC) token in place of a secret.</summary>
public sealed class FederatedTokenSource(EntraTokenClient entra, string clientId, IFederatedAssertion assertion) : ITokenSource
{
    public string Describe(ApiResource resource) => $"workload identity ({assertion.Name})";

    public async Task<AccessToken> GetTokenAsync(ApiResource resource, CancellationToken cancellationToken) =>
        entra.ReadToken(await entra.RequestTokenAsync(new()
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ["client_assertion"] = await assertion.GetAsync(cancellationToken),
            ["scope"] = EntraTokenClient.Scope(resource),
        }, cancellationToken));
}

public interface IFederatedAssertion
{
    string Name { get; }

    Task<string> GetAsync(CancellationToken cancellationToken);
}

/// <summary>Asks the GitHub Actions runner for a fresh ID token. Needs "id-token: write" on the job.</summary>
public sealed class GitHubActionsAssertion(HttpClient http, string requestUrl, string requestToken) : IFederatedAssertion
{
    public string Name => "GitHub Actions OIDC";

    public async Task<string> GetAsync(CancellationToken cancellationToken)
    {
        var separator = requestUrl.Contains('?') ? '&' : '?';
        using var request = new HttpRequestMessage(HttpMethod.Get, $"{requestUrl}{separator}audience={Uri.EscapeDataString("api://AzureADTokenExchange")}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", requestToken);
        using var response = await http.SendAsync(request, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            throw new AuthException(
                $"GitHub Actions did not issue an ID token (HTTP {(int)response.StatusCode}).",
                "Add 'permissions: id-token: write' to the job. Pull requests from forks never receive one.");
        }

        var body = JsonNodes.ParseObject(await response.Content.ReadAsStringAsync(cancellationToken), "The GitHub ID token response");
        return body.Str("value") ?? throw new AuthException("The GitHub ID token response had no value.");
    }
}

/// <summary>Reads the assertion from AZURE_FEDERATED_TOKEN_FILE each time, because the file is rotated.</summary>
public sealed class TokenFileAssertion(string path) : IFederatedAssertion
{
    public string Name => "federated token file";

    public async Task<string> GetAsync(CancellationToken cancellationToken)
    {
        try
        {
            return (await File.ReadAllTextAsync(path, cancellationToken)).Trim();
        }
        catch (IOException ex)
        {
            throw new AuthException($"The federated token file could not be read: {ex.Message}", null, ex);
        }
    }
}

/// <summary>Uses an assertion passed in the environment, such as idToken from the AzureCLI@2 task.</summary>
public sealed class StaticAssertion(string token) : IFederatedAssertion
{
    public string Name => "federated token from the environment";

    public Task<string> GetAsync(CancellationToken cancellationToken) => Task.FromResult(token);
}
