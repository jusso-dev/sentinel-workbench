using SentinelWorkbench.Common;

namespace SentinelWorkbench.Auth;

public sealed record AuthSettings(string Mode, string? TenantId, string? ClientId);

/// <summary>Chooses a token source for each API and caches tokens in memory until shortly before they expire.</summary>
public sealed class TokenBroker(Func<ApiResource, ITokenSource> choose, TimeProvider time) : ITokenSource
{
    public static readonly string[] Modes = ["auto", "azure-cli", "browser", "device-code", "client-secret", "oidc"];

    /// <summary>A refused token that is newer than this is kept, or a role that is missing would mean a new token for every call.</summary>
    private static readonly TimeSpan Fresh = TimeSpan.FromMinutes(1);

    private readonly Dictionary<ApiResource, (AccessToken Token, DateTimeOffset Since)> _cache = [];
    private readonly Dictionary<ApiResource, SemaphoreSlim> _gates = Enum.GetValues<ApiResource>().ToDictionary(r => r, _ => new SemaphoreSlim(1, 1));

    private readonly Dictionary<ApiResource, string> _used = [];

    public string Describe(ApiResource resource)
    {
        lock (_cache)
        {
            return _used.TryGetValue(resource, out var used) ? used : choose(resource).Describe(resource);
        }
    }

    /// <summary>Drops cached tokens, so a new sign-in takes effect straight away.</summary>
    public void Reset()
    {
        lock (_cache)
        {
            _cache.Clear();
            _used.Clear();
        }
    }

    /// <summary>
    /// What a token allows is set when it is issued. After somebody grants a permission, activates a role or signs in again in a
    /// terminal, only a new one has it, and the old one can be good for more than an hour.
    /// </summary>
    public void Refused(ApiResource resource)
    {
        lock (_cache)
        {
            if (_cache.TryGetValue(resource, out var cached) && time.GetUtcNow() - cached.Since >= Fresh)
            {
                _cache.Remove(resource);
            }
        }
    }

    public async Task<AccessToken> GetTokenAsync(ApiResource resource, CancellationToken cancellationToken)
    {
        var gate = _gates[resource];
        await gate.WaitAsync(cancellationToken);
        try
        {
            lock (_cache)
            {
                if (_cache.TryGetValue(resource, out var cached) && cached.Token.ExpiresOn - time.GetUtcNow() > TimeSpan.FromMinutes(2))
                {
                    return cached.Token;
                }
            }

            var source = choose(resource);
            var token = await source.GetTokenAsync(resource, cancellationToken);
            lock (_cache)
            {
                _used[resource] = source.Describe(resource);
                _cache[resource] = (token, time.GetUtcNow());
            }

            return token;
        }
        finally
        {
            gate.Release();
        }
    }

    public static TokenBroker Create(AuthSettings settings, HttpClient http, Endpoints endpoints, IProcessRunner processes, SessionStore sessions, Func<string, string?> env, TimeProvider time)
    {
        var tenant = settings.TenantId;
        var client = settings.ClientId;

        EntraTokenClient Entra() => new(http, endpoints, tenant ?? throw Missing("a tenant ID", "tenantId", "AZURE_TENANT_ID"), time);
        string Client() => client ?? throw Missing("a client ID", "auth.clientId", "AZURE_CLIENT_ID");

        var cli = new AzureCliTokenSource(processes, tenant);
        ITokenSource Secret() => new ClientSecretTokenSource(Entra(), Client(),
            env("AZURE_CLIENT_SECRET") ?? throw new AuthException("AZURE_CLIENT_SECRET is not set."));
        ITokenSource Oidc() => new FederatedTokenSource(Entra(), Client(),
            Assertion(http, env, time) ?? throw new AuthException(
                "No workload identity token is available.",
                "On GitHub Actions add 'permissions: id-token: write' to the job. Elsewhere set AZURE_FEDERATED_TOKEN_FILE."));

        Func<ApiResource, ITokenSource> choose = settings.Mode switch
        {
            "azure-cli" => _ => cli,
            // The two modes differ only in how "auth login" signs in. Afterwards both use the saved session.
            "browser" or "device-code" => _ => new UserSignIn(Entra(), Client(), sessions),
            "client-secret" => _ => Secret(),
            "oidc" => _ => Oidc(),
            "auto" => resource =>
            {
                if (client is not null && tenant is not null)
                {
                    if (env("AZURE_CLIENT_SECRET") is { Length: > 0 })
                    {
                        return Secret();
                    }

                    if (Assertion(http, env, time) is not null)
                    {
                        return Oidc();
                    }

                    // The Azure CLI covers ARM and Log Analytics, but its Graph tokens lack the Defender scopes.
                    var user = new UserSignIn(Entra(), client, sessions);
                    if (user.HasSession)
                    {
                        return resource == ApiResource.Graph ? user : new FallbackTokenSource(cli, user);
                    }
                }

                return cli;
            },
            _ => throw new WorkbenchException($"Unknown auth mode '{settings.Mode}'. Use one of: {string.Join(", ", Modes)}."),
        };
        return new TokenBroker(choose, time);
    }

    private static IFederatedAssertion? Assertion(HttpClient http, Func<string, string?> env, TimeProvider time)
    {
        if (env("ACTIONS_ID_TOKEN_REQUEST_URL") is { Length: > 0 } url && env("ACTIONS_ID_TOKEN_REQUEST_TOKEN") is { Length: > 0 } token)
        {
            return new GitHubActionsAssertion(http, url, token, time);
        }

        if (env("AZURE_FEDERATED_TOKEN_FILE") is { Length: > 0 } file)
        {
            return new TokenFileAssertion(file);
        }

        return env("AZURE_FEDERATED_TOKEN") is { Length: > 0 } inline ? new StaticAssertion(inline) : null;
    }

    private static AuthException Missing(string what, string setting, string variable) =>
        new($"This sign-in method needs {what}.", $"Set {setting} in sentinel-workbench.yaml or the {variable} environment variable.");
}
