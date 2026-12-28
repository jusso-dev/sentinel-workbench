using System.Reflection;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Config;
using SentinelWorkbench.Defender;
using SentinelWorkbench.Diagnostics;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Http;
using SentinelWorkbench.Incidents;
using SentinelWorkbench.Kql;
using SentinelWorkbench.Library;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Cli;

/// <summary>Everything the commands need from the outside world, so tests can replace it.</summary>
public sealed record CliHost(
    TextWriter Out,
    TextWriter Error,
    TextReader In,
    bool IsInteractive,
    int Width,
    string WorkingDirectory,
    Func<string, string?> Env,
    HttpMessageHandler Handler,
    IProcessRunner Processes,
    Func<string, bool> OpenBrowser,
    TimeProvider Time)
{
    public static string Version { get; } =
        typeof(CliHost).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0.0.0";

    public static CliHost System() => new(
        Console.Out,
        Console.Error,
        Console.IsInputRedirected ? Common.TextFile.Piped(Console.OpenStandardInput()) : Console.In,
        !Console.IsInputRedirected && !Console.IsOutputRedirected,
        Console.IsOutputRedirected ? 400 : Math.Max(60, Console.WindowWidth),
        Directory.GetCurrentDirectory(),
        Environment.GetEnvironmentVariable,
        // Redirects are off so a bearer token can never follow one to another host.
        new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            ConnectTimeout = TimeSpan.FromSeconds(15),
            AllowAutoRedirect = false,
            SslOptions = { RemoteCertificateValidationCallback = CertificateRejectedException.Validate },
        },
        new ProcessRunner(),
        Browser.Open,
        TimeProvider.System);

    /// <summary>Asks before a destructive step. Without a terminal, --yes is required.</summary>
    public bool Confirm(string question, bool yes)
    {
        if (yes)
        {
            return true;
        }

        if (!IsInteractive)
        {
            Error.WriteLine($"{question} Pass --yes to confirm when there is no terminal.");
            return false;
        }

        Out.Write($"{question} [y/N] ");
        if (In.ReadLine()?.Trim().ToLowerInvariant() is "y" or "yes")
        {
            return true;
        }

        Error.WriteLine("Nothing was changed.");
        return false;
    }
}

/// <summary>Reads the detection library with this invocation's connection settings.</summary>
/// <param name="localPath">A clone to use instead of GitHub, from SENTINEL_WORKBENCH_LIBRARY_PATH.</param>
public sealed class LibraryReader(HttpClient http, Endpoints endpoints, IProcessRunner processes, string? configured, string? localPath)
{
    public const string PathVariable = "SENTINEL_WORKBENCH_LIBRARY_PATH";

    /// <summary>An option on the command line wins over the environment, and the environment wins over the config file.</summary>
    public Task<LibrarySnapshot> LoadAsync(string? path, string? reference, CancellationToken cancellationToken)
    {
        path ??= reference is null ? localPath : null;
        return path is { Length: > 0 }
            ? LibrarySource.ReadFolderAsync(processes, path, cancellationToken)
            : LibrarySource.DownloadAsync(http, endpoints, reference ?? configured ?? LibrarySource.DefaultReference, cancellationToken);
    }
}

/// <summary>The API clients for one invocation, built from the config file and environment.</summary>
public sealed class Workbench
{
    private readonly Func<string?, AzureCliTokenSource> _cli;

    public Workbench(CliHost host, WorkbenchConfig config)
    {
        Config = config;
        HttpClient Client(TimeSpan timeout)
        {
            var client = new HttpClient(host.Handler, disposeHandler: false) { Timeout = timeout };
            client.DefaultRequestHeaders.UserAgent.ParseAdd($"sentinel-workbench/{CliHost.Version}");
            return client;
        }

        var http = Client(TimeSpan.FromSeconds(200));
        var api = Client(Timeout.InfiniteTimeSpan);
        var endpoints = Endpoints.FromEnvironment(host.Env);
        Sessions = SessionStore.Default(host.Env);
        Tokens = TokenBroker.Create(new AuthSettings(config.AuthMode, config.TenantId, config.ClientId), http, endpoints, host.Processes, Sessions, host.Env, host.Time);
        Entra = tenant => new EntraTokenClient(http, endpoints, tenant, host.Time);
        _cli = tenant => new AzureCliTokenSource(host.Processes, tenant);
        AzureCliApi = tenant => new ApiClient(api, new TokenBroker(_ => _cli(tenant), host.Time), endpoints);
        Api = new ApiClient(api, Tokens, endpoints);
        Sentinel = new SentinelClient(Api, config.Workspace);
        Defender = new DefenderClient(Api);
        Incidents = new IncidentClient(Api, host.Time);
        Kql = new KqlClient(Api, Sentinel.GetWorkspaceIdAsync, host.Time);
        Doctor = new Doctor(Api, config);
        Library = new LibraryReader(http, endpoints, host.Processes, config.LibraryReference, host.Env(LibraryReader.PathVariable));
    }

    public WorkbenchConfig Config { get; }

    public SessionStore Sessions { get; }

    public TokenBroker Tokens { get; }

    public Func<string, EntraTokenClient> Entra { get; }

    /// <summary>Calls made as the Azure CLI user whatever auth.mode is, for creating the app the other modes need.</summary>
    public Func<string?, ApiClient> AzureCliApi { get; }

    /// <summary>Signs a person in with the configured app registration, for every API that nothing else covers.</summary>
    /// <param name="signIn">Does one step, in the browser or with a code. There can be another for Azure or Log Analytics.</param>
    /// <returns>The token for Graph, and why an API is still not covered.</returns>
    public async Task<(AccessToken Token, IReadOnlyList<(ApiResource Resource, AuthException Problem)> Problems)> SignInAsync(
        string? tenantId, string? clientId, Func<UserSignIn, SignInStep, Task<AccessToken>> signIn, CancellationToken cancellationToken)
    {
        var user = UserSignIn(tenantId, clientId);
        var token = await signIn(user, SignInStep.First);
        var uncovered = new List<ApiResource>();
        foreach (var resource in new[] { ApiResource.Arm, ApiResource.LogAnalytics })
        {
            if (Config.AuthMode is "browser" or "device-code" || (Config.AuthMode == "auto" && !await CliCoversAsync(resource)))
            {
                uncovered.Add(resource);
            }
        }

        var problems = await user.CoverAsync(uncovered, token, step => signIn(user, step), cancellationToken);
        Tokens.Reset();
        return (token, problems);

        async Task<bool> CliCoversAsync(ApiResource resource)
        {
            try
            {
                await _cli(tenantId ?? Config.TenantId).GetTokenAsync(resource, cancellationToken);
                return true;
            }
            catch (AuthException)
            {
                return false;
            }
        }
    }

    /// <summary>The sign-in name of the person using the tool, which is how Defender names owners. Null for an app.</summary>
    public async Task<string?> MeAsync(CancellationToken cancellationToken) =>
        TokenClaims.TryParse((await Tokens.GetTokenAsync(ApiResource.Graph, cancellationToken)).Value)?.User;

    /// <summary>
    /// Turns "me" into that name, and leaves any other alone. Graph takes any text for an owner, so a name that is typed wrong
    /// is saved like a right one, and the incident is then in nobody's queue.
    /// </summary>
    public async Task<string?> OwnerAsync(string? name, CancellationToken cancellationToken) =>
        !IncidentFilter.Me.Equals(name, StringComparison.OrdinalIgnoreCase) ? name
        : await MeAsync(cancellationToken) ?? throw new Common.WorkbenchException("This sign-in belongs to an app and not to a person, so 'me' is nobody.",
            fix: "Give a sign-in name instead, or sign in yourself with 'sentinel-workbench auth login'.");

    public UserSignIn UserSignIn(string? tenantId, string? clientId) => new(
        Entra(tenantId ?? Config.TenantId ?? throw new AuthException("No tenant was given.", "Pass --tenant, or set tenantId in sentinel-workbench.yaml.")),
        clientId ?? Config.ClientId ?? throw new AuthException("No app registration was given.", "Run 'sentinel-workbench auth setup' to create one, or pass --client-id."),
        Sessions);

    public ApiClient Api { get; }

    public SentinelClient Sentinel { get; }

    public DefenderClient Defender { get; }

    public IncidentClient Incidents { get; }

    public KqlClient Kql { get; }

    public Doctor Doctor { get; }

    public LibraryReader Library { get; }

    public async Task<(Plan Plan, RuleSet Desired)> PlanAsync(CliHost host, string? baseRef, IReadOnlyList<RuleSource>? sources, CancellationToken cancellationToken)
    {
        var config = sources is null ? Config : Config with { Sources = sources };
        var desired = RuleRepository.Load(config);
        var findings = RuleValidator.Validate(desired);
        if (findings.FirstOrDefault(f => f.IsError) is { } first)
        {
            throw new Common.WorkbenchException(
                $"The rule files have {findings.Count(f => f.IsError)} error(s), so no plan was made. First: {first.File}:{first.Line}: {first.Message} Run 'gitops validate' for the full list.");
        }

        var baseRules = GitBase.LoadAsync(host.Processes, config, baseRef, cancellationToken);
        var live = LiveRules.FetchAsync(Sentinel, Defender, config.Sources, cancellationToken);
        await Task.WhenAll(baseRules, live);
        var plan = Planner.Build(desired.Rules, await live, (await baseRules)?.Rules, baseWasDeployed: baseRef is not null);

        plan = baseRef is null ? await GitBase.WithHistoryAsync(host.Processes, config, plan, cancellationToken) : plan;

        // A pipeline names the revision, and checks out the one it is for.
        var behind = baseRef is null ? await GitBase.BehindAsync(host.Processes, config, cancellationToken) : null;
        plan = plan with { Warnings = [.. behind is null ? [] : new[] { behind }, .. RuleRepository.MissingFolders(config), .. plan.Warnings] };
        return (await Planner.WithAuditAsync(plan, () => RuleAudit.ReadAsync(Kql, cancellationToken)), desired);
    }
}
