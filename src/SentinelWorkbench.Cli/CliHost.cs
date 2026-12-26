using System.Reflection;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Config;
using SentinelWorkbench.Defender;
using SentinelWorkbench.Diagnostics;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Http;
using SentinelWorkbench.Incidents;
using SentinelWorkbench.Kql;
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
        Console.In,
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
        return In.ReadLine()?.Trim().ToLowerInvariant() is "y" or "yes";
    }
}

/// <summary>The API clients for one invocation, built from the config file and environment.</summary>
public sealed class Workbench
{
    public Workbench(CliHost host, WorkbenchConfig config)
    {
        Config = config;
        var http = new HttpClient(host.Handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(200) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"sentinel-workbench/{CliHost.Version}");
        var endpoints = Endpoints.FromEnvironment(host.Env);
        Sessions = SessionStore.Default(host.Env);
        Tokens = TokenBroker.Create(new AuthSettings(config.AuthMode, config.TenantId, config.ClientId), http, endpoints, host.Processes, Sessions, host.Env, host.Time);
        Entra = tenant => new EntraTokenClient(http, endpoints, tenant, host.Time);
        AzureCliApi = tenant => new ApiClient(http, new TokenBroker(_ => new AzureCliTokenSource(host.Processes, tenant), host.Time), endpoints);
        Api = new ApiClient(http, Tokens, endpoints);
        Sentinel = new SentinelClient(Api, config.Workspace);
        Defender = new DefenderClient(Api);
        Incidents = new IncidentClient(Api, host.Time);
        Kql = new KqlClient(Api, Sentinel.GetWorkspaceIdAsync);
        Doctor = new Doctor(Api, config);
    }

    public WorkbenchConfig Config { get; }

    public SessionStore Sessions { get; }

    public TokenBroker Tokens { get; }

    public Func<string, EntraTokenClient> Entra { get; }

    /// <summary>Calls made as the Azure CLI user whatever auth.mode is, for creating the app the other modes need.</summary>
    public Func<string?, ApiClient> AzureCliApi { get; }

    /// <summary>Desktop single sign-on through the system browser, using the configured app registration.</summary>
    public async Task<AccessToken> SignInAsync(string? tenantId, string? clientId, Action<string> openBrowser, CancellationToken cancellationToken)
    {
        var token = await UserSignIn(tenantId, clientId).SignInWithBrowserAsync(openBrowser, cancellationToken);
        Tokens.Reset();
        return token;
    }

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
        return (Planner.Build(desired.Rules, await live, (await baseRules)?.Rules), desired);
    }
}
