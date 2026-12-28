using SentinelWorkbench.Auth;
using SentinelWorkbench.Cli;
using SentinelWorkbench.Config;
using SentinelWorkbench.Diagnostics;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Http;
using SentinelWorkbench.MockTenant;
using System.Net;

namespace SentinelWorkbench.Tests;

/// <summary>"auth setup" against the mock tenant, with a stand-in for the Azure CLI.</summary>
public sealed class SetupTests : IAsyncLifetime
{
    private const string Tenant = "22222222-3333-4444-5555-666666666666";
    private readonly TempRepo _repo = new(Scaffolder.ConfigTemplate(null, "sub", "rg", "ws", null));
    private readonly List<string> _azArguments = [];
    private MockServer _tenant = null!;

    public async ValueTask InitializeAsync() => _tenant = await MockServer.StartAsync();

    public async ValueTask DisposeAsync()
    {
        _repo.Dispose();
        await _tenant.DisposeAsync();
    }

    private async Task<CliResult> Run(params string[] args)
    {
        var az = new FakeProcesses((_, arguments) =>
        {
            _azArguments.AddRange(arguments);
            var token = Make.Token(new { upn = "alex@example.com", tid = Tenant, scp = "Application.ReadWrite.All", appid = TokenClaims.AzureCliAppId });
            return new ProcessResult(0, System.Text.Encoding.UTF8.GetBytes($$"""{"accessToken":"{{token}}","expires_on":4102444800}"""), "");
        });
        var (output, error) = (new StringWriter(), new StringWriter());
        var host = Tests.Cli.Host(_repo.Root, new SocketsHttpHandler(), new() { [Endpoints.TestEndpointVariable] = _tenant.Url }, output, error) with { Processes = az };
        var exit = await CommandLine.RunAsync(["auth", "setup", .. args], host);
        return new(exit, output.ToString(), error.ToString());
    }

    private IEnumerable<string?> Scopes() =>
        _tenant.Apps.Values.Single().Arr("requiredResourceAccess")!.Single().Arr("resourceAccess")!.Select(a => a.Str("id"));

    [Fact]
    public async Task Creates_the_app_and_saves_it_in_the_config()
    {
        var result = await Run("--yes");

        Assert.Equal((0, ""), (result.ExitCode, result.Error));
        var app = _tenant.Apps.Values.Single();
        Assert.Equal(("Sentinel Workbench", "AzureADMyOrg"), (app.Str("displayName"), app.Str("signInAudience")));
        Assert.Equal(["http://localhost"], app.Strings("publicClient", "redirectUris"));
        Assert.Equal(["id-of-CustomDetection.ReadWrite.All", "id-of-SecurityIncident.ReadWrite.All", "id-of-SecurityAlert.Read.All", "id-of-ThreatHunting.Read.All"], Scopes());
        Assert.Contains(app.Str("appId")!, _tenant.ServicePrincipals);

        // The placeholder tenant is filled in too, and the comments survive.
        Assert.Equal((Tenant, app.Str("appId")), (_repo.Config.TenantId, _repo.Config.ClientId));
        Assert.Contains("# Queries find the Workspace ID by themselves.", _repo.Read("sentinel-workbench.yaml"));
        Assert.Contains($"https://login.microsoftonline.com/{Tenant}/adminconsent?client_id={app.Str("appId")}", result.Out);
        Assert.DoesNotContain("--tenant", _azArguments);
    }

    [Fact]
    public async Task Never_grants_consent_itself()
    {
        await Run("--yes");
        Assert.DoesNotContain(_tenant.Calls, c => c.Contains("oauth2PermissionGrants", StringComparison.OrdinalIgnoreCase) || c.Contains("appRole", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData(0, "--dry-run")]
    [InlineData(1)]
    public async Task Changes_nothing_without_confirmation(int exit, params string[] args)
    {
        var before = _repo.Read("sentinel-workbench.yaml");
        var result = await Run(args);

        Assert.Equal(exit, result.ExitCode);
        Assert.Contains("CustomDetection.ReadWrite.All", result.Out);
        Assert.All(_tenant.Calls, c => Assert.StartsWith("GET ", c));
        Assert.Equal(before, _repo.Read("sentinel-workbench.yaml"));
    }

    [Fact]
    public async Task Second_run_reuses_the_app()
    {
        await Run("--yes");
        _tenant.Calls.Clear();
        var again = await Run();

        Assert.Equal(0, again.ExitCode);
        Assert.Contains("Changes:      none", again.Out);
        Assert.All(_tenant.Calls, c => Assert.StartsWith("GET ", c));
        Assert.Contains(Tenant, _azArguments);
    }

    [Fact]
    public async Task Existing_app_keeps_what_it_already_has()
    {
        _tenant.Apps["obj"] = JsonNode.Parse("""
            {"id":"obj","appId":"app-9","displayName":"Sentinel Workbench","publicClient":{"redirectUris":["myapp://auth"]},
             "requiredResourceAccess":[{"resourceAppId":"other-api","resourceAccess":[{"id":"x","type":"Role"}]},
              {"resourceAppId":"00000003-0000-0000-c000-000000000000","resourceAccess":[{"id":"id-of-SecurityAlert.Read.All","type":"Scope"},{"id":"mail","type":"Scope"}]}]}
            """)!.AsObject();
        var result = await Run("--yes");

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("Updated app registration app-9.", result.Out);
        var app = _tenant.Apps["obj"];
        Assert.Equal(["myapp://auth", "http://localhost"], app.Strings("publicClient", "redirectUris"));
        Assert.Equal("x", app["requiredResourceAccess"]![0]!["resourceAccess"]![0].Str("id"));
        Assert.Equal(["id-of-SecurityAlert.Read.All", "mail", "id-of-CustomDetection.ReadWrite.All", "id-of-SecurityIncident.ReadWrite.All", "id-of-ThreatHunting.Read.All"],
            app["requiredResourceAccess"]![1].Arr("resourceAccess")!.Select(a => a.Str("id")));
    }

    [Fact]
    public async Task Read_only_app_is_separate_and_cannot_write()
    {
        await Run("--yes", "--read-only");
        Assert.Equal("Sentinel Workbench (read-only)", _tenant.Apps.Values.Single().Str("displayName"));
        Assert.DoesNotContain(Scopes(), s => s!.Contains("ReadWrite", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Two_apps_with_the_same_name_are_not_guessed_between()
    {
        foreach (var id in new[] { "one", "two" })
        {
            _tenant.Apps[id] = new JsonObject { ["id"] = id, ["appId"] = $"app-{id}", ["displayName"] = "Alex's app" };
        }

        var result = await Run("--yes", "--name", "Alex's app");
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("app-one, app-two", result.Error);
        Assert.Contains("fix:   Pass a different --name", result.Error);
    }

    [Theory]
    [InlineData(2, true)]
    [InlineData(99, false)]
    public async Task Service_principal_is_retried_and_is_not_fatal(int failures, bool created)
    {
        _tenant.ServicePrincipalFailures = failures;
        using var http = new HttpClient();
        var root = new Uri(_tenant.Url);
        var registration = new AppRegistration(new ApiClient(http, new FakeTokens(), new Endpoints(root, root, root, root)), (_, _) => Task.CompletedTask);

        var (appId, warning) = await registration.ApplyAsync(await registration.PlanAsync("App", AppRegistration.Permissions(true), default), default);

        Assert.Equal(created, _tenant.ServicePrincipals.Contains(appId));
        Assert.Equal(created, warning is null);
    }

    [Fact]
    public async Task Client_id_of_a_new_app_is_not_lost_when_the_next_step_gets_no_answer()
    {
        var root = new Uri(_tenant.Url);
        using var handler = new NoAnswerFor("/servicePrincipals");
        var registration = new AppRegistration(new ApiClient(new HttpClient(handler), new FakeTokens(), new Endpoints(root, root, root, root)), (_, _) => Task.CompletedTask);

        var (appId, warning) = await registration.ApplyAsync(await registration.PlanAsync("App", AppRegistration.Permissions(true), default), default);

        Assert.True(Guid.TryParse(appId, out _));
        Assert.Contains("did not answer in time", warning);
        Assert.Contains("An administrator creates it", warning);
    }

    private sealed class NoAnswerFor(string path) : DelegatingHandler(new SocketsHttpHandler())
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            request.Method == HttpMethod.Post && request.RequestUri!.AbsolutePath.EndsWith(path, StringComparison.Ordinal) ? throw new TaskCanceledException() : base.SendAsync(request, cancellationToken);
    }

    [Fact]
    public void Refusal_to_create_an_app_names_the_entra_role()
    {
        var claims = new TokenClaims(TokenClaims.AzureCliAppId, null, "alex@example.com", Tenant, ["Application.ReadWrite.All"], []);
        var diagnosis = AccessDiagnosis.For(new ApiException(Operations.WriteApps, HttpStatusCode.Forbidden, "Authorization_RequestDenied", "Insufficient privileges", null, claims));

        Assert.Equal(AccessProblem.EntraRole, diagnosis!.Problem);
        Assert.Contains("Application Developer", diagnosis.Fix);
        Assert.DoesNotContain("Defender", diagnosis.Summary);
    }
}

public sealed class ConfigEditorTests
{
    [Theory]
    [InlineData("auth:\n  # how\n  mode: auto\n\ngitops:\n  sentinelPath: a\n", "auth:\n  clientId: \"new\"\n  # how\n  mode: auto\n\ngitops:\n  sentinelPath: a\n")]
    [InlineData("auth:\n    mode: auto\n    clientId: old # mine\n", "auth:\n    mode: auto\n    clientId: \"new\"\n")]
    [InlineData("tenantId: t\n", "tenantId: t\n\nauth:\n  clientId: \"new\"\n")]
    [InlineData("", "\nauth:\n  clientId: \"new\"\n")]
    [InlineData("auth:\ntenantId: t\n", "auth:\n  clientId: \"new\"\ntenantId: t\n")]
    [InlineData("auth:\r\n  mode: auto\r\n", "auth:\r\n  clientId: \"new\"\r\n  mode: auto\r\n")]
    [InlineData("auth: { mode: auto }\n", null)]
    public void Sets_the_client_id_and_nothing_else(string before, string? after) =>
        Assert.Equal(after, ConfigEditor.Set(before, "auth", "clientId", "new"));

    [Fact]
    public void Top_level_values_are_replaced_or_added()
    {
        Assert.Equal("# note\ntenantId: \"t2\"\n", ConfigEditor.Set("# note\ntenantId: t1\n", null, "tenantId", "t2"));
        Assert.Equal("tenantId: \"t2\"\nauth:\n  mode: auto\n", ConfigEditor.Set("auth:\n  mode: auto\n", null, "tenantId", "t2"));
    }
}
