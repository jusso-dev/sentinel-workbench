using System.Net;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Config;
using SentinelWorkbench.Defender;
using SentinelWorkbench.Diagnostics;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Http;
using SentinelWorkbench.MockTenant;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Tests;

/// <summary>
/// What hardly ever happens, and what no other test ran when that was measured on 28 December 2026. A mistake here would show
/// up for the first time in somebody's tenant.
/// </summary>
public sealed class RarePathTests
{
    /// <summary>One wrong setting each, and nothing else to complain about.</summary>
    [Theory]
    [InlineData("displayName", "\" \"", "'displayName' is required.")]
    [InlineData("enabled", "\"yes\"", "'enabled' must be true or false.")]
    [InlineData("severity", "null", "'severity' is required.")]
    [InlineData("triggerThreshold", "-1", "'triggerThreshold' must be a whole number, 0 or higher.")]
    [InlineData("triggerThreshold", "\"5\"", "'triggerThreshold' must be a whole number, 0 or higher.")]
    [InlineData("triggerThreshold", "1.5", "'triggerThreshold' must be a whole number, 0 or higher.")]
    [InlineData("query", "\" \"", "The rule needs a query. Set 'queryFile' to a .kql file.")]
    [InlineData("customDetails", """{"Who": 5}""", "No column is set for custom detail 'Who'.")]
    [InlineData("entityMappings", """[{"entityType":"IP","fieldMappings":[]}]""", "The IP mapping needs 1 to 3 identifiers.")]
    [InlineData("incidentConfiguration", """{"createIncident":true,"groupingConfiguration":{"enabled":true,"reopenClosedIncident":false,"lookbackDuration":"PT5H","matchingMethod":"Selected"}}""",
        "'Selected' grouping needs at least one entity, alert detail or custom detail.")]
    public void Sentinel_setting_that_is_wrong_is_an_error(string name, string value, string message)
    {
        var errors = Errors(Make.Live(Make.Scheduled().With(name, JsonNode.Parse(value))).Document);
        Assert.Equal([message], errors);
    }

    [Theory]
    [InlineData("PT24H", 0)]
    [InlineData("PT24H1M", 1)]
    public void Suppression_lasts_a_day_at_most(string duration, int errors) =>
        Assert.Equal(errors, Errors(Make.Live(Make.Scheduled().With("suppressionEnabled", true).With("suppressionDuration", duration)).Document).Count(m => m == "Suppression can last at most 24 hours."));

    [Fact]
    public void Limits_are_checked_on_both_sides()
    {
        static string Long(int length) => "SigninLogs\n| project TimeGenerated // ".PadRight(length, 'x');
        Assert.Empty(Errors(Make.Live(Make.Scheduled(query: Long(10_000))).Document));
        Assert.Equal(["Query line 1: The query is 10,001 characters. Sentinel allows 10,000."], Errors(Make.Live(Make.Scheduled(query: Long(10_001))).Document));

        static JsonArray Entities(int count) => new([.. Enumerable.Range(0, count).Select(_ => JsonNode.Parse("""{"entityType":"IP","fieldMappings":[{"identifier":"Address","columnName":"IPAddress"}]}"""))]);
        Assert.Empty(Errors(Make.Live(Make.Scheduled().With("entityMappings", Entities(10))).Document));
        Assert.Equal(["A rule can have at most 10 entity mappings."], Errors(Make.Live(Make.Scheduled().With("entityMappings", Entities(11))).Document));

        static JsonObject Details(int count) => new(Enumerable.Range(0, count).Select(i => KeyValuePair.Create($"D{i}", (JsonNode?)"IPAddress")));
        Assert.Empty(RuleValidator.Validate(Make.Live(Make.Scheduled().With("customDetails", Details(20))).Document));
        Assert.StartsWith("There are 21 custom details.", Assert.Single(RuleValidator.Validate(Make.Live(Make.Scheduled().With("customDetails", Details(21))).Document)).Message);
    }

    [Theory]
    [InlineData("Schedulled", "Unknown kind 'Schedulled'.")]
    [InlineData("MicrosoftSecurityIncidentCreation", "'productFilter' is required.")]
    [InlineData("Fusion", "'alertRuleTemplateName' is required.")]
    public void Kind_decides_what_a_rule_needs(string kind, string message)
    {
        var rule = new RuleDocument(RuleSource.Sentinel, "r", kind, new JsonObject { ["displayName"] = "R", ["enabled"] = true });
        Assert.StartsWith(message, Assert.Single(Errors(rule)));
    }

    [Theory]
    [InlineData("PT1M", "'frequency' must be PT0S (continuous) or between 5 minutes and 14 days.")]
    [InlineData("PT5M", null)]
    [InlineData("P14D", null)]
    [InlineData("P15D", "'frequency' must be PT0S (continuous) or between 5 minutes and 14 days.")]
    [InlineData(null, "'schedule.frequency' is required.")]
    public void Custom_detection_over_sentinel_tables_runs_between_five_minutes_and_two_weeks(string? frequency, string? message)
    {
        var rule = Make.Detection();
        rule["queryCondition"]!["queryText"] = "SigninLogs\n| project TimeGenerated, IPAddress";
        rule["schedule"] = new JsonObject { ["frequency"] = frequency };
        Assert.Equal(message is null ? [] : [message], Errors(LiveRule.From(new DetectionRule(rule)).Document with { Body = Body(rule) }));

        static JsonObject Body(JsonObject rule)
        {
            var body = rule.CloneObject();
            foreach (var name in new[] { "@odata.type", "id", "createdBy" })
            {
                body.Remove(name);
            }

            return body;
        }
    }

    private static List<string> Errors(RuleDocument rule) => [.. RuleValidator.Validate(rule).Where(f => f.IsError).Select(f => f.Message)];

    /// <summary>Each part of a rule that custom detections cannot do has to be named, or it is lost without a word.</summary>
    [Theory]
    [InlineData("query", "\"workspace('other').SigninLogs\\n| project TimeGenerated\"", GapLevel.Manual, "Cross-workspace query")]
    [InlineData("alertDetailsOverride", """{"alertSeverityColumnName":"S"}""", GapLevel.Manual, "Dynamic alert properties")]
    [InlineData("query", "\"SigninLogs\\n| summarize n = count() by IPAddress\"", GapLevel.Info, "No event time column")]
    [InlineData("incidentConfiguration", """{"createIncident":true,"groupingConfiguration":{"enabled":true}}""", GapLevel.Info, "Alert grouping")]
    [InlineData("query", "\"\"", GapLevel.Blocker, "No query")]
    public void Migration_names_what_does_not_carry_over(string name, string value, GapLevel level, string title) =>
        Assert.Contains(Migration.Assess(new AlertRule(Make.Scheduled().With(name, JsonNode.Parse(value))), []).Gaps, g => g.Title == title && g.Level == level);

    [Fact]
    public void Migration_rounds_the_frequency_down_and_says_so()
    {
        var rule = new AlertRule(Make.Scheduled(query: "DeviceEvents\n| project Timestamp, ReportId, DeviceId").With("queryFrequency", "PT2H").With("queryPeriod", "PT2H").With("customDetails", new JsonObject { ["Device"] = "DeviceId" }));
        Assert.Contains("PT2H becomes PT1H", Migration.Assess(rule, []).Gaps.Single(g => g.Title == "Frequency").Detail);
        Assert.Equal(("PT1H", "DeviceId"), (Migration.Scaffold(rule).Body.Str("schedule", "frequency"), Migration.Scaffold(rule).Body.Str("detectionAction", "alertTemplate", "customDetails", "Device")));
    }

    /// <summary>A pattern can have a star in any place, and has to match as a whole.</summary>
    [Theory]
    [InlineData("Microsoft.SecurityInsights/alertRules/write", true)]
    [InlineData("microsoft.securityinsights/ALERTRULES/write", true)]
    [InlineData("Microsoft.SecurityInsights/alertRules/read", false)]
    [InlineData("Microsoft.OperationalInsights/*", false)]
    [InlineData("*/alertRules/*", true)]
    [InlineData("*/automationRules/*", false)]
    [InlineData("Microsoft.*/alert*/wri*", true)]
    [InlineData("Microsoft.*/write/*", false)]
    [InlineData("*writewrite", false)] // The two ends of a pattern may not share letters.
    [InlineData("Microsoft.SecurityInsights/alertRules/write*write", false)]
    public void Azure_action_patterns_match_as_a_whole(string pattern, bool matches) =>
        Assert.Equal(matches, AzurePermissions.Matches(pattern, "Microsoft.SecurityInsights/alertRules/write"));

    [Fact]
    public async Task Doctor_notices_the_wrong_tenant()
    {
        const string Wanted = "aaaaaaaa-1111-1111-1111-111111111111", Other = "22222222-2222-2222-2222-222222222222";
        async Task<List<DoctorCheck>> SignIns(string tenant)
        {
            var http = new FakeHttp(_ => Make.Json("""{"value":[]}"""));
            var config = WorkbenchConfig.Parse($"tenantId: {Wanted}", "/tmp", null, _ => null) with { Workspace = Make.Workspace };
            var report = await new Doctor(Make.Api(http, Make.Token(new { tid = tenant, upn = "a@b.c" })), config).RunAsync(default);
            Assert.Equal(tenant != Other, http.Requests.Count > 0);
            return [.. report.Checks.Where(c => c.Name == "Sign-in")];
        }

        Assert.All(await SignIns(Wanted.ToUpperInvariant()), c => Assert.Equal(CheckStatus.Pass, c.Status));
        Assert.All(await SignIns(Other), c => Assert.Equal((CheckStatus.Fail, $"Run 'az login --tenant {Wanted}'."), (c.Status, c.Fix)));
    }

    [Theory]
    [InlineData(null, CheckStatus.Fail)]
    [InlineData("33333333-3333-3333-3333-333333333333", CheckStatus.Skip)]
    public async Task Doctor_does_not_ask_for_a_role_that_is_there_already(string? workspaceId, CheckStatus expected)
    {
        // Somebody with a Sentinel role, for whom Azure allows the rules and not the workspace itself.
        var http = new FakeHttp(r => r.Url.AbsolutePath.EndsWith("/workspaces/ws", StringComparison.Ordinal)
            ? Make.Error(HttpStatusCode.Forbidden, "AuthorizationFailed", "No access.") : Make.Json("""{"value":[{"actions":["*"]}],"tables":[]}"""));
        var config = WorkbenchConfig.Parse("", "/tmp", null, _ => null) with { Workspace = Make.Workspace with { WorkspaceId = workspaceId } };
        var report = await new Doctor(Make.Api(http, Make.Token(new { upn = "a@b.c" })), config).RunAsync(default);

        var check = report.Checks.Single(c => c.Name == "Read workspace");
        Assert.Equal(expected, check.Status);
        Assert.Equal(CheckStatus.Pass, report.Checks.Single(c => c.Name == "Read analytics rules").Status);
        Assert.Equal(workspaceId is not null, report.Checks.Where(c => c.Area == "Azure (ARM)").All(c => c.Status != CheckStatus.Fail));
        if (workspaceId is null)
        {
            Assert.StartsWith("Set workspace.workspaceId in sentinel-workbench.yaml", check.Fix);
            Assert.Contains("'Log Analytics Reader'", check.Fix);
            Assert.DoesNotContain("Sentinel Reader", check.Fix);

            // A query says the same, because it needs the ID.
            var client = new SentinelClient(Make.Api(http), config.Workspace);
            var error = await Assert.ThrowsAsync<ApiException>(() => client.GetWorkspaceIdAsync(default));
            Assert.Equal(check.Fix, AccessDiagnosis.For(error)!.Fix);
        }
    }

    [Fact]
    public async Task Doctor_tells_a_missing_workspace_from_a_missing_role()
    {
        var http = new FakeHttp(r => r.Url.Host == "management.azure.com" ? Make.Error(HttpStatusCode.NotFound, "ResourceNotFound", "There is no such workspace.") : Make.Json("""{"value":[]}"""));
        var report = await new Doctor(Make.Api(http, Make.Token(new { upn = "a@b.c" })), WorkbenchConfig.Parse("", "/tmp", null, _ => null) with { Workspace = Make.Workspace with { WorkspaceId = null } }).RunAsync(default);
        var workspace = report.Checks.Single(c => c.Name == "Read workspace");
        Assert.Equal((CheckStatus.Fail, "HTTP 404: There is no such workspace.", "Check the workspace settings, and that Microsoft Sentinel is enabled on that workspace."), (workspace.Status, workspace.Detail, workspace.Fix));
        Assert.Equal(CheckStatus.Skip, report.Checks.Single(c => c.Name == "Run a query").Status);

        report = await new Doctor(Make.Api(http, Make.Token(new { upn = "a@b.c" })), WorkbenchConfig.Parse("", "/tmp", null, _ => null)).RunAsync(default);
        Assert.Equal("No workspace is configured.", report.Checks.Single(c => c.Name == "Workspace").Detail);
    }
}

/// <summary>Commands and output formats that no other test ran.</summary>
public sealed class RareCommandTests : IAsyncLifetime
{
    private readonly TempRepo _repo = new("tenantId: contoso.example\nworkspace:\n  subscriptionId: sub\n  resourceGroup: rg\n  name: ws\n");
    private MockServer _tenant = null!;

    public async ValueTask InitializeAsync() => _tenant = await MockServer.StartAsync();

    public async ValueTask DisposeAsync()
    {
        _repo.Dispose();
        await _tenant.DisposeAsync();
    }

    private Task<CliResult> Run(params string[] args) => Cli.RunAsync(_repo.Root, new SocketsHttpHandler(), new()
    {
        [Endpoints.TestEndpointVariable] = _tenant.Url,
        ["AZURE_CLIENT_ID"] = "client",
        ["AZURE_CLIENT_SECRET"] = "secret",
    }, args);

    private async Task<JsonNode> JsonAsync(params string[] args)
    {
        var result = await Run([.. args, "-o", "json"]);
        Assert.Equal((0, ""), (result.ExitCode, result.Error));
        return JsonNode.Parse(result.Out)!;
    }

    /// <summary>Scripts read these, so nothing else may be printed beside them.</summary>
    [Fact]
    public async Task Json_output_is_json_and_nothing_else()
    {
        Assert.Equal(_tenant.Detections.Count, (await JsonAsync("detections", "list")).AsArray().Count);
        Assert.Equal("lsass-memory-read", (await JsonAsync("detections", "get", "lsass-memory-read")).Str("id"));
        Assert.Equal(4, (await JsonAsync("incidents", "list")).AsArray().Count);
        Assert.Equal("4821", (await JsonAsync("incidents", "show", "4821")).Str("id"));
        Assert.Equal(3, (await JsonAsync("kql", "run", "SigninLogs")).AsArray().Count);
        Assert.Equal(42, (await JsonAsync("kql", "run", "SigninLogs"))[0].Int("FailedAttempts"));
        Assert.True((await JsonAsync("auth", "doctor")).Bool("healthy"));
        Assert.Equal("73e01a99-5cd7-4139-a149-9f2736ff2ab5", (await JsonAsync("detections", "migrate", "--rule", "Password spray against Entra ID accounts")).Str("ruleId"));
    }

    [Fact]
    public async Task Custom_detections_are_listed_counted_and_turned_off()
    {
        var list = await Run("detections", "list", "--status", "enabled");
        Assert.Contains("Encoded PowerShell launched by Office", list.Out);
        Assert.DoesNotContain("LSASS", list.Out);
        Assert.Matches(@"(?m)^ +1  AUTO DISABLED\r?$", (await Run("detections", "status")).Out);
        Assert.Contains("AUTO DISABLED: LSASS memory read by unsigned process [lsass-memory-read]", (await Run("detections", "status")).Out);

        Assert.Contains("is disabled.", (await Run("detections", "disable", "Encoded PowerShell launched by Office")).Out);
        Assert.Equal("disabled", _tenant.Detections["office-encoded-powershell"].Str("status"));
        Assert.Contains("DeviceProcessEvents", (await Run("detections", "get", "office-encoded-powershell", "-o", "kql")).Out);
    }

    [Theory]
    [InlineData("Use either --to <person> or --clear.", "incidents", "assign", "4821")]
    [InlineData("Use either --to <person> or --clear.", "incidents", "assign", "4821", "--to", "me", "--clear")]
    [InlineData("--scaffold needs --rule, so each conversion is reviewed on its own.", "detections", "migrate", "--scaffold", "out")]
    public async Task Options_that_do_not_go_together_are_refused(string message, params string[] command)
    {
        var result = await Run(command);
        Assert.Equal((1, $"error: {message}"), (result.ExitCode, result.Error.Trim()));
        Assert.DoesNotContain(_tenant.Calls, c => c.StartsWith("PATCH", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Signing_out_deletes_the_saved_sign_in()
    {
        var store = new SessionStore(Path.Combine(_repo.Root, ".home"));
        store.Write("contoso.example", "client", "refresh");
        Assert.Equal("Signed out.", (await Run("auth", "logout")).Out.Trim());
        Assert.False(File.Exists(store.FilePath));
        Assert.Equal("There was no saved sign-in.", (await Run("auth", "logout")).Out.Trim());
    }
}
