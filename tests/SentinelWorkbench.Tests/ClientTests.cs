using System.Net;
using SentinelWorkbench.Defender;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Http;
using SentinelWorkbench.Incidents;
using SentinelWorkbench.Kql;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Tests;

public sealed class SentinelClientTests
{
    private static HttpResponseMessage List(params JsonObject[] rules) => Make.Json(new JsonObject { ["value"] = new JsonArray([.. rules]) }.ToText());

    [Fact]
    public async Task List_combines_stable_kinds_with_preview_only_kinds()
    {
        var nrt = Make.Scheduled("nrt-1", "NRT rule");
        nrt["kind"] = "NRT";
        var http = new FakeHttp(r => r.Url.Query.Contains("preview") ? List(nrt, Make.Scheduled("s-1", "preview copy")) : List(Make.Scheduled("s-1", "stable copy")));

        var list = await new SentinelClient(Make.Api(http), Make.Workspace).ListAsync(default);

        Assert.Equal(["NRT rule", "stable copy"], list.Rules.Select(r => r.DisplayName));
        Assert.Null(list.Warning);
        Assert.Contains(http.Requests, r => r.Url.PathAndQuery ==
            "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws/providers/Microsoft.SecurityInsights/alertRules?api-version=2025-09-01");
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest, "Set workspace.previewApiVersion")]
    [InlineData(HttpStatusCode.InternalServerError, "Try again")]
    public async Task List_warns_when_only_the_preview_version_fails(HttpStatusCode status, string advice)
    {
        var http = new FakeHttp(r => r.Url.Query.Contains("preview") ? Make.Error(status) : List(Make.Scheduled()));

        var list = await new SentinelClient(Make.Api(http), Make.Workspace).ListAsync(default);

        Assert.Single(list.Rules);
        Assert.Contains("NRT", list.Warning);
        Assert.Contains(advice, list.Warning);
    }

    [Theory]
    [InlineData("Scheduled", "2025-09-01")]
    [InlineData("MicrosoftSecurityIncidentCreation", "2025-09-01")]
    [InlineData("NRT", "2025-07-01-preview")]
    [InlineData("ThreatIntelligence", "2025-07-01-preview")]
    [InlineData("MLBehaviorAnalytics", "2025-07-01-preview")]
    public async Task Writes_use_the_api_version_that_knows_the_kind(string kind, string version)
    {
        var http = new FakeHttp(_ => Make.Json("{}"));
        await new SentinelClient(Make.Api(http), Make.Workspace).PutAsync("id", kind, new JsonObject { ["enabled"] = true }, "\"v1\"", default);

        var request = Assert.Single(http.Requests);
        Assert.Equal($"?api-version={version}", request.Url.Query);
        Assert.Equal("\"v1\"", (string)request.Json["etag"]!);
    }

    [Theory]
    [InlineData("Scheduled", "subTechniques")]
    [InlineData("Scheduled", "sentinelEntitiesMappings")]
    [InlineData("Fusion", "sourceSettings")]
    [InlineData("Fusion", "scenarioExclusionPatterns")]
    public async Task Settings_that_only_the_preview_version_has_survive_a_small_change(string kind, string setting)
    {
        var stable = Make.Scheduled();
        stable["kind"] = kind;
        var preview = stable.With(setting, new JsonArray("keep me"));
        var http = new FakeHttp(r => r.Method == HttpMethod.Put ? Make.Json(r.Body!)
            : r.Url.AbsolutePath.EndsWith("alertRules", StringComparison.Ordinal) ? List(r.Url.Query.Contains("preview") ? preview : stable)
            : Make.Json((r.Url.Query.Contains("preview") ? preview : stable).ToText()));
        var client = new SentinelClient(Make.Api(http), Make.Workspace);

        Assert.Equal(["keep me"], Assert.Single((await client.ListAsync(default)).Rules).Properties.Strings(setting));
        await client.SetEnabledAsync("rule-1", false, default);

        Assert.Equal("?api-version=2025-07-01-preview", http.Requests[^1].Url.Query);
        Assert.Equal("""["keep me"]""", http.Requests[^1].Json["properties"]![setting]!.ToJsonString());
    }

    [Theory]
    [InlineData(null)]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.NotFound)]
    public async Task Rule_without_preview_settings_is_written_with_the_stable_version(HttpStatusCode? preview)
    {
        var http = new FakeHttp(r => r.Method == HttpMethod.Put ? Make.Json(r.Body!)
            : r.Url.Query.Contains("preview") && preview is { } status ? Make.Error(status)
            : Make.Json((r.Url.Query.Contains("preview") ? Make.Scheduled().With("subTechniques", new JsonArray()) : Make.Scheduled()).ToText()));

        await new SentinelClient(Make.Api(http), Make.Workspace).SetEnabledAsync("rule-1", false, default);

        Assert.Equal((HttpMethod.Put, "?api-version=2025-09-01"), (http.Requests[^1].Method, http.Requests[^1].Url.Query));
    }

    [Fact]
    public async Task Rule_is_not_changed_when_its_preview_settings_could_not_be_read()
    {
        var http = new FakeHttp(r => r.Url.Query.Contains("preview") ? Make.Error(HttpStatusCode.InternalServerError) : Make.Json(Make.Scheduled().ToText()));

        await Assert.ThrowsAsync<ApiException>(() => new SentinelClient(Make.Api(http), Make.Workspace).SetEnabledAsync("rule-1", false, default));

        Assert.All(http.Requests, r => Assert.Equal(HttpMethod.Get, r.Method));
    }

    [Theory]
    [InlineData("High", true)]
    [InlineData("Low", false)]
    public async Task Save_whose_answer_was_lost_is_not_blamed_on_someone_else(string live, bool saved)
    {
        // The first attempt is saved but its answer is lost at a gateway. The repeat then meets the version it just made.
        var writes = 0;
        var http = new FakeHttp(r => r.Method == HttpMethod.Get ? Make.Json(Make.Scheduled().With("severity", live).ToText())
            : ++writes == 1 ? Make.Error(HttpStatusCode.BadGateway) : Make.Error(HttpStatusCode.Conflict, "Conflict", "Newer instance of rule exists for this workspace."));
        var client = new SentinelClient(Make.Api(http), Make.Workspace);
        Task<AlertRule> Save() => client.PutAsync("rule-1", "Scheduled", Make.Scheduled().With("severity", "High").Obj("properties")!, "\"v1\"", default);

        if (saved)
        {
            Assert.Equal("High", (await Save()).Severity);
        }
        else
        {
            Assert.Contains("was changed in the tenant", (await Assert.ThrowsAsync<RuleChangedException>(Save)).Message);
        }
    }

    [Fact]
    public async Task Fusion_writes_leave_out_what_microsoft_manages()
    {
        var http = new FakeHttp(_ => Make.Json("{}"));
        var properties = new JsonObject { ["displayName"] = "x", ["description"] = "x", ["severity"] = "High", ["tactics"] = new JsonArray("Impact"), ["enabled"] = true, ["alertRuleTemplateName"] = "t", ["lastModifiedUtc"] = "z" };

        await new SentinelClient(Make.Api(http), Make.Workspace).PutAsync("id", "Fusion", properties, null, default);

        Assert.Equal(["enabled", "alertRuleTemplateName"], http.Requests[0].Json["properties"]!.AsObject().Select(p => p.Key));
    }

    [Fact]
    public async Task Enabling_an_auto_disabled_rule_restores_its_name_and_keeps_unknown_properties()
    {
        var rule = Make.Scheduled(name: "AUTO DISABLED Test rule", enabled: false).With("somethingNew", "keep me");
        var http = new FakeHttp(r => Make.Json(r.Method == HttpMethod.Get ? rule.ToText() : r.Body!));

        var result = await new SentinelClient(Make.Api(http), Make.Workspace).SetEnabledAsync("rule-1", true, default);

        Assert.Equal("Test rule", result.DisplayName);
        Assert.True(result.Enabled);
        Assert.Equal("keep me", (string)http.Requests[^1].Json["properties"]!["somethingNew"]!);
        Assert.False(http.Requests[^1].Json["properties"]!.AsObject().ContainsKey("lastModifiedUtc"));
    }

    [Fact]
    public void Health_finds_rules_that_do_not_detect()
    {
        var fusion = new JsonObject { ["name"] = "f", ["kind"] = "Fusion", ["properties"] = new JsonObject { ["displayName"] = "Fusion", ["enabled"] = false } };
        var issues = RuleHealth.Check(new[]
        {
            Make.Scheduled("a", "AUTO DISABLED Broken", enabled: false),
            Make.Scheduled("b", "Off", enabled: false),
            Make.Scheduled("c", "Gap").With("queryPeriod", "PT5M"),
            Make.Scheduled("d", "Hidden").With("incidentConfiguration", new JsonObject { ["createIncident"] = false }),
            Make.Scheduled("e", "Old", query: "ThreatIntelligenceIndicator | take 1"),
            Make.Scheduled("g", "Renamed", query: "DeviceEvents | where ActionType == 'UsbDriveMount'"),
            fusion,
        }.Select(r => new AlertRule(r)));

        Assert.Equal(("AUTO DISABLED", "Broken", HealthLevel.Critical), (issues[0].Issue, issues[0].RuleName, issues[0].Level));
        Assert.Contains(issues, i => i is { RuleId: "b", Issue: "Disabled" });
        Assert.Contains(issues, i => i is { RuleId: "c", Issue: "Coverage gap" });
        Assert.Contains(issues, i => i is { RuleId: "d", Issue: "Alerts hidden in Defender" });
        Assert.Contains(issues, i => i is { RuleId: "e", Issue: "Replaced table", Level: HealthLevel.Warning });
        Assert.Contains(issues, i => i is { RuleId: "g", Issue: "Renamed value", Level: HealthLevel.Warning });
        Assert.Equal(HealthLevel.Info, Assert.Single(issues, i => i.RuleId == "f").Level);
    }
}

public sealed class DeterminationTests
{
    [Fact]
    public void Page_and_commands_offer_the_same_determinations()
    {
        var script = System.Text.Encoding.UTF8.GetString(SentinelWorkbench.Cli.EmbeddedFiles.Asset("app.js")!);
        var block = System.Text.RegularExpressions.Regex.Match(script, @"const determinations = \{(.*?)\n\};", System.Text.RegularExpressions.RegexOptions.Singleline).Groups[1].Value;
        var page = System.Text.RegularExpressions.Regex.Matches(block, @"(\w+): \[(.*?)\]").ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value.Split(',').Select(v => v.Trim(' ', '"')).ToHashSet());
        Assert.Equal(Incidents.IncidentClient.Classifications.Order(), page.Keys.Order());

        // The page still offers "apt", and leaves out "securityPersonnel".
        Assert.All(page, p => Assert.Subset(Incidents.IncidentClient.DeterminationsOf[p.Key].ToHashSet(), p.Value));
        Assert.Equal(Incidents.IncidentClient.Determinations.Order(), Incidents.IncidentClient.DeterminationsOf.Values.SelectMany(v => v).Distinct().Order());
    }
}

public sealed class AutomationRuleTests
{
    /// <summary>Two rules are named in the first condition, one inside another condition, and one is only left out.</summary>
    [Fact]
    public void Rules_that_an_automation_rule_is_limited_to_are_found()
    {
        var rule = AutomationRule.From(JsonNodes.ParseObject("""
            {"name":"n","properties":{"displayName":"Close tests","triggeringLogic":{"isEnabled":true,"conditions":[
              {"conditionType":"Property","conditionProperties":{"propertyName":"IncidentRelatedAnalyticRuleIds","operator":"Contains","propertyValues":["/a/b/alertRules/one","/a/b/alertRules/TWO"]}},
              {"conditionType":"Property","conditionProperties":{"propertyName":"IncidentTitle","operator":"Contains","propertyValues":["four"]}},
              {"conditionType":"Boolean","conditionProperties":{"operator":"Or","innerConditions":[
                {"conditionType":"Property","conditionProperties":{"propertyName":"AlertAnalyticRuleIds","operator":"Contains","propertyValues":["/a/b/alertRules/three"]}},
                {"conditionType":"Property","conditionProperties":{"propertyName":"IncidentRelatedAnalyticRuleIds","operator":"NotContains","propertyValues":["/a/b/alertRules/five"]}}]}}]}}}
            """, "test"));
        Assert.Equal(("Close tests", true), (rule.DisplayName, rule.Enabled));
        Assert.Equal(["one", "TWO", "three"], rule.RuleIds);
        Assert.True(rule.Names("two"));
        Assert.Empty(AutomationRule.From([]).RuleIds);
    }

    [Theory]
    [InlineData("rule-1", true, GapLevel.Manual, "'Close tests' is limited to certain analytics rules, and this is one of them.")]
    [InlineData("rule-1", false, GapLevel.Info, "No automation rule names this rule.")]
    [InlineData("other", true, GapLevel.Info, "No automation rule names this rule.")]
    [InlineData(null, true, GapLevel.Info, "Check which playbooks depend on this rule.")]
    public void Converting_a_rule_names_the_automation_that_is_lost(string? named, bool enabled, GapLevel level, string text)
    {
        AutomationRule[]? automation = named is null ? null : [new("Close tests", enabled, [named]), new("Tag all", true, [])];
        var gap = Assert.Single(Migration.Assess(new AlertRule(Make.Scheduled("rule-1")), [], automation).Gaps, g => g.Title == "Automation rules");
        Assert.Equal(level, gap.Level);
        Assert.Contains(text, gap.Detail);
        Assert.Contains("do not support custom detections yet", gap.Detail);
    }
}

public sealed class RuleTemplateTests
{
    /// <summary>Everything else that a health check says must not have to wait for it.</summary>
    [Fact]
    public async Task Templates_that_take_too_long_are_left_out()
    {
        var client = new SentinelClient(new Http.ApiClient(new HttpClient(new HangingHandler()), new FakeTokens(), Auth.Endpoints.Public), Make.Workspace);
        var reading = client.TemplateVersionsAsync(default, TimeSpan.FromMilliseconds(100));
        Assert.Same(reading, await Task.WhenAny(reading, Task.Delay(TimeSpan.FromSeconds(20))));
        Assert.Null(await reading);

        using var stopped = new CancellationTokenSource(100);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.TemplateVersionsAsync(stopped.Token));
    }

    [Theory]
    [InlineData("1.0.2", "2.0.0", HealthLevel.Warning)]
    [InlineData("1.0.2", "1.1.0", HealthLevel.Info)]
    [InlineData("1.0.2", "1.0.10", HealthLevel.Info)]
    [InlineData("1.0", "1.0.0", null)]
    [InlineData("1", "2", HealthLevel.Warning)]
    [InlineData("1.0.2", "1.0.2", null)]
    [InlineData("2.0.0", "1.0.9", null)] // The rule is newer than what is installed.
    [InlineData(null, "2.0.0", null)] // Made before Sentinel kept the version.
    [InlineData("1.0.2", "latest", null)]
    public void Rule_made_from_an_older_template_is_pointed_out(string? own, string installed, HealthLevel? level)
    {
        AlertRule Rule(string? template) => new(Make.Scheduled("a", "Rule").With("alertRuleTemplateName", template).With("templateVersion", own));
        var versions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["T-1"] = installed };
        Assert.Equal(level, RuleTemplates.Check([Rule("t-1")], versions).SingleOrDefault()?.Level);
        Assert.Empty(RuleTemplates.Check([Rule("other"), Rule(null)], versions));
    }
}

public sealed class RuleRunTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);

    private static DateTimeOffset? Ago(double? hours) => hours is { } known ? Now.AddHours(-known) : null;

    /// <summary>Times are in hours before now.</summary>
    [Theory]
    [InlineData("Scheduled", 0.5, null, null, 0, null)]
    [InlineData("Scheduled", 0.5, 3.0, null, 0, null)] // A later try worked.
    [InlineData("Scheduled", 5.0, 0.1, 30.0, 1, "Missed time windows")] // The tries for the present window go on.
    [InlineData("Scheduled", 5.0, 0.1, 0.1, 4, "Runs are failing")]
    [InlineData("Scheduled", null, 0.1, 0.1, 100, "Runs are failing")]
    [InlineData("Scheduled", null, 0.1, null, 0, null)] // A new rule whose first window is not given up yet.
    [InlineData("NRT", 0.01, 5.0, 5.0, 3, null)] // The next run covered it.
    [InlineData("NRT", 0.5, 0.01, null, 0, null)]
    [InlineData("NRT", 2.0, 0.01, 0.01, 1, "Runs are failing")]
    [InlineData("NRT", null, 0.01, null, 0, "Runs are failing")]
    public void Failing_runs_are_told_apart_from_late_ones(string kind, double? success, double? failure, double? missedAt, int missed, string? issue)
    {
        var rule = Make.Scheduled("a", "Rule");
        rule["kind"] = kind;
        var found = RuleRuns.Check([new(rule)], [new("A", Now.AddDays(-7), Ago(success), Ago(failure), Ago(missedAt), missed, "It timed out.", 0)], TimeSpan.FromDays(7), Now);
        Assert.Equal(issue, found.SingleOrDefault()?.Issue);
        Assert.All(found, i => Assert.EndsWith("The last error was: It timed out.", i.Detail));
    }

    [Theory]
    [InlineData("Scheduled", 5.0, "Runs are failing", "No run has worked since 2026-12-26 02:00 UTC")]
    [InlineData("Scheduled", 0.5, "Missed time windows", "The rule was changed after that and has not run without an error yet.")]
    [InlineData("NRT", 5.0, "Runs are failing", "No run has worked since")]
    [InlineData("NRT", 0.5, null, "")]
    public void Rule_that_was_changed_after_its_last_error_may_be_repaired(string kind, double changed, string? issue, string detail)
    {
        var rule = Make.Scheduled("a", "Rule").With("lastModifiedUtc", Ago(changed)!.Value.ToString("O"));
        rule["kind"] = kind;
        var found = RuleRuns.Check([new(rule)], [new("a", Now.AddDays(-7), Ago(10), Ago(1), Ago(1), 3, null, 0)], TimeSpan.FromDays(7), Now);
        Assert.Equal(issue, found.SingleOrDefault()?.Issue);
        Assert.All(found, i => Assert.Contains(detail, i.Detail));
    }

    [Theory]
    [InlineData("PT1H", 48, true, 1)]
    [InlineData("PT1H", 48, false, 0)] // It is off.
    [InlineData("PT1H", 2, true, 0)] // Changed, and perhaps turned on, only just now.
    [InlineData("P1D", 48, true, 0)]
    [InlineData("P1D", 60, true, 1)]
    public void Rule_that_never_ran_is_only_reported_when_it_should_have(string frequency, int changed, bool enabled, int issues)
    {
        var rule = Make.Scheduled("quiet", "Quiet", enabled: enabled).With("queryFrequency", frequency).With("lastModifiedUtc", Now.AddHours(-changed).ToString("O"));
        RuleRun other = new("other", Now.AddDays(-7), Now, null, null, 0, null, 0);
        Assert.Equal(issues, RuleRuns.Check([new(rule)], [other], TimeSpan.FromDays(7), Now).Count(i => i.Issue == "No runs recorded"));
        Assert.Empty(RuleRuns.Check([new(rule)], [], TimeSpan.FromDays(7), Now));
        Assert.Empty(RuleRuns.Check([new(rule)], [other with { First = Now.AddHours(-1) }], TimeSpan.FromDays(7), Now));
    }

    [Fact]
    public void Entities_that_alerts_lack_are_a_note()
    {
        var issue = Assert.Single(RuleRuns.Check([new(Make.Scheduled("a", "Rule"))], [new("a", Now.AddDays(-7), Now, null, null, 0, null, 1)], TimeSpan.FromDays(7), Now));
        Assert.Equal((HealthLevel.Info, "Alerts of the last 7 days lack 1 entity, because what the query returned did not fit the entity mapping."), (issue.Level, issue.Detail));
    }

    [Theory]
    [InlineData("")]
    [InlineData("""["other","2026-12-20T01:02:03Z"]""")]
    public async Task Nothing_is_concluded_from_a_part_of_the_records(string row)
    {
        var http = new FakeHttp(_ => Make.Json($$$"""{"tables":[{"columns":[{"name":"RuleId","type":"string"},{"name":"First","type":"datetime"}],"rows":[{{{row}}}]}],"error":{"message":"Too much data."}}"""));
        var list = await RuleRuns.ReadAsync(new KqlClient(Make.Api(http), _ => Task.FromResult("ws"), TimeProvider.System), TimeSpan.FromDays(7), default);

        // A rule that is missing from it may have run all the same.
        var quiet = Make.Scheduled("quiet", "Quiet").With("lastModifiedUtc", "2026-12-01T00:00:00Z");
        Assert.Empty(RuleRuns.Check([new(quiet)], list.Runs, TimeSpan.FromDays(7), Now));
        Assert.Contains("Too much data.", list.Warning);
        Assert.Contains("shorter period", list.Warning);
        Assert.DoesNotContain("Auditing", list.Warning);
    }

    [Fact]
    public async Task Query_is_one_that_the_tool_itself_finds_nothing_wrong_with()
    {
        var http = new FakeHttp(_ => Make.Json("""{"tables":[{"columns":[{"name":"RuleId","type":"string"},{"name":"First","type":"datetime"},{"name":"LastSuccess","type":"datetime"},{"name":"Missed","type":"long"}],"rows":[["r-1","2026-12-20T01:02:03.4567Z",null,3]]}]}"""));
        var list = await RuleRuns.ReadAsync(new KqlClient(Make.Api(http), _ => Task.FromResult("ws"), TimeProvider.System), TimeSpan.FromDays(7), default);
        Assert.Null(list.Warning);
        Assert.Equal(("r-1", 3, null, 2), (Assert.Single(list.Runs).RuleId, list.Runs[0].Missed, list.Runs[0].LastSuccess, list.Runs[0].First.Minute));
        Assert.Equal("P7D", (string)http.Requests[0].Json["timespan"]!);
        Assert.Empty(KqlAnalysis.Run((string)http.Requests[0].Json["query"]!).Issues);
    }
}

public sealed class DefenderClientTests
{
    [Fact]
    public void Health_finds_detections_that_do_not_detect()
    {
        var mapped = Make.Detection("ok");
        mapped["detectionAction"]!["alertTemplate"]!["entityMappings"] = new JsonObject { ["hosts"] = new JsonArray(new JsonObject { ["deviceIdColumn"] = "DeviceId" }) };
        JsonObject Rule(string id, string status = "enabled", string? query = null)
        {
            var rule = mapped.CloneObject();
            (rule["id"], rule["displayName"], rule["status"]) = (id, id, status);
            rule["queryCondition"]!["queryText"] = query ?? (string)rule["queryCondition"]!["queryText"]!;
            return rule;
        }

        var issues = RuleHealth.Check(new[]
        {
            Rule("fine"), Rule("later", "somethingNew"), Rule("off", "disabled"), Rule("empty", query: " "), Rule("broken", "autoDisabled"),
            Rule("old", query: "AADSignInEventsBeta | project Timestamp, ReportId"),
            Rule("short", query: "DeviceEvents | where Timestamp > ago(14d) | summarize count() by DeviceId"), Make.Detection("bare", "bare"),
        }.Select(r => new DetectionRule(r)));

        Assert.Equal(
            [("broken", HealthLevel.Critical, "AUTO DISABLED"), ("empty", HealthLevel.Critical, "No query"), ("off", HealthLevel.Warning, "Disabled"), ("old", HealthLevel.Warning, "Replaced table"), ("short", HealthLevel.Warning, "Lookback too short"), ("bare", HealthLevel.Info, "No entity mappings")],
            issues.Select(i => (i.RuleId, i.Level, i.Issue)));
    }

    [Theory]
    [InlineData(new[] { 504, 404 }, null)] // The first one did go through.
    [InlineData(new[] { 404 }, null)]
    [InlineData(new[] { 403 }, "HTTP 403")]
    public async Task Detection_that_is_gone_counts_as_deleted(int[] answers, string? error)
    {
        var next = 0;
        var client = new DefenderClient(Make.Api(new FakeHttp(_ => Make.Json("""{"error":{"code":"x","message":"y"}}""", (System.Net.HttpStatusCode)answers[next++]))));
        var failure = await Record.ExceptionAsync(() => client.DeleteAsync("a", default));
        Assert.Equal(error is null, failure is null);
        Assert.Contains(error ?? "", failure?.Message ?? "");
        Assert.Equal(answers.Length, next);
    }

    [Fact]
    public async Task List_follows_every_page()
    {
        var http = new FakeHttp(r => Make.Json(r.Url.Query.Length == 0
            ? $$"""{"value":[{{Make.Detection("b", "B").ToText()}}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/security/rules/detectionRules?$skiptoken=2"}"""
            : $$"""{"value":[{{Make.Detection("a", "A").ToText()}}]}"""));

        Assert.Equal(["a", "b"], (await new DefenderClient(Make.Api(http)).ListAsync(default)).Select(r => r.Id));
    }

    [Theory]
    [InlineData(true, "enabled")]
    [InlineData(false, "disabled")]
    public async Task Switching_patches_status_and_never_isEnabled(bool enabled, string status)
    {
        var http = new FakeHttp(_ => Make.Json("{}"));
        await new DefenderClient(Make.Api(http)).SetEnabledAsync("det/1", enabled, default);

        var request = Assert.Single(http.Requests);
        Assert.Equal(HttpMethod.Patch, request.Method);
        Assert.Equal("/v1.0/security/rules/detectionRules/det%2F1", request.Url.AbsolutePath);
        Assert.Equal($$"""{"status":"{{status}}"}""", request.Body);
    }

    [Fact]
    public async Task Create_sends_the_id_and_drops_read_only_properties()
    {
        var http = new FakeHttp(_ => Make.Json("{}", HttpStatusCode.Created));
        await new DefenderClient(Make.Api(http)).CreateAsync(Make.Detection(), default);

        Assert.Equal("det-1", (string)http.Requests[0].Json["id"]!);
        Assert.False(http.Requests[0].Json.ContainsKey("createdBy"));
    }
}

public sealed class MigrationTests
{
    private static MigrationAssessment Assess(JsonObject rule) => Migration.Assess(new AlertRule(rule), []);

    [Fact]
    public void Simple_rule_is_ready_but_platform_gaps_are_still_listed()
    {
        var result = Assess(Make.Scheduled());

        Assert.Equal("ready", result.Verdict);
        Assert.Contains(result.Gaps, g => g.Title == "MITRE ATT&CK page");
        Assert.Contains(result.Gaps, g => g.Title == "Automation rules");
        Assert.Contains(result.Gaps, g => g.Title == "Lookback" && g.Detail.Contains("Graph v1.0 has no lookback setting"));
    }

    [Fact]
    public void Differences_that_change_detection_need_work()
    {
        var titles = Assess(Make.Scheduled()
            .With("triggerThreshold", 10).With("suppressionEnabled", true)
            .With("incidentConfiguration", new JsonObject { ["createIncident"] = false })
            .With("entityMappings", new JsonArray(new JsonObject { ["entityType"] = "Account", ["fieldMappings"] = new JsonArray(new JsonObject { ["identifier"] = "FullName", ["columnName"] = "User" }) })))
            .Gaps.Where(g => g.Level == GapLevel.Manual).Select(g => g.Title);

        Assert.Equal(["Alert threshold", "Alerts without incidents", "Suppression", "Entity mapping"], titles);
    }

    /// <param name="fields">Pairs of an identifier and a column.</param>
    /// <param name="mapped">What the converted detection maps, or null when the entity is lost.</param>
    [Theory]
    [InlineData("Account", "FullName=User,Name=UserName,UPNSuffix=Domain", """{"accounts":[{"nameColumn":"UserName","upnSuffixColumn":"Domain"}]}""", "Defender has no place for Account FullName (User). The entity is still identified by Name (UserName) and UPNSuffix (Domain).")]
    [InlineData("Account", "FullName=UserPrincipalName", """{"accounts":[{"upnColumn":"UserPrincipalName"}]}""", null)]
    [InlineData("Account", "FullName=User", null, "The Account entity is left out, because Defender has no place for FullName (User). Map the user's name")]
    [InlineData("Account", "FullName=User,UPNSuffix=Domain", null, "The Account entity is left out")]
    [InlineData("Host", "FullName=DeviceName", """{"hosts":[{"nameColumn":"DeviceName"}]}""", null)]
    [InlineData("Host", "FullName=DeviceName,HostName=Short", """{"hosts":[{"nameColumn":"Short"}]}""", null)]
    [InlineData("FileHash", "Algorithm=Kind,Value=FileSHA256", """{"files":[{"sha256Column":"FileSHA256"}]}""", null)]
    [InlineData("FileHash", "Algorithm=Kind,Value=MD5", null, "It takes SHA-1 and SHA-256 hashes")]
    [InlineData("Process", "CommandLine=Cmd", null, "It identifies a process by the hash of its file.")]
    public void Entity_only_needs_work_when_it_would_be_lost(string type, string fields, string? mapped, string? gap)
    {
        var rule = Make.Scheduled(query: "T | where x").With("entityMappings", new JsonArray(new JsonObject
        {
            ["entityType"] = type,
            ["fieldMappings"] = new JsonArray([.. fields.Split(',').Select(f => (JsonNode)new JsonObject { ["identifier"] = f.Split('=')[0], ["columnName"] = f.Split('=')[1] })]),
        }));

        var result = Assess(rule);
        Assert.Equal(mapped is null ? "needs changes" : "ready", result.Verdict);
        var reported = result.Gaps.Where(g => g.Title.StartsWith("Entity", StringComparison.Ordinal)).ToList();
        Assert.Equal(gap is null ? 0 : 1, reported.Count);
        Assert.All(reported, g => Assert.Contains(gap!, g.Detail));

        var document = Migration.Scaffold(new AlertRule(rule));
        Assert.Equal(mapped, document.Body.Obj("detectionAction", "alertTemplate", "entityMappings") is { } entities ? entities.ToText() : null);
        Assert.DoesNotContain(RuleValidator.Validate(document), f => f.IsError);
    }

    [Theory]
    [InlineData("DeviceEvents", "PT1H", "P14D", "needs changes", "Defender gives it 4 hours, which cannot be changed for Defender XDR tables. This query counts or compares events over time, so its result would change. Every 24 hours it gets 30 days.")]
    [InlineData("DeviceEvents", "PT1H", "P1D", "needs changes", "Every 12 hours it gets 2 days.")]
    [InlineData("DeviceEvents", "PT1H", "PT5H", "needs changes", "Every 3 hours it gets 12 hours.")]
    [InlineData("DeviceEvents", "PT1H", "PT4H", "ready", "Defender gives it 4 hours")]
    [InlineData("DeviceEvents", "P1D", "P14D", "ready", "Defender gives it 30 days")]
    [InlineData("SigninLogs", "PT1H", "P14D", "needs changes", "so set it to 14 days in the Defender portal")]
    [InlineData("SigninLogs", "PT1H", "PT1H", "ready", "Defender picks a default")]
    public void Rule_that_would_read_less_in_defender_is_not_ready(string table, string frequency, string period, string verdict, string detail)
    {
        var result = Assess(Make.Scheduled(query: $"{table} | summarize count() by x").With("queryFrequency", frequency).With("queryPeriod", period));

        Assert.Equal(verdict, result.Verdict);
        var gap = Assert.Single(result.Gaps, g => g.Title == "Lookback");
        Assert.Contains(detail, gap.Detail);
        Assert.Equal(verdict == "ready" ? GapLevel.Info : GapLevel.Manual, gap.Level);
    }

    [Theory]
    [InlineData("DeviceEvents | where ActionType == 'x'", "ready")]
    [InlineData("SigninLogs | where ResultType == 0", "ready")]
    [InlineData("let known = DeviceEvents | distinct FileName; DeviceEvents | where FileName !in (known)", "needs changes")]
    public void Query_that_looks_at_each_event_by_itself_does_not_depend_on_the_lookback(string query, string verdict) =>
        Assert.Equal(verdict, Assess(Make.Scheduled(query: query).With("queryFrequency", "PT1H").With("queryPeriod", "P1D")).Verdict);

    [Theory]
    [InlineData("#DONT_CORR# Finds things.", "Finds things.", GapLevel.Manual)]
    [InlineData("#dont_corr#Finds things.", "Finds things.", GapLevel.Manual)]
    [InlineData("#INC_CORR#  Finds things.", "Finds things.", null)]
    [InlineData("Finds things.", "Finds things.", GapLevel.Info)]
    [InlineData("#DONT_CORR#", null, GapLevel.Manual)]
    public void Correlation_tag_is_not_shown_in_alerts_and_not_lost_in_silence(string description, string? kept, GapLevel? level)
    {
        var rule = Make.Scheduled(name: "Odd").With("description", description);

        Assert.Equal(level, Assess(rule).Gaps.SingleOrDefault(g => g.Title == "Incident correlation")?.Level);
        var document = Migration.Scaffold(new AlertRule(rule));
        Assert.Equal(kept, document.Body.Str("description"));
        Assert.Equal(kept ?? "Odd", document.Body.Str("detectionAction", "alertTemplate", "description"));
        Assert.DoesNotContain(RuleValidator.Validate(document), f => f.Message.Contains("_CORR#"));
    }

    [Theory]
    [InlineData("Persistence", false)]
    [InlineData("Persistence,Execution", true)]
    public void Several_tactics_are_mentioned(string tactics, bool mentioned) =>
        Assert.Equal(mentioned, Assess(Make.Scheduled().With("tactics", tactics.Split(',').ToJsonArray())).Gaps.Any(g => g.Title == "Several tactics"));

    [Fact]
    public void Rule_on_a_saved_function_needs_changes()
    {
        var result = Assess(Make.Scheduled(query: "imAuthentication | where x"));
        Assert.Equal("needs changes", result.Verdict);
        Assert.StartsWith("The query uses imAuthentication, saved in the Sentinel workspace.", Assert.Single(result.Gaps, g => g.Title == "Saved functions").Detail);
        Assert.Equal("ready", Assess(Make.Scheduled(query: "_Im_Authentication | where x")).Verdict);
    }

    [Fact]
    public void Rule_that_depends_on_sentinels_copy_of_a_defender_table_needs_changes()
    {
        var result = Assess(Make.Scheduled(query: "DeviceEvents | where AdditionalFields.Name == 'x'"));
        Assert.Equal("needs changes", result.Verdict);
        Assert.Contains("AdditionalFields in DeviceEvents is text there.", Assert.Single(result.Gaps, g => g.Title == "Table differences").Detail);

        // The draft keeps the query, so checking it has to say so again.
        var draft = Migration.Scaffold(new AlertRule(Make.Scheduled(query: "DeviceEvents | where AdditionalFields.Name == 'x'")));
        Assert.Contains(RuleValidator.Validate(draft), f => !f.IsError && f.Message.Contains("AdditionalFields in DeviceEvents is text there."));
        Assert.DoesNotContain(Assess(Make.Scheduled(query: "DeviceEvents | where TimeGenerated > ago(1h)")).Gaps, g => g.Title == "Table differences");
    }

    [Theory]
    [InlineData("SigninLogs | where User in (_GetWatchlist('vip') | project SearchKey)", "PT1H", "the query uses _GetWatchlist, and no watchlist")]
    [InlineData("SigninLogs | where User in (MyPeople() | project Name)", "PT1H", "the query uses MyPeople, and no watchlist")]
    [InlineData("SigninLogs | where _ResourceId has 'x'", "PT0S", null)]
    [InlineData("let _clean = (s:string) { trim(' ', s) }; SigninLogs | extend A = _clean(User)", "PT0S", null)]
    public void Continuous_rule_with_a_watchlist_runs_hourly(string query, string frequency, string? reason)
    {
        var rule = Make.Scheduled(query: query).With("eventGroupingSettings", new JsonObject { ["aggregationKind"] = "AlertPerResult" });
        rule["kind"] = "NRT";
        var document = Migration.Scaffold(new AlertRule(rule));
        Assert.Equal(frequency, document.Body.Str("schedule", "frequency"));
        Assert.Equal(reason is null ? "ready" : "needs changes", Assess(rule).Verdict);
        if (reason is not null)
        {
            Assert.Contains(reason, Assert.Single(Assess(rule).Gaps, g => g.Title == "Not eligible for continuous detection").Detail);
            document.Body["schedule"]!["frequency"] = "PT0S";
            Assert.Contains(RuleValidator.Validate(document), f => f.IsError && f.Message.Contains(reason));
        }
    }

    [Theory]
    [InlineData("NRT", null, true)]
    [InlineData("NRT", "SingleAlert", true)]
    [InlineData("NRT", "AlertPerResult", false)]
    [InlineData("Scheduled", "SingleAlert", false)]
    public void Continuous_rule_that_makes_one_alert_needs_changes(string kind, string? grouping, bool reported)
    {
        var rule = Make.Scheduled().With("eventGroupingSettings", grouping is null ? null : new JsonObject { ["aggregationKind"] = grouping });
        rule["kind"] = kind;
        Assert.Equal(reported, Assess(rule).Gaps.Any(g => g is { Title: "One alert for all results", Level: GapLevel.Manual }));
    }

    [Fact]
    public void Ready_made_entities_are_not_lost_in_silence()
    {
        var result = Assess(Make.Scheduled().With("sentinelEntitiesMappings", new JsonArray(new JsonObject { ["columnName"] = "Entities" })));
        Assert.Equal("needs changes", result.Verdict);
        Assert.Contains("from the column Entities,", Assert.Single(result.Gaps, g => g.Title == "Ready-made entities").Detail);
    }

    [Fact]
    public void Kinds_without_a_query_are_not_eligible()
    {
        var fusion = new JsonObject { ["name"] = "f", ["kind"] = "Fusion", ["properties"] = new JsonObject { ["displayName"] = "Fusion" } };

        Assert.Equal("not eligible", Assess(fusion).Verdict);
        Assert.Throws<WorkbenchException>(() => Migration.Scaffold(new AlertRule(fusion)));
    }

    [Theory]
    [InlineData("SigninLogs | where x", "PT30M", "PT30M")]
    [InlineData("DeviceEvents | where x", "PT30M", "PT1H")]
    [InlineData("DeviceEvents | where x", "PT6H", "PT3H")]
    [InlineData("DeviceEvents | where x", "P1D", "P1D")]
    public void Frequency_is_kept_or_rounded_to_what_defender_allows(string query, string sentinel, string defender) =>
        Assert.Equal(defender, Migration.Scaffold(new AlertRule(Make.Scheduled(query: query).With("queryFrequency", sentinel))).Body.Str("schedule", "frequency"));

    [Fact]
    public void Scaffold_is_disabled_valid_and_maps_entities()
    {
        var rule = Make.Scheduled(name: "Odd sign-in").With("techniques", new JsonArray("T1078"))
            .With("entityMappings", new JsonArray(new JsonObject { ["entityType"] = "IP", ["fieldMappings"] = new JsonArray(new JsonObject { ["identifier"] = "Address", ["columnName"] = "IPAddress" }) }));

        var document = Migration.Scaffold(new AlertRule(rule));

        Assert.Equal((string)rule["name"]!, document.Id);
        Assert.Equal("disabled", document.Body.Str("status"));
        Assert.Equal("""{"ips":[{"addressColumn":"IPAddress"}]}""", document.Body.Obj("detectionAction", "alertTemplate", "entityMappings").ToText());
        Assert.Equal("""[{"tactic":"Persistence","techniques":[{"technique":"T1078"}]}]""", document.Body.Arr("detectionAction", "alertTemplate", "tactics").ToText());
        Assert.DoesNotContain(RuleValidator.Validate(document), f => f.IsError);
    }

    [Fact]
    public void Sub_techniques_go_under_their_technique()
    {
        // T1110 is listed by both, and T1078.004 arrives without its parent, as published rules do.
        var rule = Make.Scheduled().With("techniques", new JsonArray("T1110")).With("subTechniques", new JsonArray("T1110.003", "T1110.001", "T1078.004"));

        var document = Migration.Scaffold(new AlertRule(rule));

        Assert.Equal("""[{"tactic":"Persistence","techniques":[{"technique":"T1110","subTechniques":["T1110.003","T1110.001"]},{"technique":"T1078","subTechniques":["T1078.004"]}]}]""",
            document.Body.Arr("detectionAction", "alertTemplate", "tactics").ToText());
        Assert.Empty(RuleValidator.Validate(document));
        Assert.DoesNotContain(Assess(rule).Gaps, g => g.Title == "MITRE techniques");
    }

    [Theory]
    [InlineData("InitialAccess,CredentialAccess", "Add each one under InitialAccess or CredentialAccess.")]
    [InlineData("", "Add a tactic")]
    public void Techniques_that_cannot_be_paired_are_reported_and_never_guessed(string tactics, string advice)
    {
        var rule = Make.Scheduled().With("tactics", tactics.Split(',', StringSplitOptions.RemoveEmptyEntries).ToJsonArray()).With("techniques", new JsonArray("T1078")).With("subTechniques", new JsonArray("T1110.003"));

        var result = Assess(rule);

        var gap = Assert.Single(result.Gaps, g => g.Title == "MITRE techniques");
        Assert.Equal(("needs changes", GapLevel.Manual), (result.Verdict, gap.Level));
        Assert.Contains("T1078, T1110.003 are left out", gap.Detail);
        Assert.EndsWith(advice, gap.Detail.Replace("Add a tactic, then add them under it.", "Add a tactic"));
        Assert.DoesNotContain("T1078", Migration.Scaffold(new AlertRule(rule)).Body.ToText());
    }

    [Fact]
    public void Sub_technique_in_the_wrong_place_is_a_warning()
    {
        var detection = Make.Detection();
        detection["detectionAction"]!["alertTemplate"]!["tactics"] = JsonNode.Parse("""[{"tactic":"Execution","techniques":[{"technique":"T1059.001"}]}]""");
        var finding = Assert.Single(RuleValidator.Validate(Make.Live(detection).Document));
        Assert.False(finding.IsError);
        Assert.Contains("under 'technique: T1059'", finding.Message);
    }

    [Theory]
    [InlineData("SigninLogs | project TimeGenerated", "PT0S")]
    [InlineData("SigninLogs | join AuditLogs on Id", "PT1H")]
    [InlineData("// note\nSigninLogs | project TimeGenerated", "PT1H")]
    [InlineData("let a = AuditLogs | project Id; SigninLogs | where Id in (a)", "PT1H")]
    [InlineData("let a = SigninLogs | project Id; SigninLogs | where Id in (a) and Table != 'AuditLogs'", "PT0S")]
    public void Nrt_becomes_continuous_only_when_the_query_qualifies(string query, string frequency)
    {
        var rule = Make.Scheduled(query: query);
        rule["kind"] = "NRT";
        Assert.Equal(frequency, Migration.Scaffold(new AlertRule(rule)).Body.Str("schedule", "frequency"));
    }

    [Fact]
    public void Existing_detection_is_matched_by_query()
    {
        var detection = Make.Detection();
        detection["queryCondition"]!["queryText"] = "SigninLogs  \r\n| project TimeGenerated, IPAddress\r\n";
        Assert.Equal("det-1", Migration.Assess(new AlertRule(Make.Scheduled()), [new DetectionRule(detection)]).MatchingDetectionId);

        // The ID stays when the name and the query were changed, and it wins over another detection with the same name.
        var converted = Make.Detection("RULE-1", "Renamed");
        var found = Migration.Assess(new AlertRule(Make.Scheduled("rule-1")), [new DetectionRule(detection), new DetectionRule(converted)]);
        Assert.Equal(("RULE-1", true), (found.MatchingDetectionId, found.BothOn));
        Assert.False(Migration.Assess(new AlertRule(Make.Scheduled("rule-1", enabled: false)), [new DetectionRule(converted)]).BothOn);
        Assert.False(Migration.Assess(new AlertRule(Make.Scheduled("rule-1")), [new DetectionRule(Make.Detection("rule-1", status: "disabled"))]).BothOn);
    }
}

public sealed class IncidentClientTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);

    private sealed class FixedTime : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private static IncidentClient Client(FakeHttp http) => new(Make.Api(http), new FixedTime());

    [Fact]
    public async Task Filters_become_an_escaped_odata_query()
    {
        var http = new FakeHttp(_ => Make.Json("""{"value":[]}"""));
        await Client(http).ListAsync(new IncidentFilter("HIGH", "inprogress", "o'neil@example.com", TimeSpan.FromHours(24), 20), default);

        var query = Uri.UnescapeDataString(http.Requests[0].Url.Query);
        Assert.Equal("?$top=20&$filter=severity eq 'high' and status eq 'inProgress' and createdDateTime ge 2026-12-25T12:00:00Z and assignedTo eq 'o''neil@example.com'", query);
    }

    [Fact]
    public async Task Open_incidents_are_put_together_from_each_status()
    {
        static string Item(string id, string day) => $$"""{"id":"{{id}}","createdDateTime":"2026-12-{{day}}T00:00:00Z"}""";
        var http = new FakeHttp(r => Uri.UnescapeDataString(r.Url.Query) switch
        {
            var q when q.Contains("'active'") => Make.Json($$"""{"value":[{{Item("a", "25")}},{{Item("moved", "24")}},{{Item("b", "21")}}]}"""),
            var q when q.Contains("'inProgress'") => Make.Json($$"""{"value":[{{Item("moved", "24")}},{{Item("c", "23")}}]}"""),
            _ => Make.Json("""{"error":{"code":"BadRequest","message":"Unknown status."}}""", HttpStatusCode.BadRequest),
        });

        var open = await Client(http).ListAsync(new IncidentFilter(Severity: "high", Status: "Open", Limit: 3), default);

        Assert.Equal(["a", "moved", "c"], open.Items.Select(i => i.Str("id")));
        Assert.Equal(3, http.Requests.Count);
        Assert.All(http.Requests, r => Assert.Contains("severity eq 'high' and status eq '", Uri.UnescapeDataString(r.Url.Query)));

        // A fault with the others is not an empty list.
        var broken = new FakeHttp(_ => Make.Json("""{"error":{"code":"BadRequest","message":"No."}}""", HttpStatusCode.BadRequest));
        await Assert.ThrowsAsync<ApiException>(() => Client(broken).ListAsync(new IncidentFilter(Status: "open"), default));
        Assert.Contains("Use one of: open, active,", (await Assert.ThrowsAsync<WorkbenchException>(() => Client(http).ListAsync(new IncidentFilter(Status: "opne"), default))).Message);
    }

    [Fact]
    public async Task Unassigned_filter_and_limit_work_across_pages()
    {
        var http = new FakeHttp(r => Make.Json(r.Url.Query.Contains("skip")
            ? """{"value":[{"id":"3"},{"id":"4"}]}"""
            : """{"value":[{"id":"1","assignedTo":"x"},{"id":"2","assignedTo":null}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/security/incidents?$skip=2"}"""));

        var list = await Client(http).ListAsync(new IncidentFilter(Owner: "none", Limit: 2), default);

        Assert.Equal(["2", "3"], list.Items.Select(i => i.Str("id")));
        Assert.Null(list.Warning("incidents"));
        Assert.StartsWith("?$top=50", Uri.UnescapeDataString(http.Requests[0].Url.Query));
    }

    [Fact]
    public async Task Search_for_unassigned_incidents_stops_in_time_and_keeps_what_it_found()
    {
        // A busy tenant: page after page of incidents that already have an owner, with one that does not on the first page.
        var page = 0;
        var http = new FakeHttp(_ =>
        {
            page++;
            var items = Enumerable.Range(0, 50).Select(i => (JsonNode)new JsonObject { ["id"] = $"{page}-{i}", ["assignedTo"] = page == 1 && i == 7 ? null : "sam@example.com" });
            return Make.Json(new JsonObject { ["value"] = new JsonArray([.. items]), ["@odata.nextLink"] = $"https://graph.microsoft.com/v1.0/security/incidents?$skip={page * 50}" }.ToText());
        });

        var list = await Client(http).ListAsync(new IncidentFilter(Owner: "NONE"), default);

        Assert.Equal("1-7", Assert.Single(list.Items).Str("id"));
        Assert.InRange(http.Requests.Count, 40, 41);
        Assert.Contains("Only the newest 2,000 incidents were checked", list.Warning("incidents"));
    }

    [Fact]
    public async Task Alerts_use_alerts_v2()
    {
        var http = new FakeHttp(_ => Make.Json("""{"value":[]}"""));
        await Client(http).ListAlertsAsync(new IncidentFilter(Status: "new"), default);
        Assert.Equal("/v1.0/security/alerts_v2", http.Requests[0].Url.AbsolutePath);
    }

    [Fact]
    public async Task Closing_sends_status_classification_and_reason()
    {
        var http = new FakeHttp(_ => Make.Json("{}"));
        await Client(http).UpdateAsync("7", new IncidentUpdate(Status: "resolved", Classification: "falsepositive", Determination: "notMalicious", ResolvingComment: "Scanner"), null, default);

        Assert.Equal(HttpMethod.Patch, http.Requests[0].Method);
        Assert.Equal("""{"status":"resolved","classification":"falsePositive","determination":"notMalicious","resolvingComment":"Scanner"}""", http.Requests[0].Body);
    }

    [Fact]
    public async Task Clearing_the_owner_sends_null()
    {
        var http = new FakeHttp(_ => Make.Json("{}"));
        await Client(http).UpdateAsync("7", new IncidentUpdate(Unassign: true), null, default);
        Assert.Equal("""{"assignedTo":null}""", http.Requests[0].Body);
    }

    [Theory]
    [InlineData("""{"assignedTo":"sam@example.com","status":"active","classification":"unknown"}""", "the owner is now sam@example.com")]
    [InlineData("""{"status":"inProgress","classification":"truePositive","determination":"compromisedAccount"}""", "the status is now in progress, the classification is now true positive, the determination is now compromised account")]
    [InlineData("""{"assignedTo":"","status":"active","determination":"unknown","lastUpdateDateTime":"2026-12-26T09:00:00Z","severity":"high"}""", null)]
    public async Task Work_done_by_someone_else_is_not_overwritten(string now, string? changes)
    {
        var http = new FakeHttp(_ => Make.Json(now));
        var update = Client(http).UpdateAsync("7", new IncidentUpdate(AssignedTo: "alex@example.com"), new IncidentState(null, "active", "unknown", null), default);
        if (changes is null)
        {
            await update;
            Assert.Equal([HttpMethod.Get, HttpMethod.Patch], http.Requests.Select(r => r.Method));
            return;
        }

        var error = await Assert.ThrowsAsync<IncidentChangedException>(() => update);
        Assert.Equal($"Nothing was saved, because incident 7 was changed after you opened it: {changes}.", error.Message);
        Assert.Equal(HttpMethod.Get, Assert.Single(http.Requests).Method);
    }

    [Theory]
    [InlineData("truePositive", "phishing", "falsePositive", null, "unknown")]
    [InlineData("truePositive", "phishing", "falsePositive", "notMalicious", "notMalicious")]
    [InlineData("truePositive", "phishing", "TruePositive", null, null)]
    [InlineData("unknown", "unknown", "falsePositive", null, null)]
    public async Task Determination_of_the_old_classification_does_not_stay(string was, string cause, string now, string? given, string? sent)
    {
        var http = new FakeHttp(_ => Make.Json($$"""{"classification":"{{was}}","determination":"{{cause}}"}"""));
        await Client(http).UpdateAsync("7", new IncidentUpdate(Classification: now, Determination: given), new IncidentState(null, null, was, cause), default);
        Assert.Equal(sent, http.Requests[^1].Json.Str("determination"));
    }

    [Theory]
    [InlineData("sam@example.com", "unknown", "unknown", "alex@example.com", null, null, "assigned to sam@example.com")]
    [InlineData("sam@example.com", "truePositive", "phishing", "alex@example.com", "falsePositive", null, "assigned to sam@example.com and classified as true positive, phishing")]
    [InlineData(null, "truePositive", "phishing", null, "truePositive", "malware", "classified as true positive, phishing")]
    [InlineData(null, "truePositive", "unknown", null, "truePositive", "malware", null)]
    [InlineData("Sam@example.com", "truePositive", "phishing", "sam@example.com", "truePositive", "phishing", null)]
    [InlineData(null, null, null, "alex@example.com", "truePositive", "malware", null)]
    public void Only_a_decision_that_would_change_is_asked_about(string? owner, string? classification, string? determination, string? newOwner, string? newClassification, string? newDetermination, string? decided) =>
        Assert.Equal(decided, new IncidentState(owner, "active", classification, determination).ReplacedBy(new IncidentUpdate(AssignedTo: newOwner, Classification: newClassification, Determination: newDetermination)));

    [Theory]
    [InlineData("https://graph.microsoft.com/v1.0/security/incidents/7/alerts?$skip=2", "a,b,c,d")]
    [InlineData("", "a,b")]
    [InlineData(null, "a,b")]
    public async Task Alerts_of_a_large_incident_are_read_to_the_end(string? link, string expected)
    {
        // OData can split a list inside an answer too: https://docs.oasis-open.org/odata/odata-json-format/v4.01/odata-json-format-v4.01.html, 4.5.5.
        var http = new FakeHttp(r => Make.Json(r.Url.Query switch
        {
            "?$skip=2" => """{"value":[{"id":"c"}],"@odata.nextLink":"https://graph.microsoft.com/v1.0/security/incidents/7/alerts?$skip=3"}""",
            "?$skip=3" => """{"value":[{"id":"d"},{"id":"b"}]}""",
            _ => new JsonObject { ["id"] = "7", ["alerts"] = JsonNode.Parse("""[{"id":"a"},{"id":"b"}]"""), ["alerts@odata.nextLink"] = link }.ToText(),
        }));
        var incident = await Client(http).GetAsync("7", default);
        Assert.Equal(expected, string.Join(',', incident.Arr("alerts")!.Select(a => a.Str("id"))));
        Assert.False(incident.ContainsKey("alerts@odata.nextLink"));
    }

    [Fact]
    public async Task Rest_of_the_alerts_that_cannot_be_read_is_an_error()
    {
        var http = new FakeHttp(r => r.Url.Query.Contains("skip") ? Make.Error(HttpStatusCode.Forbidden)
            : Make.Json("""{"id":"7","alerts":[{"id":"a"}],"alerts@odata.nextLink":"https://graph.microsoft.com/v1.0/x?$skip=1"}"""));
        await Assert.ThrowsAsync<ApiException>(() => Client(http).GetAsync("7", default));
    }

    [Fact]
    public async Task Comment_carries_the_required_type()
    {
        var http = new FakeHttp(_ => Make.Json("{}"));
        await Client(http).CommentAsync("7", "Checked", default);
        Assert.Equal("/v1.0/security/incidents/7/comments", http.Requests[^1].Url.AbsolutePath);
        Assert.Equal("microsoft.graph.security.alertComment", (string)http.Requests[^1].Json["@odata.type"]!);
    }

    [Fact]
    public async Task Bad_values_fail_before_any_call()
    {
        var http = new FakeHttp(_ => Make.Json("{}"));
        await Assert.ThrowsAsync<WorkbenchException>(() => Client(http).ListAsync(new IncidentFilter(Severity: "critical"), default));
        await Assert.ThrowsAsync<WorkbenchException>(() => Client(http).UpdateAsync("7", new IncidentUpdate(Status: "redirected"), null, default));
        await Assert.ThrowsAsync<WorkbenchException>(() => Client(http).UpdateAsync("7", new IncidentUpdate(), null, default));
        Assert.Empty(http.Requests);
    }
}

public sealed class EvidenceTests
{
    private static JsonObject Incident(params string[] alerts) =>
        JsonNode.Parse($$"""{"alerts":[{{string.Join(',', alerts.Select(a => $$"""{"evidence":[{{a}}]}"""))}}]}""")!.AsObject();

    [Fact]
    public void Same_item_in_several_alerts_is_listed_once_with_its_worst_verdict()
    {
        const string Ip = """{"@odata.type":"#microsoft.graph.security.ipEvidence","ipAddress":"203.0.113.24","verdict":"VERDICT","roles":["ROLE"]}""";
        var evidence = Evidence.From(Incident(
            Ip.Replace("VERDICT", "unknown").Replace("ROLE", "source"),
            Ip.Replace("VERDICT", "malicious").Replace("ROLE", "attacker") + "," + Ip.Replace("VERDICT", "suspicious").Replace("ROLE", "contextual")));

        var item = Assert.Single(evidence);
        Assert.Equal(("IP address", "203.0.113.24", "malicious", 2), (item.Type, item.Name, item.Verdict, item.Alerts));
        Assert.Equal(["source", "attacker"], item.Roles);
    }

    [Fact]
    public void Worst_verdict_comes_first_and_new_verdicts_are_kept()
    {
        var evidence = Evidence.From(Incident(string.Join(',', new[] { "noThreatsFound", "somethingNew", "suspicious", "malicious" }
            .Select(v => $$"""{"@odata.type":"#microsoft.graph.security.urlEvidence","url":"https://{{v}}.example","verdict":"{{v}}"}"""))));
        Assert.Equal(["malicious", "suspicious", "somethingNew", "noThreatsFound"], evidence.Select(e => e.Verdict));
    }

    [Theory]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.userEvidence","userAccount":{"accountName":"sam","domainName":"EXAMPLE","userPrincipalName":null}}""", "User", "EXAMPLE\\sam", null)]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.userEvidence","userAccount":{"accountName":"sam","userPrincipalName":"sam@example.com"}}""", "User", "sam@example.com", null)]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.deviceEvidence","deviceDnsName":null,"hostName":"ws-1","osPlatform":"Windows11","riskScore":"high"}""", "Device", "ws-1", "Windows11, high risk")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.fileEvidence","fileDetails":{"fileName":"a.docm","sha256":"0f0f"}}""", "File", "a.docm", "0f0f")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.processEvidence","imageFile":{"fileName":"cmd.exe"},"processCommandLine":"cmd /c dir"}""", "Process", "cmd.exe", "cmd /c dir")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.analyzedMessageEvidence","subject":"Invoice","p2Sender":{"emailAddress":"a@evil.example"},"recipientEmailAddress":"sam@example.com"}""", "Email", "Invoice", "From a@evil.example to sam@example.com")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.registryValueEvidence","registryHive":"HKLM","registryKey":"Run","registryValueName":"x","registryValue":"y"}""", "Registry value", "HKLM\\Run", "x = y")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.mailClusterEvidence","query":"subject:x","emailCount":12}""", "Email cluster", "subject:x", "12 emails")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.kubernetesPodEvidence","name":"pod-1"}""", "Kubernetes pod", "pod-1", null)]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.brandNewEvidence"}""", "Brand new", "Name not given", null)]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.kubernetesSecretEvidence","name":"db","namespace":{"name":"prod"}}""", "Kubernetes secret", "db", "prod")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.kubernetesNamespaceEvidence","name":"prod","cluster":{"name":"aks-1"}}""", "Kubernetes namespace", "prod", "aks-1")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.ioTDeviceEvidence","deviceId":"d1","deviceName":"Camera 4","deviceType":"camera","ipAddress":{"ipAddress":"10.0.0.9"}}""", "IoT device", "Camera 4", "camera, 10.0.0.9")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.nicEvidence","macAddress":"00-11-22","ipAddress":{"ipAddress":"10.0.0.9"}}""", "Network adapter", "00-11-22", "10.0.0.9")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.containerEvidence","containerId":"c1","image":{"imageId":"web:2"}}""", "Container", "c1", "web:2")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.containerImageEvidence","imageId":"web:2","registry":{"registry":"r.example"}}""", "Container image", "web:2", "r.example")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.containerRegistryEvidence","registry":"r.example"}""", "Container registry", "r.example", null)]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.blobEvidence","name":"a.docm","url":"https://s.example/a.docm"}""", "Blob", "a.docm", "https://s.example/a.docm")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.blobContainerEvidence","name":"files","storageResource":{"resourceName":"store1"}}""", "Blob container", "files", "store1")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.sasTokenEvidence","signatureHash":"0f0f","permissions":["Read","Write"],"storageResource":{"resourceName":"store1"}}""", "SAS token", "store1", "Read, Write, 0f0f")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.gitHubRepoEvidence","owner":"contoso","login":"web"}""", "GitHub repository", "contoso/web", null)]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.gitHubUserEvidence","login":"sam","name":"Sam Lee","email":"sam@example.com"}""", "GitHub user", "sam", "sam@example.com")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.gitHubOrganizationEvidence","login":"contoso"}""", "GitHub organisation", "contoso", null)]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.cloudLogonRequestEvidence","requestId":"r-1"}""", "Cloud logon request", "r-1", null)]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.googleCloudResourceEvidence","fullResourceName":"//compute/x","resourceType":"VM"}""", "Google cloud resource", "//compute/x", "VM")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.networkConnectionEvidence","sourceAddress":{"ipAddress":"10.0.0.4"},"sourcePort":50123,"destinationAddress":{"ipAddress":"203.0.113.9"},"destinationPort":443,"protocol":"tcp"}""", "Network connection", "10.0.0.4 port 50123 to 203.0.113.9 port 443", "tcp")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.submissionMailEvidence","subject":"Invoice","sender":"a@evil.example","recipient":"sam@example.com"}""", "Reported email", "Invoice", "From a@evil.example to sam@example.com")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.activeDirectoryDomainEvidence","activeDirectoryDomainName":"corp.example"}""", "Active Directory domain", "corp.example", null)]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.mailboxConfigurationEvidence","mailboxPrimaryAddress":"sam@example.com","configurationType":"mailForwardingRule"}""", "Mailbox configuration", "sam@example.com", "Mail forwarding rule")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.hostLogonSessionEvidence","account":{"userAccount":{"accountName":"sam","domainName":"CORP"}},"host":{"hostName":"ws-1"}}""", "Host logon session", "CORP\\sam", "ws-1")]
    [InlineData("""{"@odata.type":"#microsoft.graph.security.cloudLogonSessionEvidence","account":{"userAccount":{"userPrincipalName":"sam@example.com"}},"browser":"Edge","operatingSystem":"Windows 11"}""", "Cloud logon session", "sam@example.com", "Edge, Windows 11")]
    [InlineData("{}", "Other", "Name not given", null)]
    public void Each_type_is_named_by_what_an_analyst_would_recognise(string json, string type, string name, string? detail)
    {
        var item = Assert.Single(Evidence.From(Incident(json)));
        Assert.Equal((type, name, detail), (item.Type, item.Name, item.Detail));
    }

    [Theory]
    [InlineData("blocked", "active", "active", true)]
    [InlineData("remediated", "blocked", "remediated", false)]
    [InlineData("blocked", "none", "blocked", false)]
    [InlineData("none", "unknownFutureValue", null, false)]
    [InlineData("prevented", "somethingNew", "somethingNew", true)]
    [InlineData("somethingNew", "pendingApproval", "pendingApproval", true)]
    public void What_is_still_open_in_one_alert_is_open(string first, string second, string? expected, bool open)
    {
        static string File(string status) => $$"""{"@odata.type":"#microsoft.graph.security.fileEvidence","fileDetails":{"fileName":"a.exe","sha256":"0f"},"verdict":"malicious","remediationStatus":"{{status}}"}""";
        var item = Assert.Single(Evidence.From(Incident(File(first), File(second))));
        Assert.Equal((expected, open), (item.Remediation, item.IsOpen));
    }

    [Fact]
    public void Threat_that_is_not_dealt_with_comes_first()
    {
        var evidence = Evidence.From(Incident(string.Join(',', new[] { "blocked", "none", "active", "remediated", "pendingApproval" }
            .Select(s => $$"""{"@odata.type":"#microsoft.graph.security.urlEvidence","url":"{{s}}","verdict":"malicious","remediationStatus":"{{s}}"}"""))));
        Assert.Equal(["active", "pendingApproval", "none", "remediated", "blocked"], evidence.Select(e => e.Name));
    }

    [Fact]
    public void Things_of_one_name_in_two_places_stay_apart()
    {
        static string Pod(string space) => $$$"""{"@odata.type":"#microsoft.graph.security.kubernetesPodEvidence","name":"web-1","namespace":{"name":"{{{space}}}"}}""";
        Assert.Equal([("prod", 2), ("test", 1)], Evidence.From(Incident(Pod("prod") + "," + Pod("test"), Pod("prod"))).Select(e => (e.Detail!, e.Alerts)));
    }

    /// <summary>All 48 kinds in version 1.0 of the schema, https://github.com/microsoftgraph/msgraph-metadata, with a property that names them.</summary>
    [Theory]
    [InlineData("activeDirectoryDomainEvidence", "activeDirectoryDomainName")]
    [InlineData("aiAgentEvidence", "agentName")]
    [InlineData("amazonResourceEvidence", "amazonResourceId")]
    [InlineData("analyzedMessageEvidence", "subject")]
    [InlineData("azureResourceEvidence", "resourceId")]
    [InlineData("blobContainerEvidence", "name")]
    [InlineData("blobEvidence", "name")]
    [InlineData("cloudApplicationEvidence", "displayName")]
    [InlineData("cloudLogonRequestEvidence", "requestId")]
    [InlineData("cloudLogonSessionEvidence", "account.userAccount.accountName")]
    [InlineData("containerEvidence", "containerId")]
    [InlineData("containerImageEvidence", "imageId")]
    [InlineData("containerRegistryEvidence", "registry")]
    [InlineData("deviceEvidence", "deviceDnsName")]
    [InlineData("dnsEvidence", "domainName")]
    [InlineData("fileEvidence", "fileDetails.fileName")]
    [InlineData("fileHashEvidence", "value")]
    [InlineData("gitHubOrganizationEvidence", "login")]
    [InlineData("gitHubRepoEvidence", "login")]
    [InlineData("gitHubUserEvidence", "login")]
    [InlineData("googleCloudResourceEvidence", "fullResourceName")]
    [InlineData("hostLogonSessionEvidence", "account.userAccount.accountName")]
    [InlineData("ioTDeviceEvidence", "deviceId")]
    [InlineData("ipEvidence", "ipAddress")]
    [InlineData("kubernetesClusterEvidence", "name")]
    [InlineData("kubernetesControllerEvidence", "name")]
    [InlineData("kubernetesNamespaceEvidence", "name")]
    [InlineData("kubernetesPodEvidence", "name")]
    [InlineData("kubernetesSecretEvidence", "name")]
    [InlineData("kubernetesServiceAccountEvidence", "name")]
    [InlineData("kubernetesServiceEvidence", "name")]
    [InlineData("mailboxConfigurationEvidence", "mailboxPrimaryAddress")]
    [InlineData("mailboxEvidence", "primaryAddress")]
    [InlineData("mailClusterEvidence", "query")]
    [InlineData("malwareEvidence", "name")]
    [InlineData("networkConnectionEvidence", "destinationAddress.ipAddress")]
    [InlineData("nicEvidence", "macAddress")]
    [InlineData("oauthApplicationEvidence", "displayName")]
    [InlineData("processEvidence", "imageFile.fileName")]
    [InlineData("registryKeyEvidence", "registryKey")]
    [InlineData("registryValueEvidence", "registryKey")]
    [InlineData("sasTokenEvidence", "signatureHash")]
    [InlineData("securityGroupEvidence", "displayName")]
    [InlineData("servicePrincipalEvidence", "servicePrincipalName")]
    [InlineData("submissionMailEvidence", "subject")]
    [InlineData("teamsMessageEvidence", "subject")]
    [InlineData("urlEvidence", "url")]
    [InlineData("userEvidence", "userAccount.userPrincipalName")]
    public void Every_kind_has_a_name(string type, string property)
    {
        var item = new JsonObject { ["@odata.type"] = $"#microsoft.graph.security.{type}" };
        var parts = property.Split('.');
        item[parts[0]] = parts.Length == 1 ? "x" : new JsonObject { [parts[1]] = parts.Length == 2 ? "x" : new JsonObject { [parts[2]] = "x" } };
        Assert.Equal("x", Assert.Single(Evidence.From(Incident(item.ToText()))).Name);
    }

    [Fact]
    public void Incident_without_alerts_has_no_evidence() => Assert.Empty(Evidence.From([]));
}

public sealed class KqlClientTests
{
    private static KqlClient Client(FakeHttp http) => new(Make.Api(http), _ => Task.FromResult("ws-guid"), new FixedTime());

    private sealed class FixedTime : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => new(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);
    }

    [Fact]
    public async Task Query_for_the_other_engine_is_sent_there()
    {
        const string Query = "DeviceFileEvents | invoke FileProfile(SHA1)";
        var refusing = Client(new FakeHttp(_ => Make.Error(HttpStatusCode.BadRequest, "BadArgumentError", "Unknown function: 'FileProfile'.")));
        var error = await Assert.ThrowsAsync<WorkbenchException>(() => refusing.RunAsync(KqlEngine.LogAnalytics, Query, null, default));
        Assert.Contains("Unknown function: 'FileProfile'.", error.Message);
        Assert.Equal("Run this against advanced hunting. FileProfile() only exists there, and not in Log Analytics.", error.Fix);

        // Any other mistake has nothing to do with that. "validate --live" tells refused queries from other faults by this type.
        await Assert.ThrowsAsync<ApiException>(() => refusing.RunAsync(KqlEngine.LogAnalytics, "T | where FileProfile == 1", null, default));
        await Assert.ThrowsAsync<ApiException>(() => refusing.RunAsync(KqlEngine.Hunting, Query, null, default));
        await Assert.ThrowsAsync<ApiException>(() => refusing.DryRunAsync(KqlEngine.LogAnalytics, Query, default));
    }

    [Theory]
    [InlineData("T | where TimeGenerated > ago(14d)", "P14D")]
    [InlineData("let back = 2days; T | where TimeGenerated > ago(back) and t > ago(90minutes)", "P2D")]
    [InlineData("T | where TimeGenerated > ago(1h)", "P1D")]
    [InlineData("T", "P1D")]
    [InlineData("let back = 2.5d;\nlet recent = 1h;\nT | where TimeGenerated between (ago(back) .. ago(recent))", "P2DT12H")]
    [InlineData("T | where TimeGenerated between (datetime(2026-12-20) .. datetime(2026-12-21T06:00:00Z))", "P6DT12H")]
    [InlineData("T | extend Epoch = datetime(1970-01-01) + 1s * Seconds", "P1D")]
    [InlineData("T | where Name == 'ago(90d)' // ago(60d)", "P1D")]
    [InlineData("T | where TimeGenerated > ago(", "P1D")]
    [InlineData("T | where TimeGenerated >= now(-5d)", "P5D")]
    [InlineData("let days = 2d; let delay = 12h; T | where TimeGenerated > ago(2 * days + delay)", "P4DT12H")]
    [InlineData("let start = now() - 1d * 3; T | where TimeGenerated > start - 1d", "P4D")]
    [InlineData("T | where Expires < now(30d) and Due < now() + 60d and Old > ago(-90d)", "P1D")]
    [InlineData("T | where TimeGenerated > ago(100000d * 100000d) or TimeGenerated > ago(99999d * 99999)", "P1D")]
    public void Range_covers_what_the_query_itself_looks_back(string query, string range) =>
        Assert.Equal(range, Durations.ToIso(Client(new FakeHttp(_ => Make.Json("{}"))).RangeFor(query)));

    [Theory]
    [InlineData(KqlEngine.LogAnalytics, "T | where TimeGenerated > ago(14d)", 1, "Only the last 24 hours were searched, but the query looks back 14 days. Use a longer time range to search it all.")]
    [InlineData(KqlEngine.LogAnalytics, "T | where TimeGenerated > ago(14d)", 14, null)]
    [InlineData(KqlEngine.LogAnalytics, "DeviceEvents", 90, null)]
    [InlineData(KqlEngine.Hunting, "DeviceEvents", 30, null)]
    [InlineData(KqlEngine.Hunting, "SigninLogs", 90, null)]
    [InlineData(KqlEngine.Hunting, "DeviceEvents", 90, "Defender keeps its own data for 30 days, or 90 with Microsoft 365 E5, so older events may be missing.")]
    [InlineData(KqlEngine.LogAnalytics, "T\n| where a in ('x\u200B', 'y', 'z\u200B')", 1, "Line 2: This text has a character that cannot be seen (U+200B), so it may never match. It often comes along when a value is copied. Delete it, or write \\u200B if it is meant. The query has 1 more like this.")]
    [InlineData(KqlEngine.Hunting, "AADSpnSignInEventsBeta", 1, "'AADSpnSignInEventsBeta' was replaced by 'EntraIdSpnSignInEvents'. Microsoft replaced it on 19 October 2026 and changed the queries in the tenant, so a file with the old name would undo that.")]
    public async Task Search_that_covered_less_than_asked_says_so(KqlEngine engine, string query, int days, string? warning)
    {
        var http = new FakeHttp(_ => Make.Json("""{"tables":[{"columns":[],"rows":[]}],"schema":[],"results":[]}"""));
        Assert.Equal(warning, (await Client(http).RunAsync(engine, query, TimeSpan.FromDays(days), default)).Warning);
    }

    [Theory]
    [InlineData("""{"tables":[{"columns":[],"rows":[]},{"columns":[],"rows":[]},{"columns":[],"rows":[]}]}""", "The query has 3 results, and this is only the first. Run the others by themselves.")]
    [InlineData("""{"tables":[{"columns":[],"rows":[]},{"columns":[],"rows":[]}],"error":{"message":"Too much data"}}""", "Partial results: Too much data The query has 2 results, and this is only the first. Run the others by themselves.")]
    public async Task Results_that_are_not_shown_are_mentioned(string response, string warning) =>
        Assert.Equal(warning, (await Client(new FakeHttp(_ => Make.Json(response))).RunAsync(KqlEngine.LogAnalytics, "T; U; V", TimeSpan.FromDays(1), default)).Warning);

    [Theory]
    [InlineData(KqlEngine.LogAnalytics, "wait=600", "longer than 10 minutes, the most that Log Analytics allows.")]
    [InlineData(KqlEngine.Hunting, "include-unknown-enum-members", "longer than 3 minutes, the most that Defender allows.")]
    public async Task Slow_query_gets_all_the_time_the_service_allows(KqlEngine engine, string prefer, string message)
    {
        var handler = new Preferences();
        var client = new KqlClient(new Http.ApiClient(new HttpClient(handler), new FakeTokens(), Auth.Endpoints.Public), _ => Task.FromResult("ws-guid"), new FixedTime());
        var error = await Assert.ThrowsAsync<WorkbenchException>(() => client.RunAsync(engine, "T", null, default));
        Assert.EndsWith(message, error.Message);
        Assert.Contains("shorter time range", error.Fix);
        Assert.Equal([prefer], handler.Sent);
    }

    private sealed class Preferences : HttpMessageHandler
    {
        public List<string> Sent { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Sent.AddRange(request.Headers.GetValues("Prefer"));
            return Task.FromResult(Make.Error(HttpStatusCode.GatewayTimeout, "GatewayTimeout", "The query timed out."));
        }
    }

    [Theory]
    [InlineData(KqlEngine.Hunting, "{}")]
    [InlineData(KqlEngine.Hunting, "")]
    [InlineData(KqlEngine.Hunting, """{"schema":[{"name":"A","type":"String"}]}""")]
    [InlineData(KqlEngine.Hunting, """{"results":[{"A":"x"}]}""")]
    [InlineData(KqlEngine.LogAnalytics, "{}")]
    [InlineData(KqlEngine.LogAnalytics, """{"tables":[{"name":"PrimaryResult","columns":[{"name":"A","type":"string"}]}]}""")]
    public async Task Answer_without_a_result_is_not_taken_for_no_rows(KqlEngine engine, string answer)
    {
        var error = await Assert.ThrowsAsync<WorkbenchException>(() => Client(new FakeHttp(_ => Make.Json(answer))).RunAsync(engine, "DeviceEvents", TimeSpan.FromDays(1), default));
        Assert.Contains("has no result in it", error.Message);
        Assert.NotNull(error.Fix);
    }

    [Fact]
    public async Task Answer_with_an_empty_result_has_no_rows() =>
        Assert.Empty((await Client(new FakeHttp(_ => Make.Json("""{"results":[]}"""))).RunAsync(KqlEngine.Hunting, "DeviceEvents", TimeSpan.FromDays(1), default)).Rows);

    [Fact]
    public async Task Hunting_result_that_was_cut_off_says_so()
    {
        var rows = string.Join(',', Enumerable.Repeat("{}", 100_000));
        var result = await Client(new FakeHttp(_ => Make.Json($$"""{"schema":[],"results":[{{rows}}]}"""))).RunAsync(KqlEngine.Hunting, "DeviceEvents", TimeSpan.FromDays(1), default);
        Assert.StartsWith("Defender returns 100,000 rows at most, so there may be more.", result.Warning);
    }


    [Fact]
    public async Task Log_analytics_results_and_partial_errors_are_read()
    {
        var http = new FakeHttp(_ => Make.Json("""
            {"tables":[{"name":"PrimaryResult","columns":[{"name":"User","type":"string"},{"name":"N","type":"long"}],"rows":[["a",1],[null,2]]}],"error":{"code":"PartialError","message":"Too much data"}}
            """));

        var result = await Client(http).RunAsync(KqlEngine.LogAnalytics, "T", TimeSpan.FromDays(1), default);

        Assert.Equal("https://api.loganalytics.io/v1/workspaces/ws-guid/query", http.Requests[0].Url.ToString());
        Assert.Equal("""{"query":"T","timespan":"P1D"}""", http.Requests[0].Body);
        Assert.Equal(["User", "N"], result.Columns.Select(c => c.Name));
        Assert.Equal("", KqlCells.Text(result.Rows[1][0]));
        Assert.Equal("Partial results: Too much data", result.Warning);
    }

    [Fact]
    public async Task Hunting_rows_match_the_schema_whatever_their_casing()
    {
        var http = new FakeHttp(_ => Make.Json("""{"schema":[{"name":"Timestamp","type":"DateTime"},{"name":"FileName","type":"String"}],"results":[{"fileName":"a.exe","timestamp":"t"}]}"""));

        var result = await Client(http).RunAsync(KqlEngine.Hunting, "DeviceEvents", TimeSpan.FromHours(1), default);

        Assert.Equal("""{"Query":"DeviceEvents","Timespan":"PT1H"}""", http.Requests[0].Body);
        Assert.Equal(["t", "a.exe"], result.Rows[0].Select(KqlCells.Text));
    }

    [Theory]
    [InlineData("T // last line comment;", "T")]
    [InlineData("T\n| take 5;\n// Why this matters; see the runbook\n", "T\n| take 5")]
    [InlineData("let d = 1h;\nT // busy\n| summarize N = count() by bin(TimeGenerated, d)\n| render timechart with (title = \"a | b\", ymin = 0);", "let d = 1h;\nT // busy\n| summarize N = count() by bin(TimeGenerated, d)")]
    [InlineData("T | render table", "T")]
    [InlineData("T | extend render = '| render' | where render != ''", "T | extend render = '| render' | where render != ''")]
    [InlineData("T | join (U | where A == 1) on A", "T | join (U | where A == 1) on A")]
    [InlineData("let a = T | render table;\nunion a, U", "let a = T | render table;\nunion a, U")]
    [InlineData("print x = 1;;", "print x = 1")]
    [InlineData("T |", "T |")]
    public async Task Dry_run_asks_for_no_rows_and_stays_a_valid_query(string query, string kept)
    {
        var http = new FakeHttp(_ => Make.Json("""{"tables":[{"columns":[],"rows":[]}]}"""));
        await Client(http).DryRunAsync(KqlEngine.LogAnalytics, query, default);
        Assert.Equal(kept + "\n| take 0", (string)http.Requests[0].Json["query"]!);
    }

    [Fact]
    public async Task Syntax_errors_from_the_service_keep_their_detail()
    {
        var http = new FakeHttp(_ => Make.Json(
            """{"error":{"message":"The request had some invalid properties","code":"BadArgumentError","innererror":{"code":"SyntaxError","message":"A recognition error occurred.","innererror":{"message":"Query could not be parsed at 'wher'"}}}}""", HttpStatusCode.BadRequest));

        var error = await Assert.ThrowsAsync<Http.ApiException>(() => Client(http).RunAsync(KqlEngine.LogAnalytics, "T | wher x", null, default));
        Assert.Contains("'wher'", error.Message);
    }
}
