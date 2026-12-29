using System.Net;
using System.Text;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Cli;
using SentinelWorkbench.Cli.Web;
using SentinelWorkbench.Config;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.MockTenant;
using YamlDotNet.RepresentationModel;

namespace SentinelWorkbench.Tests;

/// <summary>Whole command lines against the mock tenant, over real HTTP.</summary>
public sealed class CliTests : IAsyncLifetime
{
    private const string Config = """
        tenantId: contoso.example
        workspace:
          subscriptionId: sub
          resourceGroup: rg
          name: ws
        """;

    private readonly TempRepo _repo = new(Config);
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

    /// <summary>
    /// Every state that a file and its rule in the tenant can be in, without a --base-ref. The tenant "changed" after everything
    /// that is in Git. Null means that there is nothing to say.
    /// </summary>
    private static readonly (string File, string Tenant, string? Change, string? Says)[] States =
    [
        ("unchanged", "same", null, null),
        ("unchanged", "changed", "drifted", "Apply undoes a change made in the tenant."),
        ("unchanged", "missing", "added", null),
        ("edited", "same", "modified", null),
        ("edited", "changed", "drifted", "Changed both in Git and in the tenant."),
        ("edited", "missing", "added", null),
        ("edited and committed", "same", "modified", "and not applied yet."),
        ("edited and committed", "changed", "drifted", "Apply undoes a change made in the tenant."),
        ("edited and committed", "missing", "added", null),
        ("committed and edited again", "same", "modified", "and not applied yet."),
        ("committed and edited again", "changed", "drifted", "Changed both in Git and in the tenant."),
        ("removed", "same", "deleted", "Stays in the tenant unless you run 'gitops apply --prune'."),
        ("removed", "changed", "deleted", "Stays in the tenant unless you run 'gitops apply --prune'."),
        ("removed", "missing", null, null),
        ("removed and committed", "same", "deleted", "Stays in the tenant unless you run 'gitops apply --prune'."),
        ("removed and committed", "changed", "deleted", "Stays in the tenant unless you run 'gitops apply --prune'."),
        ("removed and committed", "missing", null, null),
        ("new", "same", null, null),
        ("new", "missing", "added", null),
        ("new and committed", "same", null, null),
        ("new and committed", "missing", "added", null),
        ("new and edited", "same", "drifted", "cannot tell whether it was changed here or in the tenant"),
        ("new and edited", "changed", "drifted", "cannot tell whether it was changed here or in the tenant"),
        ("new, edited and committed", "same", "drifted", "cannot tell whether it was changed here or in the tenant"),
        ("new, edited and committed", "changed", "drifted", "Apply undoes a change made in the tenant."),
        ("none", "same", "unmanaged", "Not in Git. Run 'gitops pull' to add it."),
    ];

    [Fact]
    public async Task Plan_apply_and_the_drift_page_agree_on_every_state()
    {
        static string Id(int i) => $"00000000-0000-0000-0000-{i:000000000000}";
        JsonObject Rule(int i, string severity, string modified) => Make.Scheduled(Id(i), $"{States[i].File} / {States[i].Tenant}", query: $"SigninLogs\n| where Number == {i}\n| project TimeGenerated, IPAddress")
            .With("severity", severity).With("lastModifiedUtc", modified);
        void Files(string severity, params string[] files)
        {
            for (var i = 0; i < States.Length; i++)
            {
                if (files.Contains(States[i].File))
                {
                    _repo.WriteRule(Rule(i, severity, ""));
                }
            }
        }

        void Remove(string files)
        {
            for (var i = 0; i < States.Length; i++)
            {
                if (States[i].File == files)
                {
                    File.Delete(Path.Combine(_repo.Root, $"detections/sentinel/{Id(i)}.yaml"));
                    File.Delete(Path.Combine(_repo.Root, $"detections/sentinel/{Id(i)}.kql"));
                }
            }
        }

        async Task Commit(string message)
        {
            await _repo.GitAsync("add", ".");
            await _repo.GitAsync("commit", "--quiet", "-m", message);
        }

        _tenant.AlertRules.Clear();
        for (var i = 0; i < States.Length; i++)
        {
            if (States[i].Tenant != "missing")
            {
                _tenant.AlertRules[Id(i)] = States[i].Tenant == "same" ? Rule(i, "Medium", "2026-12-01T00:00:00Z") : Rule(i, "High", DateTimeOffset.UtcNow.AddDays(1).ToString("O"));
            }
        }

        await _repo.GitAsync("init", "--quiet");
        Files("Medium", "unchanged", "edited", "edited and committed", "committed and edited again", "removed", "removed and committed");
        await Commit("pull");
        Files("Low", "edited and committed", "committed and edited again");
        Remove("removed and committed");
        await Commit("edit and remove");
        Files("Medium", "new and committed");
        Files("Low", "new, edited and committed");
        await Commit("more rules");
        Files("Low", "edited", "new and edited");
        Files("Informational", "committed and edited again");
        Files("Medium", "new");
        Remove("removed");

        var plan = JsonNodes.ParseObject((await Run("gitops", "plan", "--source", "sentinel", "--format", "json")).Out, "The plan").Arr("changes")!;
        var wrong = new List<string>();
        for (var i = 0; i < States.Length; i++)
        {
            var item = plan.FirstOrDefault(c => c.Str("id") == Id(i));
            var says = $"{item.Str("note")} {string.Join(' ', item.Strings("consequences"))}";
            if (item.Str("change") != States[i].Change || !says.Contains(States[i].Says ?? "") || (says.Contains("cannot tell") && says.Contains("undoes")))
            {
                wrong.Add($"{States[i].File} / {States[i].Tenant}: {item.Str("change") ?? "nothing"}, {says}");
            }
        }

        Assert.Equal([], wrong);

        // The other two get the same plan.
        var text = (await Run("gitops", "plan", "--source", "sentinel")).Out;
        Assert.StartsWith(text, (await Run("gitops", "apply", "--source", "sentinel")).Out);
        var host = Cli.Host(_repo.Root, new SocketsHttpHandler(), new() { [Endpoints.TestEndpointVariable] = _tenant.Url, ["AZURE_CLIENT_ID"] = "client", ["AZURE_CLIENT_SECRET"] = "secret" });
        await using var server = new WebServer(host, new Workbench(host, WorkbenchConfig.Load(null, _repo.Root, host.Env)), 0);
        await server.StartAsync(default);
        using var http = new HttpClient();
        http.DefaultRequestHeaders.Add(WebServer.KeyHeader, server.Key);
        var page = JsonNodes.ParseObject(await http.GetStringAsync(server.BaseUrl + "/api/plan"), "The page's plan").Arr("changes")!.Where(c => c.Str("source") == "sentinel");
        Assert.Equal(plan.Select(c => c.ToText()), page.Select(c => c.ToText()));
    }

    [Fact]
    public async Task Change_that_was_committed_and_not_applied_is_not_blamed_on_the_tenant()
    {
        const string Id = "73e01a99-5cd7-4139-a149-9f2736ff2ab5";
        const string Rule = "detections/sentinel/password-spray-against-entra-id-accounts.yaml";
        async Task Commit(string message)
        {
            await _repo.GitAsync("add", ".");
            await _repo.GitAsync("commit", "--quiet", "-m", message);
        }

        async Task<JsonNode> Planned() => JsonNodes.ParseObject((await Run("gitops", "plan", "--source", "sentinel", "--format", "json")).Out, "The plan").Arr("changes")!.Single(i => i.Str("id") == Id)!;

        await Run("gitops", "pull", "--source", "sentinel");
        const string Download = "detections/sentinel/mass-download-from-sharepoint.yaml";
        _repo.Write(Download, _repo.Read(Download).Replace("queryPeriod: PT30M", "queryPeriod: PT1H"));
        await _repo.GitAsync("init", "--quiet");
        await Commit("pull");
        _repo.Write(Rule, _repo.Read(Rule).Replace("severity: High", "severity: Low"));
        await Commit("lower it");
        _repo.Write("detections/sentinel/note.txt", "x");
        await Commit("something else");

        var mine = await Planned();
        Assert.Equal("modified", mine.Str("change"));
        Assert.Matches(@"^Committed on \d{4}-\d\d-\d\d and not applied yet\.$", mine.Str("note"));
        Assert.DoesNotContain("made in the tenant", mine.ToText());

        // An edit on top that is not committed changes nothing about that.
        _repo.Write(Rule, _repo.Read(Rule).Replace("severity: Low", "severity: Medium"));
        Assert.Equal("modified", (await Planned()).Str("change"));

        // A real change in the tenant is still one, also when it only puts an old version back.
        Assert.Equal(0, (await Run("gitops", "apply", "--source", "sentinel", "--yes")).ExitCode);
        await Commit("medium");
        await Task.Delay(1100);
        _tenant.AlertRules[Id]["properties"]!["severity"] = "High";
        _tenant.AlertRules[Id]["properties"]!["lastModifiedUtc"] = DateTimeOffset.UtcNow.AddMinutes(1).ToString("O");
        Assert.Equal("drifted", (await Planned()).Str("change"));

        // A rule that was removed from Git is not one that Git never had, and pulling it would bring it back.
        const string Removed = "detections/sentinel/break-glass-account-used";
        var id = _repo.Read(Removed + ".yaml").Split('\n').First(l => l.StartsWith("id: ", StringComparison.Ordinal))["id: ".Length..].Trim();
        File.Delete(Path.Combine(_repo.Root, Removed + ".yaml"));
        File.Delete(Path.Combine(_repo.Root, Removed + ".kql"));
        await Commit("remove it");
        _repo.Write("detections/sentinel/note.txt", "y");
        await Commit("something else again");
        var gone = JsonNodes.ParseObject((await Run("gitops", "plan", "--source", "sentinel", "--format", "json")).Out, "The plan").Arr("changes")!.Single(i => i.Str("id") == id)!;
        Assert.Equal(("deleted", "Stays in the tenant unless you run 'gitops apply --prune'."), (gone.Str("change"), gone.Str("note")));
    }

    [Theory]
    [InlineData("table")]
    [InlineData("json")]
    public async Task List_of_incidents_that_stops_at_the_limit_says_so(string format)
    {
        _tenant.Incidents.Clear();
        for (var i = 0; i < 1001; i++)
        {
            _tenant.Incidents[$"{i}"] = new JsonObject { ["id"] = $"{i}", ["status"] = "active", ["createdDateTime"] = $"2026-12-20T{i / 60:00}:{i % 60:00}:00Z" };
        }

        async Task<string> Said(params string[] more)
        {
            var result = await Run(["incidents", "list", "-o", format, .. more]);
            Assert.Equal(0, result.ExitCode);
            if (format == "json")
            {
                Assert.Equal(System.Text.Json.JsonValueKind.Array, JsonNode.Parse(result.Out)!.GetValueKind());
            }

            return format == "json" ? result.Error : result.Out;
        }

        Assert.Contains("These are the newest 50. Use --limit for more.", await Said());
        Assert.Contains("These are the newest 1,000, the most that can be listed. Use --since, --status, --severity or --owner to see others.", await Said("--limit", "1000"));

        foreach (var id in _tenant.Incidents.Keys.Skip(20).ToList())
        {
            _tenant.Incidents.Remove(id);
        }

        Assert.DoesNotContain("newest", await Said());
    }

    [Fact]
    public async Task Every_time_of_an_incident_says_its_zone()
    {
        _tenant.Incidents["4817"]["comments"] = new JsonArray(new JsonObject { ["comment"] = "Checked", ["createdByDisplayName"] = "Sam", ["createdDateTime"] = "2026-07-15T06:41:00Z" });
        var local = _tenant.Incidents["4817"].Date("createdDateTime")!.Value.ToLocalTime();
        var expected = local.ToString("yyyy-MM-dd HH:mm zzz");

        Assert.Contains(expected, (await Run("incidents", "list", "--since", "3650d", "--status", "active")).Out + (await Run("incidents", "list", "--since", "3650d", "--status", "inProgress")).Out);
        var show = (await Run("incidents", "show", "4817")).Out;
        Assert.Contains($"createdDateTime:     {expected}", show);
        var times = System.Text.RegularExpressions.Regex.Matches(show, @"\d{4}-\d\d-\d\d[T ]\d\d:\d\d\S*( \S+)?").Select(m => m.Value).ToList();
        Assert.True(times.Count >= 4, show);
        Assert.All(times, t => Assert.Matches(@" [+-]\d\d:\d\d$", t));
    }

    [Fact]
    public async Task GitOps_round_trip_pull_plan_change_apply()
    {
        Assert.Equal(0, (await Run("gitops", "pull")).ExitCode);
        var validate = await Run("gitops", "validate");
        // The seeded download rule looks back less than it runs, which is a real error for Git to catch.
        Assert.Equal(1, validate.ExitCode);
        Assert.Contains("mass-download-from-sharepoint.yaml:", validate.Error);
        _repo.Write("detections/sentinel/mass-download-from-sharepoint.yaml",
            _repo.Read("detections/sentinel/mass-download-from-sharepoint.yaml").Replace("queryPeriod: PT30M", "queryPeriod: PT1H"));
        Assert.Equal(0, (await Run("gitops", "validate")).ExitCode);
        await _repo.GitAsync("init", "--quiet");
        await _repo.GitAsync("add", ".");
        await _repo.GitAsync("commit", "--quiet", "-m", "pull");

        var path = "detections/sentinel/password-spray-against-entra-id-accounts.kql";
        _repo.Write(path, _repo.Read(path).Replace("threshold = 15", "threshold = 25"));
        var plan = await Run("gitops", "plan", "--detailed-exitcode", "--format", "markdown");
        Assert.Equal(2, plan.ExitCode);
        Assert.Contains("+ let threshold = 25;", plan.Out);
        Assert.Contains("| modified | sentinel |", plan.Out);

        Assert.Equal(1, (await Run("gitops", "apply")).ExitCode);
        Assert.DoesNotContain(_tenant.Calls, c => c.StartsWith("PUT", StringComparison.Ordinal));

        var apply = await Run("gitops", "apply", "--yes");
        Assert.Equal(0, apply.ExitCode);
        Assert.Contains("threshold = 25", (string)_tenant.AlertRules["73e01a99-5cd7-4139-a149-9f2736ff2ab5"]["properties"]!["query"]!);

        _repo.Write("detections/sentinel/mass-download-from-sharepoint.yaml", _repo.Read("detections/sentinel/mass-download-from-sharepoint.yaml"));
        Assert.Contains("No changes", (await Run("gitops", "plan", "--format", "markdown", "--source", "sentinel")).Out);
    }

    [Fact]
    public async Task Sub_techniques_reach_sentinel_and_stay_there()
    {
        const string Id = "73e01a99-5cd7-4139-a149-9f2736ff2ab5";
        const string File = "detections/sentinel/password-spray-against-entra-id-accounts.yaml";
        await Run("gitops", "pull");
        _repo.Write(File, _repo.Read(File) + "subTechniques:\n  - T1110.003\n");
        string[] Live() => [.. _tenant.AlertRules[Id]["properties"]!["subTechniques"]?.AsArray().Select(t => (string)t!) ?? []];

        Assert.Equal(0, (await Run("rules", "apply", "--yes", "--file", File)).ExitCode);
        Assert.Equal(["T1110.003"], Live());
        Assert.Contains("1 in sync", (await Run("rules", "apply", "--yes", "--file", File)).Out);

        Assert.Equal(0, (await Run("rules", "disable", Id)).ExitCode);
        Assert.Equal(["T1110.003"], Live());
    }

    [Fact]
    public async Task Rules_that_could_not_be_read_are_never_planned_as_new()
    {
        await Run("gitops", "pull");
        FixSeededRule();
        var nrt = _repo.Read("detections/sentinel/break-glass-account-used.yaml");
        _tenant.PreviewListFailure = 500;
        _tenant.Calls.Clear();

        foreach (var command in new string[][] { ["gitops", "plan"], ["gitops", "apply", "--yes"], ["rules", "apply", "--yes", "--file", "detections/sentinel/break-glass-account-used.yaml"] })
        {
            var result = await Run(command);
            Assert.Equal(1, result.ExitCode);
            Assert.Contains("'Break glass account used' (NRT)", result.Error);
            Assert.Contains("fix:   NRT, ML and Threat Intelligence rules, and the sub-techniques of other rules, may be missing", result.Error);
        }

        Assert.All(_tenant.Calls, c => Assert.DoesNotMatch("^(PUT|PATCH|POST /v1.0/security/rules|DELETE)", c));

        // Pull must not claim that the rule is gone, and must keep the file.
        var pull = await Run("gitops", "pull");
        Assert.Contains("Could not be read from the tenant", pull.Out);
        Assert.Equal(nrt, _repo.Read("detections/sentinel/break-glass-account-used.yaml"));

        // A repository without those kinds can still be planned, with the warning.
        FixSeededRule();
        File.Delete(Path.Combine(_repo.Root, "detections/sentinel/break-glass-account-used.yaml"));
        var plan = await Run("gitops", "plan");
        Assert.Equal(0, plan.ExitCode);
        Assert.Contains("may be missing", plan.Out + plan.Error);

        // One seeded rule looks back less than it runs, which stops any plan.
        void FixSeededRule()
        {
            const string File = "detections/sentinel/mass-download-from-sharepoint.yaml";
            _repo.Write(File, _repo.Read(File).Replace("queryPeriod: PT30M", "queryPeriod: PT1H"));
        }
    }

    [Fact]
    public async Task Rules_health_and_enable()
    {
        var health = await Run("rules", "health", "--fail-on-issues");
        Assert.Equal(1, health.ExitCode);
        Assert.Contains("AUTO DISABLED", health.Out);

        Assert.Contains("is enabled", (await Run("rules", "enable", "0c1f3a52-7f3e-4c8e-9f51-2f3a86a1b001")).Out);
        Assert.Equal("Rare process on domain controllers", (string)_tenant.AlertRules["0c1f3a52-7f3e-4c8e-9f51-2f3a86a1b001"]["properties"]!["displayName"]!);
        Assert.Contains("Break glass account used", (await Run("rules", "list", "--kind", "nrt")).Out);
    }

    [Fact]
    public async Task Plan_names_who_changed_or_deleted_a_rule_in_the_tenant()
    {
        const string Spray = "73e01a99-5cd7-4139-a149-9f2736ff2ab5", Nrt = "c9d8e7f6-a5b4-4c3d-8e2f-1a2b3c4d0004";
        _tenant.AlertRules["a4b7e2d1-93c6-4f0b-8f0f-6b7c8d9e0003"]["properties"]!["queryPeriod"] = "PT1H";
        Assert.Equal(0, (await Run("gitops", "pull")).ExitCode);
        await _repo.GitAsync("init", "--quiet", "-b", "main");
        await _repo.GitAsync("add", ".");
        await _repo.GitAsync("commit", "--quiet", "-m", "Pull");

        _tenant.AlertRules[Spray]["properties"]!["severity"] = "Low";
        _tenant.AlertRules.Remove(Nrt);
        _tenant.RuleChanges![Nrt] = (new(2026, 12, 27, 9, 30, 0, TimeSpan.Zero), "[sam](https://evil.example)", true);
        var detection = _tenant.Detections.Values.First();
        detection["displayName"] = "Renamed";
        var plan = await Run("gitops", "plan");
        Assert.True(plan.ExitCode == 0, plan.Error);
        Assert.Contains("note: Last changed in the tenant on 2026-12-18 03:12 UTC by alex@example.com.", plan.Out);
        Assert.Contains("note: Deleted in the tenant on 2026-12-27 09:30 UTC by [sam](https://evil.example).", plan.Out);
        Assert.Equal(2, plan.Out.Split("Last changed in the tenant on ").Length - 1);
        Assert.DoesNotContain("[sam](https://evil", (await Run("gitops", "plan", "--format", "markdown")).Out);

        // Without the record, only what the rule itself says is left.
        _tenant.RuleChanges = null;
        plan = await Run("gitops", "plan");
        Assert.Equal(0, plan.ExitCode);
        Assert.Contains("note: Last changed in the tenant on 2026-12-18 03:12 UTC.", plan.Out);
        Assert.DoesNotContain("Deleted in the tenant", plan.Out);
        Assert.DoesNotContain("warning", plan.Error);
    }

    [Fact]
    public async Task Doctor_says_whether_sentinel_keeps_records_of_rule_runs()
    {
        const string Name = "Records of rule runs and changes";
        async Task<string> Check()
        {
            var doctor = await Run("auth", "doctor");
            Assert.Equal(0, doctor.ExitCode);
            return doctor.Out[doctor.Out.IndexOf(Name, StringComparison.Ordinal)..];
        }

        Assert.Contains("Sentinel keeps them.", await Check());
        foreach (var none in new List<MockServer.RuleRunRow>?[] { [], null })
        {
            _tenant.RuleRuns = none;
            Assert.Contains("Turn on 'Auditing and health monitoring' in Sentinel's settings.", await Check());
        }
    }

    [Fact]
    public async Task Health_check_points_out_a_template_that_has_changed()
    {
        var rule = _tenant.AlertRules["73e01a99-5cd7-4139-a149-9f2736ff2ab5"]["properties"]!;
        (rule["alertRuleTemplateName"], rule["templateVersion"]) = ("template-1", "1.0.3");
        _tenant.Templates!["TEMPLATE-1"] = "2.0.0";
        Assert.Matches("WARNING +Template updated +Password spray", (await Run("rules", "health")).Out);
        Assert.Contains("Its template is at version 2.0.0, and this rule was made from 1.0.3. Microsoft changed something essential", (await Run("rules", "health", "-o", "json")).Out);

        // Without access the rest still works, and a scheduled check does not fail for it.
        _tenant.Templates = null;
        _tenant.AlertRules.Remove("0c1f3a52-7f3e-4c8e-9f51-2f3a86a1b001");
        var health = await Run("rules", "health", "--fail-on", "critical");
        Assert.Equal((0, "note: The installed rule templates could not be read, so rules with an older version are not listed."), (health.ExitCode, health.Error.Trim()));
        Assert.DoesNotContain("Template updated", health.Out);
    }

    [Fact]
    public async Task Health_check_can_look_at_the_runs_too()
    {
        // The one rule that Sentinel turned off is not what this is about.
        _tenant.AlertRules.Remove("0c1f3a52-7f3e-4c8e-9f51-2f3a86a1b001");
        string[] check = ["rules", "health", "--runs", "7d", "--fail-on", "critical"];
        var result = await Run(check);
        Assert.Equal(0, result.ExitCode);
        Assert.Contains("Missed time windows", result.Out);
        Assert.Contains("2 time windows were never searched in the last 7 days", result.Out);
        Assert.DoesNotContain("Missed time windows", (await Run("rules", "health")).Out);

        _tenant.RuleRuns![0] = new(_tenant.RuleRuns[0].Id, LastSuccess: 600, LastFailure: 10, Missed: 8, Problem: "A table referenced in the query wasn't found.");
        result = await Run(check);
        Assert.Equal(1, result.ExitCode);
        Assert.Matches("CRITICAL +Runs are failing +Password spray", result.Out);

        // It cannot say that all is well when it does not know.
        _tenant.RuleRuns = [];
        result = await Run(check);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("warning: There is no record of any rule run in the last 7 days. Sentinel only keeps such records once 'Auditing and health monitoring' is turned on", result.Error);

        _tenant.RuleRuns = null;
        result = await Run(check);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("warning: The records of rule runs could not be read. Sentinel only keeps such records once", result.Error);
        Assert.Contains("Mass download", result.Out);
        Assert.Contains("'soon' is not a duration", (await Run("rules", "health", "--runs", "soon")).Error);
    }

    [Theory]
    [InlineData("rules")]
    [InlineData("detections")]
    public async Task Scheduled_health_check_fails_for_what_it_was_asked_to(string source)
    {
        async Task<int> Check(params string[] options) => (await Run([source, "health", .. options])).ExitCode;
        async Task<string> CheckAll() => $"{await Check()} {await Check("--fail-on", "critical")} {await Check("--fail-on", "warning")} {await Check("--fail-on-issues")}";
        Assert.Equal("0 1 1 1", await CheckAll());

        // Someone turns off every rule on purpose, which is a warning but nothing that stopped by itself.
        foreach (var rule in _tenant.AlertRules.Values)
        {
            rule["properties"]!["enabled"] = false;
            rule["properties"]!["displayName"] = "Off";
        }

        foreach (var rule in _tenant.Detections.Values)
        {
            rule["status"] = "disabled";
        }

        Assert.Equal("0 0 1 1", await CheckAll());
        Assert.Contains("\"issue\": \"Disabled\"", (await Run(source, "health", "-o", "json")).Out);

        // Rules that could not be read may be the ones that stopped.
        _tenant.PreviewListFailure = 500;
        Assert.Equal(source == "rules" ? 1 : 0, await Check("--fail-on", "critical"));
        Assert.Equal(0, await Check());
    }

    [Theory]
    [InlineData("NoSuchTable | take 1", false)]
    [InlineData("SigninLogs | take 1", true)]
    public async Task Rule_that_microsoft_turned_off_only_comes_back_when_its_query_works(string query, bool works)
    {
        const string Id = "0c1f3a52-7f3e-4c8e-9f51-2f3a86a1b001";
        _tenant.AlertRules[Id]["properties"]!["query"] = query;

        // A column missing from the alert's title does not stop a rule, so it is no reason to keep it off.
        _tenant.AlertRules[Id]["properties"]!["alertDetailsOverride"] = new JsonObject { ["alertDisplayNameFormat"] = "From {{Country}}" };
        var enable = await Run("rules", "enable", Id);

        Assert.Equal((works ? 0 : 1, works), (enable.ExitCode, _tenant.AlertRules[Id].Bool("properties", "enabled")));
        if (!works)
        {
            Assert.Contains("'Rare process on domain controllers' was not turned on. Sentinel turned it off because it kept failing, and its query still does not work. The service rejected the query:", enable.Error);
            Assert.Contains("fix:   Correct the query first", enable.Error);
        }

        // A rule that a person turned off is theirs to turn on.
        const string Other = "5f0c9f7e-1c0e-49a5-8a43-0f5a4b1c0002";
        _tenant.AlertRules[Other]["properties"]!["query"] = query;
        Assert.Equal(0, (await Run("rules", "enable", Other)).ExitCode);
    }

    [Fact]
    public async Task Failed_rule_that_comes_back_without_a_check_of_its_query_says_so()
    {
        const string Id = "0c1f3a52-7f3e-4c8e-9f51-2f3a86a1b001";
        const string File = "detections/sentinel/rare-process-on-domain-controllers";
        const string Said = "Whether its query works now was not checked. Could not query the Log Analytics workspace: HTTP 503";
        using var handler = new QueryHandler(_ => Refuse(System.Net.HttpStatusCode.ServiceUnavailable, "Busy."));
        await Run("rules", "export", "--id", Id, "--dir", "detections/sentinel");
        var off = _tenant.AlertRules[Id].CloneObject();

        var enable = await RunWith(handler, "rules", "enable", Id);
        Assert.Equal((0, true), (enable.ExitCode, _tenant.AlertRules[Id].Bool("properties", "enabled")));
        Assert.Contains("warning: " + Said, enable.Error);

        _tenant.AlertRules[Id] = off;
        _repo.Write(File + ".yaml", _repo.Read(File + ".yaml").Replace("enabled: false", "enabled: true"));
        _repo.Write(File + ".kql", "SigninLogs | take 2\n");
        var apply = await RunWith(handler, "gitops", "apply", "--source", "sentinel", "--yes");
        Assert.Contains("updated  sentinel  Rare process on domain controllers: " + Said, apply.Out);
    }

    [Fact]
    public async Task Apply_only_turns_a_failed_rule_back_on_when_its_query_works()
    {
        const string Id = "0c1f3a52-7f3e-4c8e-9f51-2f3a86a1b001";
        const string File = "detections/sentinel/rare-process-on-domain-controllers";
        _tenant.AlertRules[Id]["properties"]!["query"] = "NoSuchTable | take 1";
        await Run("rules", "export", "--id", Id, "--dir", "detections/sentinel");
        _repo.Write(File + ".yaml", _repo.Read(File + ".yaml").Replace("enabled: false", "enabled: true"));
        bool? Enabled() => _tenant.AlertRules[Id].Bool("properties", "enabled");

        var unchanged = await Run("gitops", "apply", "--source", "sentinel", "--yes");
        Assert.Contains("skipped  sentinel  Rare process on domain controllers: Microsoft turned this rule off, and neither its query nor its schedule has changed.", unchanged.Out);

        // The flag and another query are both a reason to turn it on, but not while Sentinel cannot run it.
        _repo.Write(File + ".kql", "NoSuchTable | take 2\n");
        foreach (var options in new string[][] { ["--yes"], ["--yes", "--reenable-auto-disabled"], ["--dry-run"] })
        {
            var refused = await Run(["gitops", "apply", "--source", "sentinel", .. options]);
            Assert.Equal((1, false), (refused.ExitCode, Enabled()));
            Assert.Contains("failed   sentinel  Rare process on domain controllers: 'Rare process on domain controllers' was not turned on. Sentinel turned it off because it kept failing, and its query still does not work.", refused.Out);
        }

        _repo.Write(File + ".kql", "SigninLogs | take 2\n");
        Assert.Equal((0, true), ((await Run("gitops", "apply", "--source", "sentinel", "--yes")).ExitCode, Enabled()));
        Assert.Equal("Rare process on domain controllers", (string)_tenant.AlertRules[Id]["properties"]!["displayName"]!);
    }

    [Fact]
    public async Task Migration_names_the_automation_rules_that_stop_working()
    {
        const string Spray = "73e01a99-5cd7-4139-a149-9f2736ff2ab5";
        Assert.Contains("INFO    Automation rules: No automation rule names this rule.", (await Run("detections", "migrate", "--rule", Spray)).Out);
        _tenant.AutomationRules!["Block the address"] = [Spray];
        Assert.Contains("MANUAL  Automation rules: 'Block the address' is limited to certain analytics rules", (await Run("detections", "migrate", "--rule", Spray)).Out);
        Assert.Matches("needs changes +Password spray .+Automation rules", (await Run("detections", "migrate")).Out);

        // Without access, the general advice is left.
        _tenant.AutomationRules = null;
        Assert.Contains("Check which playbooks depend on this rule.", (await Run("detections", "migrate", "--rule", Spray)).Out);

        // The list has no room for that, and would call a rule ready that loses its playbook.
        foreach (var format in new[] { "table", "json" })
        {
            Assert.Contains("warning: The automation rules could not be read", (await Run("detections", "migrate", "-o", format)).Error);
        }
    }

    [Fact]
    public async Task Rules_that_are_on_in_both_products_are_listed()
    {
        const string Spray = "73e01a99-5cd7-4139-a149-9f2736ff2ab5";
        Assert.DoesNotContain("both", (await Run("detections", "migrate")).Out);
        _tenant.Detections[Spray] = Make.Detection(Spray, "Renamed since");
        var list = (await Run("detections", "migrate")).Out;
        Assert.Matches("Password spray against Entra ID accounts +Scheduled +yes, both on ", list);
        Assert.Contains("1 rule is on in both products, so both raise alerts.", list);
        Assert.Contains("Both are on, so both raise alerts. Turn one of them off.", (await Run("detections", "migrate", "--rule", Spray)).Out);
    }

    [Fact]
    public async Task Turning_on_a_rule_that_is_on_in_the_other_product_is_pointed_out()
    {
        const string Spray = "73e01a99-5cd7-4139-a149-9f2736ff2ab5";
        const string SentinelIsOn = "warning: The Sentinel rule 'Password spray against Entra ID accounts' is on too, so both may raise alerts for the same events. Turn one of them off.";
        const string DefenderIsOn = "warning: The custom detection 'Renamed since' is on too, so both may raise alerts for the same events. Turn one of them off.";
        _tenant.Detections[Spray] = Make.Detection(Spray, "Renamed since", status: "disabled");

        var on = await Run("detections", "enable", Spray);
        Assert.Equal((0, "Renamed since is enabled.", SentinelIsOn), (on.ExitCode, on.Out.Trim(), on.Error.Trim()));
        Assert.Equal("", (await Run("rules", "disable", Spray)).Error);
        Assert.Equal(DefenderIsOn, (await Run("rules", "enable", Spray)).Error.Trim());

        // From a file. One that was on before is not news.
        await Run("rules", "export", "--id", Spray, "--dir", "x");
        const string File = "x/password-spray-against-entra-id-accounts.yaml";
        _repo.Write(File, _repo.Read(File).Replace("severity: High", "severity: Low"));
        Assert.Equal("", (await Run("rules", "apply", "--file", File, "--yes")).Error);
        await Run("rules", "disable", Spray);
        Assert.Equal(DefenderIsOn, (await Run("rules", "apply", "--file", File, "--yes")).Error.Trim());

        // A new one that is made from a file which has it on.
        _tenant.Detections.Remove(Spray);
        var made = Make.Live(Make.Detection(Spray, "Made by hand")).Document;
        _repo.Write("made.yaml", made.ToYaml(null));
        Assert.Contains(SentinelIsOn, (await Run("detections", "create", "--file", "made.yaml", "--yes")).Error);

        // It is only advice, so nothing fails without access to the other product.
        await Run("rules", "disable", Spray);
        _tenant.GraphRoles.Clear();
        var alone = await Run("rules", "enable", Spray);
        Assert.Equal((0, ""), (alone.ExitCode, alone.Error));
    }

    [Theory]
    [InlineData("origin/HEAD")] // On a branch for a pull request.
    [InlineData("@{upstream}")] // On main.
    public async Task Plan_from_a_checkout_that_is_behind_says_so(string shared)
    {
        _repo.WriteRule(Make.Scheduled(), "one");
        _repo.Write("detections/defender/.gitkeep", "");
        await _repo.GitAsync("init", "--quiet", "-b", "main");
        await CommitAsync("first");
        const string Lacks = "warning: This checkout lacks 1 commit with changes to detections that origin/main has. If they are deployed,";
        Assert.DoesNotContain("This checkout lacks", (await Run("gitops", "plan")).Out);

        // A colleague pushes two commits, one of them to a rule, and they are fetched.
        _repo.Write("README.md", "docs");
        await CommitAsync("docs");
        _repo.WriteRule(Make.Scheduled().With("severity", "Low"), "one");
        await CommitAsync("a rule");
        await _repo.GitAsync("update-ref", "refs/remotes/origin/main", "HEAD");
        if (shared == "origin/HEAD")
        {
            await _repo.GitAsync("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main");
        }
        else
        {
            foreach (var (key, value) in new[] { ("remote.origin.url", "unused"), ("remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*"), ("branch.main.remote", "origin"), ("branch.main.merge", "refs/heads/main") })
            {
                await _repo.GitAsync("config", key, value);
            }
        }

        Assert.DoesNotContain("This checkout lacks", (await Run("gitops", "plan")).Out);
        await _repo.GitAsync("reset", "--quiet", "--hard", "HEAD~2");
        Assert.Contains(Lacks, (await Run("gitops", "plan")).Out);
        Assert.Contains(Lacks, (await Run("gitops", "apply")).Out);

        // A pipeline says what to compare with, and has the commit it is for.
        Assert.DoesNotContain("This checkout lacks", (await Run("gitops", "plan", "--base-ref", "HEAD")).Out);

        async Task CommitAsync(string message)
        {
            await _repo.GitAsync("add", ".");
            await _repo.GitAsync("commit", "--quiet", "-m", message);
        }
    }

    [Fact]
    public async Task Folder_that_does_not_exist_is_pointed_out()
    {
        _repo.WriteRule(Make.Scheduled(), "one");
        const string Missing = "warning: There is no folder 'detections/defender', so no Defender rules are read. Check gitops.defenderPath in sentinel-workbench.yaml, or leave defender out of gitops.sources.";
        var config = _repo.Read("sentinel-workbench.yaml");
        Assert.Contains(Missing, (await Run("gitops", "validate")).Out);
        Assert.Contains(Missing, (await Run("gitops", "plan")).Out);
        Assert.Contains("> **Warning:** There is no folder", (await Run("gitops", "plan", "--format", "markdown")).Out);
        Assert.DoesNotContain("There is no folder", (await Run("gitops", "plan", "--source", "sentinel")).Out);

        _repo.Write("detections/defender/.gitkeep", "");
        Assert.DoesNotContain("There is no folder", (await Run("gitops", "validate")).Out);

        // A typing mistake leaves nothing to deploy, and looked like success.
        _repo.Write("sentinel-workbench.yaml", config.TrimEnd() + "\ngitops:\n  sentinelPath: detection/sentinel\n");
        Assert.Contains("There is no folder 'detection/sentinel', so no Sentinel rules are read. Check gitops.sentinelPath", (await Run("gitops", "validate")).Out);
    }

    [Theory]
    [InlineData("error: There is no command 'rules lst'.\nfix:   Did you mean 'rules list'?\n", "rules", "lst", "x")]
    [InlineData("error: There is no command 'gitops deploy'.\nfix:   Use one of: init, pull, validate, plan, apply.\n", "gitops", "deploy", "--yes")]
    [InlineData("error: There is no command 'incident'.\nfix:   Did you mean 'incidents'?\n", "incident")]
    [InlineData("error: The query was not run. Line 1, column 14: Nothing follows 'where'.\n", "kql", "run", "SigninLogs | where")]
    public async Task Mistake_on_the_command_line_says_what_to_do(string error, params string[] command)
    {
        var result = await Run(command);
        Assert.Equal((1, error), (result.ExitCode, result.Error.ReplaceLineEndings("\n")));
        Assert.Empty(_tenant.Calls);
    }

    /// <summary>What a person types at the question before something is deleted or changed. Only a clear yes may go on.</summary>
    [Theory]
    [InlineData("y\n", true)]
    [InlineData(" YES \n", true)]
    [InlineData("n\n", false)]
    [InlineData("\n", false)]
    [InlineData("yep\n", false)]
    [InlineData("", false)] // The terminal was closed.
    public async Task Question_is_asked_before_a_change(string typed, bool goesOn)
    {
        const string Rule = "73e01a99-5cd7-4139-a149-9f2736ff2ab5";
        var detection = _tenant.Detections.Keys.First();
        var deleted = await Ask("detections", "delete", detection);
        Assert.Equal((goesOn ? 0 : 1, !goesOn), (deleted.ExitCode, _tenant.Detections.ContainsKey(detection)));
        Assert.Contains($"({detection})? [y/N] ", deleted.Out);
        Assert.Equal(goesOn ? "" : "Nothing was changed.", deleted.Error.Trim());

        _repo.WriteRule(Make.Scheduled(Rule, "Password spray against Entra ID accounts").With("severity", "Low"), "one");
        _repo.Write("detections/defender/.gitkeep", "");
        var applied = await Ask("gitops", "apply", "--source", "sentinel");
        Assert.Equal((goesOn ? 0 : 1, goesOn ? "Low" : "High"), (applied.ExitCode, _tenant.AlertRules[Rule].Str("properties", "severity")));
        Assert.Contains("Apply these changes? [y/N] ", applied.Out);

        async Task<CliResult> Ask(params string[] command)
        {
            var (output, error) = (new StringWriter(), new StringWriter());
            var host = Cli.Host(_repo.Root, new SocketsHttpHandler(), new() { [Endpoints.TestEndpointVariable] = _tenant.Url, ["AZURE_CLIENT_ID"] = "client", ["AZURE_CLIENT_SECRET"] = "secret" }, output, error);
            return new(await CommandLine.RunAsync(command, host with { IsInteractive = true, In = new StringReader(typed) }), output.ToString(), error.ToString());
        }
    }

    [Fact]
    public async Task Get_and_show_both_work_everywhere()
    {
        foreach (var command in new string[][] { ["rules", "{0}", "BuiltInFusion"], ["detections", "{0}", _tenant.Detections.Keys.First()], ["incidents", "{0}", "4821"] })
        {
            var (get, show) = (await Run([.. command.Select(c => c.Replace("{0}", "get"))]), await Run([.. command.Select(c => c.Replace("{0}", "show"))]));
            Assert.Equal((0, get.Out), (show.ExitCode, show.Out));
            Assert.NotEmpty(get.Out);
        }
    }

    /// <summary>These pairs leave the same letters for a file name, or none at all.</summary>
    [Theory]
    [InlineData("\u4E0D\u5BE9\u306A\u30B5\u30A4\u30F3\u30A4\u30F3", "\u7BA1\u7406\u8005\u306E\u8FFD\u52A0", "first-id", "second-id")]
    [InlineData("Rare login (EU)", "Rare login [EU]", "rare-login-eu", "rare-login-eu-2")]
    public async Task Rules_with_similar_names_do_not_replace_each_other(string one, string two, string fileOne, string fileTwo)
    {
        _tenant.AlertRules.Clear();
        foreach (var (id, name) in new[] { ("first-id", one), ("second-id", two) })
        {
            var rule = Make.Scheduled(id, name, query: $"SigninLogs | where Rule == '{id}'");
            _tenant.AlertRules[id] = rule;
            Assert.Equal(0, (await Run("detections", "migrate", "--rule", id, "--scaffold", "detections/defender")).ExitCode);
            Assert.Equal(0, (await Run("gitops", "apply", "--yes", "--source", "defender")).ExitCode);
        }

        Assert.Equal([one, two], new[] { "first-id", "second-id" }.Select(id => _tenant.Detections[id].Str("displayName")));
        Assert.Equal(0, (await Run("gitops", "pull", "--source", "sentinel")).ExitCode);
        foreach (var (file, id) in new[] { (fileOne, "first-id"), (fileTwo, "second-id") })
        {
            Assert.Contains($"id: {id}\n", _repo.Read($"detections/sentinel/{file}.yaml"));
            Assert.Contains($"id: {id}\n", _repo.Read($"detections/defender/{file}.yaml"));
        }
    }

    [Fact]
    public async Task Detection_is_scaffolded_from_a_sentinel_rule_and_created()
    {
        Assert.Contains("not eligible", (await Run("detections", "migrate")).Out);
        var migrate = await Run("detections", "migrate", "--rule", "73e01a99-5cd7-4139-a149-9f2736ff2ab5", "--scaffold", "out");
        Assert.Equal(0, migrate.ExitCode);

        var create = await Run("detections", "create", "--file", "out/password-spray-against-entra-id-accounts.yaml");
        Assert.Equal((0, ""), (create.ExitCode, create.Error));
        Assert.Equal("disabled", (string)_tenant.Detections["73e01a99-5cd7-4139-a149-9f2736ff2ab5"]["status"]!);

        Assert.Equal(1, (await Run("detections", "delete", "lsass-memory-read")).ExitCode);
        Assert.Equal(0, (await Run("detections", "delete", "lsass-memory-read", "--yes")).ExitCode);
        Assert.False(_tenant.Detections.ContainsKey("lsass-memory-read"));
    }

    [Fact]
    public async Task Second_copy_of_a_rule_is_pointed_out_before_it_is_created()
    {
        await Run("rules", "export", "--id", "73e01a99-5cd7-4139-a149-9f2736ff2ab5", "--dir", "out");
        const string Rule = "out/password-spray-against-entra-id-accounts.yaml";
        _repo.Write(Rule, _repo.Read(Rule).Replace("73e01a99-5cd7-4139-a149-9f2736ff2ab5", "99999999-9999-4999-8999-999999999999"));
        Assert.Contains("already has a rule with this name [73e01a99-5cd7-4139-a149-9f2736ff2ab5]", (await Run("rules", "apply", "--file", Rule, "--dry-run")).Out);

        await Run("gitops", "pull", "--source", "defender");
        const string Detection = "detections/defender/external-mailbox-forwarding-rule-created.yaml";
        _repo.Write(Detection, _repo.Read(Detection).Replace("id: mailbox-forwarding-external", "id: copy"));
        var create = await Run("detections", "create", "--file", Detection);
        Assert.Equal(1, create.ExitCode);
        Assert.Contains("already has a rule with this name [mailbox-forwarding-external]", create.Error);
        Assert.False(_tenant.Detections.ContainsKey("copy"));
        Assert.Equal(0, (await Run("detections", "create", "--file", Detection, "--yes")).ExitCode);
    }

    [Fact]
    public async Task Detection_update_shows_the_change_and_asks_first()
    {
        const string Id = "mailbox-forwarding-external";
        const string File = "detections/defender/external-mailbox-forwarding-rule-created.yaml";
        await Run("gitops", "pull", "--source", "defender");
        Assert.Contains("1 in sync", (await Run("detections", "update", "--file", File)).Out);

        var lines = _repo.Read(File).Split('\n').Where(l => !l.StartsWith("description:", StringComparison.Ordinal));
        _repo.Write(File, string.Join('\n', lines).Replace("severity: medium", "severity: low"));
        var before = _tenant.Detections[Id].ToText();
        foreach (var (flag, exit) in new[] { ("--dry-run", 0), (null, 1) })
        {
            var shown = await Run([.. new[] { "detections", "update", "--file", File, flag }.OfType<string>()]);
            Assert.Equal(exit, shown.ExitCode);
            Assert.Contains("detectionAction.alertTemplate.severity: medium -> low", shown.Out);
            Assert.Equal(before, _tenant.Detections[Id].ToText());
        }

        Assert.Equal(0, (await Run("detections", "update", "--file", File, "--yes")).ExitCode);
        Assert.Equal(("low", ""), (_tenant.Detections[Id].Str("detectionAction", "alertTemplate", "severity"), _tenant.Detections[Id].Str("description")));

        _repo.Write(File, _repo.Read(File).Replace("id: " + Id, "id: not-there"));
        var missing = await Run("detections", "update", "--file", File, "--yes");
        Assert.Equal(1, missing.ExitCode);
        Assert.Contains("There is no custom detection with the ID 'not-there'.", missing.Error);
    }

    [Fact]
    public async Task Update_says_when_it_turns_an_auto_disabled_detection_back_on()
    {
        const string File = "detections/defender/lsass-memory-read-by-unsigned-process.yaml";
        await Run("gitops", "pull", "--source", "defender");
        _repo.Write(File, _repo.Read(File).Replace("severity: high", "severity: low"));
        _repo.Write(File, string.Join('\n', _repo.Read(File).Split('\n').Where(l => !l.StartsWith("description:", StringComparison.Ordinal))));
        var dryRun = (await Run("detections", "update", "--file", File, "--dry-run")).Out;
        Assert.Contains("It stays off, as in the file.", dryRun);
        Assert.Matches(@"(?m)^    description: .+ -> ", dryRun);

        _repo.Write(File, _repo.Read(File).Replace("status: disabled", "status: enabled"));
        var update = await Run("detections", "update", "--file", File, "--yes");
        Assert.Contains("This file turns it back on, so fix the cause first.", update.Out);
        Assert.Equal((0, "enabled"), (update.ExitCode, _tenant.Detections["lsass-memory-read"].Str("status")));
    }

    [Theory]
    [InlineData("show", "99999")]
    [InlineData("comment", "99999", "text")]
    [InlineData("assign", "99999", "--to", "sam@example.com")]
    [InlineData("close", "99999", "--as", "truePositive")]
    public async Task Number_from_sentinel_is_explained(string command, params string[] rest)
    {
        var result = await Run(["incidents", command, .. rest]);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("error: Defender has no incident 99999.", result.Error);
        // Last and without a full stop, so that it can be copied.
        Assert.EndsWith("SecurityIncident | where IncidentNumber == 99999 | summarize arg_max(TimeGenerated, ProviderIncidentId, Title)", result.Error.TrimEnd());
    }

    [Theory]
    [InlineData("comment", "text")]
    [InlineData("assign", "--to", "sam@example.com", "--yes")]
    [InlineData("classify", "--as", "falsePositive", "--yes")]
    [InlineData("close", "--as", "truePositive", "--yes")]
    public async Task Merged_incident_is_not_changed_and_the_other_one_is_named(string command, params string[] rest)
    {
        // Merged while it was open, which leaves the status that Microsoft gives it.
        var incident = _tenant.Incidents["4820"];
        incident["status"] = "redirected";
        incident["redirectIncidentId"] = "4821";
        var before = incident.ToText();

        var result = await Run(["incidents", command, "4820", .. rest]);

        Assert.Equal((1, "error: Nothing was saved, because Defender merged incident 4820 into incident 4821.\nfix:   Work on incident 4821 instead. It has the alerts of both.\n"), (result.ExitCode, result.Error.ReplaceLineEndings("\n")));
        Assert.Equal(before, incident.ToText());
        Assert.Contains("  Defender merged this incident into incident 4821, which has the alerts of both. Work on that one.", (await Run("incidents", "show", "4820")).Out);
    }

    [Fact]
    public async Task Incident_can_be_started_closed_and_reopened()
    {
        string? Saved(string key) => _tenant.Incidents["4821"].Str(key);
        Assert.Contains("Incident 4821: status inProgress", (await Run("incidents", "start", "#4821")).Out);
        Assert.Equal("Nothing was changed. Incident 4821 has the status inProgress already.", (await Run("incidents", "start", "4821")).Out.Trim());
        Assert.Contains("has the status inProgress already", (await Run("incidents", "reopen", "4821")).Out);
        Assert.Equal("inProgress", Saved("status"));

        // As the Defender portal writes them.
        Assert.Equal(0, (await Run("incidents", "close", "4821", "--as", "True positive", "--determination", "compromised account")).ExitCode);
        Assert.Equal(("resolved", "truePositive", "compromisedAccount"), (Saved("status"), Saved("classification"), Saved("determination")));
        var closed = await Run("incidents", "start", "4821");
        Assert.Equal((1, "error: Incident 4821 is closed.\nfix:   Open it again with 'incidents reopen' first.\n"), (closed.ExitCode, closed.Error.ReplaceLineEndings("\n")));

        Assert.Contains("status active", (await Run("incidents", "reopen", "4821")).Out);
        Assert.Equal(("active", "truePositive"), (Saved("status"), Saved("classification")));
        Assert.Contains("'benign' is not a valid determination. For falsePositive, use one of: notMalicious, notEnoughDataToValidate, other.",
            (await Run("incidents", "classify", "4821", "--as", "falsePositive", "--determination", "benign")).Error);
    }

    [Fact]
    public async Task Incident_is_not_given_to_somebody_called_none()
    {
        await Run("incidents", "assign", "4821", "--to", "sam@example.com");
        var none = await Run("incidents", "assign", "4821", "--to", "None");
        Assert.Equal((0, "", null), (none.ExitCode, none.Error, _tenant.Incidents["4821"].Str("assignedTo")));

        // It is saved, because a team can have names of its own.
        var team = await Run("incidents", "assign", "4821", "--to", "Tier 2");
        Assert.Equal((0, "Tier 2"), (team.ExitCode, _tenant.Incidents["4821"].Str("assignedTo")));
        Assert.StartsWith("warning: 'Tier 2' does not look like a sign-in name", team.Error);
    }

    [Fact]
    public async Task Incident_id_that_is_not_a_number_is_not_put_into_a_query()
    {
        var result = await Run("incidents", "show", "1 | union *");
        Assert.Contains("Defender has no incident with this ID.", result.Error);
        Assert.DoesNotContain("union", result.Error);
    }

    [Fact]
    public async Task Incident_triage()
    {
        var list = await Run("incidents", "list", "--severity", "high");
        Assert.Contains("4821", list.Out);
        Assert.DoesNotContain("4817", list.Out);

        var evidence = (await Run("incidents", "show", "4821")).Out;
        Assert.Contains("Evidence (3)", evidence);
        Assert.Contains("Password spray against Entra ID accounts\n  203.0.113.24 failed to sign in to 63 accounts within an hour.\n  FailedAccounts: 63\n  Countries: NL, DE\n", evidence.ReplaceLineEndings("\n"));
        Assert.DoesNotContain("@odata", evidence);
        Assert.Matches(@"priorityScore: +92 of 100\s+tags: +Attack disruption, VIP", evidence);
        Assert.Contains("Attack summary\nOne address failed to sign in to 63 accounts", evidence.ReplaceLineEndings("\n"));
        var closed = (await Run("incidents", "show", "4809")).Out;
        Assert.Matches(@"resolvingComment: +Alex was moving the project files", closed);
        Assert.DoesNotContain("tags:", closed);
        Assert.DoesNotContain("priorityScore", (await Run("incidents", "show", "4817")).Out);
        Assert.Matches(@"IP address +203\.0\.113\.24 +attacker, source +malicious +active +NL", evidence);

        Assert.Equal(0, (await Run("incidents", "assign", "4821", "--to", "sam@example.com")).ExitCode);
        Assert.Equal(0, (await Run("incidents", "comment", "4821", "Reset the password")).ExitCode);
        var close = await Run("incidents", "close", "4821", "--as", "truePositive", "--determination", "compromisedAccount");
        Assert.Contains("status resolved, owner sam@example.com, classification truePositive", close.Out);

        // Without a terminal to ask in, someone else's decision is only replaced when told to.
        var taken = await Run("incidents", "assign", "4821", "--to", "alex@example.com");
        Assert.Equal((1, "Incident 4821 is assigned to sam@example.com. Replace that? Pass --yes to confirm when there is no terminal."), (taken.ExitCode, taken.Error.Trim()));
        var overturned = await Run("incidents", "close", "4821", "--as", "falsePositive");
        Assert.Equal(1, overturned.ExitCode);
        Assert.Contains("is classified as true positive, compromised account. Replace that?", overturned.Error);
        Assert.Equal(("sam@example.com", "truePositive"), (_tenant.Incidents["4821"].Str("assignedTo"), _tenant.Incidents["4821"].Str("classification")));

        Assert.Contains("owner sam@example.com, classification falsePositive, determination unknown", (await Run("incidents", "close", "4821", "--as", "falsePositive", "--yes")).Out);
        Assert.Contains("owner none", (await Run("incidents", "assign", "4821", "--clear")).Out);
        // Nothing is asked of Microsoft for a pair that contradicts itself.
        _tenant.Calls.Clear();
        var contradiction = await Run("incidents", "classify", "4821", "--as", "FalsePositive", "--determination", "phishing");
        Assert.Equal((1, "error: 'phishing' does not go with 'falsePositive'.\nfix:   Use one of: notMalicious, notEnoughDataToValidate, other.\n"), (contradiction.ExitCode, contradiction.Error.ReplaceLineEndings("\n")));
        Assert.Contains("30,001 characters", (await Run("incidents", "comment", "4821", new string('x', 30_001))).Error);
        Assert.Empty(_tenant.Calls);
        Assert.Contains("'nope' is not a valid classification", (await Run("incidents", "close", "4821", "--as", "nope")).Error);
        Assert.Contains("Reset the password", (await Run("incidents", "show", "4821")).Out);
    }

    [Fact]
    public async Task Kql_formats_and_live_validation()
    {
        Assert.Contains("'=HYPERLINK", (await Run("kql", "run", "SigninLogs", "-o", "csv")).Out);
        Assert.Contains("ws-042", (await Run("kql", "run", "DeviceProcessEvents", "--engine", "hunting")).Out);

        _repo.Write("good.kql", "SigninLogs | take 5\n");
        _repo.Write("bad.kql", "SigninLogs | takee 5\n");
        _repo.Write("missing.kql", "NoSuchTable\n");
        Assert.Equal(0, (await Run("kql", "validate", "good.kql", "--live")).ExitCode);
        Assert.Contains("bad.kql:1: error: 'takee'", (await Run("kql", "validate", "good.kql", "bad.kql")).Error);
        Assert.Contains("The service rejected the query", (await Run("kql", "validate", "missing.kql", "--live")).Error);
    }

    [Fact]
    public async Task Sign_in_covers_azure_when_only_azure_needs_multi_factor_authentication()
    {
        _tenant.NeedsStrongSignIn.Add("management.azure.com");
        using var browser = new HttpClient();
        var visited = new List<string>();
        async Task<CliResult> Interactive(params string[] args)
        {
            var (output, error) = (new StringWriter(), new StringWriter());
            var environment = new Dictionary<string, string> { [Endpoints.TestEndpointVariable] = _tenant.Url, ["AZURE_CLIENT_ID"] = "client", ["SENTINEL_WORKBENCH_AUTH"] = "browser" };
            var exit = await CommandLine.RunAsync(args, Cli.Host(_repo.Root, new SocketsHttpHandler(), environment, output, error, url =>
            {
                visited.Add(Uri.UnescapeDataString(url));
                _ = browser.GetAsync(url);
                return true;
            }));
            return new(exit, output.ToString(), error.ToString());
        }

        var login = await Interactive("auth", "login");
        Assert.Equal((0, ""), (login.ExitCode, login.Error));
        Assert.Contains("Azure needs another step, such as multi-factor authentication.", login.Out);
        Assert.Equal(2, visited.Count);
        Assert.Contains("scope=https://graph.microsoft.com/.default", visited[0]);
        Assert.DoesNotContain("claims=", visited[0]);
        Assert.Contains("scope=https://management.azure.com/.default", visited[1]);
        Assert.Contains("""claims={"access_token":""", visited[1]);
        Assert.Equal(0, (await Interactive("rules", "list")).ExitCode);

        // A policy that is added later is reported with what to do.
        _tenant.NeedsStrongSignIn.Add("management.azure.com");
        var refused = await Interactive("rules", "list");
        Assert.Equal(1, refused.ExitCode);
        Assert.Contains("fix:   Entra ID wants another step, such as multi-factor authentication. Run 'sentinel-workbench auth login'", refused.Error);
        Assert.Equal(2, visited.Count);
    }

    [Theory]
    [InlineData("rules", "export")]
    [InlineData("detections", "migrate")]
    [InlineData("detections", "migrate", "-o", "json")]
    public async Task Rules_that_could_not_be_read_are_mentioned(params string[] command)
    {
        var all = await Run(command);
        Assert.Equal((0, ""), (all.ExitCode, all.Error));
        Assert.Contains("break", all.Out, StringComparison.OrdinalIgnoreCase);

        _tenant.PreviewListFailure = 500;
        var partial = await Run(command);
        Assert.Equal(0, partial.ExitCode);
        Assert.DoesNotContain("break glass", partial.Out, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith("warning: NRT, ML and Threat Intelligence rules, and the sub-techniques of other rules, may be missing", partial.Error);
    }

    [Fact]
    public async Task Rules_can_be_given_by_name()
    {
        const string Id = "a4b7e2d1-93c6-4f0b-8f0f-6b7c8d9e0003";
        Assert.Contains($"id: {Id}", (await Run("rules", "get", "mass download from sharepoint ")).Out);
        Assert.Contains("Mass download from SharePoint is disabled.", (await Run("rules", "disable", "Mass download from SharePoint")).Out);
        Assert.False(_tenant.AlertRules[Id].Bool("properties", "enabled"));
        // With or without what Sentinel puts in front of the name.
        Assert.Contains("0c1f3a52-7f3e-4c8e-9f51-2f3a86a1b001", (await Run("rules", "get", "AUTO DISABLED Rare process on domain controllers")).Out);
        Assert.Contains("kind: NRT", (await Run("rules", "get", "Break glass account used")).Out);
        Assert.Contains("1 rules exported.", (await Run("rules", "export", "--id", "Break glass account used")).Out);
        Assert.Contains("(NRT): needs changes", (await Run("detections", "migrate", "--rule", "Break glass account used")).Out);
        Assert.Contains("id: lsass-memory-read", (await Run("detections", "get", "LSASS memory read by unsigned process")).Out);
        Assert.Contains("Deleted.", (await Run("detections", "delete", "LSASS memory read by unsigned process", "--yes")).Out);
        Assert.False(_tenant.Detections.ContainsKey("lsass-memory-read"));
    }

    [Theory]
    [InlineData("rules get 73e01a99-5cd7-4139-a149-000000000000", "There is no Sentinel rule with the ID or name '73e01a99-5cd7-4139-a149-000000000000'.", "Run 'rules list' to see them all.")]
    [InlineData("rules disable sharepoint", "There is no Sentinel rule with the ID or name 'sharepoint'.", "Did you mean 'Mass download from SharePoint'?")]
    [InlineData("rules disable Mass download from SharePiont", "There is no Sentinel rule", "Did you mean 'Mass download from SharePoint'?")]
    [InlineData("rules disable for", "There is no Sentinel rule", "Did you mean 'Impossible travel for privileged users'?")]
    [InlineData("rules disable on", "There is no Sentinel rule", "Give the whole name. These contain that text: '")]
    [InlineData("detections delete a", "There is no custom detection with the ID or name 'a'.", "Give the whole name. These contain that text: '")]
    public async Task Rule_that_does_not_exist_is_explained(string command, string error, string fix)
    {
        var parts = command.Split(' ', 3);
        var result = await Run([.. parts, .. parts[1] == "delete" ? ["--yes"] : Array.Empty<string>()]);
        Assert.Equal(1, result.ExitCode);
        Assert.StartsWith("error: " + error, result.Error);
        Assert.Contains("fix:   " + fix, result.Error);
        Assert.DoesNotContain(_tenant.Calls, c => c.StartsWith("PUT", StringComparison.Ordinal) || c.StartsWith("DELETE", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Name_that_two_rules_share_changes_neither()
    {
        _tenant.AlertRules["5f0c9f7e-1c0e-49a5-8a43-0f5a4b1c0002"]["properties"]!["displayName"] = "Mass download from SharePoint";
        var result = await Run("rules", "disable", "Mass download from SharePoint");
        Assert.Equal(1, result.ExitCode);
        Assert.StartsWith("error: 2 rules are called 'Mass download from SharePoint': ", result.Error);
        Assert.Contains("5f0c9f7e-1c0e-49a5-8a43-0f5a4b1c0002", result.Error);
        Assert.DoesNotContain(_tenant.Calls, c => c.StartsWith("PUT", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Me_is_the_person_who_is_signed_in()
    {
        // An app has no incidents of its own.
        var app = await Run("incidents", "assign", "4821", "--to", "me");
        Assert.Equal(1, app.ExitCode);
        Assert.StartsWith("error: This sign-in belongs to an app and not to a person, so 'me' is nobody.", app.Error);
        Assert.Equal(1, (await Run("incidents", "list", "--owner", "me")).ExitCode);
        Assert.DoesNotContain(_tenant.Calls, c => c.StartsWith("PATCH", StringComparison.Ordinal));

        new SessionStore(Path.Combine(_repo.Root, ".home")).Write("contoso.example", "client", "rt");
        Task<CliResult> Person(params string[] args) => Cli.RunAsync(_repo.Root, new SocketsHttpHandler(), new()
        {
            [Endpoints.TestEndpointVariable] = _tenant.Url, ["AZURE_CLIENT_ID"] = "client", ["SENTINEL_WORKBENCH_AUTH"] = "browser",
        }, args);
        Assert.Contains("1 incident.", (await Person("incidents", "list", "--owner", "me")).Out);
        Assert.Contains("owner alex@example.com", (await Person("incidents", "assign", "4821", "--to", "me")).Out);
        Assert.Contains("2 incidents.", (await Person("incidents", "list", "--owner", "ME")).Out);

        // It is still asked before a colleague's incident is taken.
        await Person("incidents", "assign", "4821", "--to", "sam@example.com", "--yes");
        Assert.Contains("is assigned to sam@example.com. Replace that?", (await Person("incidents", "assign", "4821", "--to", "me")).Error);
    }

    [Fact]
    public async Task Pull_only_replaces_uncommitted_work_when_told_to()
    {
        const string Query = "detections/sentinel/break-glass-account-used.kql";
        await Run("gitops", "pull", "--source", "sentinel");
        await _repo.GitAsync("init", "--quiet");
        await _repo.GitAsync("add", ".");
        await _repo.GitAsync("commit", "--quiet", "-m", "pull");
        _repo.Write(Query, _repo.Read(Query) + "// not finished\n");

        var pull = await Run("gitops", "pull", "--source", "sentinel");
        Assert.Equal(0, pull.ExitCode);
        Assert.Contains("kept     detections/sentinel/break-glass-account-used.yaml  (It has changes that are not committed. Commit them first, or use --force to replace them.)", pull.Out);
        Assert.EndsWith("// not finished\n", _repo.Read(Query));

        Assert.Contains("updated  detections/sentinel/break-glass-account-used.yaml", (await Run("gitops", "pull", "--source", "sentinel", "--force")).Out);
        Assert.DoesNotContain("not finished", _repo.Read(Query));
    }

    /// <summary>Answers query calls itself, and passes everything else on to the mock tenant.</summary>
    private sealed class QueryHandler(Func<string, HttpResponseMessage?> answer) : DelegatingHandler(new SocketsHttpHandler())
    {
        private int _now;
        private int _nowHunting;

        public int Most { get; private set; }

        public int MostHunting { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var hunting = request.RequestUri!.AbsolutePath.EndsWith("runHuntingQuery", StringComparison.Ordinal);
            if (!hunting && !request.RequestUri.AbsolutePath.EndsWith("/query", StringComparison.Ordinal))
            {
                return await base.SendAsync(request, cancellationToken);
            }

            lock (this)
            {
                Most = Math.Max(Most, hunting ? 0 : ++_now);
                MostHunting = Math.Max(MostHunting, hunting ? ++_nowHunting : 0);
            }

            try
            {
                await Task.Delay(40, cancellationToken);
                var response = answer(await request.Content!.ReadAsStringAsync(cancellationToken));
                return response ?? await base.SendAsync(request, cancellationToken);
            }
            finally
            {
                lock (this)
                {
                    _ = hunting ? --_nowHunting : --_now;
                }
            }
        }
    }

    /// <summary>Stops the command while a request that changes something is on its way, as Ctrl+C does.</summary>
    private sealed class StopDuringWrite(int write, CancellationTokenSource stop) : DelegatingHandler(new SocketsHttpHandler())
    {
        private int _writes;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var response = await base.SendAsync(request, cancellationToken);
            if (request.Method == HttpMethod.Put && ++_writes == write)
            {
                await stop.CancelAsync();
                cancellationToken.ThrowIfCancellationRequested();
            }

            return response;
        }
    }

    [Fact]
    public async Task Apply_that_is_stopped_says_how_far_it_got()
    {
        for (var i = 0; i < 4; i++)
        {
            _repo.WriteRule(Make.Scheduled($"rule-{i}", $"New {i}"));
        }

        using var stop = new CancellationTokenSource();
        using var handler = new StopDuringWrite(3, stop);
        var output = new StringWriter();
        var error = new StringWriter();
        var host = Cli.Host(_repo.Root, handler, new() { [Endpoints.TestEndpointVariable] = _tenant.Url, ["AZURE_CLIENT_ID"] = "client", ["AZURE_CLIENT_SECRET"] = "secret" }, output, error);
        Assert.Equal(1, await SentinelWorkbench.Cli.CommandLine.RunAsync(["gitops", "apply", "--source", "sentinel", "--yes"], host, stop.Token));

        Assert.Contains("created  sentinel  New 1", output.ToString());
        Assert.DoesNotContain("created  sentinel  New 2", output.ToString());
        Assert.Matches(@"error: Stopped after 2 of \d+ changes\. The change to 'New 2' was on its way, and may have been made too\.", error.ToString());
        Assert.Contains("fix:   Run the same command again.", error.ToString());

        // It was made, so only the last one is left.
        var again = await Run("gitops", "apply", "--source", "sentinel", "--yes");
        Assert.DoesNotContain("created  sentinel  New 2", again.Out);
        Assert.Contains("created  sentinel  New 3", again.Out);
    }

    private Task<CliResult> RunWith(HttpMessageHandler handler, params string[] args) => Cli.RunAsync(_repo.Root, handler, new()
    {
        [Endpoints.TestEndpointVariable] = _tenant.Url,
        ["AZURE_CLIENT_ID"] = "client",
        ["AZURE_CLIENT_SECRET"] = "secret",
    }, args);

    private void WriteManyRules()
    {
        for (var i = 0; i < 12; i++)
        {
            _repo.WriteRule(Make.Scheduled($"rule-{i:00}", $"Rule {i:00}", query: $"SigninLogs\n| where Number == {i}"));
        }

        for (var i = 0; i < 3; i++)
        {
            var rule = Make.Detection($"det-{i}", $"Detection {i}");
            _repo.WriteRule(rule);
        }
    }

    private static HttpResponseMessage Refuse(System.Net.HttpStatusCode status, string message)
    {
        var response = Make.Error(status, "Error", message);
        response.Headers.RetryAfter = new(TimeSpan.Zero);
        return response;
    }

    [Theory]
    [InlineData("logs", 500_000, "Log Analytics returns 500,000 rows at most")]
    [InlineData("logs", 499_999, null)]
    [InlineData("hunting", 100_000, "Defender returns 100,000 rows at most")]
    public async Task Result_that_was_cut_off_at_the_limit_says_so(string engine, int rows, string? warning)
    {
        var list = string.Join(',', Enumerable.Repeat(engine == "logs" ? "[1]" : "{}", rows));
        using var handler = new QueryHandler(_ => Make.Json(engine == "logs" ? $$"""{"tables":[{"columns":[{"name":"A","type":"long"}],"rows":[{{list}}]}]}""" : $$"""{"schema":[{"name":"A","type":"Int64"}],"results":[{{list}}]}"""));
        var run = await RunWith(handler, "kql", "run", "T", "-e", engine, "-o", "csv");
        Assert.Contains(warning ?? "", run.Error);
        Assert.Equal((warning is null, warning is null ? 0 : 1), (run.Error.Length == 0, run.ExitCode));

        // That many rows raise an alert in any case.
        _repo.WriteRule(engine == "logs" ? Make.Scheduled() : Make.Detection("d", "D"), "r");
        Assert.DoesNotContain("not known", (await RunWith(handler, "kql", "test", $"detections/{(engine == "logs" ? "sentinel" : "defender")}/r.yaml", "--rows", "1")).Out);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    public async Task Part_of_a_result_is_not_taken_for_all_of_it(int rows)
    {
        _repo.WriteRule(Make.Scheduled(), "r");
        using var handler = new QueryHandler(_ => Make.Json(new JsonObject
        {
            ["tables"] = new JsonArray(new JsonObject
            {
                ["columns"] = JsonNode.Parse("""[{"name":"TimeGenerated","type":"datetime"},{"name":"IPAddress","type":"string"}]"""),
                ["rows"] = new JsonArray([.. Enumerable.Range(0, rows).Select(i => (JsonNode)new JsonArray("2026-12-29T00:00:00Z", $"192.0.2.{i}"))]),
            }),
            ["error"] = new JsonObject { ["code"] = "PartialError", ["message"] = "The query used too much memory." },
        }.ToText()));

        var test = await RunWith(handler, "kql", "test", "detections/sentinel/r.yaml");
        Assert.Contains("The result is not complete, so it is not known whether it would raise an alert.", test.Out);
        Assert.DoesNotContain("raise an alert now", test.Out);
        Assert.Contains("The query used too much memory.", test.Error);
        Assert.Equal(1, test.ExitCode);

        // The rows are still there, but a script has to be able to tell.
        var run = await RunWith(handler, "kql", "run", "SigninLogs | take 5", "-o", "json");
        Assert.Equal((1, rows), (run.ExitCode, JsonNode.Parse(run.Out)!.AsArray().Count));
        Assert.Contains("The query used too much memory.", run.Error);
    }

    [Theory]
    [InlineData("gitops", "validate", "--live")]
    [InlineData("kql", "validate", "detections", "--live")]
    public async Task Live_check_asks_several_at_once_and_finishes_when_one_query_fails(params string[] command)
    {
        WriteManyRules();
        _repo.Write("detections/sentinel/rule-05.yaml", _repo.Read("detections/sentinel/rule-05.yaml").Replace("severity: Medium", "severity: Critical"));
        using var handler = new QueryHandler(body =>
            body.Contains("Number == 3") ? Refuse(System.Net.HttpStatusCode.GatewayTimeout, "Too slow.")
            : body.Contains("Number == 9") ? Refuse(System.Net.HttpStatusCode.BadRequest, "No such column 'Number'.")
            : body.Contains("Number == 5") ? throw new InvalidOperationException("A rule with an error of its own is not worth a call.") : null);

        var result = await RunWith(handler, command);

        Assert.Equal(1, result.ExitCode);
        Assert.InRange(handler.Most, 2, 4);
        Assert.Equal(1, handler.MostHunting);
        var errors = result.Error.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r')).ToList();
        Assert.Equal(3, errors.Count);
        Assert.Contains(errors, e => e.StartsWith("detections/sentinel/rule-03.kql:1: error: This query could not be checked. The query was stopped.", StringComparison.Ordinal));
        Assert.Contains("detections/sentinel/rule-09.kql:1: error: The service rejected the query: No such column 'Number'.", errors);
        Assert.Contains(errors, e => e.Contains("rule-05.yaml") && e.Contains("'Critical' is not valid"));

        // The config here does not name the workspace ID. It is looked up, but not for every query.
        Assert.InRange(_tenant.Calls.Count(c => c.EndsWith("/workspaces/ws", StringComparison.Ordinal)), 1, 4);
    }

    [Theory]
    [InlineData(System.Net.HttpStatusCode.Forbidden, "Assign the Azure role")]
    [InlineData(System.Net.HttpStatusCode.TooManyRequests, "HTTP 429")]
    public async Task Live_check_that_cannot_go_on_still_reports_what_it_found(System.Net.HttpStatusCode status, string reason)
    {
        WriteManyRules();
        _repo.Write("detections/sentinel/rule-05.yaml", _repo.Read("detections/sentinel/rule-05.yaml").Replace("severity: Medium", "severity: Critical"));
        var asked = 0;
        using var handler = new QueryHandler(body => !body.Contains("SigninLogs") ? null : Interlocked.Increment(ref asked) is var n && n > 6 ? Refuse(status, "No.") : null);

        var result = await RunWith(handler, "gitops", "validate", "--live");

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("'Critical' is not valid", result.Error);
        Assert.Contains("5 queries were not checked by the service.", result.Error);
        Assert.Contains(reason, result.Error);
    }

    [Fact]
    public async Task Live_check_covers_every_column_a_rule_uses()
    {
        // The mock returns TimeGenerated, UserPrincipalName, IPAddress and FailedAttempts for every log query.
        void Rule(string title, string query)
        {
            _repo.Write("detections/sentinel/r.yaml", Make.Live(Make.Scheduled(name: "Try me").With("alertDetailsOverride", new JsonObject { ["alertDisplayNameFormat"] = title })).Document.ToYaml("r.kql"));
            _repo.Write("detections/sentinel/r.kql", query);
        }

        Rule("From {{Country}}", "SigninLogs\n");
        Assert.Contains("0 errors, 0 warnings.", (await Run("gitops", "validate")).Out);
        var live = await Run("gitops", "validate", "--live");
        Assert.Equal(1, live.ExitCode);
        Assert.Matches(@"^detections/sentinel/r\.yaml:\d+: error: The query does not return column 'Country', which 'alertDisplayNameFormat' needs\.\s*$", live.Error);
        Assert.DoesNotContain("r.yaml:1:", live.Error);
        Assert.Contains("does not return column 'Country'", (await Run("kql", "validate", "detections/sentinel/r.yaml", "--live")).Error);
        var tried = await Run("kql", "test", "detections/sentinel/r.yaml");
        Assert.Equal(1, tried.ExitCode);
        Assert.Contains("does not return column 'Country'", tried.Error);

        // Without the service this is only a guess, because the query does not name its second column.
        Rule("{{FailedAttempts}} attempts", "SigninLogs\n| project TimeGenerated, toint(Tries)\n");
        Assert.Contains("warning: The query does not return column 'FailedAttempts'", (await Run("gitops", "validate")).Out);
        var settled = await Run("gitops", "validate", "--live");
        Assert.Equal((0, ""), (settled.ExitCode, settled.Error));
        Assert.Contains("0 errors, 0 warnings.", settled.Out);
    }

    [Fact]
    public async Task Folder_of_queries_and_rules_can_be_checked()
    {
        _repo.WriteRule(Make.Scheduled(), "one");
        _repo.Write("detections/sentinel/pipeline.yaml", "trigger: none\n");
        _repo.Write("hunting/a.kql", "DeviceEvents | take 5\n");
        _repo.Write("hunting/deeper/b.kql", "DeviceEvents\n| takee 5\n");
        _repo.Write("empty/notes.txt", "");

        // The rule and its query count as one, and the pipeline is none of its business.
        var rules = await Run("kql", "validate", "detections");
        Assert.Equal((0, "1 file(s) checked. No errors."), (rules.ExitCode, rules.Out.Trim()));

        var hunting = await Run("kql", "validate", "hunting/");
        Assert.Equal(1, hunting.ExitCode);
        Assert.Equal("hunting/deeper/b.kql:2: error: 'takee' is not a KQL operator. Did you mean 'take'?", hunting.Error.Trim());
        _repo.Write("hunting/deeper/b.kql", "DeviceEvents\n| take 5\n");
        Assert.Contains("4 file(s) checked. No errors.", (await Run("kql", "validate", "hunting", "detections", "detections/sentinel/one.kql")).Out);
        Assert.Contains("3 file(s) checked, including a live compile. No errors.", (await Run("kql", "validate", ".", "--live")).Out);
        Assert.Contains("error: There are no rules or .kql files in empty.", (await Run("kql", "validate", "empty")).Error);

        // A query that is broken is reported once, with its rule.
        _repo.Write("detections/sentinel/one.kql", "SigninLogs | wher x\n");
        Assert.Single((await Run("kql", "validate", "detections")).Error.Trim().Split('\n'));
    }

    [Fact]
    public async Task File_in_an_old_encoding_is_not_deployed_with_lost_characters()
    {
        const string Folder = "detections/sentinel/";
        const string Lost = "This line has a character that is not saved as UTF-8";
        void Save(string file, string text, Encoding encoding) => File.WriteAllBytes(Path.Combine(_repo.Root, file), [.. encoding.GetPreamble(), .. encoding.GetBytes(text)]);
        _repo.WriteRule(Make.Scheduled(name: "M\u00FCller", query: "SigninLogs\n| where User == 'm\u00FCller@example.com'"), "r");
        var yaml = _repo.Read(Folder + "r.yaml");
        var query = _repo.Read(Folder + "r.kql");
        Assert.Equal(0, (await Run("gitops", "validate")).ExitCode);

        // Visual Studio and PowerShell on Windows save like this, and say so in the file.
        foreach (var encoding in new Encoding[] { Encoding.Unicode, Encoding.BigEndianUnicode, new UTF8Encoding(true) })
        {
            Save(Folder + "r.yaml", yaml, encoding);
            Save(Folder + "r.kql", query, encoding);
            Assert.Equal(0, (await Run("gitops", "validate")).ExitCode);
            Assert.Equal(0, (await Run("kql", "validate", Folder + "r.yaml", Folder + "r.kql")).ExitCode);
        }

        Save(Folder + "r.yaml", yaml, new UTF8Encoding(false));
        Save(Folder + "r.kql", query, Encoding.Latin1);
        var validate = await Run("gitops", "validate");
        Assert.Contains($"{Folder}r.kql:2: error: {Lost}", validate.Error);
        Assert.Equal((1, 1), (validate.ExitCode, (await Run("gitops", "plan")).ExitCode));
        foreach (var target in new[] { Folder + "r.kql", "detections" })
        {
            Assert.Contains($"{Folder}r.kql:2: error: {Lost}", (await Run("kql", "validate", target)).Error);
        }

        Assert.Contains($"r.kql:2: {Lost}", (await Run("kql", "run", "--file", Folder + "r.kql")).Error);
        Assert.Contains($"r.kql:2: {Lost}", (await Run("kql", "test", Folder + "r.yaml")).Error);

        var line = yaml.Split('\n').ToList().FindIndex(l => l.StartsWith("displayName", StringComparison.Ordinal)) + 1;
        Save(Folder + "r.yaml", yaml, Encoding.Latin1);
        Save(Folder + "r.kql", query, new UTF8Encoding(false));
        Assert.Contains($"{Folder}r.yaml:{line}: error: {Lost}", (await Run("gitops", "validate")).Error);
        Assert.Contains($"{Folder}r.yaml:{line}: error: {Lost}", (await Run("rules", "diff", "--file", Folder + "r.yaml")).Error);
    }

    [Theory]
    [InlineData("utf-8", true)]
    [InlineData("utf-16", true)]
    [InlineData("iso-8859-1", false)]
    public async Task Piped_text_is_read_as_utf8_or_refused(string encoding, bool works)
    {
        const string Query = "T | where User == 'm\u00FCller'";
        var piped = Encoding.GetEncoding(encoding);
        using var reader = TextFile.Piped(new MemoryStream([.. piped.GetPreamble(), .. piped.GetBytes(Query)]));
        var read = TextFile.ReadPipedAsync(reader, default);
        if (works)
        {
            Assert.Equal(Query, await read);
            return;
        }

        Assert.Equal("Save it as a UTF-8 file, and use --file.", (await Assert.ThrowsAsync<WorkbenchException>(() => read)).Fix);
    }

    [Fact]
    public async Task Name_of_a_file_is_not_run_as_a_query()
    {
        _repo.Write("q.kql", "SigninLogs | take 1\n");
        _tenant.Calls.Clear();
        var name = await Run("kql", "run", "q.kql");
        Assert.Equal((1, "error: 'q.kql' is the name of a file, and not a query.\nfix:   Run it with 'kql run --file q.kql'.\n"), (name.ExitCode, name.Error.ReplaceLineEndings("\n")));
        Assert.Contains("There is no query to run.", (await Run("kql", "run")).Error);
        Assert.Empty(_tenant.Calls);
        Assert.Equal(0, (await Run("kql", "run", "--file", "q.kql")).ExitCode);
    }

    [Fact]
    public async Task Rule_can_be_tried_before_it_is_deployed()
    {
        // The mock answers every log query with 3 rows.
        void Rule(string trigger, int threshold) => _repo.Write("r.yaml", Make.Live(Make.Scheduled(name: "Try me").With("queryPeriod", "PT5H").With("triggerOperator", trigger).With("triggerThreshold", threshold)).Document.ToYaml("r.kql"));
        _repo.Write("r.kql", "SigninLogs\n| project TimeGenerated, IPAddress\n");

        Rule("GreaterThan", 0);
        var fires = await Run("kql", "test", "r.yaml", "--rows", "1");
        Assert.Equal((0, ""), (fires.ExitCode, fires.Error));
        Assert.StartsWith("Try me: 3 rows in the last 5 hours.\nIt would raise an alert now. It alerts on any row.\n", fires.Out.ReplaceLineEndings("\n"));
        Assert.Contains("2 more. Use --rows to see them.", fires.Out);

        // Only what one run finds says how many alerts it raises.
        _repo.Write("r.yaml", _repo.Read("r.yaml") + "eventGroupingSettings:\n  aggregationKind: AlertPerResult\n");
        Assert.Contains("It alerts on any row. Each row gets an alert of its own, so that is 3 alerts.\n", (await Run("kql", "test", "r.yaml")).Out.ReplaceLineEndings("\n"));
        Assert.DoesNotContain("alert of its own", (await Run("kql", "test", "r.yaml", "--since", "7d")).Out);

        Rule("GreaterThan", 3);
        Assert.Contains("It would not raise an alert now. It alerts on more than 3 rows.", (await Run("kql", "test", "r.yaml")).Out);
        Assert.Contains("3 rows in the last 7 days.\nIt alerts on more than 3 rows. Each run reads the last 5 hours, so this is not one run.", (await Run("kql", "test", "r.yaml", "--since", "7d")).Out.ReplaceLineEndings("\n"));

        // The mock's first row is about this address.
        Rule("GreaterThan", 0);
        Assert.DoesNotContain("Alert name", (await Run("kql", "test", "r.yaml")).Out);
        _repo.Write("r.yaml", _repo.Read("r.yaml") + "alertDetailsOverride:\n  alertDisplayNameFormat: \"Sign-ins from {{IPAddress}}\"\n");
        Assert.Contains("\nAlert name, from the first row: Sign-ins from 203.0.113.24\n", (await Run("kql", "test", "r.yaml")).Out.ReplaceLineEndings("\n"));

        _repo.Write("r.kql", "SigninLogs | wher x\n");
        var broken = await Run("kql", "test", "r.yaml");
        Assert.Equal((1, ""), (broken.ExitCode, broken.Out));
        Assert.Contains("r.kql:1: error:", broken.Error);
    }

    [Fact]
    public async Task Access_errors_name_the_cause_and_fix()
    {
        _tenant.GraphRoles.Remove("CustomDetection.ReadWrite.All");

        var list = await Run("detections", "list");
        Assert.Equal(1, list.ExitCode);
        Assert.Contains("cause: The Graph token does not carry CustomDetection.Read.All", list.Error);
        Assert.Contains("fix:", list.Error);

        var doctor = await Run("auth", "doctor");
        Assert.Equal(1, doctor.ExitCode);
        Assert.Contains("Azure RBAC and Defender RBAC disagree", doctor.Out);

        // A plan must fail, not treat the unreadable source as an empty tenant.
        Assert.Equal(1, (await Run("gitops", "plan")).ExitCode);
    }
}

/// <summary>Commands that are given one rule file, which must agree with "gitops validate" about the same file.</summary>
public sealed class RuleFileTests : IDisposable
{
    private readonly TempRepo _repo = new();

    public void Dispose() => _repo.Dispose();

    private Task<CliResult> Run(params string[] args) =>
        Cli.RunAsync(_repo.Root, new FakeHttp(_ => throw new InvalidOperationException("this must work offline")), null, args);

    private void Rule(string path, string queryFile, JsonObject? raw = null) => _repo.Write(path, Make.Live(raw ?? Make.Scheduled()).Document.ToYaml(queryFile));

    [Fact]
    public async Task File_that_is_too_large_is_not_read()
    {
        var lines = string.Concat(Enumerable.Repeat("| where a == 1\n", 80_000));
        _repo.Write("hunting/big.kql", "T\n" + lines);
        _repo.Write("hunting/ok.kql", "T | take 1\n");
        _repo.Write("hunting/rule.yaml", "apiVersion: sentinel-workbench/v1\nsource: sentinel\n# " + lines.Replace("\n", "\n# "));
        _repo.Write("hunting/other.yaml", "openapi: 3.0.0\n# " + lines.Replace("\n", "\n# "));

        var folder = await Run("kql", "validate", "hunting");
        Assert.Equal(1, folder.ExitCode);
        Assert.Equal(["hunting/big.kql:1: error: The file is larger than 1 MB.", "hunting/rule.yaml:1: error: The file is larger than 1 MB."],
            folder.Error.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Order(StringComparer.Ordinal));
        Assert.Contains("hunting/big.kql:1: error: The file is larger than 1 MB.", (await Run("kql", "validate", "hunting/big.kql")).Error);
    }

    [Fact]
    public async Task File_with_countless_mistakes_does_not_flood_the_log()
    {
        _repo.Write("q.kql", "T | where " + string.Concat(Enumerable.Repeat("a = 1 and ", 5000)) + "1 == 1");
        _repo.Write("ok.kql", "T | takee 1");
        var result = await Run("kql", "validate", "q.kql", "ok.kql");
        Assert.Equal(1, result.ExitCode);
        var lines = result.Error.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(100, lines.Count(l => l.StartsWith("q.kql:1: error: ", StringComparison.Ordinal)));
        Assert.Contains(lines, l => l.StartsWith("q.kql: only the first 100 are shown. There are 4,900 more errors and 0 more warnings in this file.", StringComparison.Ordinal));
        Assert.Contains(lines, l => l.StartsWith("ok.kql:1: error: 'takee'", StringComparison.Ordinal));

        _repo.Write("q.kql", "T | " + new string('a', 500_000));
        Assert.InRange((await Run("kql", "validate", "q.kql")).Error.Length, 100, 3000);
    }

    [Fact]
    public async Task Query_file_in_another_detection_folder_is_found_and_named_in_errors()
    {
        Rule("detections/sentinel/rules/one.yaml", "../shared/signins.kql");
        _repo.Write("detections/sentinel/shared/signins.kql", "SigninLogs\n| project TimeGenerated, IPAddress\n");
        Assert.Equal((0, ""), await Check("kql", "validate", "detections/sentinel/rules/one.yaml"));
        Assert.Equal((0, ""), await Check("gitops", "validate"));

        _repo.Write("detections/sentinel/shared/signins.kql", "SigninLogs\n| takee 5\n");
        const string Expected = "detections/sentinel/shared/signins.kql:2: error: 'takee'";
        foreach (var command in new string[][] { ["gitops", "validate"], ["kql", "validate", "detections/sentinel/rules/one.yaml"], ["rules", "apply", "--yes", "--file", "detections/sentinel/rules/one.yaml"] })
        {
            var result = await Run(command);
            Assert.Equal(1, result.ExitCode);
            Assert.StartsWith(Expected, result.Error);
        }

        async Task<(int, string)> Check(params string[] args)
        {
            var result = await Run(args);
            return (result.ExitCode, result.Error);
        }
    }

    [Fact]
    public async Task Every_file_is_checked_and_each_problem_names_its_file()
    {
        Rule("detections/sentinel/a.yaml", "other-name.kql");
        _repo.Write("detections/sentinel/other-name.kql", "SigninLogs | takee 5\n");
        _repo.Write("detections/sentinel/b.yaml", _repo.Read("detections/sentinel/a.yaml").Replace("kind: Scheduled\n", ""));
        _repo.Write("detections/sentinel/c.yaml", "id: [\n");

        var result = await Run("kql", "validate", "detections/sentinel/b.yaml", "nowhere.yaml", "nowhere.kql", "detections/sentinel/c.yaml", "detections/sentinel/a.yaml");

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("detections/sentinel/b.yaml:1: error: 'kind' is required", result.Error);
        Assert.Contains("nowhere.yaml:1: error: The file was not found.", result.Error);
        Assert.Contains("nowhere.kql:1: error: The file was not found.", result.Error);
        Assert.Matches(@"(?m)^detections/sentinel/c\.yaml:\d+: error: (?!detections)", result.Error);
        Assert.Contains("detections/sentinel/other-name.kql:1: error: 'takee'", result.Error);
    }

    [Fact]
    public async Task Folder_says_what_a_rule_without_a_source_is()
    {
        Rule("detections/defender/d.yaml", "d.kql", Make.Detection());
        _repo.Write("detections/defender/d.yaml", _repo.Read("detections/defender/d.yaml").Replace("source: defender\n", ""));
        _repo.Write("detections/defender/d.kql", "DeviceEvents\n| project Timestamp, ReportId, DeviceId\n");
        Assert.DoesNotContain("'kind'", (await Run("kql", "validate", "detections/defender/d.yaml")).Error);

        Assert.Contains("detections/defender/d.yaml:1: error: This is a defender rule, but this command is for sentinel rules.",
            (await Run("rules", "apply", "--yes", "--file", "detections/defender/d.yaml")).Error);
    }

    [Fact]
    public async Task Query_must_stay_in_the_detection_folders_or_beside_a_rule_kept_elsewhere()
    {
        _repo.Write("notes.kql", "SigninLogs\n");
        Rule("detections/sentinel/in.yaml", "../../notes.kql");
        Assert.Contains("detections/sentinel/in.yaml:", (await Run("kql", "validate", "detections/sentinel/in.yaml")).Error);

        Rule("exported/out.yaml", "../notes.kql");
        Assert.Contains("'queryFile' must stay inside", (await Run("kql", "validate", "exported/out.yaml")).Error);
        Rule("exported/out.yaml", "out.kql");
        _repo.Write("exported/out.kql", "SigninLogs\n| project TimeGenerated, IPAddress\n");
        var full = Path.Combine(_repo.Root, "exported", "out.yaml");
        Assert.Equal(0, (await Run("kql", "validate", full)).ExitCode);
        _repo.Write("exported/out.kql", "SigninLogs | takee 5\n");
        Assert.StartsWith(Path.ChangeExtension(full, ".kql").Replace('\\', '/') + ":1: error:", (await Run("kql", "validate", full)).Error);
    }

    [Fact]
    public async Task Linked_query_files_are_refused()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        _repo.Write("secret.txt", "TOP SECRET");
        foreach (var folder in new[] { "detections/sentinel", "exported" })
        {
            Rule($"{folder}/r.yaml", "r.kql");
            File.CreateSymbolicLink(Path.Combine(_repo.Root, folder, "r.kql"), Path.Combine(_repo.Root, "secret.txt"));
            var error = (await Run("kql", "validate", $"{folder}/r.yaml")).Error;
            Assert.Contains("Symbolic links", error);
            Assert.DoesNotContain("TOP", error);
        }
    }
}

/// <summary>Whatever goes wrong, a command ends with a message and not with a crash.</summary>
public sealed class FailureTests
{
    [Fact]
    public async Task Fault_in_the_program_ends_with_what_to_report()
    {
        using var repo = new TempRepo("tenantId: contoso.example\nworkspace:\n  subscriptionId: sub\n  resourceGroup: rg\n  name: ws\n");
        var http = new FakeHttp(_ => throw new InvalidOperationException("Not\u001b[31m expected"));

        var result = await Cli.RunAsync(repo.Root, http, new() { ["AZURE_CLIENT_ID"] = "c", ["AZURE_CLIENT_SECRET"] = "not-a-real-secret" }, "rules", "list");

        Assert.Equal(1, result.ExitCode);
        Assert.StartsWith("error: Something went wrong that this program did not expect: Not", result.Error);
        Assert.DoesNotContain("\u001b", result.Error);
        Assert.DoesNotContain("not-a-real-secret", result.Error);
        Assert.Contains("this line: InvalidOperationException at SentinelWorkbench.", result.Error);
        Assert.Equal(2, result.Error.TrimEnd().Split('\n').Length);
    }

    [Theory]
    [InlineData("70000")]
    [InlineData("-1")]
    public async Task Port_that_cannot_exist_is_refused(string port)
    {
        using var repo = new TempRepo();
        var result = await Cli.RunAsync(repo.Root, new FakeHttp(_ => Make.Json("{}")), null, "serve", $"--port={port}");
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("The port must be between 0 and 65535.", result.Error);
    }

    [Fact]
    public async Task Port_in_use_or_not_allowed_is_explained()
    {
        using var taken = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        taken.Start();
        var port = ((IPEndPoint)taken.LocalEndpoint).Port;
        using var repo = new TempRepo();
        var result = await Cli.RunAsync(repo.Root, new FakeHttp(_ => Make.Json("{}")), null, "serve", "--port", $"{port}");
        Assert.Equal(1, result.ExitCode);
        Assert.Contains($"Could not listen on port {port}", result.Error);
        Assert.Contains("--port 0", result.Error);

        var denied = SentinelWorkbench.Cli.Commands.ServeCommand.ListenFailure(5177, new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.AccessDenied));
        Assert.Contains("Could not listen on port 5177: the system does not allow it.", denied.Message);
    }

    [Fact]
    public async Task Unknown_rule_kind_is_refused()
    {
        using var repo = new TempRepo();
        var result = await Cli.RunAsync(repo.Root, new FakeHttp(_ => throw new InvalidOperationException("no request is needed")), null, "rules", "list", "--kind", "Schedule");
        Assert.Contains("There is no rule kind 'Schedule'. Use one of: Scheduled", result.Error);
    }
}

public sealed class ScaffolderTests
{
    [Theory]
    [InlineData("github", 5)]
    [InlineData("azdo", 5)]
    [InlineData("both", 7)]
    public async Task Init_writes_a_repository_that_validates(string provider, int files)
    {
        using var repo = new TempRepo();
        File.Delete(Path.Combine(repo.Root, "sentinel-workbench.yaml"));
        var http = new FakeHttp(_ => throw new InvalidOperationException("init and validate must work offline"));

        Assert.Equal(0, (await Cli.RunAsync(repo.Root, http, null, "gitops", "init", "--provider", provider)).ExitCode);
        Assert.Equal(files, Directory.GetFiles(repo.Root, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 }).Length);
        var validate = await Cli.RunAsync(repo.Root, http, null, "gitops", "validate");
        Assert.Equal(0, validate.ExitCode);
        Assert.Contains("Replace the all-zero IDs", validate.Out);
    }

    [Fact]
    public async Task Init_keeps_existing_files_and_uses_given_values()
    {
        using var repo = new TempRepo();
        repo.Write(".github/workflows/sentinel-plan.yml", "mine");
        await Cli.RunAsync(repo.Root, new FakeHttp(_ => Make.Json("{}")), null, "gitops", "init", "--provider", "github");
        Assert.Equal("mine", repo.Read(".github/workflows/sentinel-plan.yml"));

        await Cli.RunAsync(repo.Root, new FakeHttp(_ => Make.Json("{}")), null, "gitops", "init", "--force", "--resource-group", "rg: odd", "--workspace", "ws-1", "--tenant-id", "contoso.example", "--client-id", "app-1");
        Assert.Equal(("contoso.example", "rg: odd", "ws-1", "app-1"), (repo.Config.TenantId, repo.Config.Workspace.ResourceGroup, repo.Config.Workspace.Name, repo.Config.ClientId));
        Assert.NotEqual("mine", repo.Read(".github/workflows/sentinel-plan.yml"));
    }

    [Fact]
    public async Task Bringing_the_pipelines_up_to_date_keeps_the_settings()
    {
        const string Settings = "# Ours\ntenantId: contoso.example\nworkspace:\n  subscriptionId: sub\n  resourceGroup: soc # the shared one\n  name: ws\n";
        using var repo = new TempRepo(Settings);
        Task<CliResult> Init(params string[] options) => Cli.RunAsync(repo.Root, new FakeHttp(_ => Make.Json("{}")), null, ["gitops", "init", .. options]);
        repo.Write(".github/workflows/sentinel-plan.yml", "old");

        var refreshed = await Init("--force");
        Assert.Equal((0, "", Settings), (refreshed.ExitCode, refreshed.Error, repo.Read("sentinel-workbench.yaml")));
        Assert.Contains("kept    sentinel-workbench.yaml", refreshed.Out);
        Assert.NotEqual("old", repo.Read(".github/workflows/sentinel-plan.yml"));

        // Settings that are given are not dropped without a word, and do not cost the others.
        var ignored = await Init("--workspace", "new");
        Assert.Equal(Settings, repo.Read("sentinel-workbench.yaml"));
        Assert.StartsWith("warning: sentinel-workbench.yaml is already here, so workspace.name was not changed. Edit the file, or add --force.", ignored.Error);
        Assert.Contains("changed  workspace.name in sentinel-workbench.yaml", (await Init("--workspace", "new", "--force")).Out);
        Assert.Equal(Settings.Replace("name: ws", "name: \"new\""), repo.Read("sentinel-workbench.yaml"));
    }

    [Fact]
    public async Task Pipelines_that_use_an_older_version_are_pointed_out()
    {
        using var repo = new TempRepo();
        var http = new FakeHttp(_ => throw new InvalidOperationException("validate must work offline"));
        await Cli.RunAsync(repo.Root, http, null, "gitops", "init", "--provider", "both");
        Assert.DoesNotContain("note:", (await Cli.RunAsync(repo.Root, http, null, "gitops", "validate")).Out);

        foreach (var file in new[] { ".github/workflows/sentinel-plan.yml", ".azure-pipelines/sentinel-apply.yml" })
        {
            repo.Write(file, repo.Read(file).Replace("v" + CliHost.Version, "v0.8.3"));
        }

        var validate = await Cli.RunAsync(repo.Root, http, null, "gitops", "validate");
        Assert.Equal(0, validate.ExitCode);
        Assert.Equal([".azure-pipelines/sentinel-apply.yml", ".github/workflows/sentinel-plan.yml"], validate.Out.Split('\n').Where(l => l.StartsWith("note: ", StringComparison.Ordinal)).Select(l => l.Split(' ')[1]));
        Assert.Contains($"uses version 0.8.3 of this program, and this is {CliHost.Version}. To update it, run 'gitops init --provider azdo --force' and check the difference in Git.", validate.Out);
        // It is not a finding about a rule.
        Assert.Contains("0 errors, 0 warnings.", validate.Out);

        // The config file can sit below the top of the repository. Without one, nothing above it is looked at.
        var folder = Directory.CreateDirectory(Path.Combine(repo.Root, "soc")).FullName;
        Assert.Empty(PipelineVersions.OlderThan(folder, "0.9.0"));
        Directory.CreateDirectory(Path.Combine(repo.Root, ".git"));
        Assert.Equal(["../.azure-pipelines/sentinel-apply.yml", "../.github/workflows/sentinel-plan.yml"], PipelineVersions.OlderThan(folder, "0.9.0").Select(p => p.File));
        Assert.Empty(PipelineVersions.OlderThan(folder, "0.8.3"));
    }

    [Theory]
    [InlineData("github-actions/sentinel-plan.yml", "id-token: write", "gitops plan", "--comment-file", "pull-requests: write", "sha256sum --check")]
    [InlineData("github-actions/sentinel-apply.yml", "id-token: write", "gitops apply --yes", "environment: sentinel-production", "cancel-in-progress: false", "sha256sum --check")]
    [InlineData("azure-devops/sentinel-plan.yml", "AzureCLI@2", "SYSTEM_ACCESSTOKEN: $(System.AccessToken)", "pullRequests/", "gitops plan", "sha256sum --check")]
    [InlineData("azure-devops/sentinel-apply.yml", "AzureCLI@2", "gitops apply --yes", "environment: sentinel-production", "SENTINEL_WORKBENCH_AUTH: azure-cli", "sha256sum --check")]
    public void Templates_are_valid_yaml_with_the_parts_that_matter(string name, params string[] parts)
    {
        var text = EmbeddedFiles.Template(name);
        var yaml = new YamlStream();
        yaml.Load(new StringReader(text));
        Assert.IsType<YamlMappingNode>(yaml.Documents[0].RootNode);
        Assert.All(parts, p => Assert.Contains(p, text));

        // Deleting rules must stay a deliberate choice, so no template turns it on.
        Assert.DoesNotContain(text.Split('\n'), l => !l.TrimStart().StartsWith('#') && l.Contains("--prune", StringComparison.Ordinal));
    }

    /// <summary>A pipeline written by this version must download this version, because older ones may lack its options.</summary>
    [Theory]
    [InlineData("github-actions/sentinel-plan.yml")]
    [InlineData("github-actions/sentinel-apply.yml")]
    [InlineData("azure-devops/sentinel-plan.yml")]
    [InlineData("azure-devops/sentinel-apply.yml")]
    public void Templates_download_the_version_they_were_written_for(string name) =>
        Assert.Equal([$"v{CliHost.Version}"], System.Text.RegularExpressions.Regex.Matches(EmbeddedFiles.Template(name), @"\bv\d+\.\d+\.\d+\b").Select(m => m.Value));

    [Fact]
    public void Templates_look_for_the_marker_the_plan_writes()
    {
        Assert.Contains(Output.PlanRenderer.Marker, EmbeddedFiles.Template("github-actions/sentinel-plan.yml"));
        Assert.Contains(Output.PlanRenderer.Marker, EmbeddedFiles.Template("azure-devops/sentinel-plan.yml"));
    }
}

public sealed class WebServerTests : IAsyncLifetime
{
    private readonly TempRepo _repo = new("tenantId: contoso.example\nworkspace:\n  subscriptionId: sub\n  resourceGroup: rg\n  name: ws\nauth:\n  clientId: client\n");
    private readonly HttpClient _http = new();
    private MockServer _tenant = null!;
    private WebServer _server = null!;

    public async ValueTask InitializeAsync()
    {
        _tenant = await MockServer.StartAsync();
        var host = Cli.Host(_repo.Root, new SocketsHttpHandler(), new() { [Endpoints.TestEndpointVariable] = _tenant.Url, ["AZURE_CLIENT_SECRET"] = "s" });
        _server = new WebServer(host, new Workbench(host, WorkbenchConfig.Load(null, _repo.Root, host.Env)), 0);
        await _server.StartAsync(default);
    }

    public async ValueTask DisposeAsync()
    {
        _http.Dispose();
        await _server.DisposeAsync();
        await _tenant.DisposeAsync();
        _repo.Dispose();
    }

    private async Task<(HttpStatusCode Status, JsonObject Body)> Send(HttpMethod method, string path, string? json = null, string? key = null, string? hostHeader = null)
    {
        using var request = new HttpRequestMessage(method, _server.BaseUrl + path);
        request.Headers.Add(WebServer.KeyHeader, key ?? _server.Key);
        request.Headers.Host = hostHeader;
        request.Content = json is null ? null : new StringContent(json, Encoding.UTF8, "application/json");
        using var response = await _http.SendAsync(request);
        var text = await response.Content.ReadAsStringAsync();
        return (response.StatusCode, text.StartsWith('{') ? JsonNodes.ParseObject(text, "response") : []);
    }

    [Fact]
    public async Task Page_and_health_load_without_a_key_and_carry_security_headers()
    {
        Assert.StartsWith("http://127.0.0.1:", _server.BaseUrl);
        Assert.Contains("#key=" + _server.Key, _server.SignInUrl);
        foreach (var (path, type) in new[] { ("/", "text/html"), ("/app.js", "text/javascript"), ("/app.css", "text/css"), ("/icon.svg", "image/svg+xml"), ("/healthz", "application/json") })
        {
            using var response = await _http.GetAsync(_server.BaseUrl + path);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(type, response.Content.Headers.ContentType!.MediaType);
            Assert.Contains("default-src 'none'", response.Headers.GetValues("Content-Security-Policy").Single());
            Assert.DoesNotContain(_server.Key, await response.Content.ReadAsStringAsync());
        }
    }

    [Fact]
    public async Task Rule_runs_are_checked_apart_from_the_list()
    {
        _tenant.RuleRuns![0] = new(_tenant.RuleRuns[0].Id, LastFailure: 10, Missed: 8, Problem: "The query execution timed out.", Dropped: 4);
        var changed = _tenant.AlertRules["c9d8e7f6-a5b4-4c3d-8e2f-1a2b3c4d0004"]["properties"]!;
        (changed["alertRuleTemplateName"], changed["templateVersion"]) = ("template-1", "1.0.3");
        _tenant.Templates!["template-1"] = "2.0.0";
        var (status, body) = await Send(HttpMethod.Get, "/api/rules/runs");
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Null(body["warning"]);
        Assert.Equal([("Runs are failing", true), ("Missed time windows", false), ("Template updated", false)], body.Arr("issues")!.OrderByDescending(i => i.Bool("stopped")).Select(i => (i.Str("title")!, i.Bool("stopped") == true)));

        _tenant.RuleRuns = null;
        (status, body) = await Send(HttpMethod.Get, "/api/rules/runs");
        Assert.Equal((HttpStatusCode.OK, "Template updated"), (status, Assert.Single(body.Arr("issues")!).Str("title")));
        Assert.Contains("'Auditing and health monitoring'", body.Str("warning"));
        Assert.Null(body["templates"]);

        _tenant.Templates = null;
        Assert.Equal("The installed rule templates could not be read, so rules with an older version are not marked.", (await Send(HttpMethod.Get, "/api/rules/runs")).Body.Str("templates"));
    }

    [Fact]
    public async Task Api_refuses_a_missing_key_a_wrong_key_and_a_foreign_host()
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(HttpMethod.Get, "/api/rules", key: "")).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(HttpMethod.Get, "/api/rules", key: new string('a', 64))).Status);
        Assert.Equal(HttpStatusCode.MisdirectedRequest, (await Send(HttpMethod.Get, "/api/rules", hostHeader: "evil.example")).Status);
        Assert.Equal(HttpStatusCode.MisdirectedRequest, (await Send(HttpMethod.Get, "/", hostHeader: "evil.example")).Status);
        Assert.Empty(_tenant.Calls);
    }

    [Fact]
    public async Task Rules_from_both_sources_are_listed_and_switched()
    {
        var (_, body) = await Send(HttpMethod.Get, "/api/rules");
        var rules = body.Arr("rules")!;
        Assert.Contains(rules, r => r.Str("source") == "sentinel" && r.Str("status") == "autoDisabled" && r.Str("name") == "Rare process on domain controllers");
        Assert.Contains(rules, r => r.Str("source") == "defender" && r.Str("status") == "autoDisabled");

        // The status already says that a rule is off, so only what is not obvious is listed.
        string Problems(string name) => string.Join(", ", rules.Single(r => r.Str("name") == name).Arr("problems")!.Select(p => p.Str("title")));
        Assert.Equal("Coverage gap, Alerts hidden in Defender", Problems("Mass download from SharePoint"));
        Assert.Equal(("", ""), (Problems("Rare process on domain controllers"), Problems("Advanced Multistage Attack Detection")));

        const string Query = "DeviceEvents | where Timestamp > ago(7d) | summarize count() by DeviceId";
        var (saved, answer) = await Send(HttpMethod.Put, "/api/rules/defender/mailbox-forwarding-external/query", new JsonObject { ["query"] = Query, ["original"] = rules.Single(r => r.Str("id") == "mailbox-forwarding-external").Str("query") }.ToText());
        Assert.Equal((HttpStatusCode.OK, "Lookback too short"), (saved, answer.Arr("problems")![0].Str("title")));

        var (status, updated) = await Send(HttpMethod.Post, "/api/rules/defender/office-encoded-powershell/enabled", """{"enabled":false}""");
        Assert.Equal((HttpStatusCode.OK, "disabled"), (status, updated.Str("status")));
        Assert.Equal("disabled", (string)_tenant.Detections["office-encoded-powershell"]["status"]!);
    }

    [Fact]
    public async Task Rule_that_is_on_in_both_products_says_so()
    {
        const string Spray = "73e01a99-5cd7-4139-a149-9f2736ff2ab5";
        _tenant.Detections[Spray] = Make.Detection(Spray, "Renamed since");
        async Task<Dictionary<string, string?>> Twins() => (await Send(HttpMethod.Get, "/api/rules")).Body.Arr("rules")!
            .Where(r => r.Obj("alsoOn") is not null).ToDictionary(r => $"{r.Str("source")}/{r.Str("id")}", r => r.Str("alsoOn", "note"));

        var twins = await Twins();
        Assert.Equal([$"defender/{Spray}", $"sentinel/{Spray}"], twins.Keys.Order());
        Assert.StartsWith("The custom detection 'Renamed since' is on too", twins[$"sentinel/{Spray}"]);
        Assert.Equal(twins[$"defender/{Spray}"], (await Send(HttpMethod.Get, $"/api/rules/defender/{Spray}/twin")).Body.Str("alsoOn", "note"));

        Assert.Null((await Send(HttpMethod.Post, $"/api/rules/sentinel/{Spray}/enabled", """{"enabled":false}""")).Body["alsoOn"]);
        Assert.Empty(await Twins());
        Assert.Null((await Send(HttpMethod.Get, $"/api/rules/defender/{Spray}/twin")).Body["alsoOn"]);
        Assert.Equal(("defender", Spray), (await Send(HttpMethod.Post, $"/api/rules/sentinel/{Spray}/enabled", """{"enabled":true}""")).Body.Obj("alsoOn") is { } on ? (on.Str("source")!, on.Str("id")!) : default);
    }

    [Fact]
    public async Task One_unreadable_source_does_not_hide_the_other()
    {
        _tenant.GraphRoles.Clear();
        var (status, body) = await Send(HttpMethod.Get, "/api/rules");
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.NotEmpty(body.Arr("rules")!);
        var problem = Assert.Single(body.Arr("problems")!);
        Assert.Equal("defender", problem.Str("source"));
        Assert.NotNull(problem.Str("fix"));

        // A tenant refusal must not look like a bad session key.
        Assert.Equal(HttpStatusCode.Forbidden, (await Send(HttpMethod.Get, "/api/incidents")).Status);
    }

    [Fact]
    public async Task Library_can_be_browsed_and_saved_from_the_page()
    {
        const string Id = "6d4e0e1b-8b6a-4f3d-9c2a-1a0b3c4d5e20";
        var page = (await Send(HttpMethod.Get, "/api/library")).Body;
        Assert.Equal(6, page.Arr("items")!.Count);
        Assert.All(page.Arr("items")!, i => Assert.Empty(i.Arr("local")!));

        var (status, saved) = await Send(HttpMethod.Post, "/api/library/import", $$"""{"id":"{{Id}}","target":"defender"}""");
        Assert.Equal((HttpStatusCode.OK, "current"), (status, saved.Str("state")));
        Assert.Contains("status: disabled", _repo.Read(saved.Str("file")!));
        Assert.Equal(saved.Str("file"), (await Send(HttpMethod.Get, "/api/library")).Body.Arr("items")!.Single(i => i.Str("id") == Id).Arr("local")![0].Str("file"));

        // A file where the folder should be, so nothing can be written there.
        _repo.Write("detections/sentinel/library", "");
        var (blocked, problem) = await Send(HttpMethod.Post, "/api/library/import", $$"""{"id":"{{Id}}","target":"sentinel"}""");
        Assert.Equal(HttpStatusCode.BadRequest, blocked);
        Assert.Contains("library", problem.Str("error"));

        // The library is downloaded once and kept, so browsing does not hit GitHub each time.
        Assert.Single(_tenant.Calls, c => c.Contains("tar.gz"));
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(HttpMethod.Post, "/api/library/import", """{"id":"nope"}""")).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(HttpMethod.Get, "/api/library", key: "wrong")).Status);
    }

    [Fact]
    public async Task Incident_page_gets_one_merged_evidence_list()
    {
        var body = (await Send(HttpMethod.Get, "/api/incidents/4821")).Body;
        Assert.Equal(["203.0.113.24", "alex@example.com", "Microsoft Exchange Online"], body.Arr("evidence")!.Select(e => e.Str("name")));
        Assert.All(body.Arr("alerts")!, a => Assert.False(a!.AsObject().ContainsKey("evidence")));
    }

    [Theory]
    [InlineData("sentinel/73e01a99-5cd7-4139-a149-9f2736ff2ab5", "password-spray-against-entra-id-accounts.kql")]
    [InlineData("defender/office-encoded-powershell", "encoded-powershell-launched-by-office.kql")]
    public async Task Rule_settings_name_the_query_file_and_do_not_repeat_the_query(string rule, string file)
    {
        var body = (await Send(HttpMethod.Get, "/api/rules/" + rule)).Body;
        Assert.Contains("queryFile: " + file, body.Str("yaml"));
        Assert.Equal(rule.StartsWith("sentinel", StringComparison.Ordinal), body.Str("window") is not null);
        Assert.DoesNotContain(body.Str("query")!.Split('\n')[^1], body.Str("yaml"));
    }

    [Fact]
    public async Task Two_people_editing_one_detection_cannot_overwrite_each_other()
    {
        const string Path = "/api/rules/defender/office-encoded-powershell";
        var original = (await Send(HttpMethod.Get, Path)).Body.Str("query")!;
        Task<(HttpStatusCode Status, JsonObject Body)> Save(string query) =>
            Send(HttpMethod.Put, Path + "/query", new JsonObject { ["query"] = query, ["original"] = original }.ToText());

        Assert.Equal(HttpStatusCode.OK, (await Save("DeviceEvents | take 1")).Status);
        var (status, body) = await Save("DeviceEvents | take 2");

        Assert.Equal(HttpStatusCode.Conflict, status);
        Assert.Contains("was changed in the tenant", body.Str("error"));
        Assert.Equal("DeviceEvents | take 1", (await Send(HttpMethod.Get, Path)).Body.Str("query"));
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(HttpMethod.Put, Path + "/query", """{"query":"DeviceEvents"}""")).Status);
    }

    [Fact]
    public async Task Query_edits_are_checked_saved_and_protected_from_overwrites()
    {
        const string Path = "/api/rules/sentinel/5f0c9f7e-1c0e-49a5-8a43-0f5a4b1c0002";
        var etag = (await Send(HttpMethod.Get, Path)).Body.Str("etag");

        string Body(string query) => new JsonObject { ["query"] = query, ["etag"] = etag }.ToText();
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(HttpMethod.Put, Path + "/query", Body("SigninLogs | wher x"))).Status);
        Assert.Equal(HttpStatusCode.OK, (await Send(HttpMethod.Put, Path + "/query", Body("SigninLogs | take 1"))).Status);
        var (status, conflict) = await Send(HttpMethod.Put, Path + "/query", Body("SigninLogs | take 2"));
        Assert.Equal(HttpStatusCode.Conflict, status);
        Assert.Contains("was changed in the tenant after it was read", conflict.Str("error"));
        Assert.Contains("Read the rule again", conflict.Str("fix"));

        // Switching the rule returns its new etag, so the same page can save straight afterwards.
        etag = (await Send(HttpMethod.Post, Path + "/enabled", """{"enabled":true}""")).Body.Str("etag");
        Assert.Equal(HttpStatusCode.OK, (await Send(HttpMethod.Put, Path + "/query", Body("SigninLogs | take 3"))).Status);
    }

    [Theory]
    [InlineData("sentinel/5f0c9f7e-1c0e-49a5-8a43-0f5a4b1c0002")]
    [InlineData("defender/office-encoded-powershell")]
    public async Task Edit_keeps_the_version_it_started_from(string rule)
    {
        var path = "/api/rules/" + rule;
        async Task<(HttpStatusCode Status, JsonObject Body)> Save(string query, JsonObject from) =>
            await Send(HttpMethod.Put, path + "/query", new JsonObject { ["query"] = query, ["etag"] = from.Str("etag"), ["original"] = from.Str("query") }.ToText());

        // The page goes on from this answer, so it has to hold both.
        var opened = (await Send(HttpMethod.Get, path)).Body;
        var (status, saved) = await Save("DeviceEvents | take 1", opened);
        Assert.Equal((HttpStatusCode.OK, "DeviceEvents | take 1"), (status, saved.Str("query")));
        Assert.Equal((await Send(HttpMethod.Get, path)).Body.Str("etag"), saved.Str("etag"));

        // Switching the rule in between does not make an edit of the older query acceptable.
        await Send(HttpMethod.Post, path + "/enabled", """{"enabled":false}""");
        Assert.Equal(HttpStatusCode.Conflict, (await Save("DeviceEvents | take 2", opened)).Status);
        Assert.Equal("DeviceEvents | take 1", (await Send(HttpMethod.Get, path)).Body.Str("query"));
    }

    [Theory]
    [InlineData("sentinel/73e01a99-5cd7-4139-a149-9f2736ff2ab5", "SigninLogs | summarize N = count() by UserPrincipalName", "does not return column 'IPAddress', which the IP entity needs")]
    [InlineData("defender/mailbox-forwarding-external", "CloudAppEvents | project Timestamp, ReportId", "does not return column 'AccountObjectId', which 'accounts.aadUserIdColumn' needs")]
    public async Task Query_that_breaks_the_rule_around_it_is_not_saved(string rule, string query, string message)
    {
        var before = (await Send(HttpMethod.Get, "/api/rules/" + rule)).Body;
        Task<(HttpStatusCode Status, JsonObject Body)> Save(string text) =>
            Send(HttpMethod.Put, $"/api/rules/{rule}/query", new JsonObject { ["query"] = text, ["etag"] = before.Str("etag"), ["original"] = before.Str("query") }.ToText());

        var (status, body) = await Save(query);
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.StartsWith("The query was not saved, because the rule would no longer work.", body.Str("error"));
        Assert.Contains(message, body.Str("error"));
        Assert.Equal(before.Str("query"), (await Send(HttpMethod.Get, "/api/rules/" + rule)).Body.Str("query"));

        // The columns of a bare table are only known to the service, which says that it returns what the rule needs.
        Assert.Equal(HttpStatusCode.OK, (await Save("SigninLogs | where x == 1")).Status);
    }

    [Fact]
    public async Task Service_is_asked_whether_an_edited_query_works()
    {
        const string Path = "/api/rules/sentinel/73e01a99-5cd7-4139-a149-9f2736ff2ab5";
        var before = (await Send(HttpMethod.Get, Path)).Body;
        var (status, body) = await Send(HttpMethod.Put, Path + "/query", new JsonObject { ["query"] = "NoSuchTable | where IPAddress != ''", ["etag"] = before.Str("etag") }.ToText());

        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Contains("the rule would no longer work. The service rejected the query:", body.Str("error"));
        Assert.Equal(before.Str("query"), (await Send(HttpMethod.Get, Path)).Body.Str("query"));

        // Someone who may change detections but not hunt can still save, because then there is nobody to ask.
        const string Detection = "/api/rules/defender/office-encoded-powershell";
        var original = (await Send(HttpMethod.Get, Detection)).Body.Str("query");
        _tenant.GraphRoles.RemoveAll(r => r.StartsWith("ThreatHunting", StringComparison.Ordinal));
        var saved = await Send(HttpMethod.Put, Detection + "/query", new JsonObject { ["query"] = "DeviceEvents | where x == 1", ["original"] = original }.ToText());
        Assert.Equal(HttpStatusCode.OK, saved.Status);
        Assert.StartsWith("Whether its query works now was not checked. Could not run advanced hunting queries: HTTP 403", saved.Body.Str("unchecked"));
    }

    [Fact]
    public async Task Incident_list_can_be_made_longer()
    {
        for (var i = 0; i < 250; i++)
        {
            _tenant.Incidents[$"n{i}"] = new JsonObject { ["id"] = $"n{i}", ["status"] = "inProgress", ["createdDateTime"] = $"2026-12-20T00:{i / 60:00}:{i % 60:00}Z", ["alerts"] = new JsonArray() };
        }

        async Task<int> Count(string limit) => (await Send(HttpMethod.Get, "/api/incidents?status=inProgress" + limit)).Body.Arr("incidents")!.Count;
        Assert.Equal((100, 200, 251), (await Count(""), await Count("&limit=200"), await Count("&limit=300")));
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(HttpMethod.Get, "/api/incidents?limit=1001")).Status);
    }

    [Fact]
    public async Task Access_is_checked_again_with_what_was_granted_since()
    {
        var roles = _tenant.GraphRoles.ToList();
        _tenant.GraphRoles.Clear();
        async Task<bool> Fails() => (await Send(HttpMethod.Get, "/api/doctor")).Body.Arr("checks")!.Any(c => c.Str("status") == "fail");
        Assert.True(await Fails());

        _tenant.GraphRoles.AddRange(roles);
        var before = _tenant.Calls.Count(c => c.EndsWith("/oauth2/v2.0/token", StringComparison.Ordinal));
        Assert.False(await Fails());
        Assert.Equal(before + 3, _tenant.Calls.Count(c => c.EndsWith("/oauth2/v2.0/token", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Incidents_are_triaged()
    {
        Assert.Equal(2, (await Send(HttpMethod.Get, "/api/incidents?status=active")).Body.Arr("incidents")!.Count);
        await Send(HttpMethod.Patch, "/api/incidents/4821", """{"assignedTo":"sam@example.com","unassign":false,"seen":{"status":"active"}}""");

        // A page that was opened before Sam took the incident.
        var (late, answer) = await Send(HttpMethod.Patch, "/api/incidents/4821", """{"assignedTo":"alex@example.com","unassign":false,"seen":{"status":"active"}}""");
        Assert.Equal(HttpStatusCode.Conflict, late);
        Assert.Contains("the owner is now sam@example.com", answer.Str("error"));
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(HttpMethod.Patch, "/api/incidents/4821", """{"unassign":true}""")).Status);

        await Send(HttpMethod.Patch, "/api/incidents/4821", """{"unassign":false,"status":"resolved","classification":"truePositive","determination":"phishing","seen":{"assignedTo":"sam@example.com","status":"active"}}""");
        Assert.Equal(HttpStatusCode.OK, (await Send(HttpMethod.Post, "/api/incidents/4821/comments", """{"comment":"Done"}""")).Status);
        var (_, incident) = await Send(HttpMethod.Get, "/api/incidents/4821");
        Assert.Equal(("resolved", "sam@example.com", "phishing"), (incident.Str("status"), incident.Str("assignedTo"), incident.Str("determination")));
        Assert.Equal("Done", incident.Arr("comments")![0].Str("comment"));
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(HttpMethod.Patch, "/api/incidents/4821", """{"unassign":false,"status":"nope","seen":{}}""")).Status);
    }

    [Theory]
    [InlineData("9007199254740991", "9007199254740991")]
    [InlineData("-9007199254740991", "-9007199254740991")]
    [InlineData("9007199254740992", "\"9007199254740992\"")]
    [InlineData("-9223372036854775808", "\"-9223372036854775808\"")]
    [InlineData("18446744073709551615", "\"18446744073709551615\"")]
    [InlineData("0.1", "0.1")]
    [InlineData("1.5e300", "1.5e300")]
    [InlineData("[1,{\"a\":10133099161583617,\"b\":null}]", "[1,{\"a\":\"10133099161583617\",\"b\":null}]")]
    [InlineData("\"10133099161583617\"", "\"10133099161583617\"")]
    [InlineData("true", "true")]
    public void Number_that_a_browser_cannot_hold_is_sent_as_text(string json, string sent) => Assert.Equal(sent, WebApi.Exact(JsonNode.Parse(json))!.ToJsonString());

    [Fact]
    public async Task Kql_plan_and_doctor_endpoints_answer()
    {
        var (_, result) = await Send(HttpMethod.Post, "/api/kql", """{"query":"SigninLogs","engine":"logs","since":"1h"}""");
        Assert.Equal((4, 3), (result.Arr("columns")!.Count, result.Arr("rows")!.Count));
        Assert.Single((await Send(HttpMethod.Post, "/api/kql/validate", """{"query":"T | nope","engine":"logs"}""")).Body.Arr("issues")!);
        Assert.Equal(9, (await Send(HttpMethod.Get, "/api/plan")).Body.Int("summary", "unmanaged"));
        Assert.True((await Send(HttpMethod.Get, "/api/doctor")).Body.Bool("healthy"));
        Assert.Equal("ws", (await Send(HttpMethod.Get, "/api/status")).Body.Str("workspace"));
        Assert.Null((await Send(HttpMethod.Get, "/api/me")).Body.Str("user"));
        Assert.Contains("'me' is nobody", (await Send(HttpMethod.Get, "/api/incidents?owner=me")).Body.Str("error"));
    }
}
