using SentinelWorkbench.GitOps;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Tests;

/// <summary>"rules import", which turns rules in the format of Microsoft's Azure-Sentinel repository into files in this one.</summary>
public sealed class ImportTests : IDisposable
{
    private const string Id = "11111111-aaaa-4bbb-8ccc-222222222222";
    private const string File = "detections/sentinel/many-failed-sign-ins.yaml";

    private const string Published = """
        id: 11111111-AAAA-4bbb-8ccc-222222222222
        name: Many failed sign-ins
        description: |
          'Finds one address that fails to sign in to many accounts.
          It''s often a password spray.'
        severity: Medium
        status: Available
        requiredDataConnectors:
          - connectorId: AzureActiveDirectory
            dataTypes:
              - SigninLogs
          - connectorId: AzureActiveDirectory
            dataTypes:
              - AADNonInteractiveUserSignInLogs
        queryfrequency: 1h
        queryPeriod: 1d
        triggerOperator: gt
        triggerThreshold: 5
        tactics:
          - CredentialAccess
        relevantTechniques:
          - T1110
          - T1110.003
          - T1078.004
        tags:
          - Example
        query: |
          SigninLogs
          | summarize Failures = count() by IPAddress
        entityMappings:
          - entityType: Ip
            fieldMappings:
              - identifier: Address
                columnName: IPAddress
        incidentConfiguration:
          createIncident: true
          groupingConfiguration:
            enabled: true
            reopenClosedIncident: false
            lookbackDuration: 5h
            matchingMethod: AllEntities
        suppressionEnabled: false
        suppressionDuration: 5h
        version: 1.0.3
        kind: Scheduled

        """;

    private readonly TempRepo _repo = new();

    public void Dispose() => _repo.Dispose();

    /// <summary>Any request at all fails the test, because this command only touches local files.</summary>
    private Task<CliResult> Import(params string[] args) =>
        Cli.RunAsync(_repo.Root, new FakeHttp(_ => throw new InvalidOperationException("this must work offline")), null, ["rules", "import", .. args]);

    private RuleDocument Rule() => Assert.Single(RuleRepository.Load(_repo.Config).Rules);

    [Fact]
    public async Task Published_rule_becomes_a_valid_file_that_is_off()
    {
        _repo.Write("in/rule.yaml", Published);
        var import = await Import("in/rule.yaml");

        Assert.Equal((0, ""), (import.ExitCode, import.Error));
        Assert.Equal($"new       {File}\n    Needs data in SigninLogs, AADNonInteractiveUserSignInLogs.\n1 new, 0 replaced, 0 unchanged, 0 kept, 0 skipped, 0 not rules.\nNew rules are off. Review them, turn on the ones you want, then run 'gitops plan'.\n", import.Out.ReplaceLineEndings("\n"));

        var rule = Rule();
        Assert.Empty(RuleValidator.Validate(rule));
        Assert.Equal((Id, RuleKinds.Scheduled, "Many failed sign-ins", false), (rule.Id, rule.Kind, rule.DisplayName, rule.IsEnabled));
        Assert.Equal("Finds one address that fails to sign in to many accounts.\nIt''s often a password spray.", rule.Body.Str("description"));
        Assert.Equal(("PT1H", "P1D", "GreaterThan", 5L), (rule.Body.Str("queryFrequency"), rule.Body.Str("queryPeriod"), rule.Body.Str("triggerOperator"), rule.Body.Int("triggerThreshold")));
        Assert.Equal(["T1110", "T1078"], rule.Body.Strings("techniques"));
        Assert.Equal(["T1110.003", "T1078.004"], rule.Body.Strings("subTechniques"));
        Assert.Equal("PT5H", rule.Body.Str("incidentConfiguration", "groupingConfiguration", "lookbackDuration"));
        Assert.Equal("IP", rule.Body.Arr("entityMappings")![0].Str("entityType"));
        Assert.Equal("""{"template":"11111111-aaaa-4bbb-8ccc-222222222222","templateVersion":"1.0.3","needsData":["SigninLogs","AADNonInteractiveUserSignInLogs"]}""", rule.Metadata.ToText());
        Assert.Equal("SigninLogs\n| summarize Failures = count() by IPAddress\n", _repo.Read(File.Replace(".yaml", ".kql")));

        // What this tool keeps for itself is never part of what a tenant would get.
        Assert.DoesNotContain("needsData", rule.ToPayload().ToText());
        Assert.DoesNotContain("tags", rule.ToPayload().ToText());
    }

    [Fact]
    public async Task Nrt_rule_has_no_schedule()
    {
        _repo.Write("rule.yaml", string.Join('\n', Published.Split('\n').Where(l => !l.StartsWith("query", StringComparison.OrdinalIgnoreCase) || l.StartsWith("query:", StringComparison.Ordinal))).Replace("kind: Scheduled", "kind: nrt"));
        Assert.Equal(0, (await Import("rule.yaml", "--enable")).ExitCode);
        Assert.Equal((RuleKinds.Nrt, true, false), (Rule().Kind, Rule().IsEnabled, Rule().Body.ContainsKey("triggerThreshold")));
    }

    [Fact]
    public async Task Importing_again_keeps_local_edits_and_the_switch()
    {
        _repo.Write("rule.yaml", Published);
        await Import("rule.yaml");
        _repo.Write(File, _repo.Read(File).Replace("enabled: false", "enabled: true"));
        Assert.Contains("1 unchanged", (await Import("rule.yaml")).Out);

        _repo.Write(File, _repo.Read(File).Replace("triggerThreshold: 5", "triggerThreshold: 50"));
        var kept = await Import("rule.yaml");
        Assert.Contains("Use --overwrite to replace it.", kept.Out);
        Assert.Contains("triggerThreshold: 50 -> 5", kept.Out);
        Assert.Equal(50, Rule().Body.Int("triggerThreshold"));

        Assert.Contains("1 replaced", (await Import("rule.yaml", "--overwrite")).Out);
        Assert.Equal((5L, true), (Rule().Body.Int("triggerThreshold"), Rule().IsEnabled));
    }

    [Fact]
    public async Task Dry_run_writes_nothing()
    {
        _repo.Write("rule.yaml", Published);
        Assert.Contains("Dry run: 1 new", (await Import("rule.yaml", "--dry-run")).Out);
        Assert.False(_repo.Exists("detections"));
    }

    [Theory]
    [InlineData("triggerOperator: gt", "triggerOperator: above", "'above' is not valid for 'triggerOperator'")]
    [InlineData("queryPeriod: 1d", "queryPeriod: 1 day", "ISO 8601")]
    [InlineData("columnName: IPAddress", "columnName: Address", "does not return column 'Address'")]
    [InlineData("| summarize Failures", "| sumarize Failures", "Did you mean 'summarize'?")]
    [InlineData("id: 11111111-AAAA-4bbb-8ccc-222222222222", "id: rule-1", "It has no valid 'id'.")]
    [InlineData("kind: Scheduled", "kind: Fusion", "It is a Fusion rule. Only Scheduled and NRT rules can be imported.")]
    [InlineData("severity: Medium", "severity: [", "rule.yaml")]
    public async Task Rule_that_would_not_work_is_not_written(string from, string to, string reason)
    {
        _repo.Write("rule.yaml", Published.Replace(from, to));
        var import = await Import("rule.yaml");
        Assert.Equal(1, import.ExitCode);
        Assert.Contains("skipped", import.Out);
        Assert.Contains(reason, import.Out);
        Assert.False(_repo.Exists("detections"));
    }

    [Fact]
    public async Task Folder_gives_its_rules_and_counts_everything_else()
    {
        _repo.Write("in/a/one.yaml", Published);
        _repo.Write("in/b/copy.yml", Published);
        _repo.Write("in/b/two.yaml", Published.Replace("222222222222", "333333333333").Replace("Many failed", "Other"));
        _repo.Write("in/moved.yaml", $"id: {Id}\nname: Old\ndescription: |\n  'As part of content migration, this file is moved to a new location.'\nversion: 1.0.0\n");
        _repo.Write("in/hunt.yaml", $"id: {Id}\nname: Hunt\nseverity: Low\nquery: |\n  SigninLogs | take 5\n");
        _repo.Write("in/readme.md", "not yaml");

        var import = await Import("in");
        Assert.Equal(0, import.ExitCode);
        Assert.Contains("It has the same ID as in/a/one.yaml.", import.Out);
        Assert.Contains("2 new, 0 replaced, 0 unchanged, 0 kept, 1 skipped, 2 not rules.", import.Out);
        Assert.DoesNotContain("moved.yaml", import.Out);

        // By name, each one is explained.
        var named = await Import("in/moved.yaml", "in/hunt.yaml");
        Assert.Equal(1, named.ExitCode);
        Assert.Contains("The rule is not in this file any more. As part of content migration", named.Out);
        Assert.Contains("It is a hunting query, not a rule. Run it with 'kql run'.", named.Out);
    }

    [Fact]
    public async Task Mistakes_get_a_clear_answer()
    {
        Assert.Contains("Not found: nowhere.yaml", (await Import("nowhere.yaml")).Error);

        // Put straight into a detection folder, the file says what to do with it.
        _repo.Write("detections/sentinel/rule.yaml", Published);
        var validate = await Cli.RunAsync(_repo.Root, new FakeHttp(_ => throw new InvalidOperationException()), null, "gitops", "validate");
        Assert.Contains("convert it with 'rules import <file>'", validate.Error);

        System.IO.File.Delete(Path.Combine(_repo.Root, "sentinel-workbench.yaml"));
        Assert.Contains("gitops init", (await Import("detections/sentinel/rule.yaml")).Error);
    }
}
