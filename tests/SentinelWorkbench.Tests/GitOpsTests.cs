using SentinelWorkbench.Auth;
using SentinelWorkbench.Config;
using SentinelWorkbench.Defender;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Kql;
using SentinelWorkbench.Output;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Tests;

public sealed class YamlTests
{
    [Theory]
    [InlineData("plain text")]
    [InlineData("true")]
    [InlineData("No")]
    [InlineData("1.0")]
    [InlineData("1e5")]
    [InlineData("0x1F")]
    [InlineData("")]
    [InlineData(" leading and trailing ")]
    [InlineData("key: value # not a comment")]
    [InlineData("Alert from {{Computer}}")]
    [InlineData("quote \" and \\ backslash")]
    [InlineData("- dash")]
    [InlineData("73e01a99-5cd7-4139-a149-9f2736ff2ab5")]
    [InlineData("line one\nline two")]
    [InlineData("ends with newline\n")]
    [InlineData("two newlines\n\n")]
    [InlineData("blank\n\nmiddle")]
    [InlineData("  indented first line\nsecond")]
    [InlineData("tab\tinside\n\tand at the start")]
    [InlineData("trailing spaces  \nnext")]
    [InlineData("caf\u00e9 \u65e5\u672c \u2028 \u0007")]
    [InlineData("a\r\nb")]
    [InlineData("name\n")]
    [InlineData("---")]
    [InlineData("---\n...\n")]
    [InlineData("\U0001F525 High: spray")]
    [InlineData("\\uD83D\\uDD25 \\\U0001F525\\\\\U0001F468\u200D\U0001F4BB: \U000E0041")]
    public void Any_text_survives_a_round_trip(string text)
    {
        var root = new JsonObject { ["value"] = text, ["list"] = new JsonArray(text, new JsonObject { ["nested"] = text, ["other"] = 1 }), [text + "k"] = 1 };
        var yaml = YamlWriter.Write(root);
        Assert.True(JsonNode.DeepEquals(root, YamlDocument.Parse(yaml, "test").Root), yaml);
    }

    /// <summary>YAML has no way to write one character as two escapes, and other tools refuse a file that does.</summary>
    [Theory]
    [InlineData("\U0001F525 High: spray", "\"\U0001F525 High: spray\"")]
    [InlineData("a: \U000E0041", "\"a: \\U000E0041\"")] // Cannot be seen, so it stays an escape.
    [InlineData("a: \\uD83D\\uDD25", "\"a: \\\\uD83D\\\\uDD25\"")] // Text that looks like one.
    public void Rare_characters_are_written_whole(string text, string written) =>
        Assert.Equal($"value: {written}\n", YamlWriter.Write(new JsonObject { ["value"] = text }));

    [Fact]
    public void Structures_and_scalars_survive_a_round_trip()
    {
        var root = JsonNodes.ParseObject("""{"a":true,"b":null,"c":[],"d":{},"e":[[1,2],[{"x":[{"y":-3}]}]],"f":1.5,"g":[{"h":{"i":"j"}}]}""", "test");
        var yaml = YamlWriter.Write(root);
        Assert.True(JsonNode.DeepEquals(root, YamlDocument.Parse(yaml, "test").Root), yaml);
    }

    [Theory]
    [InlineData("a: 1\na: 2", "appears twice")]
    [InlineData("a: &x 1\nb: *x", "Anchors and aliases")]
    [InlineData("a: [1", "f.yaml:")]
    [InlineData("a: 1\n---\nb: 2", "one document")]
    [InlineData("- a", "key: value")]
    public void Unsafe_or_broken_yaml_is_rejected(string yaml, string message) =>
        Assert.Contains(message, Assert.Throws<WorkbenchException>(() => YamlDocument.Parse(yaml, "f.yaml")).Message);
}

public sealed class ConfigTests
{
    [Fact]
    public void Environment_overrides_the_file()
    {
        var env = new Dictionary<string, string> { ["AZURE_TENANT_ID"] = "from-env", ["SENTINEL_WORKSPACE_NAME"] = "ws-env" };
        var config = WorkbenchConfig.Parse("tenantId: from-file\nworkspace:\n  name: ws-file\n  resourceGroup: rg\n", "/r", null, env.GetValueOrDefault);

        Assert.Equal(("from-env", "ws-env", "rg"), (config.TenantId, config.Workspace.Name, config.Workspace.ResourceGroup));
        Assert.False(config.Workspace.IsComplete);
        Assert.Throws<WorkbenchException>(() => config.Workspace.ResourcePath);
    }

    [Theory]
    [InlineData("tennantId: x")]
    [InlineData("auth:\n  clientSecret: oops")]
    [InlineData("gitops:\n  sentinelPath: ../elsewhere")]
    [InlineData("gitops:\n  sentinelPath: /etc")]
    [InlineData("gitops:\n  sources: [splunk]")]
    [InlineData("tenantId: a/../b")]
    public void Bad_settings_are_rejected(string yaml) =>
        Assert.Throws<WorkbenchException>(() => WorkbenchConfig.Parse(yaml, "/r", null, _ => null));

    /// <summary>Each of these was read as if the setting were not there, so another workspace, version or nothing at all was used.</summary>
    [Theory]
    [InlineData("gitops:\n  sources: []", "2: 'gitops.sources' must be a list")]
    [InlineData("gitops:\n  sources:", "2: 'gitops.sources' must be a list")]
    [InlineData("gitops:\n  sources: { sentinel: true }", "2: 'gitops.sources' must be a list")]
    [InlineData("gitops:\n  sources: [sentinel, 1]", "2: 'gitops.sources' must be a list")]
    [InlineData("gitops: sentinel", "1: 'gitops' must hold 'key: value' pairs")]
    [InlineData("auth: []", "1: 'auth' must hold")]
    [InlineData("tenantId: x\nworkspace:\n  resourceGroup: 2026", "3: 'workspace.resourceGroup' must be text. Put the value in quotes.")]
    [InlineData("library: { ref: 1234567 }", "1: 'library.ref' must be text. Put the value in quotes.")]
    [InlineData("library:\n  ref: 12345e7", "2: 'library.ref' must be text.")]
    [InlineData("auth:\n  mode: [oidc]", "2: 'auth.mode' must be a single text.")]
    public void Settings_that_would_be_passed_over_are_rejected(string yaml, string message) =>
        Assert.StartsWith($"{WorkbenchConfig.FileName}:{message}", Assert.Throws<WorkbenchException>(() => WorkbenchConfig.Parse(yaml, "/r", null, _ => null)).Message);

    [Fact]
    public void New_config_leaves_the_workspace_id_to_be_looked_up()
    {
        WorkbenchConfig Read(string? id) => WorkbenchConfig.Parse(Scaffolder.ConfigTemplate("contoso.example", "sub", "rg", "ws", id), "/r", null, _ => null);
        Assert.Null(Read(null).Workspace.WorkspaceId);
        Assert.Equal("11111111-2222-3333-4444-555555555555", Read("11111111-2222-3333-4444-555555555555").Workspace.WorkspaceId);

        // What earlier versions wrote there.
        Assert.Null(Read(Guid.Empty.ToString()).Workspace.WorkspaceId);
        Assert.False(Read(Guid.Empty.ToString()).HasPlaceholders);
        Assert.True(WorkbenchConfig.Parse(Scaffolder.ConfigTemplate(null, null, null, null, null), "/r", null, _ => null).HasPlaceholders);
    }

    [Theory]
    [InlineData(true, "It stays on in the tenant and keeps raising alerts, unless apply runs with --prune.")]
    [InlineData(false, null)]
    public void Rule_that_is_removed_from_git_goes_on_running(bool enabled, string? expected)
    {
        var rule = Make.Live(Make.Scheduled(enabled: enabled));
        var item = Assert.Single(Planner.Build([], new LiveRules([rule], []), [rule.Document]).Items);
        Assert.Equal(ChangeKind.Deleted, item.Change);
        Assert.Equal(expected, item.Consequences.SingleOrDefault());
    }

    [Theory]
    [InlineData("gitops:\n  sources: defender", "Defender")]
    [InlineData("gitops:\n  sources: [Sentinel, sentinel]", "Sentinel")]
    [InlineData("gitops:\n  sources:\n    - defender\n    - sentinel", "Defender, Sentinel")]
    [InlineData("gitops:", "Sentinel, Defender")]
    [InlineData("auth:\n  clientId:\nworkspace:\n", "Sentinel, Defender")]
    [InlineData("", "Sentinel, Defender")]
    public void Sources_can_be_a_list_one_name_or_left_out(string yaml, string expected) =>
        Assert.Equal(expected, string.Join(", ", WorkbenchConfig.Parse(yaml, "/r", null, _ => null).Sources));

    [Fact]
    public void Config_is_found_in_a_parent_folder()
    {
        using var repo = new TempRepo();
        var child = Directory.CreateDirectory(Path.Combine(repo.Root, "a", "b")).FullName;
        Assert.Equal(repo.Root, WorkbenchConfig.Load(null, child, _ => null).RootDirectory);
    }
}

public sealed class TextFileTests : IDisposable
{
    private readonly string _folder = Directory.CreateTempSubdirectory("swb-text-").FullName;

    private string File => Path.Combine(_folder, "rule.kql");

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Write_that_breaks_off_leaves_what_was_there(bool exists)
    {
        if (exists)
        {
            TextFile.Write(File, "old");
        }

        // As on a disk that fills up.
        var error = Assert.Throws<IOException>(() => TextFile.Write(File, file =>
        {
            System.IO.File.WriteAllText(file, "ne");
            throw new IOException($"No space left on device : '{file}'");
        }));
        Assert.Equal($"No space left on device : '{File}'", error.Message);
        Assert.Equal(exists ? ["rule.kql"] : [], Directory.GetFiles(_folder).Select(Path.GetFileName));
        Assert.Equal(exists ? "old" : null, exists ? TextFile.Read(File) : null);
    }

    [Fact]
    public void Link_and_permissions_of_a_file_stay()
    {
        TextFile.Write(File, "old");
        TextFile.Write(File, "new");
        Assert.Equal("new", TextFile.Read(File));
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        System.IO.File.SetUnixFileMode(File, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        var link = Path.Combine(_folder, "link.yaml");
        System.IO.File.CreateSymbolicLink(link, "rule.kql");
        TextFile.Write(link, "through the link");
        Assert.NotNull(new FileInfo(link).LinkTarget);
        Assert.Equal("through the link", TextFile.Read(File));
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, System.IO.File.GetUnixFileMode(File));

        // A folder that takes no new files, but whose files may be changed.
        System.IO.File.SetUnixFileMode(_folder, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            TextFile.Write(File, "in place");
        }
        finally
        {
            System.IO.File.SetUnixFileMode(_folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        Assert.Equal("in place", TextFile.Read(File));
        Assert.Equal(2, Directory.GetFiles(_folder).Length);
    }
}

public sealed class RepositoryTests
{
    private const string Header = "apiVersion: sentinel-workbench/v1\nid: r1\nkind: Scheduled\n";

    private static IReadOnlyList<Finding> Errors(TempRepo repo) => [.. RuleValidator.Validate(RuleRepository.Load(repo.Config)).Where(f => f.IsError)];

    [Fact]
    public void Live_rules_written_to_disk_load_back_unchanged_and_valid()
    {
        using var repo = new TempRepo();
        repo.WriteRule(Make.Scheduled(), "one");
        repo.WriteRule(Make.Detection(), "two");

        var set = RuleRepository.Load(repo.Config);

        Assert.Empty(set.Findings);
        Assert.True(RuleCanonical.AreEqual(Make.Live(Make.Scheduled()).Document, set.Rules[0]));
        Assert.True(RuleCanonical.AreEqual(Make.Live(Make.Detection()).Document, set.Rules[1]));
        Assert.DoesNotContain(RuleValidator.Validate(set), f => f.IsError);
        Assert.DoesNotContain("query:", repo.Read("detections/sentinel/one.yaml"));
        Assert.DoesNotContain("createdBy", repo.Read("detections/defender/two.yaml"));
    }

    [Theory]
    [InlineData("../../secrets.kql")]
    [InlineData("../../../../etc/passwd")]
    [InlineData("/etc/passwd")]
    [InlineData("C:\\x.kql")]
    [InlineData("notes.txt")]
    public void Query_files_cannot_point_outside_the_detection_folders(string queryFile)
    {
        using var repo = new TempRepo();
        repo.Write("secrets.kql", "TOP SECRET");
        repo.Write("detections/sentinel/notes.txt", "x");
        repo.Write("detections/sentinel/r.yaml", Header + $"queryFile: '{queryFile}'\n");

        var error = Assert.Single(Errors(repo));
        Assert.Equal(4, error.Line);
        Assert.DoesNotContain("TOP SECRET", error.Message);
    }

    [Fact]
    public void Symbolic_links_are_refused()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var repo = new TempRepo();
        repo.Write("secret.txt", "TOP SECRET");
        Directory.CreateDirectory(Path.Combine(repo.Root, "detections/sentinel"));
        File.CreateSymbolicLink(Path.Combine(repo.Root, "detections/sentinel/r.kql"), Path.Combine(repo.Root, "secret.txt"));

        Assert.Contains("Symbolic links", Assert.Single(Errors(repo)).Message);
    }

    [Theory]
    [InlineData("x/rules", "x")]
    [InlineData("a/x/rules", "a/x")]
    [InlineData("x", "x")]
    public void Link_above_the_detection_folder_does_not_lead_out_of_the_repository(string folder, string link)
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var outside = new TempRepo();
        outside.WriteRule(Make.Scheduled(name: "TOP SECRET"), "r");
        using var repo = new TempRepo($"gitops:\n  sentinelPath: {folder}\n");
        Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(repo.Root, link))!);
        Directory.CreateDirectory(Path.Combine(outside.Root, "detections/rules"));
        File.Copy(Path.Combine(outside.Root, "detections/sentinel/r.yaml"), Path.Combine(outside.Root, "detections/rules/r.yaml"));
        File.Copy(Path.Combine(outside.Root, "detections/sentinel/r.kql"), Path.Combine(outside.Root, "detections/rules/r.kql"));
        Directory.CreateSymbolicLink(Path.Combine(repo.Root, link), Path.Combine(outside.Root, link == folder ? "detections/rules" : "detections"));

        var set = RuleRepository.Load(repo.Config);
        Assert.Empty(set.Rules);
        var error = Assert.Single(set.Findings, f => f.IsError);
        Assert.Equal(link, error.File);
        Assert.Contains("Symbolic links are not allowed", error.Message);

        var findings = new List<Finding>();
        Assert.Null(RuleRepository.ReadSingle($"{folder}/r.yaml", repo.Root, repo.Config, null, findings));
        Assert.DoesNotContain("TOP SECRET", Assert.Single(findings).Message);
    }

    [Fact]
    public void Files_that_a_pull_request_can_change_are_only_read_up_to_a_size()
    {
        using var repo = new TempRepo("tenantId: contoso.example\n" + string.Concat(Enumerable.Repeat("# x\n", 300_000)));
        Assert.Contains("larger than 1 MB", Assert.Throws<WorkbenchException>(() => WorkbenchConfig.Load(null, repo.Root, _ => null)).Message);

        // A pipeline of that size is no pipeline, and is passed over.
        repo.Write(".github/workflows/plan.yml", "SENTINEL_WORKBENCH_VERSION: v0.1.0\n" + string.Concat(Enumerable.Repeat("# x\n", 300_000)));
        repo.Write(".github/workflows/apply.yml", "SENTINEL_WORKBENCH_VERSION: v0.1.0\n");
        Assert.Equal(".github/workflows/apply.yml", Assert.Single(PipelineVersions.OlderThan(repo.Root, "1.0.0")).File);
    }

    [Fact]
    public async Task Links_that_lead_back_to_their_own_folder_do_not_keep_it_busy()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var repo = new TempRepo();
        repo.WriteRule(Make.Scheduled(), "folder/r");
        repo.Write("detections/sentinel/folder/r.yaml", repo.Read("detections/sentinel/folder/r.yaml").Replace("folder/", ""));
        repo.Write("community/rule.yaml", "name: A\nquery: T\n");
        foreach (var link in new[] { "detections/sentinel/a", "detections/sentinel/b", "community/a", "community/b" })
        {
            Directory.CreateSymbolicLink(Path.Combine(repo.Root, link), ".");
        }

        // Each level has twice as many folders as the one above, so following them would not end in time.
        var set = await Task.Run(() => RuleRepository.Load(repo.Config)).WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Single(set.Rules);
        Assert.Equal(["detections/sentinel/a", "detections/sentinel/b"], set.Findings.Where(f => f.IsError).Select(f => f.File));
        Assert.All(set.Findings.Where(f => f.IsError), f => Assert.Contains("Symbolic links are not allowed", f.Message));

        Directory.Delete(Path.Combine(repo.Root, "detections/sentinel/a"));
        Directory.Delete(Path.Combine(repo.Root, "detections/sentinel/b"));
        var importer = new Library.PublishedRuleImporter(repo.Config);
        var imports = await Task.Run(() => importer.Plan(["community"], repo.Root, enable: false, overwrite: false)).WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal(["community/a", "community/b", "community/rule.yaml"], imports.Select(i => i.Input).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Many_files_are_read_together_and_none_is_mixed_up()
    {
        using var repo = new TempRepo();
        for (var i = 0; i < 300; i++)
        {
            repo.WriteRule(Make.Scheduled($"rule-{i}", $"Rule {i}", query: $"Table{i} | take 1"), $"folder-{i % 7}/rule-{i}");
            repo.Write($"detections/sentinel/folder-{i % 7}/rule-{i}.yaml", repo.Read($"detections/sentinel/folder-{i % 7}/rule-{i}.yaml").Replace($"folder-{i % 7}/", ""));
        }

        var set = RuleRepository.Load(repo.Config);
        Assert.Empty(set.Findings);
        Assert.Equal(300, set.Rules.Count);
        Assert.All(set.Rules, r => Assert.Equal((r.Id.Replace("rule-", "Table") + " | take 1", $"/{r.Id}.yaml"), (r.Query, r.File![r.File!.LastIndexOf('/')..])));
    }

    [Fact]
    public void File_that_cannot_be_read_gives_its_own_error()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var repo = new TempRepo();
        repo.WriteRule(Make.Scheduled(), "one");
        var file = Path.Combine(repo.Root, "detections/sentinel/one.kql");
        File.SetUnixFileMode(file, UnixFileMode.None);
        Assert.Contains("one.kql", Assert.Throws<UnauthorizedAccessException>(() => RuleRepository.Load(repo.Config)).Message);
    }

    [Fact]
    public void Damaged_yaml_is_always_a_message_and_never_a_fault()
    {
        var error = Assert.Throws<WorkbenchException>(() => YamlDocument.Parse("a: 1\nb: [\nc: 2\nd: |\n  text\n", "r.yaml"));
        Assert.Matches(@"^r\.yaml:\d+: ", error.Message);

        const string Marks = "[]{}:,-|>'\"&*#%@!?\n \t~";
        var good = Make.Live(Make.Scheduled().With("entityMappings", JsonNode.Parse("""[{"entityType":"IP","fieldMappings":[{"identifier":"Address","columnName":"IPAddress"}]}]"""))).Document.ToYaml(null);
        var random = new Random(20261227);
        for (var i = 0; i < 5000; i++)
        {
            var text = good.ToList();
            for (var change = random.Next(1, 4); change > 0; change--)
            {
                var at = random.Next(text.Count);
                if (random.Next(2) == 0)
                {
                    text.RemoveRange(at, Math.Min(random.Next(1, 12), text.Count - at));
                }

                text.Insert(Math.Min(at, text.Count), Marks[random.Next(Marks.Length)]);
            }

            var damaged = string.Concat(text);
            var thrown = Record.Exception(() => YamlDocument.Parse(damaged, "r.yaml"));
            Assert.True(thrown is null or WorkbenchException, $"{thrown?.GetType().Name} for:\n{damaged}");
        }
    }

    [Fact]
    public void Yaml_errors_give_the_line_once()
    {
        using var repo = new TempRepo();
        repo.Write("detections/sentinel/r.yaml", "source: sentinel\nid: a\nid: b\n");
        var error = Assert.Single(Errors(repo));
        Assert.Equal((3, "'id' appears twice."), (error.Line, error.Message));
    }

    [Fact]
    public void Duplicate_ids_are_reported_with_both_files()
    {
        using var repo = new TempRepo();
        repo.WriteRule(Make.Scheduled(), "one");
        repo.WriteRule(Make.Scheduled(), "two");
        var error = Assert.Single(Errors(repo));
        Assert.Equal("detections/sentinel/two.yaml", error.File);
        Assert.Contains("one.yaml", error.Message);
    }

    [Theory]
    [InlineData("severity", "Critical", "not valid for 'severity'")]
    [InlineData("queryFrequency", "1h", "ISO 8601")]
    [InlineData("queryFrequency", "PT1M", "between 5 minutes and 14 days")]
    [InlineData("queryFrequency", "PT2H", "cannot be longer than 'queryPeriod'")]
    [InlineData("queryPeriod", "P1M", "ISO 8601")]
    [InlineData("triggerOperator", "gt", "not valid")]
    [InlineData("query", "SigninLogs | wher x", "Did you mean 'where'?")]
    [InlineData("query", "search *", "rejects rules")]
    [InlineData("query", "union isfuzzy=true * | where x", "rejects rules")]
    [InlineData("typo", "x", "not a known setting")]
    public void Sentinel_mistakes_are_caught(string property, string value, string message) =>
        Assert.Contains(RuleValidator.Validate(Make.Live(Make.Scheduled().With(property, value)).Document), f => f.IsError && f.Message.Contains(message));

    [Theory]
    [InlineData("T1078", "T1078.004", null)]
    [InlineData("T1110", "T1078.004", null)] // Published rules leave the parent out too.
    [InlineData("T1078.004", null, "'T1078.004' is a sub-technique, and Sentinel refuses a rule that has one here. Put T1078 in 'techniques' and T1078.004 in 'subTechniques'.")]
    [InlineData("1078", null, "'1078' is not a MITRE ATT&CK technique ID such as T1078.")]
    [InlineData("T1078", "T1078", "'T1078' is not a MITRE ATT&CK sub-technique ID such as T1078.004.")]
    [InlineData("T1078", "004", "'004' is not a MITRE ATT&CK sub-technique ID such as T1078.004.")]
    public void Sentinel_keeps_sub_techniques_in_a_list_of_their_own(string technique, string? subTechnique, string? expected)
    {
        using var repo = new TempRepo();
        repo.WriteRule(Make.Scheduled().With("techniques", new JsonArray("T1059", technique)).With("subTechniques", subTechnique is null ? null : new JsonArray(subTechnique)));
        var errors = Errors(repo);
        Assert.Equal(expected is null ? [] : [expected], errors.Select(e => e.Message));

        // On the line of the value, and not on that of the list.
        var lines = repo.Read("detections/sentinel/rule-1.yaml").Split('\n');
        Assert.All(errors, e => Assert.StartsWith("  - ", lines[e.Line - 1]));
    }

    [Theory]
    [InlineData("T | take 1;\nU | take 1", "2 combine them with")]
    [InlineData("let a = 1;\nT | where x > a;\nU;\nV;", "3 combine them with")]
    [InlineData("T | as Seen;\nSeen | count", "2 combine them with")]
    [InlineData("T\n| where x\n| fork (take 1) (count)", "3 Leave out 'fork'")]
    [InlineData("T | facet by A, B", "1 Leave out 'facet'")]
    [InlineData("let All = T | where x;", "1 only declares names")]
    [InlineData("let F = (a: int) { let b = a; T | where x > b };", "1 only declares names")]
    [InlineData("set notruncation;\ndeclare query_parameters(a: int = 1);\nlet F = (b: int) { let c = b; T | where x > c };\nF(a);\n", null)]
    [InlineData("// one; two\nT | where x == 'a; b | fork'", null)]
    [InlineData("let fork = 1; T | where x == fork | extend facet = 2", null)]
    [InlineData("T | wher x; U", "1 Did you mean")] // One mistake at a time.
    public void Sentinel_rule_needs_exactly_one_result(string query, string? expected)
    {
        var errors = RuleValidator.Validate(Make.Live(Make.Scheduled().With("query", query)).Document with { QueryFile = "a.kql" }).Where(f => f.IsError && f.File == "a.kql").ToList();
        Assert.Equal(expected is null ? 0 : 1, errors.Count);
        Assert.All(errors, e => Assert.Contains(expected![2..], e.Message));
        Assert.All(errors, e => Assert.Equal(expected![0] - '0', e.Line));
    }

    [Theory]
    [InlineData("T\n| union *", 2)]
    [InlineData("let All = union withsource = Name isfuzzy=true *;\nAll", 1)]
    [InlineData("search kind=case_sensitive * | where x", 1)]
    [InlineData("search // every table\n*", 1)]
    [InlineData("// A rule cannot use union *\nT | where A has 'search *'", null)]
    [InlineData("union Security*, T", null)]
    [InlineData("search in (T, U) 'x'", null)]
    public void Reading_every_table_is_an_error_on_its_own_line(string query, int? line)
    {
        var findings = RuleValidator.Validate(Make.Live(Make.Scheduled().With("query", query)).Document with { QueryFile = "a.kql" });
        Assert.Equal(line is { } l ? [l] : [], findings.Where(f => f.Message.Contains("rejects rules")).Select(f => f.Line));
    }

    [Theory]
    [InlineData("PT5M", "P1D", null)]
    [InlineData("PT1H", "P14D", null)]
    [InlineData("PT30M", "PT48H", false)]
    [InlineData("PT30M", "P2DT1H", true)]
    [InlineData("PT59M", "P14D", true)]
    public void Long_lookback_can_only_run_hourly(string frequency, string period, bool? isError)
    {
        var findings = RuleValidator.Validate(Make.Live(Make.Scheduled().With("queryFrequency", frequency).With("queryPeriod", period)).Document);
        Assert.Equal(isError is { } expected ? [(expected, "A rule that looks back 2 days or more can run once an hour at most.")] : [], findings.Select(f => (f.IsError, f.Message)));
    }

    [Theory]
    [InlineData("T | where TimeGenerated > ago(14d) | summarize N = count() by User", "14 days")]
    [InlineData("T | where TimeGenerated >= ago(25h) | join U on Id", "25 hours")]
    [InlineData("T | where TimeGenerated > ago(14d) | where Name == 'summarize'", null)]
    [InlineData("let start = 7d;\nlet end = 1d;\nT | where TimeGenerated between(ago(start)..ago(end))", "7 days")]
    [InlineData("let start = ago(3d);\nT | where TimeGenerated > start | distinct User", "3 days")]
    [InlineData("T | make-series N = count() on TimeGenerated from ago(10d) to now() step 1d", "10 days")]
    [InlineData("T | where TimeGenerated > ago(1d)", null)]
    [InlineData("T | where TimeGenerated > ago(1h)", null)]
    [InlineData("T | where TimeGenerated > ago(1443m)", null)]
    [InlineData("T | where TimeGenerated > ago(1d) and AccountCreated > ago(90d)", null)]
    [InlineData("T | extend IsNew = FirstSeen > ago(7d)", null)]
    [InlineData("T | where TimeGenerated > ago(1d) and AccountCreated between (ago(90d) .. ago(30d))", null)]
    [InlineData("let a = ago(9d);\nlet b = ago(2d);\nT | where TimeGenerated between (a .. b)", "9 days")]
    [InlineData("T | where Name has 'TimeGenerated > ago(14d)' // TimeGenerated > ago(30d)", null)]
    [InlineData("T | where TimeGenerated >= now(-5d) | summarize count() by User", "5 days")]
    [InlineData("T | where TimeGenerated > now() - 72h | summarize count() by User", "3 days")]
    [InlineData("let frame = 1d;\nlet lookback = 6d;\nT | where TimeGenerated between (ago(frame + lookback) .. ago(frame))", "7 days")]
    [InlineData("let start = 7d;\nlet end = 1d;\nT | where TimeGenerated between (startofday(ago(start)) .. startofday(ago(end)))", "7 days")]
    [InlineData("let lookback = totimespan(2 * 2d);\nlet start = startofday(ago(lookback), -1);\nT | where TimeGenerated > start | distinct User", "4 days")]
    [InlineData("T | where TimeGenerated > startofday(ago(1d)) | summarize count() by User", null)]
    [InlineData("T | where TimeGenerated between (ago(1d) .. now()) | extend Age = now() - TimeGenerated", null)]
    [InlineData("T | where now() - TimeGenerated < 1h | extend Due = now() + 90d | distinct Due", null)]
    [InlineData("let lookback = 9d;\nT | where TimeGenerated > ago(lookback - Delay) | distinct User", null)]
    public void Rule_that_reads_less_than_its_query_needs_is_a_warning(string query, string? needs)
    {
        // Each of these reads one day.
        var rule = Make.Scheduled(query: query).With("queryPeriod", "P1D");
        var expected = needs is null ? [] : new[] { $"The query looks back {needs}, but the rule only gives it the last 24 hours. Raise 'queryPeriod', up to 14 days, or shorten the query." };

        var findings = RuleValidator.Validate(Make.Live(rule).Document);
        Assert.DoesNotContain(findings, f => f.IsError);
        Assert.Equal(expected, findings.Select(f => f.Message));
        Assert.Equal(needs is not null, RuleHealth.Check([new AlertRule(rule)]).Any(i => i.Issue == "Lookback too short"));
    }

    [Theory]
    [InlineData("ago(14d + 1h)", null)]
    [InlineData("ago(30d)", "The query looks back 30 days, but the rule only gives it the last 14 days. That is the most a rule can read, so shorten the query.")]
    public void Rule_that_reads_the_most_it_can_is_not_told_to_read_more(string since, string? message) =>
        Assert.Equal(message is null ? [] : new[] { message }, RuleValidator.Validate(Make.Live(Make.Scheduled(query: $"T | where TimeGenerated > {since} | summarize count() by User").With("queryPeriod", "P14D")).Document).Select(f => f.Message));

    [Theory]
    [InlineData("PT1H", "DeviceEvents | where Timestamp > ago(7d) | summarize count() by DeviceId", "The query looks back 7 days, but at this frequency Defender only gives it the last 4 hours.")]
    [InlineData("PT1H", "DeviceEvents | where Timestamp > ago(7d)", null)]
    [InlineData("P1D", "DeviceEvents | where Timestamp > ago(7d) | summarize count() by DeviceId", null)]
    [InlineData("PT1H", "SigninLogs | where TimeGenerated > ago(7d) | summarize count() by UserId", null)]
    [InlineData("PT0S", "DeviceEvents | where Timestamp > ago(7d)", null)]
    public void Detection_that_reads_less_than_its_query_needs_is_a_warning(string frequency, string query, string? message)
    {
        var rule = Make.Detection().With("schedule", new JsonObject { ["frequency"] = frequency }).With("queryCondition", new JsonObject { ["queryText"] = query });
        var findings = RuleValidator.Validate(Make.Live(rule).Document).Select(f => f.Message).ToList();
        Assert.Equal(message is null ? 0 : 1, findings.Count(f => f.StartsWith(message ?? "The query looks back", StringComparison.Ordinal)));
    }

    [Theory]
    [InlineData("AlertPerResult", 1, null)]
    [InlineData("AlertPerResult", 150, "Each row gets an alert of its own, so that is 150 alerts.")]
    [InlineData("AlertPerResult", 5000, "One run raises 150 alerts at most: one for each of the first 149 rows, and a last one that sums up all 5,000. Narrow the query down first.")]
    [InlineData("SingleAlert", 5000, null)]
    [InlineData(null, 150, null)] // A custom detection.
    [InlineData(null, 151, "One run raises 150 alerts at most, so some of these rows would not get one. Narrow the query down first.")]
    public void Trying_a_rule_says_when_there_are_more_rows_than_alerts(string? grouping, int rows, string? expected)
    {
        var rule = grouping is null ? LiveRule.From(new DetectionRule(Make.Detection("d"))).Document
            : Make.Live(Make.Scheduled().With("eventGroupingSettings", new JsonObject { ["aggregationKind"] = grouping })).Document;
        Assert.Equal(expected, RuleTrigger.Volume(rule, rows));
    }

    [Theory]
    [InlineData("GreaterThan", 0, 1, true, "any row")]
    [InlineData("GreaterThan", 0, 0, false, "any row")]
    [InlineData("GreaterThan", 200, 200, false, "more than 200 rows")]
    [InlineData("GreaterThan", 1000, 1001, true, "more than 1,000 rows")]
    [InlineData("LessThan", 1, 0, true, "fewer than 1 rows")]
    [InlineData("Equal", 0, 0, true, "exactly 0 rows")]
    [InlineData("NotEqual", 5, 5, false, "other than 5")]
    public void Rule_alerts_as_its_threshold_says(string trigger, int threshold, int rows, bool alerts, string reason)
    {
        var (result, why) = RuleTrigger.Judge(Make.Live(Make.Scheduled().With("triggerOperator", trigger).With("triggerThreshold", threshold)).Document, rows);
        Assert.Equal(alerts, result);
        Assert.Contains(reason, why);
    }

    [Theory]
    [InlineData("PT1H", "DeviceEvents | take 1", "4h")]
    [InlineData("P1D", "DeviceEvents | take 1", "30d")]
    [InlineData("PT0S", "DeviceEvents | take 1", null)]
    [InlineData("PT1H", "SigninLogs | take 1", null)]
    public void Detection_reads_what_its_frequency_gives_it(string frequency, string query, string? window)
    {
        var rule = Make.Live(Make.Detection().With("schedule", new JsonObject { ["frequency"] = frequency }).With("queryCondition", new JsonObject { ["queryText"] = query })).Document;
        Assert.Equal(window, RuleTrigger.Window(rule) is { } span ? Durations.ToShort(span) : null);
        Assert.Equal((true, false), (RuleTrigger.Judge(rule, 1).Alerts, RuleTrigger.Judge(rule, 0).Alerts));
    }

    [Theory]
    [InlineData("P14D", "14d")]
    [InlineData("P1D", "24h")]
    [InlineData("PT5H", "5h")]
    [InlineData("PT90M", "90m")]
    [InlineData("P2DT1H", "49h")]
    public void Short_durations_can_be_read_back(string iso, string text)
    {
        Assert.True(Durations.TryParseIso(iso, out var span));
        Assert.Equal((text, span), (Durations.ToShort(span), Durations.ParseFlexible(text)));
    }

    [Theory]
    [InlineData(50, 5, null)]
    [InlineData(51, 0, "The files turn on 51 NRT rules, and Sentinel runs 50 in a workspace")]
    public void Too_many_active_rules_are_a_warning(int on, int off, string? message)
    {
        using var repo = new TempRepo();
        for (var i = 0; i < on + off; i++)
        {
            var rule = Make.Scheduled($"rule-{i:000}", $"Rule {i}", enabled: i < on).CloneObject();
            rule["kind"] = "NRT";
            foreach (var key in new[] { "queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold" })
            {
                rule["properties"]!.AsObject().Remove(key);
            }

            repo.WriteRule(rule);
        }

        var findings = RuleValidator.Validate(RuleRepository.Load(repo.Config));
        Assert.DoesNotContain(findings, f => f.IsError);
        if (message is null)
        {
            Assert.Empty(findings);
        }
        else
        {
            var finding = Assert.Single(findings);
            Assert.Equal("detections/sentinel/rule-050.yaml", finding.File);
            Assert.StartsWith(message, finding.Message);
        }
    }

    private const string Grouped = """{"createIncident":true,"groupingConfiguration":{"enabled":true,"reopenClosedIncident":false,"lookbackDuration":"PT5H","matchingMethod":"Selected","groupByEntities":["ip"],"groupByAlertDetails":["Severity"],"groupByCustomDetails":["Address"]}}""";

    private static IReadOnlyList<Finding> Nested(string setting, string json) => RuleValidator.Validate(Make.Live(Make.Scheduled()
        .With("entityMappings", JsonNode.Parse("""[{"entityType":"IP","fieldMappings":[{"identifier":"Address","columnName":"IPAddress"}]}]"""))
        .With("customDetails", JsonNode.Parse("""{"Address":"IPAddress"}"""))
        .With(setting, JsonNode.Parse(json))).Document);

    [Theory]
    [InlineData("incidentConfiguration", Grouped)]
    [InlineData("incidentConfiguration", """{"createIncident":false}""")]
    [InlineData("incidentConfiguration", """{"createIncident":true,"groupingConfiguration":{"enabled":false,"reopenClosedIncident":false,"lookbackDuration":"PT5H","matchingMethod":"AllEntities","groupByEntities":["Host"]}}""")]
    [InlineData("incidentConfiguration", """{"createIncident":true,"groupingConfiguration":{"enabled":false}}""")]
    [InlineData("eventGroupingSettings", """{"aggregationKind":"AlertPerResult"}""")]
    [InlineData("alertDetailsOverride", """{"alertDisplayNameFormat":"From {{IPAddress}}","alertDynamicProperties":[{"alertProperty":"ProductName","value":"IPAddress"}]}""")]
    public void Correct_nested_settings_have_no_findings(string setting, string json) => Assert.Empty(Nested(setting, json));

    [Theory]
    [InlineData("incidentConfiguration", """{"createIncidents":false}""", "'createIncidents' is not a known setting for Scheduled rules. Use one of: createIncident, groupingConfiguration.", "'incidentConfiguration.createIncident' is required.")]
    [InlineData("incidentConfiguration", """{"createIncident":"no"}""", "'createIncident' must be true or false.")]
    [InlineData("incidentConfiguration", "true", "'incidentConfiguration' must hold 'key: value' pairs.")]
    [InlineData("incidentConfiguration", """{"createIncident":true,"groupingConfiguration":{"enabled":true,"matchingMethod":"AllEntitys","lookbackDuration":"P8D"}}""",
        "'incidentConfiguration.groupingConfiguration.reopenClosedIncident' is required.", "'AllEntitys' is not valid for 'matchingMethod'. Use one of: AllEntities, AnyAlert, Selected.", "Alerts can be grouped over 5 minutes to 7 days.")]
    [InlineData("eventGroupingSettings", """{"aggregationKind":"AlertPerRow"}""", "'AlertPerRow' is not valid for 'aggregationKind'. Use one of: SingleAlert, AlertPerResult.")]
    [InlineData("alertDetailsOverride", """{"alertDisplayName":"x"}""", "'alertDisplayName' is not a known setting for Scheduled rules. Use one of: alertDisplayNameFormat, alertDescriptionFormat, alertTacticsColumnName, alertSeverityColumnName, alertDynamicProperties.")]
    [InlineData("alertDetailsOverride", """{"alertDynamicProperties":[{"alertProperty":"Techniqs","value":"IPAddress"}]}""",
        "'Techniqs' is not valid for 'alertProperty'. Use one of: AlertLink, ConfidenceLevel, ConfidenceScore, ExtendedLinks, ProductComponentName, ProductName, ProviderName, RemediationSteps, SubTechniques, Techniques.")]
    [InlineData("tactics", "\"Execution\"", "'tactics' must be a list, with a '-' before each item.")]
    public void Nested_mistakes_are_caught(string setting, string json, params string[] messages)
    {
        var findings = Nested(setting, json);
        Assert.All(findings, f => Assert.True(f.IsError));
        Assert.Equal(messages.Order(), findings.Select(f => f.Message).Order());
    }

    [Fact]
    public void Grouping_that_is_off_is_sent_with_the_settings_microsoft_requires()
    {
        static JsonNode Send(string grouping) => Make.Live(Make.Scheduled().With("incidentConfiguration", new JsonObject { ["createIncident"] = true, ["groupingConfiguration"] = JsonNode.Parse(grouping) }))
            .Document.ToPayload().Obj("incidentConfiguration", "groupingConfiguration")!;

        Assert.Equal("""{"enabled":false,"reopenClosedIncident":false,"lookbackDuration":"PT5H","matchingMethod":"AllEntities"}""", Send("""{"enabled":false}""").ToText());
        Assert.Equal("""{"enabled":false,"matchingMethod":"AnyAlert","reopenClosedIncident":false,"lookbackDuration":"PT5H"}""", Send("""{"enabled":false,"matchingMethod":"AnyAlert"}""").ToText());
    }

    [Fact]
    public void Incidents_can_only_be_grouped_by_what_the_rule_maps()
    {
        var findings = Nested("incidentConfiguration", Grouped.Replace("\"ip\"", "\"Host\"").Replace("[\"Severity\"]", "[\"Name\"]").Replace("[\"Address\"]", "[\"Other\"]"));
        Assert.Equal(
            ["Incidents cannot be grouped by entity 'Host'. This rule does not have it in 'entityMappings'.",
             "Incidents cannot be grouped by alert detail 'Name'. Use DisplayName or Severity.",
             "Incidents cannot be grouped by custom detail 'Other'. This rule does not have it in 'customDetails'."],
            findings.Select(f => f.Message));
    }

    [Theory]
    [InlineData("""{"alertDisplayNameFormat":"From {{Country}}"}""", true)]
    [InlineData("""{"alertSeverityColumnName":"Level"}""", true)]
    // Published rules have these two, so they are not refused.
    [InlineData("""{"alertSeverityColumnName":"{{Level}}"}""", false)]
    [InlineData("""{"alertDynamicProperties":[{"alertProperty":"ProviderName","value":"Contoso"}]}""", false)]
    public void Alert_details_need_a_column_the_query_returns(string details, bool isError)
    {
        var document = Make.Live(Make.Scheduled(query: "SigninLogs | project TimeGenerated, IPAddress").With("alertDetailsOverride", JsonNode.Parse(details))).Document;
        Assert.Equal(isError, Assert.Single(RuleValidator.Validate(document)).IsError);
    }

    [Fact]
    public void Column_name_can_start_with_a_digit() =>
        Assert.Empty(RuleValidator.Validate(Make.Live(Make.Scheduled(query: "EmailEvents | summarize 5_Min_Count = count() by Recipient").With("customDetails", new JsonObject { ["Count"] = "5_Min_Count" })).Document));

    [Fact]
    public void Auto_disabled_state_cannot_be_kept_in_git()
    {
        var rule = Make.Live(Make.Scheduled()).Document;
        rule.Body["displayName"] = "AUTO DISABLED x";
        Assert.Contains("Remove 'AUTO DISABLED'", Assert.Single(RuleValidator.Validate(rule)).Message);

        Assert.Equal("disabled", Make.Live(Make.Detection(status: "autoDisabled")).Document.Body.Str("status"));
    }

    [Fact]
    public void Entity_mappings_are_checked_against_the_query_columns()
    {
        static JsonObject Map(string type, string identifier, string column) =>
            new() { ["entityType"] = type, ["fieldMappings"] = new JsonArray(new JsonObject { ["identifier"] = identifier, ["columnName"] = column }) };

        IReadOnlyList<Finding> Check(JsonObject mapping, string query) =>
            [.. RuleValidator.Validate(Make.Live(Make.Scheduled(query: query).With("entityMappings", new JsonArray(mapping))).Document)];

        const string Query = "SigninLogs | project TimeGenerated, IPAddress";
        Assert.Empty(Check(Map("IP", "Address", "IPAddress"), Query));
        Assert.Contains("does not return column 'SourceIP'", Assert.Single(Check(Map("IP", "Address", "SourceIP"), Query)).Message);
        Assert.Contains("not an identifier for IP", Assert.Single(Check(Map("IP", "Name", "IPAddress"), Query)).Message);
        Assert.Contains("Unknown entity type", Assert.Single(Check(Map("IPv4", "Address", "IPAddress"), Query)).Message);

        // The columns of a bare table are only known to the service, so nothing is claimed about them.
        Assert.Empty(Check(Map("IP", "Address", "SourceIP"), "SigninLogs | where x"));
    }

    [Theory]
    [InlineData("""{"isEnabled":true}""", "deprecated")]
    [InlineData("""{"status":"autoDisabled"}""", "set by Defender")]
    [InlineData("""{"schedule":{"frequency":"PT2H"}}""", "every 1, 3, 12 or 24 hours")]
    [InlineData("""{"detectionAction":{"alertTemplate":{"title":"x","severity":"High"}}}""", "not valid for 'severity'")]
    [InlineData("""{"detectionAction":{"alertTemplate":{"title":"x","severity":"high","entityMappings":{"hosts":[{"name":"DeviceId"}]}}}}""", "'name' is not a known setting. Did you mean 'nameColumn'?")]
    [InlineData("""{"queryCondition":{"queryText":"DeviceEvents | join X on Y"},"schedule":{"frequency":"PT0S"}}""", "uses join")]
    [InlineData("""{"queryCondition":{"queryText":"let d = DeviceInfo | project DeviceId; DeviceEvents | where DeviceId in (d)"},"schedule":{"frequency":"PT0S"}}""", "reads more than one table (DeviceEvents, DeviceInfo).")]
    [InlineData("""{"queryCondition":{"queryText":"EmailEvents | where LatestDeliveryAction == 'Delivered'"},"schedule":{"frequency":"PT0S"}}""", "uses LatestDeliveryAction or LatestDeliveryLocation, which EmailEvents")]
    public void Defender_mistakes_are_caught(string change, string message)
    {
        var rule = Make.Live(Make.Detection()).Document;
        foreach (var (key, value) in JsonNodes.ParseObject(change, "test"))
        {
            rule.Body[key] = value?.DeepClone();
        }

        Assert.Contains(RuleValidator.Validate(rule), f => f.IsError && f.Message.Contains(message));
    }
}

public sealed class AlertTextTests
{
    [Theory]
    [InlineData("alertDisplayNameFormat", "{{A}} {{B}} {{C}} {{ A }}", null)]
    [InlineData("alertDisplayNameFormat", "{{A}} {{B}} {{C}} {{D}}", "'alertDisplayNameFormat' uses 4 columns. Sentinel allows 3.")]
    [InlineData("alertDescriptionFormat", "{{A}} {{B}} {{C}} {{D}}", "'alertDescriptionFormat' uses 4 columns. Sentinel allows 3.")]
    public void Sentinel_alert_text_can_name_three_columns(string key, string text, string? message)
    {
        var findings = RuleValidator.Validate(Make.Live(Make.Scheduled(query: "T | project A, B, C, D").With("alertDetailsOverride", new JsonObject { [key] = text })).Document);
        Assert.Equal(message is null ? [] : [(true, message)], findings.Select(f => (f.IsError, f.Message)));
    }

    [Theory]
    [InlineData("alertDisplayNameFormat", 256)]
    [InlineData("alertDescriptionFormat", 5000)]
    public void Long_alert_text_is_pointed_out(string key, int limit)
    {
        IReadOnlyList<Finding> Check(int length) => RuleValidator.Validate(Make.Live(Make.Scheduled().With("alertDetailsOverride", new JsonObject { [key] = new string('x', length) })).Document);
        Assert.Empty(Check(limit));
        var finding = Assert.Single(Check(limit + 1));
        Assert.False(finding.IsError);
        Assert.Contains($"Microsoft documents {limit:N0} at most.", finding.Message);
    }
}

public sealed class CutOffTextTests
{
    [Theory]
    [InlineData("displayName", "See ticket #4821", "#4821")]
    [InlineData("displayName", "See ticket #4821 for C# rules  ", "#4821 for C# rules")]
    [InlineData("description", "#4821", "#4821")]
    [InlineData("description", "Two lines\n  and ticket #4821", "#4821")]
    [InlineData("displayName", "\"See ticket #4821\"", null)]
    [InlineData("displayName", "'See ticket #4821' #4821", null)]
    [InlineData("displayName", "Written in C#", null)]
    [InlineData("displayName", "Reviewed # by the night shift", null)]
    [InlineData("displayName", "Reviewed ## twice", null)]
    [InlineData("description", "|\n  See ticket #4821", null)]
    [InlineData("severity", "Medium #raised", null)]
    public void Text_that_yaml_cuts_off_is_pointed_out(string key, string value, string? lost)
    {
        foreach (var newline in new[] { "\n", "\r\n" })
        {
            using var repo = new TempRepo();
            repo.WriteRule(Make.Scheduled(name: "Caf\u00E9 \U0001F512"));
            const string File = "detections/sentinel/rule-1.yaml";
            var lines = repo.Read(File).Split('\n').ToList();
            var at = lines.FindIndex(l => l.StartsWith(key + ":", StringComparison.Ordinal));
            lines[at] = $"{key}: {value}";
            repo.Write(File, string.Join('\n', lines).ReplaceLineEndings(newline));

            var findings = RuleValidator.Validate(RuleRepository.Load(repo.Config));
            Assert.Equal(lost is null ? 0 : 1, findings.Count);
            Assert.All(findings, f => Assert.Equal((false, at + 1), (f.IsError, f.Line)));
            Assert.All(findings, f => Assert.StartsWith($"'{key}' ends before '{lost}', because YAML takes ' #' for the start of a comment.", f.Message));
        }
    }

    [Fact]
    public void Title_of_a_custom_detection_is_checked_too()
    {
        using var repo = new TempRepo();
        repo.WriteRule(Make.Detection());
        const string File = "detections/defender/det-1.yaml";
        repo.Write(File, repo.Read(File).Replace("title: Test detection", "title: Test detection #4821"));
        Assert.Contains(RuleValidator.Validate(RuleRepository.Load(repo.Config)), f => !f.IsError && f.Message.StartsWith("'title' ends before '#4821'", StringComparison.Ordinal));
    }
}

public sealed class CorrelationTagTests
{
    [Theory]
    [InlineData("#DONT_CORR# Finds things.", null)]
    [InlineData("Finds things.", null)]
    [InlineData("Finds things. #dont_corr#", "#DONT_CORR# only works at the very start of the description")]
    public void Sentinel_tag_has_to_come_first(string description, string? message)
    {
        var findings = RuleValidator.Validate(Make.Live(Make.Scheduled().With("description", description)).Document);
        Assert.Equal(message is null ? 0 : 1, findings.Count);
        Assert.All(findings, f => Assert.True(!f.IsError && f.Message.StartsWith(message!, StringComparison.Ordinal), f.Message));
    }

    [Fact]
    public void Tag_without_quotes_does_not_lose_the_description()
    {
        using var repo = new TempRepo();
        repo.WriteRule(Make.Scheduled().With("description", "#DONT_CORR# Finds things."));
        const string File = "detections/sentinel/rule-1.yaml";
        Assert.Contains("description: \"#DONT_CORR# Finds things.\"", repo.Read(File));
        Assert.Equal("#DONT_CORR# Finds things.", RuleRepository.Load(repo.Config).Rules.Single().Body.Str("description"));

        repo.Write(File, repo.Read(File).Replace("\"#DONT_CORR# Finds things.\"", "#dont_corr# Finds things."));
        var finding = Assert.Single(RuleRepository.Load(repo.Config).Findings, f => f.IsError);
        Assert.Equal(repo.Read(File).Split('\n').ToList().FindIndex(l => l.StartsWith("description:", StringComparison.Ordinal)) + 1, finding.Line);
        Assert.Contains("Put it in quotes, such as \"#dont_corr# Finds", finding.Message);

        // Any other comment there is only a comment.
        repo.Write(File, repo.Read(File).Replace("#dont_corr# Finds things.", "# not written yet"));
        Assert.DoesNotContain(RuleRepository.Load(repo.Config).Findings, f => f.IsError);
    }

    [Fact]
    public void Tag_does_nothing_in_a_custom_detection()
    {
        var rule = Make.Detection();
        rule["description"] = "#INC_CORR# Finds things.";
        rule["detectionAction"]!["alertTemplate"]!["description"] = "Finds things.";
        Assert.Contains(RuleValidator.Validate(Make.Live(rule).Document), f => !f.IsError && f.Message.StartsWith("#INC_CORR# only works for Sentinel analytics rules.", StringComparison.Ordinal));
    }
}

public sealed class DefenderTableTests
{
    private static IReadOnlyList<Finding> Check(string query, string frequency)
    {
        var rule = Make.Detection();
        rule["queryCondition"]!["queryText"] = query;
        rule["schedule"]!["frequency"] = frequency;
        return RuleValidator.Validate(Make.Live(rule).Document);
    }

    [Theory]
    [InlineData("EntraIdSignInEvents")]
    [InlineData("MessageEvents")]
    [InlineData("IdentityEvents")]
    [InlineData("GraphAPIAuditEvents")]
    [InlineData("GraphApiAuditEvents")]
    [InlineData("DeviceTvmSoftwareVulnerabilities")]
    public void Newer_defender_tables_have_the_same_schedule(string table)
    {
        Assert.Contains(Check($"{table} | project Timestamp, ReportId, DeviceId", "PT6H"), f => f.IsError && f.Message.Contains("every 1, 3, 12 or 24 hours"));
        Assert.Empty(Check($"{table} | project Timestamp, ReportId, DeviceId", "PT3H"));
        Assert.Contains(Check($"{table} | where Timestamp > ago(7d) | summarize Timestamp = max(Timestamp), ReportId = max(ReportId), DeviceId = max(DeviceId) by X", "PT1H"),
            f => !f.IsError && f.Message.Contains("only gives it the last 4 hours"));
    }

    [Theory]
    [InlineData("EntraIdSignInEvents", "ReportId")]
    [InlineData("DeviceEvents", "ReportId or DeviceId")]
    [InlineData("DeviceTvmSoftwareVulnerabilitiesKB", null)]
    [InlineData("SigninLogs", null)]
    public void Event_columns_are_only_asked_for_where_the_table_has_them(string table, string? missing) =>
        Assert.Equal(missing is null ? [] : [$"Query line 1: The query does not return {missing}."], Check($"{table} | project Timestamp, X", "PT1H").Select(f => f.Message.Split(" Microsoft recommends")[0]));
}

public sealed class DetectionValidationTests
{
    private const string Query = "DeviceProcessEvents | project Timestamp, ReportId, DeviceId, AccountSid, SHA1";

    private static IReadOnlyList<Finding> Check(string query = Query, string? template = null, string? actions = null)
    {
        var rule = Make.Detection();
        rule["queryCondition"]!["queryText"] = query;
        foreach (var (key, value) in JsonNode.Parse(template ?? "{}")!.AsObject())
        {
            rule["detectionAction"]!["alertTemplate"]![key] = value?.DeepClone();
        }

        if (actions is not null)
        {
            rule["detectionAction"]!["automatedActions"] = JsonNode.Parse(actions);
        }

        return RuleValidator.Validate(Make.Live(rule).Document);
    }

    [Fact]
    public void Complete_detection_has_no_findings_beyond_the_reminder_that_it_acts()
    {
        Assert.Empty(Check(template: """{"title":"Seen on {{DeviceId}}","customDetails":{"Hash":"SHA1"}}"""));
        var finding = Assert.Single(Check(actions: """{"isolateDevices":[{"deviceIdColumn":"DeviceId","isolationType":"full"}],"disableUsers":[{"accountSidColumn":"AccountSid"}]}"""));
        Assert.False(finding.IsError);
        Assert.Contains("acts without an analyst: disableUsers, isolateDevices", finding.Message);
    }

    [Theory]
    [InlineData("""{"title":"On {{DeviceName}}"}""", "does not return column 'DeviceName', which the alert title needs")]
    [InlineData("""{"description":"By {{AccountName}}"}""", "does not return column 'AccountName', which the alert description needs")]
    [InlineData("""{"title":"{{Timestamp}} {{DeviceId}} {{SHA1}} {{AccountSid}}"}""", "uses 4 columns. Defender allows 3")]
    [InlineData("""{"customDetails":{"User":"AccountName"}}""", "does not return column 'AccountName', which custom detail 'User' needs")]
    public void Alert_text_and_details_must_use_columns_the_query_returns(string template, string message) =>
        Assert.Contains(message, Assert.Single(Check(template: template), f => f.IsError).Message);

    [Fact]
    public void Custom_details_are_limited_to_twenty()
    {
        string Details(int count) => new JsonObject { ["customDetails"] = new JsonObject(Enumerable.Range(0, count).Select(i => KeyValuePair.Create($"k{i}", (JsonNode?)"SHA1"))) }.ToText();
        Assert.Empty(Check(template: Details(20)));
        Assert.Contains("Defender allows 20", Assert.Single(Check(template: Details(21))).Message);
    }

    [Fact]
    public void Columns_the_service_returns_settle_what_the_query_alone_cannot()
    {
        // The columns of a bare table are only known to the service.
        var rule = Make.Detection();
        rule["queryCondition"]!["queryText"] = "DeviceProcessEvents";
        rule["detectionAction"]!["alertTemplate"]!["title"] = "On {{DeviceName}}";
        rule["detectionAction"]!["alertTemplate"]!["customDetails"] = new JsonObject { ["Hash"] = "SHA256" };
        rule["detectionAction"]!["automatedActions"] = JsonNode.Parse("""{"isolateDevices":[{"deviceIdColumn":"MachineId"}]}""");
        var document = Make.Live(rule).Document;
        Assert.DoesNotContain(RuleValidator.Validate(document), f => f.IsError);
        Assert.Empty(RuleValidator.CheckColumns(document));

        Assert.Empty(RuleValidator.CheckColumns(document, new(["Timestamp", "ReportId", "DeviceId", "DeviceName", "SHA256", "MachineId"], IsExact: true)));
        var findings = RuleValidator.CheckColumns(document, new(["Timestamp", "ReportId", "DeviceId"], IsExact: true));
        Assert.All(findings, f => Assert.True(f.IsError));
        Assert.Equal(
            ["The query does not return column 'DeviceName', which the alert title needs.",
             "The query does not return column 'SHA256', which custom detail 'Hash' needs.",
             "The query does not return column 'MachineId', which 'isolateDevices.deviceIdColumn' needs."],
            findings.Select(f => f.Message));
    }

    [Theory]
    [InlineData("""{"isolateDevices":[{"deviceIdColumn":"MachineId"}]}""", "does not return column 'MachineId', which 'isolateDevices.deviceIdColumn' needs")]
    [InlineData("""{"isolateDevices":[{"isolationType":"full"}]}""", "'isolateDevices' needs 'deviceIdColumn'")]
    [InlineData("""{"blockFiles":[{"deviceGroupNames":["All"]}]}""", "'blockFiles' needs 'sha1Column' or 'sha256Column'")]
    [InlineData("""{"softDeleteEmails":[{"networkMessageIdColumn":"ReportId"}]}""", "'softDeleteEmails' needs 'recipientColumn'")]
    public void Response_action_without_a_target_is_an_error(string actions, string message) =>
        Assert.Contains(message, Assert.Single(Check(actions: actions), f => f.IsError).Message);

    [Fact]
    public void Unknown_names_are_warnings_because_microsoft_may_add_more()
    {
        // A pulled detection holds whatever Defender returned, and an error here would block every plan.
        var rule = Make.Detection();
        rule["newSetting"] = "x";
        rule["schedule"]!["lookback"] = "PT4H";
        rule["detectionAction"]!["alertTemplate"]!["eventGroupingKind"] = "singleAlert";
        rule["detectionAction"]!["alertTemplate"]!["entityMappings"] = JsonNode.Parse("""{"hosts":[{"deviceIdColumn":"DeviceId","osFamilyColumn":"DeviceId"}],"rockets":[{"anything":"DeviceId"}]}""");
        rule["detectionAction"]!["alertTemplate"]!["tactics"] = JsonNode.Parse("""[{"tactic":"SomethingNew","techniques":[{"technique":"T9999"}]}]""");
        rule["detectionAction"]!["automatedActions"] = JsonNode.Parse("""{"detonateFiles":[{"anything":"DeviceId"}],"isolateDevices":[{"deviceIdColumn":"DeviceId","isolationType":"network"}]}""");

        var findings = RuleValidator.Validate(Make.Live(rule).Document);

        Assert.DoesNotContain(findings, f => f.IsError);
        foreach (var name in new[] { "newSetting", "lookback", "eventGroupingKind", "osFamilyColumn", "rockets", "SomethingNew", "detonateFiles", "network" })
        {
            Assert.Contains(findings, f => f.Message.StartsWith($"'{name}' is not a ", StringComparison.Ordinal));
        }

        Assert.Contains(findings, f => f.Message == "This rule acts without an analyst: detonateFiles, isolateDevices.");
    }

    [Theory]
    [InlineData("""{"recomendedActions":"x"}""", "'recomendedActions' is not a known setting. Did you mean 'recommendedActions'?")]
    [InlineData("""{"category":"Execution"}""", "'category' is a name from the beta API that v1.0 does not have. Use 'tactics'.")]
    [InlineData("""{"tactics":[{"tactic":"Excution"}]}""", "'Excution' is not valid for 'tactic'. Did you mean 'Execution'?")]
    [InlineData("""{"tactics":[{"techniques":[]}]}""", "'tactic' is required.")]
    [InlineData("""{"tactics":["Execution"]}""", "'tactics' must hold 'key: value' pairs.")]
    [InlineData("""{"tactics":[{"tactic":"Execution","technique":"T1059"}]}""", "'technique' is not a known setting. Did you mean 'techniques'?")]
    [InlineData("""{"tactics":[{"tactic":"Execution","techniques":[{"technique":1059}]}]}""", "'1059' is not a MITRE ATT&CK technique ID such as T1078.")]
    [InlineData("""{"tactics":[{"tactic":"Execution","techniques":[{"technique":"T1059","subTechniques":["T1078.001"]}]}]}""", "'T1078.001' is not a sub-technique of T1059, such as T1059.001.")]
    [InlineData("""{"entityMappings":{"hosts":{"deviceIdColumn":"DeviceId"}}}""", "'hosts' must be a list, with a '-' before each item.")]
    [InlineData("""{"customDetails":["SHA1"]}""", "'customDetails' must hold 'key: value' pairs.")]
    public void Nested_alert_mistakes_are_caught(string template, string message) =>
        Assert.Equal(message, Assert.Single(Check(template: template), f => f.IsError).Message);

    [Theory]
    [InlineData("""{"isolateDevice":[{"deviceIdColumn":"DeviceId"}]}""", "'isolateDevice' is not a known setting. Did you mean 'isolateDevices'?")]
    [InlineData("""{"isolateDevices":{"deviceIdColumn":"DeviceId"}}""", "'isolateDevices' must be a list, with a '-' before each item.")]
    [InlineData("""{"isolateDevices":[{"deviceIdColumn":"DeviceId","isolationType":"ful"}]}""", "'ful' is not valid for 'isolationType'. Did you mean 'full'?")]
    [InlineData("""{"isolateDevices":[{"deviceIdColumn":"DeviceId","isolationTyp":"full"}]}""", "'isolationTyp' is not a known setting. Did you mean 'isolationType'?")]
    public void Misspelt_response_action_is_an_error(string actions, string message) =>
        Assert.Equal(message, Assert.Single(Check(actions: actions), f => f.IsError).Message);

    [Theory]
    [InlineData("DeviceEvents | summarize N = count() by DeviceName", "Timestamp, ReportId or DeviceId")]
    [InlineData("EmailEvents | project Timestamp, Subject", "ReportId")]
    [InlineData("SigninLogs | project UserPrincipalName", "Timestamp")]
    [InlineData("AlertInfo | project Timestamp, AlertId", null)]
    [InlineData("SigninLogs | project TimeGenerated, UserPrincipalName", null)]
    [InlineData("DeviceEvents | where ActionType == 'x'", null)]
    [InlineData("MessageEvents | project Timestamp, SenderEmailAddress", "ReportId")]
    [InlineData("CloudProcessEvents | project Timestamp, ProcessName", null)]
    [InlineData("IdentityInfo | project AccountUpn", "TimeGenerated")]
    [InlineData("IdentityInfo | project TimeGenerated, AccountUpn", null)]
    [InlineData("DeviceTvmSoftwareVulnerabilities | project DeviceId, CveId", null)]
    [InlineData("DeviceTvmSoftwareVulnerabilities | join kind=inner DeviceInfo on DeviceId | project DeviceId, ReportId, CveId", "Timestamp")]
    public void Missing_event_columns_are_a_warning(string query, string? missing)
    {
        var findings = Check(query);
        Assert.DoesNotContain(findings, f => f.IsError);
        Assert.Equal(missing is null ? [] : new[] { $"does not return {missing}. " }, findings.Select(f => f.Message[(f.Message.IndexOf("does not", StringComparison.Ordinal))..(f.Message.IndexOf(". ", StringComparison.Ordinal) + 2)]));
    }
}

public sealed class AlertPreviewTests
{
    private static AlertText Of(JsonObject rule, IEnumerable<string> users) => AlertText.Of(Make.Live(rule).Document,
        new KqlResult([new("Count", "long"), new("User", "string")], [.. users.Select((u, i) => new JsonNode?[] { i, u })], null));

    private static JsonObject Named(string name, string? description = null) =>
        Make.Scheduled().With("alertDetailsOverride", new JsonObject { ["alertDisplayNameFormat"] = name, ["alertDescriptionFormat"] = description });

    [Theory]
    [InlineData(50, 0)]
    [InlineData(51, 1)]
    public void Too_many_different_names_are_none(int users, int problems)
    {
        // Every user is in two rows, which gives the same name.
        var text = Of(Named("Spray on {{User}}", "The same for all"), Enumerable.Range(0, users * 2).Select(i => $"user{i / 2}"));
        Assert.Equal("Spray on user0", text.Name);
        Assert.Equal(problems, text.Problems.Count);
        Assert.All(text.Problems, p => Assert.StartsWith("These rows give 51 different alert names. With more than 50 from one run, Sentinel uses none of them", p));
    }

    [Fact]
    public void Text_that_is_too_long_is_pointed_out()
    {
        // Bytes count, and each of these letters has two.
        Assert.Empty(Of(Named("{{ User }}"), [new string('\u00FC', 128)]).Problems);
        Assert.StartsWith("1 row gives an alert name of more than 256 bytes", Assert.Single(Of(Named("{{User}}"), [new string('\u00FC', 129), "short"]).Problems));
        Assert.StartsWith("2 rows give an alert description of more than 5 KB", Assert.Single(Of(Named("x", "{{User}}"), [new string('a', 5121), new string('b', 5121)]).Problems));
    }

    [Fact]
    public void Name_is_only_shown_when_it_depends_on_the_rows()
    {
        Assert.Null(Of(Make.Scheduled(), ["a"]).Name);
        Assert.Null(Of(Named("Always the same"), ["a"]).Name);
        Assert.Null(Of(Named("{{User}}"), []).Name);
        Assert.Null(Of(Named("{{Nope}} and {{User}}"), ["a"]).Name);

        var detection = Make.Detection();
        detection["detectionAction"]!["alertTemplate"]!["title"] = "{{User}} did it {{Count}} times";
        Assert.Equal("a did it 0 times", Of(detection, ["a"]).Name);
        Assert.Empty(Of(detection, Enumerable.Range(0, 99).Select(i => $"{i}")).Problems);
    }

    [Theory]
    [InlineData("Account", "NTDomain", "NTDomain alone cannot tell one Account from another. Add one of: Name, FullName, AadUserId")]
    [InlineData("Host", "OSFamily,OSVersion", "OSFamily and OSVersion alone cannot tell one Host from another.")]
    [InlineData("File", "Directory", "Directory alone cannot tell one File from another. Add Name.")]
    [InlineData("FileHash", "Value", "A hash needs both Algorithm and Value.")]
    [InlineData("FileHash", "Algorithm,Value", null)]
    [InlineData("Account", "NTDomain,Name", null)]
    [InlineData("Account", "Sid", null)]
    [InlineData("Process", "CommandLine", null)]
    [InlineData("IP", "Address", null)]
    [InlineData("Mailbox", "Upn", null)]
    public void Entity_needs_something_that_identifies_it(string type, string identifiers, string? message)
    {
        var fields = new JsonArray([.. identifiers.Split(',').Select(i => (JsonNode)new JsonObject { ["identifier"] = i, ["columnName"] = "A" })]);
        var rule = Make.Scheduled(query: "T | project A").With("entityMappings", new JsonArray(new JsonObject { ["entityType"] = type, ["fieldMappings"] = fields }));

        var findings = RuleValidator.Validate(Make.Live(rule).Document);

        Assert.DoesNotContain(findings, f => f.IsError);
        Assert.Equal(message is null ? 0 : 1, findings.Count);
        Assert.All(findings, f => Assert.StartsWith(message!, f.Message));
    }
}

public sealed class HuntingFunctionTests
{
    [Theory]
    [InlineData("DeviceFileEvents\n| invoke FileProfile(SHA1, 1000)", 2, "FileProfile")]
    [InlineData("DeviceInfo | invoke SeenBy()", 1, "SeenBy")]
    [InlineData("let a = 1;\nAssignedIPAddresses('ws-1') | where x == a", 2, "AssignedIPAddresses")]
    [InlineData("T | summarize SeenBy = make_set(User) by IP | where SeenBy has 'x'", 0, null)]
    [InlineData("let FileProfile = (h: string) { T | where Hash == h };\nFileProfile('a')", 0, null)]
    [InlineData("T | where a == 'FileProfile(SHA1)' // FileProfile(SHA1)", 0, null)]
    public void Function_that_sentinel_lacks_is_pointed_out(string query, int line, string? function)
    {
        var sentinel = RuleValidator.Validate(Make.Live(Make.Scheduled(query: query)).Document);
        Assert.DoesNotContain(sentinel, f => f.IsError);
        Assert.Equal(function is null ? [] : new[] { $"Query line {line}: {function}() is a function of Defender's advanced hunting, and Sentinel rules do not have it. Take it out, or make this a custom detection." }, sentinel.Select(f => f.Message));

        // A custom detection can use it.
        var detection = Make.Detection().With("queryCondition", new JsonObject { ["queryText"] = query });
        Assert.DoesNotContain(RuleValidator.Validate(Make.Live(detection).Document), f => f.Message.Contains("is a function of Defender"));
    }
}

/// <summary>What people get wrong when they write a rule file by hand, and what they are told.</summary>
public sealed class RuleFileMistakeTests
{
    private const string Rule = """
        apiVersion: sentinel-workbench/v1
        source: sentinel
        id: rule-1
        kind: Scheduled
        displayName: Many failed sign-ins
        description: Finds many failures.
        severity: Medium
        query: |
          SigninLogs // all of them
          | summarize Failures = count() by IPAddress
        queryFrequency: PT1H
        queryPeriod: PT1H
        triggerOperator: GreaterThan
        triggerThreshold: 0
        techniques:
          - T1110
        alertDetailsOverride:
          alertDisplayNameFormat: Failures from {{IPAddress}}

        """;

    private static IReadOnlyList<Finding> Check(string old, string now)
    {
        var rule = Rule.ReplaceLineEndings("\n");
        Assert.Contains(old, rule);
        using var repo = new TempRepo();
        repo.Write("detections/sentinel/r.yaml", rule.Replace(old, now));
        return RuleValidator.Validate(RuleRepository.Load(repo.Config));
    }

    [Fact]
    public void Rule_that_the_others_start_from_is_fine() => Assert.Empty(Check("Medium", "High"));

    [Theory]
    [InlineData("Finds many", "Finds this: many", 6, "This text has a ': ' in it")]
    [InlineData("Finds many", "*Finds* many", 6, "Text that starts with '*' needs quotes")]
    [InlineData("Finds many", "@team many", 6, "Text that starts with '@' needs quotes")]
    [InlineData("Finds many", "[High] many", 6, "Text that starts with '[' needs quotes")]
    [InlineData("Finds many", "!important many", 6, "Text that starts with '!' needs quotes")]
    [InlineData("Finds many", "> 5 many", 6, "Text that starts with '>' needs quotes")]
    [InlineData("Finds many", "{{IPAddress}} has many", 6, "Text that starts with '{{' needs quotes around all of it")]
    [InlineData("Finds many", "\"Finds many", 6, "This text starts with a quote that is never closed.")]
    [InlineData("Finds many failures.", "'It's bad'", 6, "The text ends at its second quote")]
    [InlineData("Finds many failures.", "\"C:\\Temp\"", 6, "'\\' starts a special character")]
    [InlineData("severity: Medium", "severity:Medium", 7, "Put a space after the ':'.")]
    [InlineData("severity: Medium", " severity: Medium", 7, "This line is not indented like the ones it belongs with.")]
    [InlineData("  | summarize", "| summarize", 10, "Indent every line of the query by two spaces.")]
    [InlineData("  | summarize", "\t| summarize", 10, "This line is indented with a tab")]
    [InlineData("  - T1110", "\t- T1110", 16, "This line is indented with a tab")]
    [InlineData("query: |", "query: >", 8, "YAML makes one line of this query, so its first comment also hides every line below it. Write 'query: |'")]
    [InlineData("query: |", "query:", 8, "YAML makes one line of this query")]
    [InlineData("queryFrequency: PT1H", "queryFrequency: 60", 11, "'60' is not an ISO 8601 duration")]
    [InlineData("severity: Medium", "severity: 2", 7, "'2' is not valid for 'severity'")]
    [InlineData("triggerOperator: GreaterThan", "triggerOperator: true", 13, "'true' is not valid for 'triggerOperator'")]
    [InlineData("Many failed sign-ins", "4625", 5, "'displayName' must be text. Put it in quotes.")]
    [InlineData("Finds many failures.", "2026", 6, "'description' must be text. Put it in quotes.")]
    public void Mistake_is_explained_at_its_line(string old, string now, int line, string message)
    {
        var finding = Assert.Single(Check(old, now), f => f.IsError);
        Assert.Equal(line, finding.Line);
        Assert.Contains(message, finding.Message);
    }

    [Theory]
    [InlineData("Finds many failures.", "Finds a:b, https://example.com and 5 > 4 [more] *now*!")]
    [InlineData("Finds many failures.", "'Finds: \"many\" of them'")]
    [InlineData("query: |\n  SigninLogs // all of them\n", "query: >\n  SigninLogs\n")]
    [InlineData("query: |\n  SigninLogs // all of them\n  | summarize Failures = count() by IPAddress\n", "query: >\n  SigninLogs\n  | summarize Failures = count() by IPAddress // the last line\n")]
    [InlineData("Failures from {{IPAddress}}", "Failures {0} from {{IPAddress}} {Other}")]
    public void Text_that_is_fine_is_left_alone(string old, string now) => Assert.Empty(Check(old, now));

    [Fact]
    public void Column_in_single_brackets_would_be_shown_as_it_is()
    {
        var finding = Assert.Single(Check("{{IPAddress}}", "{IPAddress}"));
        Assert.Equal((false, 18, "The alert will show '{IPAddress}' as it is written. For the value of the column, write {{IPAddress}}."), (finding.IsError, finding.Line, finding.Message));
    }
}

public sealed class PlannerTests
{
    [Fact]
    public async Task Thousands_of_new_rules_are_compared_with_a_large_tenant_in_time()
    {
        string Query(string part) => string.Join('\n', Enumerable.Range(0, 40).Select(i => $"| where Column{i} != '{part} {i}'").Prepend("SigninLogs"));
        var live = new LiveRules([.. Enumerable.Range(0, 1500).Select(i => Make.Live(Make.Scheduled($"live-{i}", $"Live {i}", query: Query($"live {i}")))),
            LiveRule.From(new DetectionRule(Make.Detection("d", "New 5")))], []);
        List<RuleDocument> desired = [.. Enumerable.Range(0, 3000).Select(i => Make.Live(Make.Scheduled($"new-{i}", i == 7 ? "LIVE 9" : $"New {i}", query: Query(i == 8 ? "live 3" : $"new {i}"))).Document)];

        // Each new rule used to go through every rule of the tenant, which took minutes.
        var plan = await Task.Run(() => Planner.Build(desired, live, null)).WaitAsync(TimeSpan.FromSeconds(40));

        var notes = plan.Items.Where(i => i.Change == ChangeKind.Added && i.Note is not null).ToDictionary(i => i.Id, i => i.Note!);
        Assert.Equal(["new-7", "new-8"], notes.Keys.Order(StringComparer.Ordinal));
        Assert.StartsWith("The tenant already has a rule with this name [live-9].", notes["new-7"]);
        Assert.StartsWith("The tenant already has a rule with the same query, 'Live 3' [live-3].", notes["new-8"]);
    }

    [Fact]
    public void Entity_type_spelling_is_accepted_and_is_not_drift()
    {
        static JsonObject Rule(string type) => Make.Scheduled(query: "T | project Link, Id").With("entityMappings", JsonNode.Parse($$"""
            [{"entityType":"{{type}}","fieldMappings":[{"identifier":"Url","columnName":"Link"}]},
             {"entityType":"Account","fieldMappings":[{"identifier":"CloudAppAccountId","columnName":"Id"}]}]
            """));
        using var repo = new TempRepo();
        repo.WriteRule(Rule("URL"));
        repo.Write("detections/sentinel/rule-1.yaml", repo.Read("detections/sentinel/rule-1.yaml").Replace("entityType: URL", "entityType: Url"));
        var git = RuleRepository.Load(repo.Config);

        Assert.Empty(RuleValidator.Validate(git));
        Assert.Contains("entityType: Url", repo.Read("detections/sentinel/rule-1.yaml"));
        Assert.All(new[] { "URL", "Url" }, live => Assert.False(Planner.Build(git.Rules, new LiveRules([Make.Live(Rule(live))], []), null).HasChanges));
        Assert.Equal("URL", git.Rules[0].ToPayload()["entityMappings"]![0].Str("entityType"));
    }

    [Theory]
    [InlineData("aggregationKind", "AlertPerResult", "alertPerResult")]
    [InlineData("aggregationKind", "SingleAlert", "singleAlert")]
    [InlineData("matchingMethod", "Selected", "selected")]
    [InlineData("alertProperty", "ProductName", "productName")]
    [InlineData("groupByEntities", "Account", "account")]
    [InlineData("groupByAlertDetails", "Severity", "severity")]
    public void Value_in_other_capitals_is_accepted_and_is_not_drift(string setting, string official, string written)
    {
        var rule = Make.Scheduled(query: "T | project Id, Product")
            .With("entityMappings", JsonNode.Parse("""[{"entityType":"Account","fieldMappings":[{"identifier":"AadUserId","columnName":"Id"}]}]"""))
            .With("eventGroupingSettings", new JsonObject { ["aggregationKind"] = setting == "aggregationKind" ? official : "AlertPerResult" })
            .With("alertDetailsOverride", JsonNode.Parse("""{"alertDynamicProperties":[{"alertProperty":"ProductName","value":"Product"}]}"""))
            .With("incidentConfiguration", JsonNode.Parse("""
                {"createIncident":true,"groupingConfiguration":{"enabled":true,"reopenClosedIncident":false,"lookbackDuration":"PT5H","matchingMethod":"Selected","groupByEntities":["Account"],"groupByAlertDetails":["Severity"]}}
                """));
        using var repo = new TempRepo();
        repo.WriteRule(rule);
        const string File = "detections/sentinel/rule-1.yaml";
        var before = repo.Read(File);
        var line = before.Split('\n').SkipWhile(l => !l.Contains(setting + ":")).First(l => l.Contains(official));
        repo.Write(File, before.Replace(line, line.Replace(official, written)));
        Assert.NotEqual(before, repo.Read(File));

        var git = RuleRepository.Load(repo.Config);

        Assert.Empty(RuleValidator.Validate(git));
        Assert.False(Planner.Build(git.Rules, new LiveRules([Make.Live(rule)], []), null).HasChanges);
        Assert.True(JsonNode.DeepEquals(Make.Live(rule).Document.ToPayload(), git.Rules[0].ToPayload()));
    }

    [Fact]
    public void Detection_in_other_capitals_is_accepted_and_is_not_drift()
    {
        var detection = Make.Detection().With("queryCondition", new JsonObject { ["queryText"] = "DeviceEvents | project Timestamp, ReportId, DeviceId" });
        var action = detection.Obj("detectionAction")!;
        action["alertTemplate"]!["tactics"] = JsonNode.Parse("""[{"tactic":"InitialAccess","techniques":[{"technique":"T1078"}]}]""");
        action["automatedActions"] = JsonNode.Parse("""{"isolateDevices":[{"deviceIdColumn":"DeviceId","isolationType":"full"}]}""");
        using var repo = new TempRepo();
        repo.WriteRule(detection);
        const string File = "detections/defender/det-1.yaml";
        repo.Write(File, repo.Read(File).Replace("tactic: InitialAccess", "tactic: initialAccess").Replace("isolationType: full", "isolationType: Full"));
        Assert.Contains("initialAccess", repo.Read(File));
        Assert.Contains("Full", repo.Read(File));

        var git = RuleRepository.Load(repo.Config);

        Assert.DoesNotContain(RuleValidator.Validate(git), f => f.IsError);
        Assert.False(Planner.Build(git.Rules, new LiveRules([Make.Live(detection)], []), null).HasChanges);
        Assert.True(JsonNode.DeepEquals(Make.Live(detection).Document.ToPayload(), git.Rules[0].ToPayload()));
    }

    private static readonly RuleDocument Original = Make.Live(Make.Scheduled()).Document;
    private static readonly RuleDocument Edited = Make.Live(Make.Scheduled().With("severity", "High")).Document;

    private static PlanItem Plan(RuleDocument? git, JsonObject? live, RuleDocument? previous) =>
        Assert.Single(Planner.Build(git is null ? [] : [git], new LiveRules(live is null ? [] : [Make.Live(live)], []), previous is null ? null : [previous]).Items);

    /// <summary>A Sentinel rule was converted, and its custom detection is turned on.</summary>
    [Theory]
    [InlineData("rule-1", "Other name", true, true, true)] // The converted rule has the same ID.
    [InlineData("other", "Test rule", true, true, true)] // Or the name, when it was converted by an older version.
    [InlineData("other", "Same query", true, true, true)]
    [InlineData("other", "Other name", true, true, false)]
    [InlineData("rule-1", "Test rule", false, true, false)] // The original is turned off by the same change.
    [InlineData("rule-1", "Test rule", null, true, true)] // The original is not in Git, and is on in the tenant.
    [InlineData("rule-1", "Test rule", true, false, false)] // The detection is still off.
    public void Turning_on_a_converted_rule_says_that_the_original_is_on_too(string id, string name, bool? originalInGit, bool turnedOn, bool warns)
    {
        JsonObject Detection(string status)
        {
            var rule = Make.Detection(id, name);
            rule["status"] = status;
            if (name == "Same query")
            {
                rule["queryCondition"]!["queryText"] = (string)Make.Scheduled()["properties"]!["query"]! + "  \r\n";
            }

            return rule;
        }

        static RuleDocument Git(JsonObject rule) => LiveRule.From(new DetectionRule(rule)).Document;
        var original = Make.Scheduled("rule-1", "Test rule");
        List<RuleDocument> git = [Git(Detection(turnedOn ? "enabled" : "disabled"))];
        if (originalInGit is { } on)
        {
            git.Add(Make.Live(original.With("enabled", on)).Document);
        }

        var before = Detection("disabled");
        before["description"] = "Changed, so that there is something to do";
        var item = Planner.Build(git, new LiveRules([Make.Live(original), LiveRule.From(new DetectionRule(before))], []), null).Items.Single(i => i.Source == RuleSource.Defender);
        Assert.Equal(warns, item.Consequences.Contains("The Sentinel rule 'Test rule' is on too, so both may raise alerts for the same events. Turn one of them off."));
        Assert.Equal(warns, item.AlsoOn is not null);
    }

    /// <summary>The live rule was changed at noon. Times in the audit log are in minutes after that.</summary>
    [Theory]
    [InlineData("drifted", 0.1, false, "Last changed in the tenant on 2026-12-26 12:00 UTC by alex.")]
    [InlineData("drifted", -60.0, false, "Last changed in the tenant on 2026-12-26 12:00 UTC.")] // The record of the last change is missing.
    [InlineData("drifted", 0.1, true, "Last changed in the tenant on 2026-12-26 12:00 UTC.")]
    [InlineData("drifted", null, false, "Last changed in the tenant on 2026-12-26 12:00 UTC.")]
    [InlineData("unmanaged", 0.1, false, "Last changed in the tenant on 2026-12-26 12:00 UTC by alex.")]
    [InlineData("gone", 30.0, true, "Deleted in the tenant on 2026-12-26 12:30 UTC by alex.")]
    [InlineData("gone", 30.0, false, null)] // Written, and then it went with the workspace or by a deletion that has no record yet.
    [InlineData("new", 30.0, true, null)]
    [InlineData("modified", 0.1, false, null)]
    public async Task Plan_says_who_made_a_change_in_the_tenant_only_when_that_is_certain(string change, double? minutes, bool deleted, string? expected)
    {
        var noon = new DateTimeOffset(2026, 12, 26, 12, 0, 0, TimeSpan.Zero);
        var live = change is "gone" or "new" ? null : Make.Scheduled().With("lastModifiedUtc", noon.ToString("O"));
        var plan = Planner.Build(change == "unmanaged" ? [] : [Edited], new LiveRules(live is null ? [] : [LiveRule.From(new AlertRule(live))], []), change switch { "drifted" or "gone" => [Edited], "modified" => [Original], _ => [] });
        var asked = 0;
        plan = await Planner.WithAuditAsync(plan, () =>
        {
            asked++;
            var changes = new Dictionary<string, RuleChange>();
            if (minutes is { } known)
            {
                changes[plan.Items[0].Id] = new(noon.AddMinutes(known), "alex", deleted);
            }

            return Task.FromResult<IReadOnlyDictionary<string, RuleChange>>(changes);
        });
        Assert.Equal(expected, plan.Items[0].Changed?.ToString());
        Assert.Equal(change is "new" or "modified" ? 0 : 1, asked);
    }

    [Fact]
    public void Each_kind_of_change_is_named_correctly()
    {
        var live = Make.Scheduled();
        Assert.Equal(ChangeKind.InSync, Plan(Original, live, Original).Change);
        Assert.Equal(ChangeKind.Added, Plan(Original, null, null).Change);
        Assert.Equal(ChangeKind.Modified, Plan(Edited, live, Original).Change);
        Assert.Equal(ChangeKind.Drifted, Plan(Original, live.With("severity", "Low"), Original).Change);
        Assert.Equal(ChangeKind.Drifted, Plan(Edited, live, null).Change);
        Assert.Equal(ChangeKind.Deleted, Plan(null, live, Original).Change);
        Assert.Equal(ChangeKind.Unmanaged, Plan(null, live, null).Change);
    }

    [Theory]
    [InlineData("test RULE", "T | take 1", true, "a rule with this name [rule-1]. This creates a second one, and both raise alerts. To manage")]
    [InlineData("test rule", "T | take 1", false, "a rule with this name [rule-1]. This creates a second one. To manage")]
    [InlineData("Other", "SigninLogs  \r\n| project TimeGenerated, IPAddress\r\n", true, "a rule with the same query, 'Test rule' [rule-1]. This creates")]
    [InlineData("Other", "T | take 1", true, null)]
    public void New_rule_that_the_tenant_has_under_another_id_is_pointed_out(string name, string query, bool enabled, string? note)
    {
        var added = Make.Live(Make.Scheduled("new-id", name, enabled, query)).Document;
        PlanItem Added(IReadOnlyList<RuleDocument> desired) => Planner.Build(desired, new LiveRules([Make.Live(Make.Scheduled())], []), null).Items.Single(i => i.Id == "new-id");

        if (note is null)
        {
            Assert.Null(Added([added]).Note);
        }
        else
        {
            Assert.Contains(note, Added([added]).Note);
        }

        // When Git has the other rule too, someone chose to have both.
        Assert.Null(Added([added, Original]).Note);
    }

    [Fact]
    public void Rule_that_was_deleted_in_the_tenant_is_not_presented_as_new()
    {
        PlanItem Plan(IReadOnlyList<RuleDocument>? git, bool deployed, RuleDocument? rule = null) =>
            Assert.Single(Planner.Build([rule ?? Original], new LiveRules([], []), git, deployed).Items);

        var gone = Plan([Original], deployed: true);
        Assert.Equal(ChangeKind.Added, gone.Change);
        Assert.Equal("This rule is not new in Git. It was deleted in the tenant, or never deployed. Apply creates it, switched on. If it should stay away, delete its file too.", gone.Note);
        Assert.Contains("Apply creates it. If", Plan([Original], true, Make.Live(Make.Scheduled(enabled: false)).Document).Note);
        Assert.Contains("not new in Git", PlanRenderer.Markdown(new([gone], [])));

        // A rule that really is new, and one that was only just committed.
        Assert.Null(Plan([], deployed: true).Note);
        Assert.Null(Plan([Original], deployed: false).Note);
        Assert.Null(Plan(null, deployed: false).Note);
    }

    [Fact]
    public void A_change_on_both_sides_is_drift_with_a_warning() =>
        Assert.Contains("Changed both in Git and in the tenant", Plan(Edited, Make.Scheduled().With("severity", "Low"), Original).Note);

    [Fact]
    public void Service_noise_is_not_drift()
    {
        var live = Make.Scheduled()
            .With("queryFrequency", "PT60M").With("queryPeriod", "PT1H0M").With("alertRuleTemplateName", null).With("customDetails", new JsonObject())
            .With("query", "SigninLogs  \r\n| project TimeGenerated, IPAddress\r\n\r\n").With("lastModifiedUtc", "2030-01-01T00:00:00Z")
            .With("eventGroupingSettings", new JsonObject { ["aggregationKind"] = "SingleAlert" })
            .With("incidentConfiguration", new JsonObject { ["createIncident"] = true, ["groupingConfiguration"] = new JsonObject { ["enabled"] = false, ["lookbackDuration"] = "PT5H" } });

        Assert.Equal(ChangeKind.InSync, Plan(Original, live, Original).Change);
    }

    [Fact]
    public void Auto_disabled_rules_are_called_out_and_not_reported_as_renamed()
    {
        var live = Make.Scheduled(name: "AUTO DISABLED Test rule", enabled: false).With("description", "Disabled because of errors. Finds things.");

        var item = Plan(Original, live, Original);

        Assert.Equal(ChangeKind.AutoDisabled, item.Change);
        Assert.Equal(["enabled"], item.Fields.Select(f => f.Path));
        Assert.Contains("neither its query nor its schedule has changed", item.Note);

        // If Git has accepted that the rule is off, there is nothing to report.
        var off = Make.Live(Make.Scheduled(enabled: false)).Document;
        Assert.Equal(ChangeKind.InSync, Plan(off, live, off).Change);
    }

    [Fact]
    public void Defender_auto_disabled_status_is_recognised()
    {
        var git = Make.Live(Make.Detection()).Document;
        Assert.Equal(ChangeKind.AutoDisabled, Plan(git, Make.Detection(status: "autoDisabled"), git).Change);
    }

    [Fact]
    public void Markdown_starts_with_the_marker_and_neutralises_hostile_names()
    {
        var hostile = Make.Scheduled(name: "x | <img src=y> @everyone [l](http://e) `c`").With("query", "T\n```\n| where y");
        var plan = Planner.Build([Original], new LiveRules([Make.Live(hostile)], []), null);

        var markdown = PlanRenderer.Markdown(plan);

        Assert.StartsWith(PlanRenderer.Marker, markdown);
        Assert.DoesNotContain("<img", markdown);
        Assert.DoesNotContain("@everyone", markdown);
        Assert.Contains("````diff", markdown);
        Assert.Contains("+ SigninLogs", markdown);
    }

    [Fact]
    public void Changed_entity_mapping_can_be_told_apart_in_a_plan()
    {
        static JsonArray Mappings(string column) => new(new[] { ("Account", "Name", "AccountName"), ("Host", "HostName", column), ("IP", "Address", "IPAddress"), ("URL", "Url", "RemoteUrl") }
            .Select(m => (JsonNode)new JsonObject { ["entityType"] = m.Item1, ["fieldMappings"] = new JsonArray(new JsonObject { ["identifier"] = m.Item2, ["columnName"] = m.Item3 }) }).ToArray());
        var git = Make.Live(Make.Scheduled().With("entityMappings", Mappings("DeviceName"))).Document;
        var plan = Planner.Build([git], new LiveRules([Make.Live(Make.Scheduled().With("entityMappings", Mappings("Computer")))], []), [git]);

        var line = PlanRenderer.Text(plan).Split('\n').Single(l => l.Contains("entityMappings:")).Split(" -> ");
        Assert.Contains("\"columnName\":\"Computer\"", line[0]);
        Assert.Contains("\"columnName\":\"DeviceName\"", line[1]);
        Assert.All(line, side => Assert.DoesNotContain("RemoteUrl", side));
        Assert.Matches(@"\| entityMappings \| [^|]*Computer[^|]* \| [^|]*DeviceName[^|]* \|", PlanRenderer.Markdown(plan));
    }

    [Theory]
    [InlineData("Low", "High", "Low -> High")]
    [InlineData(null, "High", "(not set) -> High")]
    [InlineData("Two\nlines", "Two lines", "Two\\nlines -> Two lines")]
    [InlineData("Pay\u200Bload", "Payload", "Pay[U+200B]load -> Payload")]
    [InlineData("{200}", "{200} and more", "...{30} -> ...{30} and more")]
    [InlineData("Old {200}", "New {200}", "Old {29}... -> New {29}...")]
    [InlineData("{200}one{200}", "{200}{200}", "...{30}one{30}... -> ...{30}{30}...")]
    [InlineData("{200}", "{200}{400}", "...{30} -> ...{297}...")]
    [InlineData("{200}\U0001F525a", "{200}\U0001F527a", "...{29}\U0001F525a -> ...{29}\U0001F527a")]
    public void Part_of_a_long_value_that_changed_is_shown(string? live, string desired, string expected)
    {
        // {200} stands for that many letters. Both emoji start with the same half, which counts as one of the 30 before the change.
        static string? Long(string? text) => text is null ? null : System.Text.RegularExpressions.Regex.Replace(text, @"\{(\d+)\}", m => new string('x', int.Parse(m.Groups[1].Value)));

        var shown = PlanRenderer.Fields([new("description", Long(live), Long(desired))]).Trim();

        Assert.Equal("description: " + Long(expected), shown);
    }

    [Fact]
    public void Plan_shows_characters_that_would_change_how_a_query_reads()
    {
        var turned = Make.Scheduled().With("query", "SigninLogs\n| where User != 'x\u202E' // \u2066 y\n| where A == 'b\u200B\U000E0041' and C == '\U0001F468\u200D\U0001F4BB'");
        var plan = Planner.Build([Original], new LiveRules([Make.Live(turned)], []), null);

        foreach (var text in new[] { PlanRenderer.Text(plan), PlanRenderer.Markdown(plan) })
        {
            Assert.Contains("- | where User != 'x[U+202E]' // [U+2066] y", text);
            Assert.Contains("- | where A == 'b[U+200B][U+E0041]' and C == '\U0001F468\u200D\U0001F4BB'", text);
            Assert.DoesNotContain(text, c => Text.DirectionMarks.Contains(c));
        }
    }

    [Theory]
    [InlineData("Sign in at https://evil.example/login", "Sign in at https:\u200B//evil.example/login")]
    [InlineData("See WWW.evil.example", "See WWW\u200B.evil.example")]
    [InlineData("Ask a@evil.example", "Ask a@\u200Bevil.example")]
    [InlineData("Ratio 3:1, awww. fine", "Ratio 3:1, awww. fine")]
    public void Name_cannot_become_a_link_in_the_comment(string name, string shown)
    {
        var plan = Planner.Build([], new LiveRules([Make.Live(Make.Scheduled(name: name))], []), null);

        // Once in the table and once as the heading of the details.
        var markdown = PlanRenderer.Markdown(plan);
        Assert.Equal(2, markdown.Split(shown).Length - 1);
        Assert.Equal(name == shown ? 2 : 0, markdown.Split(name).Length - 1);
        Assert.Contains(name, PlanRenderer.Text(plan));
    }

    [Theory]
    [InlineData("enabled", "disabled", "enabled", "Apply turns it off.")]
    [InlineData("disabled", "enabled", "disabled", "Apply turns it on.")]
    [InlineData("enabled", "disabled", "disabled", "Apply turns it off. Apply undoes a change made in the tenant.")]
    [InlineData("autoDisabled", "enabled", "enabled", null)]
    public void Comment_table_says_when_a_rule_is_turned_on_or_off(string live, string git, string before, string? shown)
    {
        var plan = Planner.Build([Make.Live(Make.Detection(status: git)).Document], new LiveRules([Make.Live(Make.Detection(status: live))], []), [Make.Live(Make.Detection(status: before)).Document]);
        var markdown = PlanRenderer.Markdown(plan);
        if (shown is null)
        {
            // Apply leaves a rule off that Microsoft turned off, unless its query or schedule was corrected.
            Assert.DoesNotContain("What to check", markdown);
            return;
        }

        Assert.Contains("| Change | Source | Rule | What to check | File |\n| --- | --- | --- | --- | --- |\n", markdown);
        Assert.Contains($"| defender | Test detection | {shown} |", markdown);
    }

    [Theory]
    [InlineData("enabled", "", "enabled", "Apply lets it act without an analyst (isolateDevices, runAntivirusScans).")]
    [InlineData("enabled", "isolateDevices", "enabled", "Apply lets it act without an analyst (runAntivirusScans).")]
    [InlineData("enabled", "isolateDevices,runAntivirusScans", "enabled", "It already acts without an analyst (isolateDevices, runAntivirusScans).")]
    [InlineData("disabled", "isolateDevices,runAntivirusScans", "enabled", "Apply turns it on. Apply lets it act without an analyst (isolateDevices, runAntivirusScans).")]
    [InlineData("enabled", "isolateDevices,runAntivirusScans", "disabled", "Apply turns it off.")]
    public void Plan_says_whether_a_response_action_is_new(string liveStatus, string liveActions, string gitStatus, string expected)
    {
        static JsonObject Acting(string status, string actions)
        {
            var rule = Make.Detection(status: status);
            rule["detectionAction"]!["automatedActions"] = new JsonObject(actions.Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Select(a => KeyValuePair.Create<string, JsonNode?>(a, new JsonArray(new JsonObject { ["deviceIdColumn"] = "DeviceId" }))));
            return rule;
        }

        var live = Acting(liveStatus, liveActions);
        var git = Acting(gitStatus, "isolateDevices,runAntivirusScans");
        git["description"] = "Changed.";
        Assert.Equal(expected, string.Join(' ', Plan(Make.Live(git).Document, live, Make.Live(live).Document).Consequences));
    }

    [Fact]
    public void Response_action_comes_first_in_a_comment_that_is_too_long()
    {
        var acting = Make.Detection("z", "Zebra");
        acting["detectionAction"]!["automatedActions"] = new JsonObject { ["isolateDevices"] = new JsonArray(new JsonObject { ["deviceIdColumn"] = "DeviceId" }) };
        var others = Enumerable.Range(0, 40).Select(i => Make.Live(Make.Detection($"d{i}", $"Rule {i}")).Document.WithQuery(string.Join('\n', Enumerable.Repeat("DeviceEvents | take 1", 100))));
        var live = Enumerable.Range(0, 40).Select(i => Make.Live(Make.Detection($"d{i}", $"Rule {i}"))).Append(Make.Live(Make.Detection("z", "Zebra")));

        var markdown = PlanRenderer.Markdown(Planner.Build([.. others, Make.Live(acting).Document], new LiveRules([.. live], []), [.. live.Select(l => l.Document)]));

        Assert.Contains("Some details were left out", markdown);
        Assert.Contains("| --- |\n| modified | defender | Zebra | Apply lets it act without an analyst (isolateDevices). |", markdown);
        Assert.Contains("|\n\n<details><summary>modified: Zebra", markdown);
        Assert.Contains("| modified | defender | Rule 1 |  |", markdown);
    }

    [Fact]
    public void Markdown_stays_under_the_comment_limit()
    {
        var live = Enumerable.Range(0, 900).Select(i => Make.Live(Make.Scheduled($"r{i}", $"Rule {i} {new string('x', 200)}"))).ToList();
        var markdown = PlanRenderer.Markdown(Planner.Build([], new LiveRules(live, []), null));
        Assert.InRange(markdown.Length, 1000, 60_000);
        Assert.Contains("more changes are not listed", markdown);
    }

    [Fact]
    public void Json_output_has_counts_and_changes()
    {
        var json = PlanRenderer.Json(Planner.Build([Edited], new LiveRules([Make.Live(Make.Scheduled())], ["careful"]), [Original]));
        Assert.Equal(1, json.Int("summary", "modified"));
        Assert.Equal("severity", json.Arr("changes")![0]!.Arr("fields")![0].Str("path"));
        Assert.Equal(["careful"], json.Strings("warnings"));
    }
}

public sealed class PreviewSettingsTests
{
    private static readonly JsonObject Tagged = Make.Scheduled().With("subTechniques", new JsonArray("T1078.004"));

    private static RuleDocument Doc(JsonObject raw) => Make.Live(raw).Document;

    private static LiveRules Live(JsonObject raw, string? unread = null) => new([Make.Live(raw)], []) { PreviewRulesUnread = unread };

    [Fact]
    public void File_that_never_had_a_setting_does_not_remove_it()
    {
        var file = Doc(Make.Scheduled());
        var same = Planner.Build([file], Live(Tagged), [file]);
        Assert.False(same.HasChanges);
        Assert.Contains("subTechniques of 'Test rule'. Apply keeps them.", Assert.Single(same.Warnings));

        var edited = Assert.Single(Planner.Build([Doc(Make.Scheduled().With("severity", "High"))], Live(Tagged), [file]).Items);
        Assert.Equal((ChangeKind.Modified, "severity"), (edited.Change, Assert.Single(edited.Fields).Path));
        Assert.Equal(["T1078.004"], edited.Desired!.ToPayload().Strings("subTechniques"));
        Assert.False(file.Body.ContainsKey("subTechniques"));
    }

    [Fact]
    public void Setting_removed_from_a_file_is_cleared()
    {
        var plan = Planner.Build([Doc(Make.Scheduled())], Live(Tagged), [Doc(Tagged)]);
        var item = Assert.Single(plan.Items);
        Assert.Equal((ChangeKind.Modified, "subTechniques"), (item.Change, Assert.Single(item.Fields).Path));
        Assert.Equal("[]", item.Desired!.ToPayload()["subTechniques"]!.ToJsonString());
        Assert.Empty(plan.Warnings);
    }

    [Fact]
    public void Settings_that_could_not_be_read_are_neither_compared_nor_pulled()
    {
        var unread = Live(Make.Scheduled(), "Try again.");
        Assert.Equal("Try again.", Assert.Throws<WorkbenchException>(() => Planner.Build([Doc(Tagged)], unread, null)).Fix);
        Assert.False(Planner.Build([Doc(Make.Scheduled())], unread, null).HasChanges);

        using var repo = new TempRepo();
        repo.WriteRule(Tagged);
        Assert.Equal(PullOutcome.Unchanged, Assert.Single(Puller.Run(repo.Config, unread, false)).Outcome);
        Assert.Equal(PullOutcome.Updated, Assert.Single(Puller.Run(repo.Config, Live(Make.Scheduled().With("severity", "High"), "Try again."), false)).Outcome);
        Assert.Contains("T1078.004", repo.Read("detections/sentinel/rule-1.yaml"));

        // Once it can be read, a setting that is gone in the tenant goes from the file too.
        Puller.Run(repo.Config, Live(Make.Scheduled()), false);
        Assert.DoesNotContain("T1078.004", repo.Read("detections/sentinel/rule-1.yaml"));
    }
}

public sealed class ApplierTests
{
    private static readonly RuleDocument Sentinel = Make.Live(Make.Scheduled()).Document;

    private static async Task<(IReadOnlyList<ApplyResult> Results, FakeHttp Http)> Apply(IReadOnlyList<RuleDocument> git, JsonObject[] live, ApplyOptions options, Func<SentRequest, HttpResponseMessage>? respond = null)
    {
        var http = new FakeHttp(respond ?? (_ => Make.Json("{}")));
        var api = Make.Api(http);
        var plan = Planner.Build(git, new LiveRules([.. live.Select(Make.Live)], []), null);
        Applier.CheckPrune(plan, git, options);
        return (await new Applier(new SentinelClient(api, Make.Workspace), new DefenderClient(api)).RunAsync(plan, options, null, default), http);
    }

    [Fact]
    public async Task Advice_is_given_once_when_the_role_is_taken_away_halfway()
    {
        var calls = 0;
        var git = Enumerable.Range(0, 5).Select(i => Make.Live(Make.Scheduled($"rule-{i}", $"Rule {i}")).Document).ToList();
        var (results, _) = await Apply(git, [], new(), _ => ++calls > 2 ? Make.Error(System.Net.HttpStatusCode.Forbidden) : Make.Json("{}"));

        Assert.Equal([ApplyOutcome.Created, ApplyOutcome.Created, ApplyOutcome.Failed, ApplyOutcome.Failed, ApplyOutcome.Failed], results.Select(r => r.Outcome));
        Assert.Single(results, r => r.Detail?.Contains("Assign the Azure role 'Microsoft Sentinel Contributor'") == true);
        Assert.All(results.Skip(2), r => Assert.Contains("HTTP 403", r.Detail));
        Assert.All(results.Skip(3), r => Assert.EndsWith("See the advice above.", r.Detail));
    }

    [Fact]
    public async Task New_rules_are_created_with_the_required_defaults()
    {
        var body = Sentinel.Body.CloneObject();
        body.Remove("suppressionDuration");
        body.Remove("suppressionEnabled");
        var (results, http) = await Apply([Sentinel with { Body = body }, Make.Live(Make.Detection()).Document], [], new());

        Assert.All(results, r => Assert.Equal(ApplyOutcome.Created, r.Outcome));
        Assert.Equal([HttpMethod.Put, HttpMethod.Post], http.Requests.Select(r => r.Method));
        Assert.Equal("PT5H", http.Requests[0].Json.Str("properties", "suppressionDuration"));
        Assert.Equal("det-1", http.Requests[1].Json.Str("id"));
    }

    [Fact]
    public async Task Updates_send_the_etag_and_clear_a_removed_description()
    {
        var (_, http) = await Apply([Sentinel], [Make.Scheduled().With("severity", "Low")], new());
        Assert.Equal("\"v1\"", http.Requests[0].Json.Str("etag"));

        (_, http) = await Apply([Make.Live(Make.Detection()).Document], [Make.Detection().With("description", "old")], new());
        Assert.Equal([HttpMethod.Get, HttpMethod.Patch], http.Requests.Select(r => r.Method));
        Assert.Equal("", http.Requests[1].Json.Str("description"));
    }

    [Theory]
    [InlineData("2026-12-26T09:00:00Z", "enabled", "Someone else's name", false)]
    [InlineData("2026-12-26T09:00:00Z", "autoDisabled", "Before", false)]
    [InlineData("2026-12-26T09:00:00Z", "enabled", "Before", true)]
    [InlineData("2026-12-01T09:00:00Z", "enabled", "Before", true)]
    public async Task Detection_changed_since_the_plan_is_not_overwritten(string modified, string status, string name, bool written)
    {
        static JsonObject Version(string modified, string name, string status) => Make.Detection(name: name, status: status).With("lastModifiedDateTime", modified);

        var (results, http) = await Apply([Make.Live(Make.Detection(name: "After")).Document], [Version("2026-12-01T09:00:00Z", "Before", "enabled")], new(),
            r => Make.Json(r.Method == HttpMethod.Get ? Version(modified, name, status).ToText() : "{}"));

        var result = Assert.Single(results);
        Assert.Equal(written, http.Requests.Any(r => r.Method == HttpMethod.Patch));
        Assert.Equal(written ? ApplyOutcome.Updated : ApplyOutcome.Failed, result.Outcome);
        if (!written)
        {
            Assert.Contains("was changed in the tenant after it was read", result.Detail);
        }
    }

    [Theory]
    [InlineData("isolateDevices", ApplyOutcome.Failed, "still has response actions that are not in the file: isolateDevices.")]
    [InlineData("recommendedActions", ApplyOutcome.Updated, "Defender kept settings that are not in the file: detectionAction.alertTemplate.recommendedActions.")]
    [InlineData(null, ApplyOutcome.Updated, null)]
    public async Task Setting_that_defender_kept_after_it_was_removed_is_reported(string? kept, ApplyOutcome outcome, string? detail)
    {
        static JsonObject Version(string severity, string? extra)
        {
            var rule = Make.Detection();
            var action = rule.Obj("detectionAction")!;
            action.Obj("alertTemplate")!["severity"] = severity;
            if (extra == "isolateDevices")
            {
                action["automatedActions"] = new JsonObject { [extra] = new JsonArray(new JsonObject { ["deviceIdColumn"] = "DeviceId" }) };
            }
            else if (extra is not null)
            {
                action.Obj("alertTemplate")![extra] = "Look at the device.";
            }

            return rule;
        }

        var live = Version("high", kept ?? "isolateDevices");
        var (results, http) = await Apply([Make.Live(Version("low", null)).Document], [live], new(),
            r => Make.Json((r.Method == HttpMethod.Get ? live : Version("low", kept)).ToText()));

        var result = Assert.Single(results);
        Assert.Contains(http.Requests, r => r.Method == HttpMethod.Patch);
        Assert.Equal(outcome, result.Outcome);
        if (detail is null)
        {
            Assert.Null(result.Detail);
        }
        else
        {
            Assert.Contains(detail, result.Detail);
        }
    }

    [Fact]
    public async Task Nothing_is_sent_when_in_sync_or_on_a_dry_run()
    {
        Assert.Empty((await Apply([Sentinel], [Make.Scheduled()], new())).Http.Requests);

        var (results, http) = await Apply([Sentinel], [Make.Scheduled("other", "Other")], new(DryRun: true, Prune: true));
        Assert.Equal([ApplyOutcome.Created, ApplyOutcome.Deleted], results.Select(r => r.Outcome));
        Assert.Empty(http.Requests);
    }

    [Fact]
    public async Task Tenant_only_rules_are_kept_unless_prune_is_set()
    {
        JsonObject[] live = [Make.Scheduled(), Make.Scheduled("extra", "Extra")];
        var (results, http) = await Apply([Sentinel], live, new());
        Assert.Equal(ApplyOutcome.Skipped, Assert.Single(results).Outcome);
        Assert.Empty(http.Requests);

        (results, http) = await Apply([Sentinel], live, new(Prune: true));
        Assert.Equal(ApplyOutcome.Deleted, Assert.Single(results).Outcome);
        Assert.EndsWith("/alertRules/extra", Assert.Single(http.Requests).Url.AbsolutePath);
    }

    [Fact]
    public async Task Prune_refuses_an_empty_repository_and_too_many_deletions()
    {
        await Assert.ThrowsAsync<WorkbenchException>(() => Apply([], [Make.Scheduled()], new(Prune: true)));

        JsonObject[] many = [.. Enumerable.Range(0, 4).Select(i => Make.Scheduled($"x{i}", $"X{i}"))];
        await Assert.ThrowsAsync<WorkbenchException>(() => Apply([Sentinel], many, new(Prune: true, MaxPrune: 3)));
        Assert.Equal(5, (await Apply([Sentinel], many, new(Prune: true, MaxPrune: 4))).Results.Count);
    }

    [Fact]
    public async Task Prune_never_deletes_rules_microsoft_manages()
    {
        var fusion = new JsonObject { ["name"] = "f", ["kind"] = "Fusion", ["properties"] = new JsonObject { ["displayName"] = "Fusion", ["enabled"] = true } };
        var (results, http) = await Apply([Sentinel], [Make.Scheduled(), fusion], new(Prune: true));
        Assert.Equal(ApplyOutcome.Skipped, Assert.Single(results).Outcome);
        Assert.Empty(http.Requests);
    }

    [Fact]
    public async Task Auto_disabled_rules_come_back_only_with_a_repair_or_the_flag()
    {
        var broken = Make.Scheduled(name: "AUTO DISABLED Test rule", enabled: false);
        Assert.Equal(ApplyOutcome.Skipped, Assert.Single((await Apply([Sentinel], [broken], new())).Results).Outcome);
        Assert.Equal(ApplyOutcome.Updated, Assert.Single((await Apply([Sentinel], [broken], new(ReenableAutoDisabled: true))).Results).Outcome);

        var (results, http) = await Apply([Make.Live(Make.Scheduled(query: "SigninLogs | project IPAddress")).Document], [broken], new());
        Assert.Equal(ApplyOutcome.Updated, Assert.Single(results).Outcome);
        Assert.Equal("Test rule", http.Requests[0].Json.Str("properties", "displayName"));

        // A rule that used too much is repaired by reading less or running less often, and not by a new name.
        foreach (var (setting, value, outcome) in new[] { ("queryPeriod", "PT2H", ApplyOutcome.Updated), ("queryFrequency", "PT30M", ApplyOutcome.Updated), ("severity", "Low", ApplyOutcome.Skipped) })
        {
            Assert.Equal(outcome, Assert.Single((await Apply([Make.Live(Make.Scheduled().With(setting, value)).Document], [broken], new())).Results).Outcome);
        }

        var detection = Make.Detection();
        detection["schedule"]!["frequency"] = "PT24H";
        Assert.Equal(ApplyOutcome.Updated, Assert.Single((await Apply([Make.Live(detection).Document], [Make.Detection(status: "autoDisabled")], new(), _ => Make.Json(Make.Detection(status: "autoDisabled").ToText()))).Results).Outcome);
    }

    [Fact]
    public async Task One_failure_does_not_stop_the_rest_and_explains_the_role()
    {
        var second = Make.Live(Make.Scheduled("rule-2", "Zeta")).Document;
        var (results, _) = await Apply([Sentinel, second], [], new(),
            r => r.Url.AbsolutePath.EndsWith("rule-1", StringComparison.Ordinal) ? Make.Error(System.Net.HttpStatusCode.Forbidden) : Make.Json("{}"));

        Assert.Equal([ApplyOutcome.Failed, ApplyOutcome.Created], results.Select(r => r.Outcome));
        Assert.Contains("Microsoft Sentinel Contributor", results[0].Detail);
    }
}

public sealed class PullAndGitTests
{
    [Fact]
    public void Pull_writes_new_rules_then_reports_no_changes()
    {
        using var repo = new TempRepo();
        var live = new LiveRules([Make.Live(Make.Scheduled(name: "Odd / name: here")), Make.Live(Make.Scheduled("rule-2", "Odd name here")), Make.Live(Make.Detection())], []);

        Assert.All(Puller.Run(repo.Config, live, dryRun: true), r => Assert.Equal(PullOutcome.Created, r.Outcome));
        Assert.False(Directory.Exists(Path.Combine(repo.Root, "detections")));

        Assert.Equal(["detections/sentinel/odd-name-here.yaml", "detections/sentinel/odd-name-here-2.yaml", "detections/defender/test-detection.yaml"], Puller.Run(repo.Config, live, false).Select(r => r.File));
        Assert.Equal("SigninLogs\n| project TimeGenerated, IPAddress\n", repo.Read("detections/sentinel/odd-name-here.kql"));
        Assert.All(Puller.Run(repo.Config, live, false), r => Assert.Equal(PullOutcome.Unchanged, r.Outcome));
    }

    [Fact]
    public void Pull_keeps_file_locations_and_the_git_version_of_auto_disabled_rules()
    {
        using var repo = new TempRepo();
        repo.WriteRule(Make.Scheduled(), "identity/moved");
        repo.Write("detections/sentinel/identity/moved.yaml", repo.Read("detections/sentinel/identity/moved.yaml").Replace("identity/moved.kql", "moved.kql"));

        var updated = Assert.Single(Puller.Run(repo.Config, new LiveRules([Make.Live(Make.Scheduled().With("severity", "High"))], []), false));
        Assert.Equal((PullOutcome.Updated, "detections/sentinel/identity/moved.yaml"), (updated.Outcome, updated.File));
        Assert.Contains("severity: High", repo.Read(updated.File));

        var broken = Make.Live(Make.Scheduled(name: "AUTO DISABLED Test rule", enabled: false));
        Assert.Equal(PullOutcome.KeptLocal, Assert.Single(Puller.Run(repo.Config, new LiveRules([broken], []), false)).Outcome);
        Assert.Contains("enabled: true", repo.Read(updated.File));

        Assert.Equal(PullOutcome.OnlyInGit, Assert.Single(Puller.Run(repo.Config, new LiveRules([], []), false)).Outcome);
        Assert.True(repo.Exists(updated.File));
    }

    [Fact]
    public void Pull_gives_a_rule_its_own_query_file_when_another_rule_shares_it()
    {
        using var repo = new TempRepo();
        WriteSharing(repo, "sentinel", Make.Scheduled("rule-1"), "one", "../shared/signins.kql");
        WriteSharing(repo, "sentinel", Make.Scheduled("rule-2"), "two", "../shared/signins.kql");
        repo.Write("detections/sentinel/shared/signins.kql", "SigninLogs\n| project TimeGenerated, IPAddress\n");
        var live = new LiveRules([Make.Live(Make.Scheduled("rule-1", query: "SigninLogs\n| take 1")), Make.Live(Make.Scheduled("rule-2").With("severity", "High"))], []);

        var dryRun = Puller.Run(repo.Config, live, dryRun: true);
        var results = Puller.Run(repo.Config, live, dryRun: false);

        Assert.Equal(dryRun, results);
        Assert.Equal("Its query file is shared with another rule, so its new query was saved as detections/sentinel/rules/one.kql.", results[0].Note);
        Assert.Equal("SigninLogs\n| take 1\n", repo.Read("detections/sentinel/rules/one.kql"));
        Assert.Equal("SigninLogs\n| project TimeGenerated, IPAddress\n", repo.Read("detections/sentinel/shared/signins.kql"));
        // Only the severity changed here, so the second rule still uses the shared file.
        Assert.Null(results[1].Note);
        Assert.Contains("queryFile: ../shared/signins.kql", repo.Read("detections/sentinel/rules/two.yaml").Replace("\"", ""));
        Assert.All(Puller.Run(repo.Config, live, false), r => Assert.Equal(PullOutcome.Unchanged, r.Outcome));
    }

    [Fact]
    public void Last_rule_to_use_a_shared_query_file_keeps_it()
    {
        using var repo = new TempRepo();
        WriteSharing(repo, "sentinel", Make.Scheduled("rule-1"), "one", "../signins.kql");
        WriteSharing(repo, "sentinel", Make.Scheduled("rule-2"), "two", "../signins.kql");
        repo.Write("detections/sentinel/signins.kql", "SigninLogs\n| project TimeGenerated, IPAddress\n");
        var live = new LiveRules([Make.Live(Make.Scheduled("rule-1", query: "SigninLogs | take 1")), Make.Live(Make.Scheduled("rule-2", query: "SigninLogs | take 2"))], []);

        Puller.Run(repo.Config, live, false);

        Assert.Equal("SigninLogs | take 1\n", repo.Read("detections/sentinel/rules/one.kql"));
        Assert.Equal("SigninLogs | take 2\n", repo.Read("detections/sentinel/signins.kql"));
        Assert.Empty(RuleRepository.Load(repo.Config).Findings);
        Assert.All(Puller.Run(repo.Config, live, false), r => Assert.Equal(PullOutcome.Unchanged, r.Outcome));
    }

    [Fact]
    public void Pull_of_one_source_notices_a_query_file_the_other_source_uses()
    {
        using var repo = new TempRepo();
        repo.WriteRule(Make.Scheduled(), "one");
        WriteSharing(repo, "defender", Make.Detection(), "det", "../../sentinel/one.kql");
        var sentinelOnly = repo.Config with { Sources = [RuleSource.Sentinel] };

        var result = Assert.Single(Puller.Run(sentinelOnly, new LiveRules([Make.Live(Make.Scheduled(query: "SigninLogs | take 1"))], []), false));

        Assert.Contains("one-2.kql", result.Note);
        Assert.Equal("SigninLogs\n| project TimeGenerated, IPAddress\n", repo.Read("detections/sentinel/one.kql"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("soc/sentinel/")]
    public async Task Pull_keeps_work_that_is_not_committed(string folder)
    {
        using var repo = new TempRepo();
        string At(string path) => $"{folder}detections/sentinel/{path}";
        void Rule(string id, string severity = "Medium") => repo.Write(At(id + ".yaml"), Make.Live(Make.Scheduled(id, id).With("severity", severity)).Document.ToYaml(id + ".kql"));
        foreach (var id in new[] { "clean", "query", "settings", "staged" })
        {
            Rule(id);
            repo.Write(At(id + ".kql"), "SigninLogs\n");
        }

        repo.Write(folder + "sentinel-workbench.yaml", "tenantId: contoso.example\n");
        var config = WorkbenchConfig.Load(null, Path.Combine(repo.Root, folder), _ => null);
        Task<UncommittedFiles> Find() => UncommittedFiles.FindAsync(new ProcessRunner(), config, CancellationToken.None);
        Assert.Same(UncommittedFiles.None, await Find());

        await repo.GitAsync("init", "--quiet");
        await repo.GitAsync("add", "--all");
        Assert.Contains("detections/sentinel/clean.yaml", (await Find()).Files);
        await repo.GitAsync("commit", "--quiet", "-m", "rules");
        Assert.Empty((await Find()).Files);

        repo.Write(At("query.kql"), "SigninLogs // mine\n");
        Rule("settings", "Low");
        Rule("staged", "Low");
        await repo.GitAsync("add", At("staged.yaml"));
        repo.Write(At("new one.yaml"), Make.Live(Make.Scheduled("new", "new")).Document.ToYaml("new one.kql"));
        repo.Write(At("new one.kql"), "SigninLogs // mine\n");
        var live = new LiveRules([.. new[] { "clean", "query", "settings", "staged" }.Select(id => Make.Live(Make.Scheduled(id, id, query: "SigninLogs | take 1")))], []);

        var results = Puller.Run(config, live, dryRun: false, await Find());

        Assert.Equal([PullOutcome.Updated, PullOutcome.KeptLocal, PullOutcome.KeptLocal, PullOutcome.KeptLocal], results.Take(4).Select(r => r.Outcome));
        Assert.All(results.Skip(1).Take(3), r => Assert.Equal("It has changes that are not committed. Commit them first, or use --force to replace them.", r.Note));
        Assert.Equal(("SigninLogs | take 1\n", "SigninLogs // mine\n"), (repo.Read(At("clean.kql")), repo.Read(At("query.kql"))));
        Assert.Contains("severity: Low", repo.Read(At("settings.yaml")));
        Assert.Contains("detections/sentinel/new one.yaml", (await Find()).Files);

        Assert.All(Puller.Run(config, live, dryRun: false, UncommittedFiles.None).Take(4).Skip(1), r => Assert.Equal(PullOutcome.Updated, r.Outcome));
    }

    [Theory]
    [InlineData("rev-parse")]
    [InlineData("archive")]
    public async Task Plan_is_not_made_when_git_takes_too_long(string slow)
    {
        using var repo = new TempRepo();
        var git = new FakeProcesses((_, arguments) => arguments[0] == slow ? new ProcessResult(ProcessResult.TimedOut, [], "git did not finish within 30 seconds.") : new ProcessResult(0, "abc\n"u8.ToArray(), ""));
        var error = await Assert.ThrowsAsync<WorkbenchException>(() => GitBase.LoadAsync(git, repo.Config, null, default));
        Assert.Equal("The earlier version of the rules could not be read, because git did not finish within 30 seconds.", error.Message);
    }

    /// <summary>Runs Git as if another user owned the folder, with the setting that Git's own tests use for that.</summary>
    private sealed class OtherOwner : IProcessRunner
    {
        public async Task<ProcessResult?> RunAsync(string program, IReadOnlyList<string> arguments, string? workingDirectory, TimeSpan timeout, CancellationToken cancellationToken)
        {
            var start = new System.Diagnostics.ProcessStartInfo(program, arguments) { WorkingDirectory = workingDirectory, RedirectStandardOutput = true, RedirectStandardError = true };
            start.Environment["GIT_TEST_ASSUME_DIFFERENT_OWNER"] = "1";

            // GitHub's machines allow every folder in the settings of the system, and then Git refuses nothing.
            start.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
            start.Environment["GIT_CONFIG_GLOBAL"] = Path.Combine(workingDirectory!, "no-such-file");
            using var process = System.Diagnostics.Process.Start(start)!;
            var (output, error) = (process.StandardOutput.ReadToEndAsync(cancellationToken), process.StandardError.ReadToEndAsync(cancellationToken));
            await process.WaitForExitAsync(cancellationToken);
            return new(process.ExitCode, System.Text.Encoding.UTF8.GetBytes(await output), await error);
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData("HEAD")]
    [InlineData("0000000000000000000000000000000000000000")]
    public async Task Folder_of_another_user_is_not_taken_for_a_missing_revision(string? reference)
    {
        using var repo = new TempRepo();
        repo.WriteRule(Make.Scheduled(), "one");
        await repo.GitAsync("init", "--quiet");
        await repo.GitAsync("add", ".");
        await repo.GitAsync("commit", "--quiet", "-m", "first");

        var error = await Assert.ThrowsAsync<WorkbenchException>(() => GitBase.LoadAsync(new OtherOwner(), repo.Config, reference, default));

        Assert.StartsWith("The earlier version of the rules could not be read from Git: detected dubious ownership in repository", error.Message);
        Assert.DoesNotContain("fetch-depth", error.Message);
        Assert.Matches("run this first: git config --global --add safe.directory .+$", error.Fix);
    }

    [Fact]
    public async Task Files_that_git_cannot_read_are_not_taken_for_new_ones()
    {
        using var repo = new TempRepo();
        await repo.GitAsync("init", "--quiet");
        var git = new FakeProcesses((_, arguments) => arguments[0] == "archive" ? new ProcessResult(128, [], "fatal: could not fetch 1234 from promisor remote\n") : new ProcessResult(0, "abc\n"u8.ToArray(), ""));
        var error = await Assert.ThrowsAsync<WorkbenchException>(() => GitBase.LoadAsync(git, repo.Config, "HEAD", default));
        Assert.Equal("The earlier version of the rules could not be read from Git: could not fetch 1234 from promisor remote.", error.Message);

        var missing = await Assert.ThrowsAsync<WorkbenchException>(() => GitBase.LoadAsync(new FakeProcesses((_, _) => null), repo.Config, "HEAD", default));
        Assert.Equal("Git revision 'HEAD' could not be read, because Git is not installed.", missing.Message);
        Assert.Null(await GitBase.LoadAsync(new FakeProcesses((_, _) => null), repo.Config, null, default));
    }

    [Fact]
    public async Task Source_that_had_no_folder_yet_had_no_rules()
    {
        using var repo = new TempRepo();
        await repo.GitAsync("init", "--quiet");
        Assert.Null(await GitBase.LoadAsync(new ProcessRunner(), repo.Config, null, default));

        repo.WriteRule(Make.Scheduled(), "one");
        await repo.GitAsync("add", ".");
        await repo.GitAsync("commit", "--quiet", "-m", "first");
        repo.WriteRule(Make.Detection(), "two");

        Assert.Equal(["rule-1"], (await GitBase.LoadAsync(new ProcessRunner(), repo.Config, "HEAD", default))!.Rules.Select(r => r.Id));
    }

    [Fact]
    public async Task Pull_replaces_nothing_when_git_cannot_be_asked()
    {
        using var repo = new TempRepo();
        repo.WriteRule(Make.Scheduled(), "one");
        await repo.GitAsync("init", "--quiet");
        async Task<PullResult> Pull(ProcessResult? answer) => Assert.Single(Puller.Run(repo.Config, new LiveRules([Make.Live(Make.Scheduled(query: "SigninLogs | take 1"))], []), false,
            await UncommittedFiles.FindAsync(new FakeProcesses((_, _) => answer), repo.Config, CancellationToken.None)));

        Assert.Contains("Git is not installed. Use --force", (await Pull(null)).Note);
        var refused = await Pull(new ProcessResult(128, [], "fatal: detected dubious ownership in repository\nTo add an exception, call:\n"));
        Assert.Equal((PullOutcome.KeptLocal, "Git could not say whether it has changes that are not committed: fatal: detected dubious ownership in repository. Use --force to replace it."), (refused.Outcome, refused.Note));
    }

    [Fact]
    public void Pull_never_replaces_a_query_file_that_no_rule_uses()
    {
        using var repo = new TempRepo();
        repo.Write("detections/sentinel/test-rule.kql", "// a draft\n");
        repo.Write("detections/sentinel/inline.kql", "// another draft\n");
        var inline = Make.Live(Make.Scheduled("rule-2", "Inline")).Document;
        repo.Write("detections/sentinel/inline.yaml", inline.ToYaml(null));

        var results = Puller.Run(repo.Config, new LiveRules([Make.Live(Make.Scheduled()), Make.Live(Make.Scheduled("rule-2", "Inline", query: "SigninLogs | take 1"))], []), false);

        Assert.Equal(["detections/sentinel/test-rule-2.yaml", "detections/sentinel/inline.yaml"], results.Select(r => r.File));
        Assert.Equal("// a draft\n", repo.Read("detections/sentinel/test-rule.kql"));
        Assert.Equal("// another draft\n", repo.Read("detections/sentinel/inline.kql"));
        Assert.Equal("SigninLogs | take 1\n", repo.Read("detections/sentinel/inline-2.kql"));
    }

    private static void WriteSharing(TempRepo repo, string source, JsonObject raw, string name, string queryFile) =>
        repo.Write($"detections/{source}/rules/{name}.yaml", Make.Live(raw).Document.ToYaml(queryFile));

    [Fact]
    public async Task Base_revision_is_read_from_git_history()
    {
        using var repo = new TempRepo();
        Assert.Null(await GitBase.LoadAsync(new ProcessRunner(), repo.Config, null, default));

        await repo.GitAsync("init", "--quiet");
        repo.WriteRule(Make.Scheduled(), "one");
        repo.WriteRule(Make.Detection(), "two");
        await repo.GitAsync("add", ".");
        await repo.GitAsync("commit", "--quiet", "-m", "first");
        File.Delete(Path.Combine(repo.Root, "detections/sentinel/one.yaml"));

        var set = await GitBase.LoadAsync(new ProcessRunner(), repo.Config, "HEAD", default);

        Assert.Equal(["rule-1", "det-1"], set!.Rules.Select(r => r.Id));
        Assert.True(RuleCanonical.AreEqual(Make.Live(Make.Scheduled()).Document, set.Rules[0]));
        Assert.Null(await GitBase.LoadAsync(new ProcessRunner(), repo.Config, new string('0', 40), default));
        await Assert.ThrowsAsync<WorkbenchException>(() => GitBase.LoadAsync(new ProcessRunner(), repo.Config, "no-such-branch", default));
        await Assert.ThrowsAsync<WorkbenchException>(() => GitBase.LoadAsync(new ProcessRunner(), repo.Config, "--output=/tmp/x", default));
    }
}
