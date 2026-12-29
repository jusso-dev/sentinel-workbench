using System.Formats.Tar;
using System.Net;
using SentinelWorkbench.Auth;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Kql;
using SentinelWorkbench.Library;
using SentinelWorkbench.MockTenant;

namespace SentinelWorkbench.Tests;

/// <summary>The download is treated as hostile here, because a compromised repository would be.</summary>
public sealed class LibrarySourceTests
{
    private const string Rule = "detections/rules/lotl_certutil_remote_download.yaml";
    private static readonly string RuleText = LibraryArchive.Seed()[Rule];

    private static Task<LibrarySnapshot> Load(byte[] archive, HttpStatusCode status = HttpStatusCode.OK, string reference = "main") =>
        LibrarySource.DownloadAsync(new HttpClient(new FakeHttp(_ => new(status) { Content = new ByteArrayContent(archive) })), Endpoints.Public, reference, default);

    private static TarEntry File(string path, string? text = null) => LibraryArchive.File(path, text ?? RuleText);

    [Fact]
    public async Task Reads_rules_hunting_queries_and_the_commit()
    {
        var library = await Load(LibraryArchive.Pack(LibraryArchive.Seed()));

        Assert.Empty(library.Problems);
        Assert.Equal((4, 2, LibraryArchive.Commit), (library.Items.Count(i => i.Kind == LibraryKind.Rule), library.Items.Count(i => i.Kind == LibraryKind.Hunting), library.Commit));
        var rule = library.Find("LOTL_schtasks_suspicious_persistence");
        Assert.Equal([RuleSource.Sentinel, RuleSource.Defender], rule.Targets);
        Assert.Contains("ISM-1621", rule.IsmControls);
        Assert.Equal(KqlEngine.LogAnalytics, library.Find("ai_hunt_app_credential_and_role_change").Engine);
        Assert.Equal(KqlEngine.Hunting, library.Find("lotl_hunt_mshta_remote_execution").Engine);
    }

    [Fact]
    public async Task Downloads_over_https_from_github_and_sends_no_credentials()
    {
        var http = new FakeHttp(_ => new(HttpStatusCode.OK) { Content = new ByteArrayContent(LibraryArchive.Pack(LibraryArchive.Seed())) });
        await LibrarySource.DownloadAsync(new HttpClient(http), Endpoints.Public, "refs/tags/v1.0.0", default);

        var request = Assert.Single(http.Requests);
        Assert.Equal("https://codeload.github.com/jusso-dev/sentinel-detections-au/tar.gz/refs/tags/v1.0.0", request.Url.AbsoluteUri);
        Assert.Null(request.Authorization);
    }

    [Theory]
    [InlineData("../../evil/repo")]
    [InlineData("main?x=1")]
    [InlineData("-x")]
    [InlineData("a b")]
    [InlineData("")]
    public async Task Reference_cannot_change_where_the_download_comes_from(string reference) =>
        await Assert.ThrowsAsync<WorkbenchException>(() => Load([], reference: reference));

    [Fact]
    public async Task Only_plain_files_in_the_two_known_folders_are_read()
    {
        var library = await Load(LibraryArchive.Pack(
            File($"x/{Rule}"),
            File("x/detections/rules/../../../../etc/cron.d/evil.yaml"),
            File("/detections/rules/absolute.yaml", RuleText.Replace("id: ", "id: 0")),
            File("x/detections/rules/sub/nested.yaml"),
            File("x/pipeline/evil.yaml"),
            File("x/hunting/a/b/c/d/e/deep.yaml"),
            new PaxTarEntry(TarEntryType.SymbolicLink, "x/detections/rules/link.yaml") { LinkName = "/etc/passwd" },
            new PaxTarEntry(TarEntryType.HardLink, "x/detections/rules/hard.yaml") { LinkName = "/etc/passwd" }));

        Assert.Equal(Rule, Assert.Single(library.Items).Path);
    }

    [Fact]
    public async Task Bad_files_are_left_out_with_a_reason_and_the_rest_still_load()
    {
        var library = await Load(LibraryArchive.Pack(
            File($"x/{Rule}"),
            File("x/detections/rules/copy.yaml"),
            File("x/detections/rules/no_id.yaml", "name: x\nquery: T"),
            File("x/detections/rules/bad_id.yaml", "id: ../../evil\nname: x\nquery: T"),
            File("x/detections/rules/broken.yaml", "id: [unclosed"),
            File("x/detections/rules/bomb.yaml", "a: &a [x]\nb: [*a, *a]"),
            File("x/detections/rules/huge.yaml", new string('x', 1024 * 1024 + 1))));

        Assert.Single(library.Items);
        Assert.Equal(6, library.Problems.Count);
        Assert.Contains(library.Problems, p => p.Contains("already used by"));
        Assert.Contains(library.Problems, p => p.Contains("larger than 1 MB"));
    }

    [Fact]
    public async Task Archive_that_unpacks_to_far_more_than_it_should_is_stopped()
    {
        // 210 MB of zeros packs down far enough to pass the limit on the download itself.
        var bomb = LibraryArchive.Pack(new PaxTarEntry(TarEntryType.RegularFile, "x/readme.md") { DataStream = new MemoryStream(new byte[210 * 1024 * 1024]) }, File($"x/{Rule}"));
        Assert.True(bomb.Length < 20 * 1024 * 1024);
        Assert.Contains("more than 200 MB", (await Assert.ThrowsAsync<WorkbenchException>(() => Load(bomb))).Message);
    }

    [Fact]
    public async Task Failures_are_explained()
    {
        Assert.Contains("no branch, tag or commit called 'nope'", (await Assert.ThrowsAsync<WorkbenchException>(() => Load([], HttpStatusCode.NotFound, "nope"))).Message);
        Assert.Contains("--path", (await Assert.ThrowsAsync<WorkbenchException>(() => Load([], HttpStatusCode.TooManyRequests))).Fix);
        Assert.Contains("is not an archive", (await Assert.ThrowsAsync<WorkbenchException>(() => Load("<html>"u8.ToArray()))).Message);
        Assert.Contains("No detections were found", (await Assert.ThrowsAsync<WorkbenchException>(() => Load(LibraryArchive.Pack(File("x/readme.md"))))).Message);
    }
}

/// <summary>Whole command lines, from the library to Git to the mock tenant.</summary>
public sealed class LibraryTests : IAsyncLifetime
{
    private const string Certutil = "certutil-abuse-for-remote-file-download-or-decoding";
    private const string SentinelFile = $"detections/sentinel/library/{Certutil}";
    private const string DefenderFile = $"detections/defender/library/{Certutil}";
    private const string Path = "detections/rules/lotl_certutil_remote_download.yaml";
    private readonly TempRepo _repo = new("tenantId: contoso.example\nworkspace:\n  subscriptionId: sub\n  resourceGroup: rg\n  name: ws\n");
    private MockServer _tenant = null!;

    public async ValueTask InitializeAsync()
    {
        _tenant = await MockServer.StartAsync();
        _tenant.AlertRules.Clear();
        _tenant.Detections.Clear();
    }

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

    private void Publish(string from, string to) => _tenant.Library[Path] = _tenant.Library[Path].Replace(from, to);

    [Fact]
    public async Task Detection_that_could_not_be_read_is_not_called_withdrawn()
    {
        Assert.Equal(0, (await Run("library", "import", "lotl_certutil_remote_download")).ExitCode);
        var text = _tenant.Library[Path];
        _tenant.Library[Path] = text + string.Concat(Enumerable.Repeat("# x\n", 300_000));
        var unread = await Run("library", "update");
        Assert.Contains("larger than 1 MB", unread.Error);
        Assert.DoesNotContain("is no longer in the library", unread.Error);
        Assert.Contains("was not found in the library, but not all of it could be read. It was kept.", unread.Error);

        _tenant.Library.Remove(Path);
        Assert.Contains("is no longer in the library. It was kept.", (await Run("library", "update")).Error);
    }

    [Fact]
    public async Task Imported_rules_validate_deploy_and_stay_in_sync()
    {
        var import = await Run("library", "import", "--all", "--target", "both");
        Assert.Equal((0, ""), (import.ExitCode, import.Error));
        Assert.Contains("9 new", import.Out);
        Assert.Contains("Defender has no place for Process CommandLine", import.Out);

        var validate = await Run("gitops", "validate");
        Assert.Equal(0, validate.ExitCode);
        Assert.Contains("7 rules checked. 0 errors, 0 warnings.", validate.Out);

        Assert.Equal(0, (await Run("gitops", "apply", "--yes")).ExitCode);
        Assert.Equal((4, 3), (_tenant.AlertRules.Count, _tenant.Detections.Count));
        Assert.All(_tenant.AlertRules.Values, r => Assert.Equal(false, r.Bool("properties", "enabled")));
        Assert.All(_tenant.Detections.Values, d => Assert.Equal("disabled", d.Str("status")));
        Assert.All(_tenant.AlertRules.Values.Concat(_tenant.Detections.Values), r => Assert.DoesNotContain("ismControls", r.ToText()));

        Assert.Contains("7 in sync", (await Run("gitops", "plan")).Out);
        Assert.Contains("9 unchanged", (await Run("library", "update")).Out);
    }

    [Fact]
    public async Task Rule_details_are_mapped_for_each_target()
    {
        await Run("library", "import", "lotl_schtasks_suspicious_persistence", "--target", "both");
        var rules = RuleRepository.Load(_repo.Config).Rules;
        var (sentinel, defender) = (rules.Single(r => r.Source == RuleSource.Sentinel), rules.Single(r => r.Source == RuleSource.Defender));

        Assert.Equal(sentinel.Id, defender.Id);
        Assert.Equal(("GreaterThan", "PT1H", "Medium"), (sentinel.Body.Str("triggerOperator"), sentinel.Body.Str("queryFrequency"), sentinel.Body.Str("severity")));
        Assert.Equal(["T1053"], sentinel.Body.Strings("techniques"));
        Assert.Equal(["T1053.005"], sentinel.Body.Strings("subTechniques"));

        // The library names Persistence as the main tactic, so the technique goes there and not under Execution.
        Assert.Equal("""[{"tactic":"Persistence","techniques":[{"technique":"T1053","subTechniques":["T1053.005"]}]},{"tactic":"Execution"}]""", defender.Body.Arr("detectionAction", "alertTemplate", "tactics").ToText());
        Assert.Equal("""{"hosts":[{"nameColumn":"DeviceName","deviceIdColumn":"DeviceId"}],"accounts":[{"nameColumn":"AccountName"}]}""", defender.Body.Obj("detectionAction", "alertTemplate", "entityMappings").ToText());
        Assert.StartsWith("Inspect the scheduled task", defender.Body.Str("detectionAction", "alertTemplate", "recommendedActions"));
        Assert.Empty(Defender.DetectionRule.ActionsIn(defender.Body));
        Assert.All(rules, r => Assert.Equal((LibrarySource.Name, LibraryArchive.Commit, "production"), (r.Metadata.Str("library"), r.Metadata.Str("commit"), r.Metadata.Str("status"))));
        Assert.All(rules, r => Assert.Contains("ISM-1621", r.Metadata.Strings("ismControls")));
    }

    [Fact]
    public async Task Only_production_rules_can_be_imported_switched_on()
    {
        var import = await Run("library", "import", "--kind", "rule", "--enable");
        Assert.Equal(3, import.Out.ReplaceLineEndings("\n").Split("(enabled)\n").Length - 1);
        Assert.All(RuleRepository.Load(_repo.Config).Rules, r => Assert.Equal(r.Metadata.Str("status") == "production", r.Body.Bool("enabled")));
    }

    [Fact]
    public async Task Update_shows_the_difference_and_leaves_the_rule_on()
    {
        await Run("library", "import", "lotl_certutil_remote_download", "--target", "both");
        _repo.Write(SentinelFile + ".yaml", _repo.Read(SentinelFile + ".yaml").Replace("enabled: false", "enabled: true"));
        Publish("certutil.exe", "certutil64.exe");
        Publish("severity: High", "severity: Medium");

        var dry = await Run("library", "update", "--dry-run", "--detailed-exitcode");
        Assert.Equal(2, dry.ExitCode);
        Assert.Contains("severity: High -> Medium", dry.Out);
        Assert.Contains("+ | where FileName =~ \"certutil64.exe\"", dry.Out);
        Assert.DoesNotContain("certutil64", _repo.Read(SentinelFile + ".kql"));

        Assert.Contains("2 updated", (await Run("library", "update")).Out);
        Assert.Contains("certutil64", _repo.Read(SentinelFile + ".kql"));
        Assert.Contains("severity: medium", _repo.Read(DefenderFile + ".yaml"));
        Assert.Contains("enabled: true", _repo.Read(SentinelFile + ".yaml"));
        Assert.Equal(0, (await Run("library", "update", "--detailed-exitcode")).ExitCode);
    }

    [Fact]
    public async Task Update_does_not_change_another_rule_that_uses_the_same_query_file()
    {
        await Run("library", "import", "lotl_certutil_remote_download");
        var own = Make.Live(Make.Scheduled("our-own")).Document;
        _repo.Write("detections/sentinel/our-own.yaml", own.ToYaml($"library/{Certutil}.kql"));
        Publish("certutil.exe", "certutil64.exe");

        Assert.Contains("1 updated", (await Run("library", "update")).Out);

        var rules = RuleRepository.Load(_repo.Config).Rules;
        Assert.DoesNotContain("certutil64", rules.Single(r => r.Id == "our-own").Query);
        Assert.Contains("certutil64", rules.Single(r => r.Id != "our-own").Query);
        Assert.Contains("1 unchanged", (await Run("library", "update")).Out);
    }

    [Fact]
    public async Task Import_never_replaces_a_draft_with_the_same_name()
    {
        _repo.Write(SentinelFile + ".kql", "// a draft\n");
        await Run("library", "import", "lotl_certutil_remote_download");
        Assert.Equal("// a draft\n", _repo.Read(SentinelFile + ".kql"));
        Assert.True(_repo.Exists(SentinelFile + "-2.yaml"));
    }

    [Fact]
    public async Task Local_edits_are_never_replaced_without_being_asked()
    {
        await Run("library", "import", "lotl_certutil_remote_download");
        _repo.Write(SentinelFile + ".kql", _repo.Read(SentinelFile + ".kql") + "| where DeviceName != \"build-01\"\n");
        Publish("severity: High", "severity: Medium");

        foreach (var command in new string[][] { ["library", "update"], ["library", "import", "lotl_certutil_remote_download"] })
        {
            var kept = await Run(command);
            Assert.Contains("Edited here, so it was left alone.", kept.Out);
            Assert.Contains("1 edited here", kept.Out);
            Assert.Contains("build-01", _repo.Read(SentinelFile + ".kql"));
        }

        Assert.Contains("overwrite", (await Run("library", "update", "--overwrite")).Out);
        Assert.DoesNotContain("build-01", _repo.Read(SentinelFile + ".kql"));
    }

    [Fact]
    public async Task Rule_that_did_not_come_from_the_library_is_left_alone()
    {
        await Run("library", "import", "lotl_certutil_remote_download");
        var text = _repo.Read(SentinelFile + ".yaml");
        _repo.Write(SentinelFile + ".yaml", text[..text.IndexOf("metadata:", StringComparison.Ordinal)].Replace("severity: High", "severity: Low"));

        Assert.Contains("did not come from the library", (await Run("library", "import", "lotl_certutil_remote_download")).Out);
        Assert.Contains("Nothing here came from the library", (await Run("library", "update")).Out);
        Assert.Contains("severity: Low", _repo.Read(SentinelFile + ".yaml"));
    }

    [Fact]
    public async Task Pull_keeps_the_library_details_and_a_moved_file_is_still_found()
    {
        await Run("library", "import", "lotl_certutil_remote_download");
        _repo.Write("detections/sentinel/windows/moved.yaml", _repo.Read(SentinelFile + ".yaml").Replace(Certutil + ".kql", "moved.kql"));
        _repo.Write("detections/sentinel/windows/moved.kql", _repo.Read(SentinelFile + ".kql"));
        Directory.Delete(System.IO.Path.Combine(_repo.Root, "detections/sentinel/library"), recursive: true);
        Assert.Contains("1 unchanged", (await Run("library", "update")).Out);

        await Run("gitops", "apply", "--yes");
        _tenant.AlertRules.Values.Single()["properties"]!["severity"] = "Low";
        Assert.Contains("1 updated", (await Run("gitops", "pull")).Out);

        var file = _repo.Read("detections/sentinel/windows/moved.yaml");
        Assert.Contains("severity: Low", file);
        Assert.Contains("- ISM-1621", file);
        Assert.Contains("1 edited here", (await Run("library", "update")).Out);
    }

    [Fact]
    public async Task Hunting_query_is_saved_for_people_to_run_and_is_never_a_rule()
    {
        const string File = "hunting/living-off-the-land-mshta-remote-or-inline-script-execution.kql";
        Assert.Contains("1 new", (await Run("library", "import", "lotl_hunt_mshta_remote_execution")).Out);
        Assert.Contains("// ISM controls: ISM-", _repo.Read(File));
        Assert.Contains("0 rules checked", (await Run("gitops", "validate")).Out);
        Assert.Equal(0, (await Run("kql", "validate", File)).ExitCode);
        Assert.Equal(0, (await Run("kql", "run", "--engine", "hunting", "--file", File)).ExitCode);
        Assert.Contains("1 unchanged", (await Run("library", "update")).Out);

        _repo.Write(File, _repo.Read(File) + "| take 5\n");
        const string Source = "hunting/lotl/lotl_hunt_mshta_remote_execution.yaml";
        _tenant.Library[Source] = _tenant.Library[Source].Replace("mshta.exe", "mshta2.exe");
        Assert.Contains("1 edited here", (await Run("library", "update")).Out);
        Assert.Contains("| take 5", _repo.Read(File));
    }

    [Fact]
    public async Task Filters_and_formats_work_on_the_command_line()
    {
        Assert.Contains("1 rule and 0 hunting queries from main (0123456789ab)", (await Run("library", "list", "--ism", "ism-1621", "--technique", "T1053")).Out);
        Assert.Contains("2 hunting queries", (await Run("library", "list", "--kind", "hunting", "--ref", "v1.0.0")).Out);
        Assert.Equal(3, JsonNode.Parse((await Run("library", "list", "--target", "defender", "-o", "json")).Out)!.AsArray().Count);
        Assert.StartsWith("DeviceProcessEvents\n", (await Run("library", "show", "lotl_certutil_remote_download", "-o", "kql")).Out.ReplaceLineEndings("\n"));
        Assert.Contains("ISM controls: ISM-", (await Run("library", "show", "Certutil Abuse for Remote File Download or Decoding")).Out);
    }

    [Theory]
    [InlineData("Say what to import", "library", "import")]
    [InlineData("either names or filters", "library", "import", "x", "--all")]
    [InlineData("nothing called 'x'", "library", "import", "x")]
    [InlineData("Nothing in the library matches", "library", "import", "--ism", "ISM-0000")]
    [InlineData("no branch, tag or commit", "library", "list", "--ref", "nope")]
    [InlineData("either --path or --ref", "library", "list", "--ref", "main", "--path", ".")]
    [InlineData("has no detections/rules folder", "library", "list", "--path", ".")]
    public async Task Mistakes_get_a_clear_answer(string message, params string[] args)
    {
        var result = await Run(args);
        Assert.Equal(1, result.ExitCode);
        Assert.Contains(message, result.Error);
    }

    [Fact]
    public async Task Rule_for_another_product_is_skipped_and_says_so()
    {
        var result = await Run("library", "import", "agentid_control_permission_granted", "--target", "defender");
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("It is only written for sentinel.", result.Out);
        Assert.False(_repo.Exists("detections/defender/library"));
    }

    [Fact]
    public async Task Works_offline_from_a_clone_and_ignores_links_out_of_it()
    {
        using var clone = new TempRepo("");
        foreach (var (path, text) in _tenant.Library)
        {
            clone.Write(path, text);
        }

        if (!OperatingSystem.IsWindows())
        {
            clone.Write("secret.txt", _tenant.Library[Path].Replace("Certutil Abuse", "Stolen"));
            System.IO.File.CreateSymbolicLink(System.IO.Path.Combine(clone.Root, "detections/rules/link.yaml"), System.IO.Path.Combine(clone.Root, "secret.txt"));
        }

        var offline = new FakeHttp(_ => throw new InvalidOperationException("this must not use the network"));
        var list = await Cli.RunAsync(_repo.Root, offline, null, "library", "list", "--path", clone.Root);
        Assert.Equal((0, ""), (list.ExitCode, list.Error));
        Assert.Contains("4 rules and 2 hunting queries", list.Out);
        Assert.DoesNotContain("Stolen", list.Out);
        Assert.Equal(0, (await Cli.RunAsync(_repo.Root, offline, new() { ["SENTINEL_WORKBENCH_LIBRARY_PATH"] = clone.Root }, "library", "import", "--all")).ExitCode);
    }

    [Fact]
    public async Task Nothing_is_saved_outside_a_detection_repository()
    {
        System.IO.File.Delete(System.IO.Path.Combine(_repo.Root, "sentinel-workbench.yaml"));
        var result = await Run("library", "import", "--all");
        Assert.Equal(1, result.ExitCode);
        Assert.Contains("gitops init", result.Error);
        Assert.False(_repo.Exists("detections"));
    }

    [Fact]
    public async Task Config_can_pin_a_version_but_not_another_repository()
    {
        var config = _repo.Read("sentinel-workbench.yaml");
        _repo.Write("sentinel-workbench.yaml", config + "library:\n  ref: v1.0.0\n");
        Assert.Contains("from v1.0.0", (await Run("library", "list")).Out);
        _repo.Write("sentinel-workbench.yaml", config + "library:\n  ref: ../../evil/repo\n");
        Assert.Contains("not a valid branch", (await Run("library", "list")).Error);
        _repo.Write("sentinel-workbench.yaml", config + "library:\n  repository: evil/repo\n");
        Assert.Contains("Unknown setting 'library.repository'", (await Run("library", "list")).Error);
    }
}
