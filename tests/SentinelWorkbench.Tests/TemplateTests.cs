using System.Diagnostics;
using System.Text.RegularExpressions;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Cli;
using SentinelWorkbench.MockTenant;
using YamlDotNet.RepresentationModel;

namespace SentinelWorkbench.Tests;

/// <summary>
/// Runs the script blocks inside the pipeline templates with bash, against the mock tenant. The tool is the real one.
/// Only gh, curl and az are stand-ins, so a mistake in a template fails here instead of in someone's pipeline.
/// </summary>
public sealed partial class TemplateTests : IAsyncLifetime
{
    private const string RuleId = "73e01a99-5cd7-4139-a149-9f2736ff2ab5";
    private const string Head = "0123456789abcdef0123456789abcdef01234567";
    private const string Query = "detections/sentinel/password-spray-against-entra-id-accounts.kql";
    private readonly TempRepo _repo = new("tenantId: contoso.example\nworkspace:\n  subscriptionId: sub\n  resourceGroup: rg\n  name: ws\n");
    private readonly string _runner = Directory.CreateTempSubdirectory("swb-runner-").FullName;
    private readonly List<string> _path = [];
    private MockServer _tenant = null!;

    public async ValueTask InitializeAsync()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "The templates run on Linux agents.");
        _tenant = await MockServer.StartAsync();
        var pull = await Cli.RunAsync(_repo.Root, new SocketsHttpHandler(), new() { [Endpoints.TestEndpointVariable] = _tenant.Url, ["AZURE_CLIENT_ID"] = "c", ["AZURE_CLIENT_SECRET"] = "s" }, "gitops", "pull");
        Assert.True(pull.ExitCode == 0, pull.Error);

        // One seeded rule has a deliberate mistake. The tenant gets the corrected version too, so it is not a change.
        const string Seeded = "detections/sentinel/mass-download-from-sharepoint.yaml";
        _repo.Write(Seeded, _repo.Read(Seeded).Replace("queryPeriod: PT30M", "queryPeriod: PT1H"));
        _tenant.AlertRules.Values.Single(r => r.Str("properties", "queryPeriod") == "PT30M")["properties"]!["queryPeriod"] = "PT1H";
        await _repo.GitAsync("init", "--quiet", "-b", "main");
        await CommitAsync("Pull");
        await _repo.GitAsync("update-ref", "refs/remotes/origin/main", "HEAD");
        _repo.Write(Query, _repo.Read(Query).Replace("threshold = 15", "threshold = 25"));
        await CommitAsync("Raise the threshold");
        await PrepareToolsAsync();
    }

    public async ValueTask DisposeAsync()
    {
        _repo.Dispose();
        Directory.Delete(_runner, recursive: true);
        if (_tenant is not null)
        {
            await _tenant.DisposeAsync();
        }
    }

    private async Task CommitAsync(string message)
    {
        await _repo.GitAsync("add", ".");
        await _repo.GitAsync("commit", "--quiet", "-m", message);
    }

    [Fact]
    public async Task GitHub_plan_posts_one_comment_and_keeps_it_up_to_date()
    {
        var steps = GitHubSteps("github-actions/sentinel-plan.yml", "plan", new() { ["github.event.pull_request.head.sha"] = Head, ["github.event.pull_request.number"] = "7" });
        foreach (var step in steps)
        {
            var result = await RunAsync(step);
            Assert.True(result.ExitCode == 0, $"{step.Name}: exit {result.ExitCode}: {result.Output}");
            if (step.Name == "Plan")
            {
                Assert.Contains("+ let threshold = 25;", result.Output);
            }
        }

        // The marker alone does not make a comment ours: anyone can write one that starts with it.
        Assert.Equal(["<!-- sentinel-workbench-plan --> not the bot", Read("plan.md")], Comments());
        Assert.Contains("| modified | sentinel |", Read("plan.md"));
        Assert.Contains("\n\nFor commit 0123456789.\n\n", Read("plan.md"));
        Assert.Equal(Read("plan.md"), Read("summary"));

        _repo.Write(Query, _repo.Read(Query).Replace("threshold = 25", "threshold = 30"));
        foreach (var step in steps.Where(s => s.Name is "Plan" or "Comment on the pull request"))
        {
            Assert.Equal(0, (await RunAsync(step)).ExitCode);
        }

        Assert.Equal(2, Comments().Count);
        Assert.Contains("+ let threshold = 30;", Comments()[1]);

        IReadOnlyList<string> Comments() => [.. JsonNode.Parse(Read("comments.json"))!.AsArray().Select(c => c.Str("body")!)];
    }

    /// <summary>
    /// After this pull request was opened, a colleague changed the same rule on main, and that is deployed. GitHub checks out the
    /// merge of both, while the event can still name the main branch from before.
    /// </summary>
    [Fact]
    public async Task GitHub_plan_does_not_take_a_colleagues_merge_for_a_change_in_the_tenant()
    {
        const string File = "detections/sentinel/password-spray-against-entra-id-accounts.yaml";
        var before = await ShaAsync("HEAD^1");
        await _repo.GitAsync("branch", "pull-request");
        await _repo.GitAsync("reset", "--hard", "--quiet", before);
        _repo.Write(File, _repo.Read(File).Replace("severity: High", "severity: Low"));
        await CommitAsync("A colleague's change");
        _tenant.AlertRules[RuleId]["properties"]!["severity"] = "Low";
        await _repo.GitAsync("merge", "--quiet", "--no-ff", "-m", "Merge the pull request", "pull-request");

        var output = "";
        foreach (var step in GitHubSteps("github-actions/sentinel-plan.yml", "plan", new() { ["github.event.pull_request.head.sha"] = Head, ["github.event.pull_request.number"] = "7" }).Where(s => s.Name != "Comment on the pull request"))
        {
            var result = await RunAsync(step);
            Assert.True(result.ExitCode == 0, $"{step.Name}: exit {result.ExitCode}: {result.Output}");
            output += result.Output;
        }

        Assert.Matches("modified +sentinel +Password spray", output);
        Assert.DoesNotContain("drifted", output);
        Assert.DoesNotContain("severity", output);
    }

    /// <summary>GitHub never reports a required check when a filter skips its whole workflow, and blocks the pull request.</summary>
    [Fact]
    public async Task GitHub_plan_is_only_skipped_when_no_detection_changed()
    {
        var workflow = Load("github-actions/sentinel-plan.yml");
        Assert.Null(Child(Child(Child(workflow, "on"), "pull_request"), "paths"));
        Assert.StartsWith("needs.validate.outputs.needs-plan == 'true' && ", Child(Child(Child(workflow, "jobs"), "plan"), "if")!.ToString());

        var step = GitHubSteps("github-actions/sentinel-plan.yml", "validate", new() { ["github.event.pull_request.number"] = "7" }).Single(s => s.Name == "Look for changes to detections");
        foreach (var (file, expected) in new[]
        {
            (Query, "true"), ("README.md", "false"), ("detections/defender/new.yaml", "true"), ("docs/detections/notes.md", "false"), ("sentinel-workbench.yaml", "true"), (".github/workflows/sentinel-plan.yml", "true"),
        })
        {
            _repo.Write(file, "changed");
            await CommitAsync(file);
            Assert.Equal(expected, await NeedsPlanAsync());
        }

        // An earlier push left a plan, which lists changes that are not in the pull request any more.
        var comments = Read("comments.json");
        _repo.Write("README.md", "changed again");
        await CommitAsync("README.md again");
        await File.WriteAllTextAsync(Path.Combine(_runner, "comments.json"), """[{"id":2,"user":{"login":"github-actions[bot]"},"body":"<!-- sentinel-workbench-plan -->\nold"}]""");
        Assert.Equal("true", await NeedsPlanAsync());
        File.Delete(Path.Combine(_runner, "comments.json"));
        Assert.Equal("true", await NeedsPlanAsync());
        await File.WriteAllTextAsync(Path.Combine(_runner, "comments.json"), comments);
        Assert.Equal("false", await NeedsPlanAsync());

        // In a checkout without the commit before it, Git cannot tell.
        await _repo.GitAsync("checkout", "--quiet", "--orphan", "alone");
        await CommitAsync("Only one");
        Assert.Equal("true", await NeedsPlanAsync());

        async Task<string> NeedsPlanAsync()
        {
            File.Delete(Path.Combine(_runner, "output"));
            var result = await RunAsync(step);
            Assert.True(result.ExitCode == 0, result.Output);
            return Read("output").TrimEnd('\n')["needs-plan=".Length..];
        }
    }

    [Theory]
    [InlineData(false, "1 updated")]
    [InlineData(true, "1 failed")]
    public async Task GitHub_apply_writes_its_summary_even_when_a_rule_fails(bool reject, string expected)
    {
        _tenant.RejectWritesTo = reject ? RuleId : null;
        CommandResult result = null!;
        foreach (var step in GitHubSteps("github-actions/sentinel-apply.yml", "apply", new() { ["github.event.before || 'HEAD'"] = await ShaAsync("HEAD^1") }))
        {
            result = await RunAsync(step);
        }

        Assert.Equal(reject ? 1 : 0, result.ExitCode);
        Assert.Contains(expected, Read("summary"));
        Assert.Contains("modified", Read("summary"));
        Assert.Equal(reject, Read("summary").Contains("a table that does not exist"));
        Assert.Equal(!reject, _tenant.AlertRules[RuleId].Str("properties", "query")!.Contains("threshold = 25"));
    }

    [Fact]
    public async Task Azure_plan_posts_one_closed_thread_and_keeps_it_up_to_date()
    {
        var steps = AzureSteps("azure-devops/sentinel-plan.yml");
        foreach (var step in steps.Concat(steps.TakeLast(2)))
        {
            var result = await RunAsync(step);
            Assert.True(result.ExitCode == 0, $"{step.Name}: exit {result.ExitCode}: {result.Output}");
        }

        var thread = Assert.Single(JsonNode.Parse(Read("threads.json"))!["value"]!.AsArray(), t => t.Int("status") == 4);
        Assert.Equal(Read("plan.md"), thread.Arr("comments")![0].Str("content"));
        Assert.Contains("For commit 0123456789.", Read("plan.md"));
        Assert.Contains("| modified | sentinel |", Read("plan.md"));
    }

    [Fact]
    public async Task Azure_apply_reports_a_merged_change_as_modified_and_not_as_drift()
    {
        CommandResult result = null!;
        foreach (var step in AzureSteps("azure-devops/sentinel-apply.yml"))
        {
            result = await RunAsync(step);
            Assert.True(result.ExitCode == 0, $"{step.Name}: exit {result.ExitCode}: {result.Output}");
        }

        Assert.Matches(@"modified +sentinel +Password spray", result.Output);
        Assert.DoesNotContain("drifted", result.Output);
        Assert.Contains("threshold = 25", _tenant.AlertRules[RuleId].Str("properties", "query"));
    }

    /// <summary>
    /// The run for the first merge failed, and then came another merge. Compared with the commit before that one, the change that
    /// is still waiting looks like one that someone made in the tenant.
    /// </summary>
    [Theory]
    [InlineData("github", true)]
    [InlineData("github", false)]
    [InlineData("azure", true)]
    [InlineData("azure", false)]
    public async Task Apply_compares_with_the_last_commit_that_was_applied(string provider, bool known)
    {
        // Without an answer, or with a commit that this branch does not have, the commit before the merge has to do.
        await File.WriteAllTextAsync(Path.Combine(_runner, "applied"), known ? await ShaAsync("HEAD^1") : new string('a', 40));
        var before = await ShaAsync("HEAD");
        _repo.Write("detections/README.md", "Another merge");
        await CommitAsync("Another merge");
        var output = "";
        foreach (var step in provider == "azure" ? AzureSteps("azure-devops/sentinel-apply.yml") : GitHubSteps("github-actions/sentinel-apply.yml", "apply", new() { ["github.event.before || 'HEAD'"] = before }))
        {
            var result = await RunAsync(step);
            Assert.True(result.ExitCode == 0, $"{step.Name}: exit {result.ExitCode}: {result.Output}");
            output += result.Output;
        }

        Assert.Matches((known ? "modified" : "drifted") + " +sentinel +Password spray", output);
        Assert.Equal(!known, output.Contains("No earlier run that succeeded was found"));
        Assert.Contains("threshold = 25", _tenant.AlertRules[RuleId].Str("properties", "query"));
    }

    private sealed record Step(string Name, string Script, Dictionary<string, string> Environment, string[] Shell);

    private sealed record CommandResult(int ExitCode, string Output);

    private static YamlMappingNode Load(string template)
    {
        var yaml = new YamlStream();
        yaml.Load(new StringReader(EmbeddedFiles.Template(template)));
        return (YamlMappingNode)yaml.Documents[0].RootNode;
    }

    private static YamlNode? Child(YamlNode? node, string key) => node is YamlMappingNode map && map.Children.TryGetValue(key, out var value) ? value : null;

    /// <summary>Every expression must be listed, so a template cannot start using a value this test does not know about.</summary>
    private static List<Step> GitHubSteps(string template, string job, Dictionary<string, string> expressions)
    {
        foreach (var (name, value) in new[] { ("github.token", "t"), ("vars.AZURE_TENANT_ID", "contoso.example"), ("vars.AZURE_PLAN_CLIENT_ID", "plan"), ("vars.AZURE_APPLY_CLIENT_ID", "apply") })
        {
            expressions[name] = value;
        }

        var root = Load(template);
        var body = Child(Child(root, "jobs"), job);
        var steps = new List<Step>();
        foreach (var step in ((YamlSequenceNode)Child(body, "steps")!).Where(s => Child(s, "run") is not null))
        {
            var environment = new Dictionary<string, string>();
            foreach (var (key, value) in new[] { root, body, step }.SelectMany(n => (Child(n, "env") as YamlMappingNode)?.Children.ToArray() ?? []))
            {
                environment[key.ToString()] = Expression().Replace(value.ToString(), m => expressions[m.Groups[1].Value]);
            }

            steps.Add(new(Child(step, "name")!.ToString(), Child(step, "run")!.ToString(), environment, ["-e"]));
        }

        return steps;
    }

    private static List<Step> AzureSteps(string template)
    {
        var root = Load(template);
        var list = Child(root, "steps") ?? Child(Child(Child(Child(((YamlSequenceNode)Child(root, "jobs")!)[0], "strategy"), "runOnce"), "deploy"), "steps");
        var variables = ((YamlSequenceNode)Child(root, "variables")!).Where(v => Child(v, "name") is not null).ToDictionary(v => Child(v, "name")!.ToString(), v => Child(v, "value")!.ToString());
        var steps = new List<Step>();
        foreach (var step in (YamlSequenceNode)list!)
        {
            if ((Child(step, "bash") ?? Child(Child(step, "inputs"), "inlineScript")) is { } script)
            {
                var environment = new Dictionary<string, string>(variables);
                foreach (var (key, value) in (Child(step, "env") as YamlMappingNode)?.Children.ToArray() ?? [])
                {
                    environment[key.ToString()] = value.ToString().Replace("$(System.AccessToken)", "t");
                }

                steps.Add(new(Child(step, "displayName")!.ToString(), script.ToString(), environment, ["--noprofile", "--norc"]));
            }
        }

        return steps;
    }

    private string Read(string name) => File.ReadAllText(Path.Combine(_runner, name));

    private async Task<string> ShaAsync(string reference) =>
        (await new ProcessRunner().RunAsync("git", ["rev-parse", reference], _repo.Root, TimeSpan.FromSeconds(30), default))!.OutputText.Trim();

    private async Task<CommandResult> RunAsync(Step step)
    {
        var file = Path.Combine(_runner, "step.sh");
        await File.WriteAllTextAsync(file, step.Script);
        var start = new ProcessStartInfo("bash", [.. step.Shell, file]) { WorkingDirectory = _repo.Root, RedirectStandardOutput = true, RedirectStandardError = true };

        // Only what an agent provides, so nothing on this machine hides a variable the template forgot.
        start.Environment.Clear();
        foreach (var (key, value) in new Dictionary<string, string>
        {
            ["PATH"] = string.Join(':', [.. _path, Path.Combine(_runner, "bin"), Environment.GetEnvironmentVariable("PATH")!]),
            ["HOME"] = _runner,
            ["DOTNET_ROOT"] = Environment.GetEnvironmentVariable("DOTNET_ROOT") ?? Path.GetFullPath("../../..", Path.GetDirectoryName(typeof(object).Assembly.Location)!),
            ["RUNNER_TEMP"] = _runner,
            ["GITHUB_PATH"] = Path.Combine(_runner, "path"),
            ["GITHUB_OUTPUT"] = Path.Combine(_runner, "output"),
            ["GITHUB_STEP_SUMMARY"] = Path.Combine(_runner, "summary"),
            ["GITHUB_REPOSITORY"] = "contoso/detections",
            ["GITHUB_REF_NAME"] = "main",
            ["GITHUB_WORKFLOW_REF"] = "contoso/detections/.github/workflows/sentinel-apply.yml@refs/heads/main",
            ["AGENT_TEMPDIRECTORY"] = _runner,
            ["SYSTEM_PULLREQUEST_TARGETBRANCH"] = "refs/heads/main",
            ["SYSTEM_PULLREQUEST_PULLREQUESTID"] = "7",
            ["SYSTEM_PULLREQUEST_SOURCECOMMITID"] = Head,
            ["SYSTEM_COLLECTIONURI"] = "https://dev.azure.example/contoso/",
            ["SYSTEM_TEAMPROJECTID"] = "project",
            ["BUILD_REPOSITORY_ID"] = "repository",
            ["BUILD_SOURCEBRANCH"] = "refs/heads/main",
            ["SYSTEM_DEFINITIONID"] = "12",
            ["AZURE_FEDERATED_TOKEN"] = "mock-assertion",
            [Endpoints.TestEndpointVariable] = _tenant.Url,
        }.Concat(step.Environment))
        {
            start.Environment[key] = value;
        }

        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        await process.WaitForExitAsync(deadline.Token);
        var text = await output + await error;

        // Both systems add folders to PATH for later steps, not for the step that asks.
        var path = Path.Combine(_runner, "path");
        _path.InsertRange(0, File.Exists(path) ? File.ReadAllLines(path) : []);
        File.Delete(path);
        _path.InsertRange(0, PrependPath().Matches(text).Select(m => m.Groups[1].Value));
        return new(process.ExitCode, text);
    }

    private async Task PrepareToolsAsync()
    {
        var release = Directory.CreateDirectory(Path.Combine(_runner, "release")).FullName;
        Script(Path.Combine(release, "sentinel-workbench"), $"exec '{Path.Combine(AppContext.BaseDirectory, "sentinel-workbench")}' \"$@\"");
        await File.WriteAllTextAsync(Path.Combine(_runner, "comments.json"), """[{"id":1,"user":{"login":"mallory"},"body":"<!-- sentinel-workbench-plan --> not the bot"}]""");
        await File.WriteAllTextAsync(Path.Combine(_runner, "threads.json"), """{"value":[{"id":1,"status":1,"comments":[{"id":1,"content":"Looks good"}]},{"id":2,"status":1,"comments":[]}]}""");
        await File.WriteAllTextAsync(Path.Combine(_runner, "summary"), "");

        Directory.CreateDirectory(Path.Combine(_runner, "bin"));
        Tool("az", """echo '{"accessToken":"e30.e30.x","expires_on":4102444800}'""");
        Tool("gh", """
            if [ "$1" = release ]; then cp "$RUNNER_TEMP"/release/*.tar.gz "$RUNNER_TEMP"/release/SHA256SUMS .; exit; fi
            shift; method=GET; state="$RUNNER_TEMP/comments.json"; fields=""
            while [ $# -gt 0 ]; do
              case "$1" in --method) method=$2; shift 2;; --input) input=$2; shift 2;; --jq) filter=$2; shift 2;; --paginate) shift;; -f) fields="$fields $2"; shift 2;; *) path=$1; shift;; esac
            done
            if [[ "$path" == */runs ]]; then
              [ "$path$fields" = "repos/contoso/detections/actions/workflows/sentinel-apply.yml/runs branch=main status=success per_page=1" ]
              # Like the real one, which prints the answer even when it is an error.
              [ -f "$RUNNER_TEMP/applied" ] || { echo '{"message":"Not Found"}'; exit 1; }
              jq -nr --rawfile sha "$RUNNER_TEMP/applied" "{workflow_runs: [{head_sha: \$sha}]} | $filter"; exit
            fi
            case "$method" in
              GET) jq -r "$filter" "$state"; exit;;
              POST) jq --slurpfile b "$input" '. + [{id: 100, user: {login: "github-actions[bot]"}, body: $b[0].body}]' "$state" > "$state.new";;
              PATCH) jq --slurpfile b "$input" --argjson id "${path##*/}" 'map(if .id == $id then .body = $b[0].body else . end)' "$state" > "$state.new";;
            esac
            mv "$state.new" "$state"
            """);
        Tool("curl", """
            method=GET; state="$AGENT_TEMPDIRECTORY/threads.json"; fields=""
            while [ $# -gt 0 ]; do
              case "$1" in -O) cp "$AGENT_TEMPDIRECTORY/release/${2##*/}" .; copied=1; shift 2;; -X) method=$2; shift 2;; -d|--data-urlencode) fields="$fields $2"; shift 2;; -H|--retry|--data-binary) shift 2;; http*) url=${1%%\?*}; shift;; *) shift;; esac
            done
            [ -z "${copied:-}" ] || exit 0
            if [[ "$url" == */_apis/build/builds ]]; then
              [ "$fields" = ' definitions=12 branchName=refs/heads/main statusFilter=completed resultFilter=succeeded queryOrder=finishTimeDescending $top=1 api-version=7.1' ]
              [ -f "$AGENT_TEMPDIRECTORY/applied" ] || exit 22
              jq -n --rawfile sha "$AGENT_TEMPDIRECTORY/applied" '{value: [{sourceVersion: $sha}]}'; exit
            fi
            case "$method" in
              GET) cat "$state"; exit;;
              POST) jq --slurpfile b /dev/stdin '.value += [{id: 50, status: $b[0].status, comments: [{id: 1, content: $b[0].comments[0].content}]}]' "$state" > "$state.new";;
              PATCH) [[ "$url" == */threads/50/comments/1 ]]; jq --slurpfile b /dev/stdin '(.value[] | select(.id == 50) | .comments[0].content) = $b[0].content' "$state" > "$state.new";;
            esac
            mv "$state.new" "$state"
            """);
        if (OperatingSystem.IsMacOS())
        {
            Tool("sha256sum", "exec shasum -a 256 \"$@\"");
        }

        await Shell("tar -czf sentinel-workbench-linux-x64.tar.gz sentinel-workbench && PATH=\"../bin:$PATH\" sha256sum sentinel-workbench-linux-x64.tar.gz > SHA256SUMS", release);

        void Tool(string name, string body) => Script(Path.Combine(_runner, "bin", name), "set -euo pipefail\n" + body);

        static void Script(string path, string body)
        {
            File.WriteAllText(path, "#!/bin/bash\n" + body + "\n");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }

        static async Task Shell(string command, string directory)
        {
            var result = await new ProcessRunner().RunAsync("bash", ["-c", command], directory, TimeSpan.FromSeconds(30), default);
            Assert.True(result is { ExitCode: 0 }, result is null ? "bash could not be started" : $"exit {result.ExitCode}: {result.Error}{result.OutputText}");
        }
    }

    [GeneratedRegex(@"\$\{\{ (.+?) \}\}")]
    private static partial Regex Expression();

    [GeneratedRegex(@"##vso\[task\.prependpath\](.+)")]
    private static partial Regex PrependPath();
}
