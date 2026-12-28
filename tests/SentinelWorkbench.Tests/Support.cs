using System.Net;
using System.Text;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Cli;
using SentinelWorkbench.Config;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Http;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Tests;

internal sealed record SentRequest(HttpMethod Method, Uri Url, string? Body, string? Authorization)
{
    public JsonObject Json => JsonNode.Parse(Body!)!.AsObject();

    public Dictionary<string, string> Form => Body!.Split('&').Select(p => p.Split('=')).ToDictionary(p => p[0], p => WebUtility.UrlDecode(p[1]));
}

/// <summary>A service that takes the request and never answers.</summary>
internal sealed class HangingHandler : HttpMessageHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        await Task.Delay(Timeout.Infinite, cancellationToken);
        throw new InvalidOperationException();
    }
}

/// <summary>Answers HTTP calls from a function and records what was sent.</summary>
internal sealed class FakeHttp(Func<SentRequest, HttpResponseMessage> respond) : HttpMessageHandler
{
    public List<SentRequest> Requests { get; } = [];

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
        var sent = new SentRequest(request.Method, request.RequestUri!, body, request.Headers.Authorization?.ToString());
        lock (Requests)
        {
            Requests.Add(sent);
        }

        return respond(sent);
    }
}

/// <summary>Remembers how long the program wanted to wait, and does not wait.</summary>
internal sealed class NoWaiting : TimeProvider
{
    public List<double> Seconds { get; } = [];

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        Seconds.Add(dueTime.TotalSeconds);
        return System.CreateTimer(callback, state, TimeSpan.Zero, Timeout.InfiniteTimeSpan);
    }
}

internal sealed class FakeTokens(string? token = null) : ITokenSource
{
    public string Describe(ApiResource resource) => "test token";

    public Task<AccessToken> GetTokenAsync(ApiResource resource, CancellationToken cancellationToken) =>
        Task.FromResult(new AccessToken(token ?? "test-token", DateTimeOffset.UtcNow.AddHours(1)));
}

internal sealed class FakeProcesses(Func<string, IReadOnlyList<string>, ProcessResult?> run) : IProcessRunner
{
    public Task<ProcessResult?> RunAsync(string program, IReadOnlyList<string> arguments, string? workingDirectory, TimeSpan timeout, CancellationToken cancellationToken) =>
        Task.FromResult(run(program, arguments));
}

internal static class Make
{
    public static readonly WorkspaceSettings Workspace = new("sub", "rg", "ws", "11111111-2222-3333-4444-555555555555", WorkbenchConfig.StableApiVersion, WorkbenchConfig.DefaultPreviewApiVersion);

    public static HttpResponseMessage Json(string json, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    public static HttpResponseMessage Error(HttpStatusCode status, string code = "Forbidden", string message = "Access denied.") =>
        Json(new JsonObject { ["error"] = new JsonObject { ["code"] = code, ["message"] = message } }.ToText(), status);

    public static ApiClient Api(FakeHttp http, string? token = null) =>
        new(new HttpClient(http), new FakeTokens(token), Endpoints.Public, (_, _) => Task.CompletedTask);

    public static string Token(object claims) =>
        "e30." + Convert.ToBase64String(Encoding.UTF8.GetBytes(System.Text.Json.JsonSerializer.Serialize(claims))).TrimEnd('=').Replace('+', '-').Replace('/', '_') + ".sig";

    public static JsonObject Scheduled(string id = "rule-1", string name = "Test rule", bool enabled = true, string query = "SigninLogs\n| project TimeGenerated, IPAddress") => new()
    {
        ["name"] = id,
        ["etag"] = "\"v1\"",
        ["kind"] = "Scheduled",
        ["properties"] = new JsonObject
        {
            ["displayName"] = name,
            ["description"] = "Finds things.",
            ["enabled"] = enabled,
            ["severity"] = "Medium",
            ["query"] = query,
            ["queryFrequency"] = "PT1H",
            ["queryPeriod"] = "PT1H",
            ["triggerOperator"] = "GreaterThan",
            ["triggerThreshold"] = 0,
            ["suppressionDuration"] = "PT5H",
            ["suppressionEnabled"] = false,
            ["tactics"] = new JsonArray("Persistence"),
            ["lastModifiedUtc"] = "2026-12-01T00:00:00Z",
        },
    };

    public static JsonObject Detection(string id = "det-1", string name = "Test detection", string status = "enabled") => new()
    {
        ["@odata.type"] = "#microsoft.graph.security.detectionRule",
        ["id"] = id,
        ["displayName"] = name,
        ["status"] = status,
        ["createdBy"] = "someone",
        ["queryCondition"] = new JsonObject { ["queryText"] = "DeviceEvents\n| project Timestamp, ReportId, DeviceId" },
        ["schedule"] = new JsonObject { ["frequency"] = "PT1H" },
        ["detectionAction"] = new JsonObject { ["alertTemplate"] = new JsonObject { ["title"] = name, ["severity"] = "high" } },
    };

    public static LiveRule Live(JsonObject raw)
    {
        if (raw.ContainsKey("kind"))
        {
            var rule = new AlertRule(raw);
            return new LiveRule(RuleDocument.From(rule), rule.IsAutoDisabled, rule.Etag);
        }

        var detection = new Defender.DetectionRule(raw);
        return new LiveRule(RuleDocument.From(detection), detection.IsAutoDisabled, null) { LastModified = detection.LastModified };
    }

    public static JsonObject With(this JsonObject rule, string property, JsonNode? value)
    {
        var copy = rule.CloneObject();
        (copy["properties"] as JsonObject ?? copy)[property] = value;
        return copy;
    }
}

/// <summary>A temporary detection repository, removed afterwards.</summary>
internal sealed class TempRepo : IDisposable
{
    public string Root { get; } = Directory.CreateTempSubdirectory("swb-test-").FullName;

    public WorkbenchConfig Config => WorkbenchConfig.Load(null, Root, _ => null);

    public TempRepo(string config = "tenantId: contoso.example\n") => Write("sentinel-workbench.yaml", config);

    public void Write(string path, string text)
    {
        var full = Path.Combine(Root, path);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, text);
    }

    public string Read(string path) => File.ReadAllText(Path.Combine(Root, path));

    public bool Exists(string path) => File.Exists(Path.Combine(Root, path));

    public void WriteRule(JsonObject raw, string? name = null)
    {
        var live = Make.Live(raw).Document;
        var path = $"detections/{live.Source.Key()}/{name ?? live.Id}";
        Write(path + ".yaml", live.ToYaml((name ?? live.Id) + ".kql"));
        Write(path + ".kql", live.Query + "\n");
    }

    public async Task GitAsync(params string[] arguments)
    {
        string[] identity = ["-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"];
        var result = await new ProcessRunner().RunAsync("git", [.. identity, .. arguments], Root, TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.True(result is { ExitCode: 0 }, result is null ? "git could not be started" : $"git {string.Join(' ', arguments)}: exit {result.ExitCode}: {result.Error}");
    }

    public void Dispose()
    {
        // Git marks its object files read-only, and Windows will not delete those.
        foreach (var file in new DirectoryInfo(Root).EnumerateFiles("*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint }))
        {
            file.IsReadOnly = false;
        }

        Directory.Delete(Root, recursive: true);
    }
}

internal sealed record CliResult(int ExitCode, string Out, string Error);

internal static class Cli
{
    /// <summary>Runs a real command line in-process against a handler or the mock tenant.</summary>
    public static async Task<CliResult> RunAsync(string directory, HttpMessageHandler handler, Dictionary<string, string>? environment, params string[] args)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var exit = await CommandLine.RunAsync(args, Host(directory, handler, environment, output, error));
        return new(exit, output.ToString(), error.ToString());
    }

    public static CliHost Host(string directory, HttpMessageHandler handler, Dictionary<string, string>? environment = null, TextWriter? output = null, TextWriter? error = null, Func<string, bool>? browser = null) => new(
        output ?? TextWriter.Null, error ?? TextWriter.Null, TextReader.Null, IsInteractive: false, Width: 200, directory,
        name => name == "SENTINEL_WORKBENCH_HOME" ? Path.Combine(directory, ".home") : environment?.GetValueOrDefault(name),
        handler, new ProcessRunner(), browser ?? (_ => false), TimeProvider.System);
}
