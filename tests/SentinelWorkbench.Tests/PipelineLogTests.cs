using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Http;
using SentinelWorkbench.MockTenant;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Output;

namespace SentinelWorkbench.Tests;

public sealed class PipelineLogTests
{
    private static string Print(string variable, params string[] writes)
    {
        var log = new StringWriter { NewLine = "\n" };
        var output = PipelineLog.For(log, name => name == variable ? "True" : null);
        foreach (var text in writes)
        {
            output.Write(text);
        }

        return log.ToString();
    }

    /// <summary>What the agents look for, from their source: the first two anywhere in a line, the last after any space at its start.</summary>
    private static bool HoldsCommand(string log) =>
        log.Split('\n', '\r').Any(l => l.Contains("##vso[") || l.Contains("##[") || (l.TrimStart() is var line && line.StartsWith("::", StringComparison.Ordinal) && line.Length > 2 && char.IsAsciiLetter(line[2])));

    [Theory]
    [InlineData("name ##vso[task.setvariable variable=PATH]x", "name ##vso [task.setvariable variable=PATH]x")]
    [InlineData("###vso[task.prependpath]x", "###vso [task.prependpath]x")]
    [InlineData("a ##[add-mask]x ##[group]y", "a ## [add-mask]x ## [group]y")]
    [InlineData("first\n  ::add-mask::x\n", "first\n  :: add-mask::x\n")]
    [InlineData("a\r::error::x", "a\r:: error::x")]
    [InlineData("::1  ::1", "::1  ::1")]
    [InlineData("a ::error::x", "a ::error::x")]
    [InlineData("# title [x] #[y] ##v#[z] ## [w] ##vso", "# title [x] #[y] ##v#[z] ## [w] ##vso")]
    public void Commands_for_the_agent_are_broken_up(string text, string expected)
    {
        foreach (var variable in new[] { "TF_BUILD", "GITHUB_ACTIONS" })
        {
            Assert.Equal(expected, Print(variable, text));
            // However the line is put together.
            Assert.Equal(expected, Print(variable, [.. text.Select(c => c.ToString())]));
            Assert.False(HoldsCommand(expected));
        }

        Assert.Equal(text, Print("CI", text));
    }

    [Fact]
    public async Task Nothing_in_a_rule_gives_orders_to_the_pipeline_that_plans_it()
    {
        const string Id = "73e01a99-5cd7-4139-a149-9f2736ff2ab5";
        const string Name = "Spray ##vso[task.setvariable variable=BASH_ENV]payload";
        await using var tenant = await MockServer.StartAsync();
        using var repo = new TempRepo("tenantId: contoso.example\nworkspace: { subscriptionId: sub, resourceGroup: rg, name: ws }\ngitops: { sources: [sentinel] }\n");
        tenant.AlertRules[Id]["properties"]!["displayName"] = Name;
        tenant.AlertRules[Id]["properties"]!["query"] = "SigninLogs\n// ##vso[task.prependpath]/opt/x\n// ##[add-mask]x\n::add-mask::x";
        Task<CliResult> Run(string? pipeline, params string[] args) => Cli.RunAsync(repo.Root, new SocketsHttpHandler(), new()
        {
            [Endpoints.TestEndpointVariable] = tenant.Url,
            ["AZURE_CLIENT_ID"] = "client",
            ["AZURE_CLIENT_SECRET"] = "secret",
            [pipeline ?? "NONE"] = "True",
        }, args);

        foreach (var pipeline in new[] { "TF_BUILD", "GITHUB_ACTIONS" })
        {
            foreach (var command in new[] { "gitops plan", "gitops plan --format markdown", $"rules get {Id}", $"rules get {Id} -o kql", "rules list", "rules list -o json", $"rules enable nope-##vso[x.y]" })
            {
                var result = await Run(pipeline, command.Split(' '));
                Assert.True(result.Out.Length + result.Error.Length > 0);
                Assert.False(HoldsCommand(result.Out + result.Error), $"{pipeline}: {command}");
            }

            var json = JsonNode.Parse((await Run(pipeline, "gitops", "plan", "--format", "json")).Out)!;
            Assert.Contains(json["changes"]!.AsArray(), c => c.Str("displayName") == Name);
        }

        // On a person's own computer nothing reads commands, and the text is worth more as it is.
        Assert.Contains("// ##vso[task.prependpath]/opt/x", (await Run(null, "rules", "get", Id, "-o", "kql")).Out);
    }
}
