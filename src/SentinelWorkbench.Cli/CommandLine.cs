using System.CommandLine;
using System.Text.Json.Nodes;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Cli.Commands;
using SentinelWorkbench.Common;
using SentinelWorkbench.Config;
using SentinelWorkbench.Diagnostics;
using SentinelWorkbench.Http;
using SentinelWorkbench.Output;

namespace SentinelWorkbench.Cli;

/// <summary>Exit codes: 0 success, 1 failure, 2 changes found (with --detailed-exitcode).</summary>
public static class CommandLine
{
    public static Task<int> RunAsync(string[] args, CliHost host, CancellationToken cancellationToken = default)
    {
        // Every command writes here, so none can forget it.
        host = host with { Out = PipelineLog.For(host.Out, host.Env), Error = PipelineLog.For(host.Error, host.Env) };
        var context = new CommandContext(host);
        var root = new RootCommand("Manage Microsoft Sentinel and Defender XDR detections and incidents straight from Microsoft's APIs.")
        {
            context.ConfigOption,
            AuthCommands.Build(context),
            RuleCommands.Build(context),
            DetectionCommands.Build(context),
            IncidentCommands.Build(context),
            KqlCommands.Build(context),
            GitOpsCommands.Build(context),
            LibraryCommands.Build(context),
            ServeCommand.Build(context),
        };
        var parsed = root.Parse(args);
        if (parsed.CommandResult.Command is { Subcommands.Count: > 0 } group && parsed.UnmatchedTokens is [var unknown, ..] && !unknown.StartsWith('-'))
        {
            // Without this, the answer is "Did you mean -h".
            var names = group.Subcommands.Select(c => c.Name).ToArray();
            var path = group == root ? "" : group.Name + " ";
            host.Error.WriteLine($"error: There is no command '{path}{Text.Printable(unknown)}'.");
            host.Error.WriteLine(Common.Spelling.Closest(unknown, names) is { } close ? $"fix:   Did you mean '{path}{close}'?" : $"fix:   Use one of: {string.Join(", ", names)}.");
            return Task.FromResult(1);
        }

        return parsed.InvokeAsync(
            new InvocationConfiguration { Output = host.Out, Error = host.Error, EnableDefaultExceptionHandler = false },
            cancellationToken);
    }
}

public sealed class CommandContext(CliHost host)
{
    public CliHost Host => host;

    public Option<string?> ConfigOption { get; } = new("--config")
    {
        Description = "Path to sentinel-workbench.yaml. By default it is searched for in this folder and its parents.",
        Recursive = true,
    };

    public static Option<string> Format(params string[] values)
    {
        var option = new Option<string>("--output", "-o") { Description = $"Output format: {string.Join(", ", values)}.", DefaultValueFactory = _ => values[0] };
        option.AcceptOnlyFromAmong(values);
        return option;
    }

    public static Option<bool> Yes() => new("--yes", "-y") { Description = "Do not ask for confirmation." };

    public Workbench Open(ParseResult parse) =>
        new(host, WorkbenchConfig.Load(parse.GetValue(ConfigOption), host.WorkingDirectory, host.Env));

    /// <summary>Wires up a command and turns expected failures into a short message with a fix, never a stack trace.</summary>
    public void Handle(Command command, Func<ParseResult, CancellationToken, Task<int>> action) =>
        command.SetAction(async (parse, cancellationToken) =>
        {
            try
            {
                return await action(parse, cancellationToken);
            }
            catch (ApiException ex)
            {
                host.Error.WriteLine($"error: {Text.Printable(ex.Message)}");
                if (AccessDiagnosis.For(ex) is { } diagnosis)
                {
                    host.Error.WriteLine($"cause: {diagnosis.Summary}");
                    host.Error.WriteLine($"fix:   {diagnosis.Fix}");
                }
                else if (ex.Fix is not null)
                {
                    host.Error.WriteLine($"fix:   {ex.Fix}");
                }

                if (ex.RequestId is not null)
                {
                    host.Error.WriteLine($"request ID: {ex.RequestId}");
                }

                return 1;
            }
            catch (WorkbenchException ex)
            {
                host.Error.WriteLine($"error: {Text.Printable(ex.Message)}");
                if (ex.Fix is not null)
                {
                    host.Error.WriteLine($"fix:   {ex.Fix}");
                }

                return 1;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                host.Error.WriteLine($"error: {ex.Message}");
                return 1;
            }
            catch (OperationCanceledException)
            {
                host.Error.WriteLine("Cancelled.");
                return 1;
            }
            catch (Exception ex)
            {
                // A fault in this program. One line of the trace is enough to find it, and holds no data from the tenant.
                var trace = (ex.StackTrace ?? "").Split('\n');
                var place = (trace.FirstOrDefault(l => l.Contains(nameof(SentinelWorkbench), StringComparison.Ordinal)) ?? trace[0]).Trim();
                host.Error.WriteLine($"error: Something went wrong that this program did not expect: {Text.Printable(ex.Message)}");
                host.Error.WriteLine($"fix:   Please report it at https://github.com/jusso-dev/sentinel-workbench/issues, with the command you ran and this line: {ex.GetType().Name} {place}");
                return 1;
            }
        });

    public void WriteJson(JsonNode node)
    {
        var json = node.ToText(indented: true);
        host.Out.WriteLine(host.Out is PipelineLog ? PipelineLog.Json(json) : json);
    }

    public void WriteTable(IReadOnlyList<string> headers, IEnumerable<IReadOnlyList<string?>> rows)
    {
        if (Table.Write(host.Out, headers, rows, host.Width) is { } left)
        {
            host.Out.WriteLine($"'{left}' does not fit in this window. Use a name in quotes instead, or add -o json.");
        }
    }

    /// <summary>Prints what a query returned.</summary>
    public void WriteData(IReadOnlyList<string> headers, IEnumerable<IReadOnlyList<string?>> rows) => Table.WriteData(host.Out, headers, rows, host.Width);

    public static JsonArray ToArray(IEnumerable<JsonObject> items)
    {
        var array = new JsonArray();
        foreach (var item in items)
        {
            array.Add((JsonNode)item.DeepClone());
        }

        return array;
    }
}
