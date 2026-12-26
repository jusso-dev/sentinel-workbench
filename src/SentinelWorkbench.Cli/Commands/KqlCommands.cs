using System.CommandLine;
using System.Text.Json;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Http;
using SentinelWorkbench.Kql;
using SentinelWorkbench.Output;

namespace SentinelWorkbench.Cli.Commands;

internal static class KqlCommands
{
    public static Command Build(CommandContext context) => new("kql", "Run and check KQL queries.")
    {
        Run(context),
        Validate(context),
    };

    private static Command Run(CommandContext context)
    {
        var query = new Argument<string?>("query") { Description = "The query. Leave it out to use --file, or - to read standard input.", Arity = ArgumentArity.ZeroOrOne };
        var file = new Option<string?>("--file", "-f") { Description = "Read the query from a .kql file." };
        var engine = new Option<string>("--engine", "-e") { Description = "logs (Log Analytics) or hunting (Defender advanced hunting).", DefaultValueFactory = _ => "logs" };
        engine.AcceptOnlyFromAmong("logs", "hunting");
        var since = new Option<string>("--since") { Description = "How far back to look, such as 1h, 24h or 30d.", DefaultValueFactory = _ => "24h" };
        var format = CommandContext.Format("table", "json", "csv");
        var command = new Command("run", "Run a query and print the results.") { query, file, engine, since, format };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var text = parse.GetValue(file) is { } path
                ? await File.ReadAllTextAsync(Path.GetFullPath(path, context.Host.WorkingDirectory), cancellationToken)
                : parse.GetValue(query) == "-" ? await context.Host.In.ReadToEndAsync(cancellationToken) : parse.GetValue(query);
            var result = await context.Open(parse).Kql.RunAsync(ParseEngine(parse.GetValue(engine)!), text ?? "", Durations.ParseFlexible(parse.GetValue(since)!), cancellationToken);
            var headers = result.Columns.Select(c => c.Name).ToList();
            switch (parse.GetValue(format))
            {
                case "json":
                    context.WriteJson(Rows(result));
                    break;
                case "csv":
                    Csv.Write(context.Host.Out, headers, result.Rows.Select(r => r.Select(v => (KqlCells.Text(v), v?.GetValueKind() is not JsonValueKind.Number)).ToList()));
                    break;
                default:
                    context.WriteTable(headers, result.Rows.Select(r => r.Select(KqlCells.Text).ToArray()));
                    context.Host.Out.WriteLine($"{result.Rows.Count} rows.");
                    break;
            }

            if (result.Warning is not null)
            {
                context.Host.Error.WriteLine($"warning: {Text.Printable(result.Warning)}");
            }

            return 0;
        });
        return command;
    }

    public static KqlEngine ParseEngine(string name) => name switch
    {
        "logs" => KqlEngine.LogAnalytics,
        "hunting" => KqlEngine.Hunting,
        _ => throw new WorkbenchException($"Unknown engine '{name}'. Use logs or hunting."),
    };

    private static JsonArray Rows(KqlResult result) => CommandContext.ToArray(result.Rows.Select(row =>
    {
        var item = new JsonObject();
        for (var i = 0; i < result.Columns.Count; i++)
        {
            item[result.Columns[i].Name] = i < row.Length ? row[i]?.DeepClone() : null;
        }

        return item;
    }));

    private static Command Validate(CommandContext context)
    {
        var files = new Argument<string[]>("files") { Description = "Rule .yaml or .kql files.", Arity = ArgumentArity.OneOrMore };
        var live = new Option<bool>("--live") { Description = "Also ask the service to compile each query. No rows are returned." };
        var engine = new Option<string?>("--engine", "-e") { Description = "Service for --live on plain .kql files: logs or hunting. Rule files choose their own." };
        engine.AcceptOnlyFromAmong("logs", "hunting");
        var command = new Command("validate", "Check rule and query files for mistakes before they are pushed.") { files, live, engine };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var findings = new List<Finding>();
            var paths = parse.GetValue(files)!;
            var workbench = parse.GetValue(live) ? context.Open(parse) : null;
            foreach (var path in paths)
            {
                var full = Path.GetFullPath(path, context.Host.WorkingDirectory);
                if (path.EndsWith(".kql", StringComparison.OrdinalIgnoreCase))
                {
                    var query = await File.ReadAllTextAsync(full, cancellationToken);
                    var analysis = KqlAnalysis.Run(query);
                    findings.AddRange(analysis.Issues.Select(i => new Finding(i.IsError, path, i.Line, i.Message)));
                    if (workbench is not null && !analysis.HasErrors)
                    {
                        await DryRun(workbench, ParseEngine(parse.GetValue(engine) ?? "logs"), query, path, null, findings, cancellationToken);
                    }

                    continue;
                }

                var source = (await File.ReadAllTextAsync(full, cancellationToken)).Contains("source: defender", StringComparison.Ordinal) ? RuleSource.Defender : RuleSource.Sentinel;
                var document = RuleRepository.ReadSingle(full, source) with { File = path };
                var issues = RuleValidator.Validate(document with { QueryFile = document.QueryFile is null ? null : Path.ChangeExtension(path, ".kql") });
                findings.AddRange(issues);
                if (workbench is not null && document.Query is { } ruleQuery && !issues.Any(i => i.IsError))
                {
                    await DryRun(workbench, source == RuleSource.Sentinel ? KqlEngine.LogAnalytics : KqlEngine.Hunting, ruleQuery, path, document, findings, cancellationToken);
                }
            }

            if (GitOpsCommands.PrintFindings(context, findings))
            {
                return 1;
            }

            context.Host.Out.WriteLine($"{paths.Length} file(s) checked{(workbench is null ? "" : ", including a live compile")}. No errors.");
            return 0;
        });
        return command;
    }

    /// <summary>The service returns the real column list, so mapped columns can be checked for any query.</summary>
    public static async Task DryRun(Workbench workbench, KqlEngine engine, string query, string file, RuleDocument? document, List<Finding> findings, CancellationToken cancellationToken)
    {
        KqlResult result;
        try
        {
            result = await workbench.Kql.DryRunAsync(engine, query, cancellationToken);
        }
        catch (ApiException ex) when (ex.Status == System.Net.HttpStatusCode.BadRequest)
        {
            findings.Add(new(true, file, 1, $"The service rejected the query: {ex.ApiMessage}"));
            return;
        }

        if (document is null || result.Columns.Count == 0)
        {
            return;
        }

        var columns = result.Columns.Select(c => c.Name).ToHashSet(StringComparer.Ordinal);
        foreach (var column in MappedColumns(document).Distinct().Where(c => !columns.Contains(c)))
        {
            findings.Add(new(true, file, 1, $"The live query does not return column '{column}', which this rule maps."));
        }
    }

    private static IEnumerable<string> MappedColumns(RuleDocument document)
    {
        if (document.Source == RuleSource.Sentinel)
        {
            var fields = (document.Body.Arr("entityMappings") ?? []).SelectMany(m => m.Arr("fieldMappings") ?? []).Select(f => f.Str("columnName"));
            var details = (document.Body.Obj("customDetails") ?? []).Select(d => d.Value.Str());
            return fields.Concat(details).OfType<string>();
        }

        var template = document.Body.Obj("detectionAction", "alertTemplate");
        return (template.Obj("entityMappings") ?? []).SelectMany(g => g.Value as JsonArray ?? [])
            .SelectMany(m => m as JsonObject ?? []).Select(p => p.Value.Str()).OfType<string>();
    }
}
