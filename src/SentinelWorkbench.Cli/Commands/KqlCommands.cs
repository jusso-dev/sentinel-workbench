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
        Test(context),
    };

    private static Command Run(CommandContext context)
    {
        var query = new Argument<string?>("query") { Description = "The query. Leave it out to use --file, or - to read standard input.", Arity = ArgumentArity.ZeroOrOne };
        var file = new Option<string?>("--file", "-f") { Description = "Read the query from a .kql file." };
        var engine = new Option<string>("--engine", "-e") { Description = "logs (Log Analytics) or hunting (Defender advanced hunting).", DefaultValueFactory = _ => "logs" };
        engine.AcceptOnlyFromAmong("logs", "hunting");
        var since = new Option<string?>("--since") { Description = "How far back to look, such as 1h, 24h or 30d. If you leave it out, 24h, or longer when the query itself looks back further." };
        var format = CommandContext.Format("table", "json", "csv");
        var command = new Command("run", "Run a query and print the results.") { query, file, engine, since, format };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var text = parse.GetValue(file) is { } path
                ? TextFile.Read(Path.GetFullPath(path, context.Host.WorkingDirectory), path, long.MaxValue)
                : parse.GetValue(query) == "-" ? await TextFile.ReadPipedAsync(context.Host.In, cancellationToken) : parse.GetValue(query);
            if (parse.GetValue(file) is null && text is not null && !text.Any(char.IsWhiteSpace) && text.EndsWith(".kql", StringComparison.OrdinalIgnoreCase))
            {
                throw new WorkbenchException($"'{Text.Printable(text)}' is the name of a file, and not a query.", fix: $"Run it with 'kql run --file {Text.Printable(text)}'.");
            }

            if (string.IsNullOrWhiteSpace(text))
            {
                throw new WorkbenchException("There is no query to run.", fix: "Give one in quotes, a file with --file, or - to read standard input.");
            }

            if (KqlAnalysis.Run(text).Issues.FirstOrDefault(i => i.IsError) is { } mistake)
            {
                throw new WorkbenchException($"The query was not run. Line {mistake.Line}, column {mistake.Column}: {mistake.Message}");
            }

            var kql = context.Open(parse).Kql;
            var range = parse.GetValue(since) is { } given ? Durations.ParseFlexible(given) : kql.RangeFor(text);
            var result = await kql.RunAsync(ParseEngine(parse.GetValue(engine)!), text, range, cancellationToken);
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
                    context.WriteData(headers, result.Rows.Select(r => r.Select(KqlCells.Text).ToArray()));
                    context.Host.Out.WriteLine($"{result.Rows.Count} rows.");
                    break;
            }

            if (result.Warning is not null)
            {
                context.Host.Error.WriteLine($"warning: {Text.Printable(result.Warning)}");
            }

            // A script that saves the rows would take them for all there are.
            return result.IsPartial || result.IsCutOff ? 1 : 0;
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
        var files = new Argument<string[]>("files") { Description = "Rule .yaml or .kql files, or folders of them.", Arity = ArgumentArity.OneOrMore };
        var live = new Option<bool>("--live") { Description = "Also ask the service to compile each query. No rows are returned." };
        var engine = new Option<string?>("--engine", "-e") { Description = "Service for --live on plain .kql files: logs or hunting. Rule files choose their own." };
        engine.AcceptOnlyFromAmong("logs", "hunting");
        var command = new Command("validate", "Check rule and query files for mistakes before they are pushed.") { files, live, engine };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var findings = new List<Finding>();
            var given = parse.GetValue(files)!;
            var queries = new Dictionary<string, string>();
            var paths = given.SelectMany(p => InFolder(p, context.Host.WorkingDirectory, queries) ?? [p]).Distinct().ToList();
            var compile = parse.GetValue(live);
            string Full(string path) => Path.GetFullPath(path, context.Host.WorkingDirectory);

            // A query is checked with its rule, which says more than the query alone does. Rules come first, so that is known.
            var withRule = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var count = 0;
            Workbench? opened = null;
            var questions = new List<LiveCheck.Question>();
            Workbench Open() => opened ??= context.Open(parse);
            foreach (var path in paths.OrderBy(p => p.EndsWith(".kql", StringComparison.OrdinalIgnoreCase)))
            {
                if (path.EndsWith(".kql", StringComparison.OrdinalIgnoreCase))
                {
                    var full = Full(path);
                    if (withRule.Contains(full) && !given.Contains(path))
                    {
                        continue;
                    }

                    count++;
                    if (!queries.ContainsKey(path) && !File.Exists(full))
                    {
                        findings.Add(new(true, path, 1, "The file was not found."));
                        continue;
                    }

                    if (!queries.ContainsKey(path) && RuleRepository.TooLarge(new FileInfo(full)) is { } reason)
                    {
                        findings.Add(new(true, path, 1, reason));
                        continue;
                    }

                    string query;
                    try
                    {
                        query = queries.GetValueOrDefault(path) ?? TextFile.Read(full);
                    }
                    catch (NotUtf8Exception ex)
                    {
                        findings.Add(new(true, path, ex.Line, NotUtf8Exception.Explanation));
                        continue;
                    }

                    var analysis = KqlAnalysis.Run(query);
                    findings.AddRange(analysis.Issues.Select(i => new Finding(i.IsError, path, i.Line, i.Message)));
                    if (compile && !analysis.HasErrors)
                    {
                        questions.Add(new(ParseEngine(parse.GetValue(engine) ?? "logs"), query, path, null));
                    }

                    continue;
                }

                count++;
                if (RuleRepository.ReadSingle(path, context.Host.WorkingDirectory, Open().Config, null, findings) is not { } document)
                {
                    continue;
                }

                if (document.QueryFile is { } queryFile)
                {
                    withRule.Add(Full(queryFile));
                }

                var issues = RuleValidator.Validate(document);
                findings.AddRange(issues);
                if (compile && document.Query is not null && !issues.Any(i => i.IsError))
                {
                    questions.Add(LiveCheck.Question.Of(document, document.QueryFile ?? path));
                }
            }

            var asked = questions.Count == 0 ? default : await LiveCheck.AskAsync(Open(), questions, findings, cancellationToken);
            if (Report(context, findings, asked))
            {
                return 1;
            }

            context.Host.Out.WriteLine($"{count} file(s) checked{(compile ? ", including a live compile" : "")}. No errors.");
            return 0;
        });
        return command;
    }

    /// <summary>
    /// The rules and queries in a folder and below it, or null when this is not a folder. Other YAML files, such as pipelines, are
    /// passed over. Links are not followed, so nothing outside the folder is read.
    /// </summary>
    /// <param name="queries">Gets the text of each .kql file, so that it is only opened once.</param>
    private static List<string>? InFolder(string path, string workingDirectory, Dictionary<string, string> queries)
    {
        var folder = Path.GetFullPath(path, workingDirectory);
        if (!Directory.Exists(folder))
        {
            return null;
        }

        var options = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.Hidden | FileAttributes.System | FileAttributes.ReparsePoint };
        var found = Directory.EnumerateFiles(folder, "*", options).Where(RuleRepository.IsRuleFile).Order(StringComparer.Ordinal).ToArray();
        var texts = new string?[found.Length];

        // Security software scans each file that is opened, which takes far longer than checking it. So that is done side by side.
        Parallel.For(0, found.Length, new ParallelOptions { MaxDegreeOfParallelism = 16 }, i =>
        {
            try
            {
                // One that is too large, or not UTF-8, is reported later.
                texts[i] = RuleRepository.TooLarge(new FileInfo(found[i])) is null ? TextFile.Read(found[i]) : null;
            }
            catch (NotUtf8Exception)
            {
            }
        });
        var files = new List<string>();
        for (var i = 0; i < found.Length; i++)
        {
            var name = Path.Combine(path, Path.GetRelativePath(folder, found[i])).Replace('\\', '/');
            if (name.EndsWith(".kql", StringComparison.OrdinalIgnoreCase))
            {
                if (texts[i] is { } query)
                {
                    queries[name] = query;
                }

                files.Add(name);
            }
            else if ((texts[i] ?? Start(found[i])).Contains(RuleDocument.ApiVersion, StringComparison.Ordinal))
            {
                files.Add(name);
            }
        }

        return files.Count > 0 ? files : throw new WorkbenchException($"There are no rules or .kql files in {path}.");

        // Enough to tell a rule from other YAML, whatever its size.
        static string Start(string file)
        {
            using var reader = new StreamReader(file);
            var start = new char[64 * 1024];
            return new string(start, 0, reader.ReadBlock(start));
        }
    }

    private static Command Test(CommandContext context)
    {
        var file = new Argument<string>("file") { Description = "Rule .yaml file, for Sentinel or Defender." };
        var since = new Option<string?>("--since") { Description = "Look back this far instead of as far as the rule does, such as 7d, to see how much it would find." };
        var rows = new Option<int>("--rows") { Description = "How many rows to show.", DefaultValueFactory = _ => 10 };
        var command = new Command("test", "Run a rule's query the way the rule would, and say whether it would raise an alert now. Changes nothing.") { file, since, rows };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            var findings = new List<Finding>();
            var document = RuleRepository.ReadSingle(parse.GetValue(file)!, context.Host.WorkingDirectory, workbench.Config, null, findings);
            if (document is not null)
            {
                findings.AddRange(RuleValidator.Validate(document));
            }

            if (GitOpsCommands.PrintFindings(context, findings) || document is null)
            {
                return 1;
            }

            if (document.Query is not { } query)
            {
                throw new WorkbenchException($"{document.Kind} rules have no query to test.");
            }

            var own = RuleTrigger.Window(document);
            var range = parse.GetValue(since) is { } given ? Durations.ParseFlexible(given) : own ?? KqlClient.DefaultRange;
            var result = await workbench.Kql.RunAsync(document.Source == RuleSource.Sentinel ? KqlEngine.LogAnalytics : KqlEngine.Hunting, query, range, cancellationToken);

            var output = context.Host.Out;
            var count = result.Rows.Count;
            output.WriteLine($"{Text.Printable(document.DisplayName)}: {count:N0} {(count == 1 ? "row" : "rows")} in the last {KqlLookback.Describe(range)}.");
            var (alerts, reason) = RuleTrigger.Judge(document, count);
            output.WriteLine(result.IsPartial ? $"{reason} The result is not complete, so it is not known whether it would raise an alert."
                : range == own ? $"It {(alerts ? "would" : "would not")} raise an alert now. {reason}{(alerts && RuleTrigger.Volume(document, count) is { } volume ? " " + volume : "")}"
                : own is { } window ? $"{reason} Each run reads the last {KqlLookback.Describe(window)}, so this is not one run."
                : $"{reason} " + (RuleTrigger.IsContinuous(document) ? "It looks at events as they arrive, so this is not one run." : "The file does not say how far back it reads, so this may not match one run."));
            var text = AlertText.Of(document, result);
            if (text.Name is not null)
            {
                output.WriteLine($"Alert name, from the first row: {Text.Printable(text.Name)}");
            }

            if (result.Warning is not null)
            {
                context.Host.Error.WriteLine($"warning: {Text.Printable(result.Warning)}");
            }

            // The limits are for one run.
            foreach (var problem in range == own ? text.Problems : [])
            {
                context.Host.Error.WriteLine($"warning: {problem}");
            }

            var shown = Math.Clamp(parse.GetValue(rows), 0, count);
            if (shown > 0)
            {
                output.WriteLine();
                context.WriteData([.. result.Columns.Select(c => c.Name)], result.Rows.Take(shown).Select(r => r.Select(KqlCells.Text).ToArray()));
                if (count > shown)
                {
                    output.WriteLine($"{count - shown:N0} more. Use --rows to see them.");
                }
            }

            // The offline checks passed, but only the answer says for certain which columns the rule can use.
            var known = findings.ToList();
            CheckColumns(document, result, findings);
            return GitOpsCommands.PrintFindings(context, [.. findings.Except(known)]) || result.IsPartial ? 1 : 0;
        });
        return command;
    }

    /// <summary>Adds what the service said about a query. It returns the real column list, so the columns a rule uses can be checked for any query.</summary>
    public static void AddAnswer(LiveCheck.Question question, KqlResult? result, WorkbenchException? problem, List<Finding> findings)
    {
        if (problem is not null)
        {
            findings.Add(new(true, question.File, 1, problem is ApiException { Status: System.Net.HttpStatusCode.BadRequest } refused ? Rejected(refused) : $"This query could not be checked. {problem.Message}"));
        }
        else if (result is not null && question.Rule is { } rule)
        {
            CheckColumns(rule, result, findings);
        }
    }

    public static string Rejected(ApiException ex) => $"The service rejected the query: {ex.ApiMessage}";

    /// <summary>Prints the findings, and then why some queries were not checked, which ends the command.</summary>
    /// <returns>True if there is an error.</returns>
    public static bool Report(CommandContext context, IReadOnlyList<Finding> findings, (int Unchecked, WorkbenchException? Reason) live)
    {
        var failed = GitOpsCommands.PrintFindings(context, findings);
        if (live.Reason is null)
        {
            return failed;
        }

        context.Host.Error.WriteLine($"{live.Unchecked:N0} {(live.Unchecked == 1 ? "query was" : "queries were")} not checked by the service.");
        throw live.Reason;
    }

    /// <summary>Replaces what was worked out from the query alone, which is not always possible or certain.</summary>
    private static void CheckColumns(RuleDocument document, KqlResult result, List<Finding> findings)
    {
        if (result.Columns.Count == 0)
        {
            return;
        }

        findings.RemoveAll(RuleValidator.CheckColumns(document).Contains);
        findings.AddRange(RuleValidator.CheckColumns(document, new KqlColumns([.. result.Columns.Select(c => c.Name)], IsExact: true)));
    }
}
