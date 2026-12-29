using System.CommandLine;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Config;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Kql;
using SentinelWorkbench.Library;
using SentinelWorkbench.Output;

namespace SentinelWorkbench.Cli.Commands;

internal static class LibraryCommands
{
    private static readonly string[] Kinds = ["rule", "hunting"];
    private static readonly string[] Targets = ["sentinel", "defender", "both"];

    public static Command Build(CommandContext context)
    {
        var where = new Where();
        var command = new Command("library", $"Browse and import detections from {LibrarySource.Repository}. Only files are written, never the tenant.")
        {
            List(context, where),
            Show(context, where),
            Import(context, where),
            Update(context, where),
        };
        command.Add(where.Reference);
        command.Add(where.Path);
        return command;
    }

    /// <summary>Which copy of the library to read.</summary>
    private sealed class Where
    {
        public Option<string?> Reference { get; } = new("--ref") { Description = "Branch, tag or commit to use. Defaults to library.ref in the config, then main.", Recursive = true };

        public Option<string?> Path { get; } = new("--path") { Description = "Read a local clone instead of GitHub, for working offline.", Recursive = true };

        public async Task<LibrarySnapshot> LoadAsync(CommandContext context, Workbench workbench, ParseResult parse, CancellationToken cancellationToken)
        {
            if (parse.GetValue(Path) is not null && parse.GetValue(Reference) is not null)
            {
                throw new WorkbenchException("Use either --path or --ref. A local clone is read as it is checked out.");
            }

            var path = parse.GetValue(Path) is { } given ? System.IO.Path.GetFullPath(given, context.Host.WorkingDirectory) : null;
            var library = await workbench.Library.LoadAsync(path, parse.GetValue(Reference), cancellationToken);
            foreach (var problem in library.Problems)
            {
                context.Host.Error.WriteLine($"warning: left out {Text.Printable(problem)}");
            }

            return library;
        }
    }

    private sealed class Filters
    {
        private readonly Option<string?> _kind = Choice("--kind", "rule, or hunting for queries you run by hand.", Kinds);
        private readonly Option<string?> _severity = new("--severity") { Description = "Only rules of this severity." };
        private readonly Option<string?> _status = new("--status") { Description = "Only rules with this status, such as production or experimental." };
        private readonly Option<string?> _tactic = new("--tactic") { Description = "Only this MITRE ATT&CK tactic, such as Persistence." };
        private readonly Option<string?> _technique = new("--technique") { Description = "Only this technique, such as T1059. Includes its sub-techniques." };
        private readonly Option<string?> _ism = new("--ism") { Description = "Only this ISM control, such as ISM-1621." };
        private readonly Option<string?> _advisory = new("--advisory") { Description = "Only items linked to an advisory whose ID contains this text." };

        public void AddTo(Command command)
        {
            foreach (var option in new[] { _kind, _severity, _status, _tactic, _technique, _ism, _advisory })
            {
                command.Add(option);
            }
        }

        public LibraryFilter Read(ParseResult parse) => new(
            parse.GetValue(_kind) switch { "rule" => LibraryKind.Rule, "hunting" => LibraryKind.Hunting, _ => null },
            null, parse.GetValue(_severity), parse.GetValue(_status), null, parse.GetValue(_tactic), parse.GetValue(_technique), parse.GetValue(_ism), parse.GetValue(_advisory));
    }

    private static Option<string?> Choice(string name, string description, string[] values)
    {
        var option = new Option<string?>(name) { Description = description };
        option.AcceptOnlyFromAmong(values);
        return option;
    }

    private static Command List(CommandContext context, Where where)
    {
        var filters = new Filters();
        var target = Choice("--target", "Only rules written for sentinel or defender.", ["sentinel", "defender"]);
        var search = new Option<string?>("--search") { Description = "Only items whose name, description or query contains this text." };
        var format = CommandContext.Format("table", "json");
        var command = new Command("list", "List detection rules and hunting queries.") { search, target, format };
        filters.AddTo(command);
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var library = await where.LoadAsync(context, context.Open(parse), parse, cancellationToken);
            var filter = filters.Read(parse) with { Search = parse.GetValue(search), Target = parse.GetValue(target) is { } name ? RuleSources.Parse(name) : null };
            var items = library.Items.Where(filter.Includes).ToList();
            if (parse.GetValue(format) == "json")
            {
                context.WriteJson(CommandContext.ToArray(items.Select(ToJson)));
                return 0;
            }

            context.WriteTable(["Kind", "Severity", "Status", "Runs in", "Name", "Short name"], items.Select(i => new[]
            {
                KindName(i), i.Severity ?? "", i.Status ?? "", RunsIn(i), i.Name, i.FileName,
            }));
            context.Host.Out.WriteLine($"{Count(items.Count(i => i.Kind == LibraryKind.Rule), "rule")} and {Count(items.Count(i => i.Kind == LibraryKind.Hunting), "hunting query", "hunting queries")} from {Text.Printable(library.Reference)}{(library.Commit is { } commit ? $" ({commit[..12]})" : "")}.");
            return 0;
        });
        return command;
    }

    private static Command Show(CommandContext context, Where where)
    {
        var id = new Argument<string>("name") { Description = "Short name, full name or ID." };
        var format = CommandContext.Format("text", "kql", "json");
        var command = new Command("show", "Show one detection or hunting query. Use -o kql to get only the query.") { id, format };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var item = (await where.LoadAsync(context, context.Open(parse), parse, cancellationToken)).Find(parse.GetValue(id)!);
            var output = context.Host.Out;
            switch (parse.GetValue(format))
            {
                case "json":
                    context.WriteJson(ToJson(item));
                    return 0;
                case "kql":
                    output.WriteLine(Text.Printable(item.Query, keepLines: true));
                    return 0;
            }

            output.WriteLine(Text.Printable(item.Name));
            foreach (var (label, value) in new[]
            {
                ("ID", item.Id), ("Kind", KindName(item)), ("Severity", item.Severity), ("Status", item.Status), ("Version", item.Version), ("Runs in", RunsIn(item)),
                ("Tactics", string.Join(", ", item.Tactics)), ("Techniques", string.Join(", ", item.Techniques)), ("ISM controls", string.Join(", ", item.IsmControls)),
                ("Advisories", string.Join(", ", item.Advisories)), ("Tables", string.Join(", ", item.Tables)),
            })
            {
                if (!string.IsNullOrEmpty(value))
                {
                    output.WriteLine($"  {label + ":",-14}{Text.Printable(value)}");
                }
            }

            output.WriteLine($"\n{Text.Printable(item.Description, keepLines: true)}\n");
            foreach (var (label, values) in new[] { ("False positives", item.FalsePositives), ("References", item.References) })
            {
                if (values.Count > 0)
                {
                    output.WriteLine($"{label}:\n{string.Join('\n', values.Select(v => "  " + Text.Printable(v)))}\n");
                }
            }

            output.WriteLine(Text.Printable(item.Query, keepLines: true));
            return 0;
        });
        return command;
    }

    private static Command Import(CommandContext context, Where where)
    {
        var ids = new Argument<string[]>("name") { Description = "Short names, full names or IDs. Leave out to use the filters.", Arity = ArgumentArity.ZeroOrMore };
        var filters = new Filters();
        var all = new Option<bool>("--all") { Description = "Import everything in the library." };
        var target = Choice("--target", "Where rules should run. Defaults to sentinel. A rule deployed to both alerts twice.", Targets);
        var enable = new Option<bool>("--enable") { Description = "Turn on rules the library marks as production. By default every imported rule is off." };
        var overwrite = new Option<bool>("--overwrite") { Description = "Replace files that were edited here." };
        var dryRun = new Option<bool>("--dry-run") { Description = "Show what would be written without writing it." };
        var command = new Command("import", "Save detections and hunting queries into this repository.") { ids, all, target, enable, overwrite, dryRun };
        filters.AddTo(command);
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var filter = filters.Read(parse);
            var names = parse.GetValue(ids) ?? [];
            if (names.Length == 0 && filter.IsEmpty && !parse.GetValue(all))
            {
                throw new WorkbenchException("Say what to import: one or more names, a filter such as --advisory or --severity, or --all.");
            }

            if (names.Length > 0 && (!filter.IsEmpty || parse.GetValue(all)))
            {
                throw new WorkbenchException("Use either names or filters, not both.");
            }

            var workbench = context.Open(parse);
            RequireRepository(workbench.Config);
            var library = await where.LoadAsync(context, workbench, parse, cancellationToken);
            var items = names.Length > 0 ? [.. names.Select(library.Find).DistinctBy(i => i.Id)] : library.Items.Where(filter.Includes).ToList();
            if (items.Count == 0)
            {
                throw new WorkbenchException("Nothing in the library matches those filters.");
            }

            var importer = new LibraryImporter(workbench.Config, library);
            var changes = importer.Plan(items, ParseTargets(parse.GetValue(target)), new(parse.GetValue(enable), parse.GetValue(overwrite)));
            return Finish(context, importer, changes, parse.GetValue(dryRun), names.Length > 0);
        });
        return command;
    }

    private static Command Update(CommandContext context, Where where)
    {
        var overwrite = new Option<bool>("--overwrite") { Description = "Also replace files that were edited here." };
        var dryRun = new Option<bool>("--dry-run") { Description = "Show the differences without writing them." };
        var detailed = new Option<bool>("--detailed-exitcode") { Description = "Exit with 2 when the library has newer versions, for scheduled checks." };
        var command = new Command("update", "Bring imported files up to date with the library. Rules stay on or off as they are.") { overwrite, dryRun, detailed };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            var library = await where.LoadAsync(context, workbench, parse, cancellationToken);
            var importer = new LibraryImporter(workbench.Config, library);
            var changes = importer.PlanUpdates(new(Overwrite: parse.GetValue(overwrite)));
            var withdrawn = importer.Withdrawn();
            if (changes.Count == 0 && withdrawn.Count == 0)
            {
                context.Host.Out.WriteLine("Nothing here came from the library yet. Use 'library import' first.");
                return 0;
            }

            foreach (var file in withdrawn)
            {
                context.Host.Error.WriteLine(library.Problems.Count == 0 ? $"warning: {file} is no longer in the library. It was kept."
                    : $"warning: {file} was not found in the library, but not all of it could be read. It was kept.");
            }

            var exit = Finish(context, importer, changes, parse.GetValue(dryRun), false);
            return exit == 0 && parse.GetValue(detailed) && changes.Any(c => c.Outcome is LibraryOutcome.Update or LibraryOutcome.Overwrite or LibraryOutcome.Edited) ? 2 : exit;
        });
        return command;
    }

    /// <summary>Prints each change, with differences for files that already exist, then writes them unless it is a dry run.</summary>
    private static int Finish(CommandContext context, LibraryImporter importer, IReadOnlyList<LibraryChange> changes, bool dryRun, bool named)
    {
        var output = context.Host.Out;
        foreach (var change in changes.Where(c => c.Outcome != LibraryOutcome.Unchanged))
        {
            var on = change is { Outcome: LibraryOutcome.New, Enabled: true } ? " (enabled)" : "";
            output.WriteLine($"{Label(change.Outcome),-10}{change.File ?? Text.Printable(change.Item.Name)}{on}");
            if (change.Note is not null)
            {
                output.WriteLine($"    note: {Text.Printable(change.Note)}");
            }

            output.Write(PlanRenderer.Fields(change.Fields));
            if (!dryRun)
            {
                importer.Write(change);
            }
        }

        int Total(params LibraryOutcome[] outcomes) => changes.Count(c => outcomes.Contains(c.Outcome));
        output.WriteLine($"{(dryRun ? "Dry run: " : "")}{Total(LibraryOutcome.New)} new, {Total(LibraryOutcome.Update, LibraryOutcome.Overwrite)} updated, {Total(LibraryOutcome.Unchanged)} unchanged, {Total(LibraryOutcome.Edited)} edited here, {Total(LibraryOutcome.Skipped)} skipped.");
        if (!dryRun && changes.Any(c => c is { Outcome: LibraryOutcome.New, Target: not null }))
        {
            output.WriteLine(changes.Any(c => c is { Outcome: LibraryOutcome.New, Enabled: true })
                ? "Rules marked (enabled) start alerting once applied. The rest are off."
                : "New rules are off. Review them, turn on the ones you want, then run 'gitops plan'.");
        }

        // Asking for one rule by name and not getting it is a failure. A filter that also matches others is not.
        return named && changes.All(c => c.Outcome == LibraryOutcome.Skipped) ? 1 : 0;
    }

    /// <summary>Without a config file the folder is probably not a detection repository, so nothing is written there.</summary>
    public static void RequireRepository(WorkbenchConfig config)
    {
        if (config.FilePath is null)
        {
            throw new WorkbenchException($"There is no {WorkbenchConfig.FileName} here, so there is nowhere to save detections.", fix: "Run 'sentinel-workbench gitops init' in your detection repository first.");
        }
    }

    public static IReadOnlyList<RuleSource> ParseTargets(string? target) => target switch
    {
        null => [RuleSource.Sentinel],
        "both" => [RuleSource.Sentinel, RuleSource.Defender],
        _ => [RuleSources.Parse(target)],
    };

    private static string Label(LibraryOutcome outcome) => outcome == LibraryOutcome.Overwrite ? "overwrite" : outcome.ToString().ToLowerInvariant();

    private static string KindName(LibraryItem item) => item.Kind == LibraryKind.Rule ? "rule" : "hunting";

    private static string RunsIn(LibraryItem item) =>
        item.Kind == LibraryKind.Rule ? string.Join(", ", item.Targets.Select(t => t.Key())) : item.Engine == KqlEngine.LogAnalytics ? "logs" : "advanced hunting";

    private static string Count(int count, string one, string? many = null) => $"{count} {(count == 1 ? one : many ?? one + "s")}";

    public static JsonObject ToJson(LibraryItem item) => new()
    {
        ["id"] = item.Id,
        ["kind"] = KindName(item),
        ["name"] = item.Name,
        ["file"] = item.FileName,
        ["description"] = item.Description,
        ["version"] = item.Version,
        ["severity"] = item.Severity?.ToLowerInvariant(),
        ["status"] = item.Status,
        ["targets"] = item.Targets.Select(t => t.Key()).ToJsonArray(),
        ["engine"] = item.Engine == KqlEngine.LogAnalytics ? "logs" : "hunting",
        ["tactics"] = item.Tactics.ToJsonArray(),
        ["techniques"] = item.Techniques.ToJsonArray(),
        ["ismControls"] = item.IsmControls.ToJsonArray(),
        ["advisories"] = item.Advisories.ToJsonArray(),
        ["tables"] = item.Tables.ToJsonArray(),
        ["references"] = item.References.ToJsonArray(),
        ["falsePositives"] = item.FalsePositives.ToJsonArray(),
        ["query"] = item.Query,
    };
}
