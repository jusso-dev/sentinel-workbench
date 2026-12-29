using System.CommandLine;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Library;
using SentinelWorkbench.Output;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Cli.Commands;

internal static class RuleCommands
{
    public static Command Build(CommandContext context) => new("rules", "Work with Sentinel analytics rules.")
    {
        List(context),
        Get(context),
        SetEnabled(context, true),
        SetEnabled(context, false),
        Diff(context),
        Apply(context),
        Export(context),
        Import(context),
        Health(context),
    };

    private static Argument<string> Id() => new("id") { Description = "The rule's ID, or its full name in quotes." };

    private static Command List(CommandContext context)
    {
        var format = CommandContext.Format("table", "json");
        var kind = new Option<string?>("--kind") { Description = $"Only this kind: {string.Join(", ", RuleKinds.All)}." };
        var search = new Option<string?>("--search") { Description = "Only rules whose name or query contains this text." };
        var command = new Command("list", "List analytics rules.") { kind, search, format };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            if (parse.GetValue(kind) is { } wanted && !RuleKinds.All.Contains(wanted, StringComparer.OrdinalIgnoreCase))
            {
                throw new WorkbenchException($"There is no rule kind '{wanted}'. Use one of: {string.Join(", ", RuleKinds.All)}.");
            }

            var list = await context.Open(parse).Sentinel.ListAsync(cancellationToken);
            var rules = list.Rules
                .Where(r => parse.GetValue(kind) is not { } k || r.Kind.Equals(k, StringComparison.OrdinalIgnoreCase))
                .Where(r => parse.GetValue(search) is not { } s || r.DisplayName.Contains(s, StringComparison.OrdinalIgnoreCase) || r.Query?.Contains(s, StringComparison.OrdinalIgnoreCase) == true)
                .ToList();
            if (parse.GetValue(format) == "json")
            {
                context.WriteJson(CommandContext.ToArray(rules.Select(r => r.Raw)));
            }
            else
            {
                context.WriteTable(["Status", "Severity", "Kind", "Name", "Modified", "ID"], rules.Select(r => new[]
                {
                    Status(r), r.Severity, r.Kind, r.CleanDisplayName, r.LastModified?.ToString("yyyy-MM-dd"), r.Id,
                }));
                context.Host.Out.WriteLine($"{rules.Count} rules.");
            }

            Warn(context, list.Warning);
            return 0;
        });
        return command;
    }

    public static string Status(AlertRule rule) => rule.IsAutoDisabled ? AlertRule.AutoDisabledPrefix : rule.Enabled ? "enabled" : "disabled";

    public static void Warn(CommandContext context, string? warning)
    {
        if (warning is not null)
        {
            context.Host.Error.WriteLine($"warning: {warning}");
        }
    }

    private static Command Get(CommandContext context)
    {
        var id = Id();
        var format = CommandContext.Format("yaml", "json", "kql");
        var command = new Command("get", "Show one rule.") { id, format };
        command.Aliases.Add("show");
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var rule = await RuleLookup.SentinelAsync(context.Open(parse), parse.GetValue(id)!, cancellationToken);
            switch (parse.GetValue(format))
            {
                case "json": context.WriteJson(rule.Raw); break;
                case "kql": context.Host.Out.WriteLine(Text.Printable(rule.Query ?? throw new WorkbenchException($"{rule.Kind} rules have no query."), keepLines: true)); break;
                default: context.Host.Out.Write(RuleDocument.From(rule).ToYaml(null)); break;
            }

            return 0;
        });
        return command;
    }

    private static Command SetEnabled(CommandContext context, bool enabled)
    {
        var id = Id();
        var verb = enabled ? "enable" : "disable";
        var command = new Command(verb, enabled ? "Turn a rule on. Also clears an AUTO DISABLED name." : "Turn a rule off.") { id };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            var found = await RuleLookup.SentinelAsync(workbench, parse.GetValue(id)!, cancellationToken);
            var (rule, unread) = await LiveCheck.SetSentinelAsync(workbench, found.Id, enabled, cancellationToken);
            context.Host.Out.WriteLine($"{Text.Printable(rule.CleanDisplayName)} is {Status(rule)}.");
            Warn(context, unread);
            await WarnAlsoOn(context, workbench, RuleDocument.From(rule), cancellationToken);
            return 0;
        });
        return command;
    }

    /// <summary>Says when a rule that was just turned on has a twin in the other product that is on too.</summary>
    public static async Task WarnAlsoOn(CommandContext context, Workbench workbench, RuleDocument rule, CancellationToken cancellationToken) =>
        Warn(context, await LiveCheck.AlsoOnAsync(workbench, rule, cancellationToken) is { } twin ? Text.Printable(Twins.Note(twin)) : null);

    private static Option<string> FileOption() => new("--file", "-f") { Description = "Rule YAML file.", Required = true };

    private static async Task<Plan> PlanFile(Workbench workbench, RuleDocument document, CancellationToken cancellationToken)
    {
        var live = await workbench.Sentinel.ListAsync(cancellationToken);
        var matching = live.Rules.Where(r => r.Id.Equals(document.Id, StringComparison.OrdinalIgnoreCase)).Select(LiveRule.From).ToList();
        var plan = Planner.BuildOne(document, new LiveRules(matching, live.Warning is null ? [] : [live.Warning]) { PreviewRulesUnread = live.Warning });
        return matching.Count > 0 ? plan : plan with { Items = [.. plan.Items.Select(i => i with { Note = Planner.TwinNote(document, live.Rules.Select(RuleDocument.From)) })] };
    }

    private static Command Diff(CommandContext context)
    {
        var file = FileOption();
        var command = new Command("diff", "Compare a rule file with the live rule.") { file };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            if (GitOpsCommands.ReadRule(context, workbench, parse.GetValue(file)!, RuleSource.Sentinel, validate: false) is not { } document)
            {
                return 1;
            }

            context.Host.Out.Write(PlanRenderer.Text(await PlanFile(workbench, document, cancellationToken)));
            return 0;
        });
        return command;
    }

    private static Command Apply(CommandContext context)
    {
        var file = FileOption();
        var dryRun = new Option<bool>("--dry-run") { Description = "Show the change without making it." };
        var yes = CommandContext.Yes();
        var command = new Command("apply", "Create or update one rule from a file.") { file, dryRun, yes };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            if (GitOpsCommands.ReadRule(context, workbench, parse.GetValue(file)!, RuleSource.Sentinel) is not { } document)
            {
                return 1;
            }

            return await GitOpsCommands.ApplyOne(context, workbench, await PlanFile(workbench, document, cancellationToken), parse.GetValue(dryRun), parse.GetValue(yes), cancellationToken);
        });
        return command;
    }

    private static Command Export(CommandContext context)
    {
        var id = new Option<string?>("--id") { Description = "Export only the rule with this ID or full name." };
        var directory = new Option<string>("--dir", "-d") { Description = "Folder to write to.", DefaultValueFactory = _ => "exported-rules" };
        var command = new Command("export", "Save rules as YAML and .kql files. Existing files are never overwritten.") { id, directory };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            var (rules, warning) = parse.GetValue(id) is { } one
                ? new([await RuleLookup.SentinelAsync(workbench, one, cancellationToken)], null)
                : await workbench.Sentinel.ListAsync(cancellationToken);
            var target = Path.GetFullPath(parse.GetValue(directory)!, context.Host.WorkingDirectory);
            foreach (var rule in rules)
            {
                context.Host.Out.WriteLine(Puller.Export(target, RuleDocument.From(rule)));
            }

            context.Host.Out.WriteLine($"{rules.Count} rules exported.");
            Warn(context, warning);
            return 0;
        });
        return command;
    }

    private static Command Import(CommandContext context)
    {
        var files = new Argument<string[]>("files") { Description = "Rule .yaml files in the format of Microsoft's Azure-Sentinel repository, .json files that Sentinel exported, or folders of either.", Arity = ArgumentArity.OneOrMore };
        var enable = new Option<bool>("--enable") { Description = "Turn the new rules on. By default they are off until you have reviewed them." };
        var overwrite = new Option<bool>("--overwrite") { Description = "Also replace rules that are already here and are different." };
        var dryRun = new Option<bool>("--dry-run") { Description = "Show what would be written without writing it." };
        var command = new Command("import", "Convert community rules, and rules that were exported from the portal, to files in your repository. Works offline.") { files, enable, overwrite, dryRun };
        context.Handle(command, (parse, _) =>
        {
            var config = context.Open(parse).Config;
            LibraryCommands.RequireRepository(config);
            var importer = new PublishedRuleImporter(config);
            var inputs = parse.GetValue(files)!;
            var imports = importer.Plan(inputs, context.Host.WorkingDirectory, parse.GetValue(enable), parse.GetValue(overwrite));
            var output = context.Host.Out;
            foreach (var import in imports)
            {
                // A folder can hold hundreds of other files. Only one that was named is worth a line of its own.
                var named = inputs.Contains(import.Input);
                if (import.Outcome != RuleImportOutcome.Unchanged && (import.Outcome != RuleImportOutcome.NotARule || named))
                {
                    var label = import.Outcome == RuleImportOutcome.NotARule ? "skipped" : import.Outcome.ToString().ToLowerInvariant();
                    output.WriteLine($"{label,-10}{Text.Printable(import.File ?? import.Input)}");
                    foreach (var note in import.Notes)
                    {
                        output.WriteLine($"    {Text.Printable(note)}");
                    }

                    output.Write(PlanRenderer.Fields(import.Fields));
                }

                if (!parse.GetValue(dryRun))
                {
                    importer.Write(import);
                }
            }

            int Count(params RuleImportOutcome[] outcomes) => imports.Count(i => outcomes.Contains(i.Outcome));
            output.WriteLine($"{(parse.GetValue(dryRun) ? "Dry run: " : "")}{Count(RuleImportOutcome.New)} new, {Count(RuleImportOutcome.Overwrite)} replaced, {Count(RuleImportOutcome.Unchanged)} unchanged, {Count(RuleImportOutcome.Kept)} kept, {Count(RuleImportOutcome.Skipped)} skipped, {Count(RuleImportOutcome.NotARule)} not rules.");
            if (!parse.GetValue(dryRun) && Count(RuleImportOutcome.New) > 0)
            {
                output.WriteLine(parse.GetValue(enable) ? "The new rules start alerting once they are applied." : "New rules are off. Review them, turn on the ones you want, then run 'gitops plan'.");
            }

            // Asking for a file by name and not getting it is a failure. One of many in a folder is not.
            return Task.FromResult(imports.Any(i => i.Outcome is RuleImportOutcome.Skipped or RuleImportOutcome.NotARule && inputs.Contains(i.Input)) ? 1 : 0);
        });
        return command;
    }

    private static Command Health(CommandContext context)
    {
        var runs = new Option<string?>("--runs") { Description = "Also check how the runs of this period went, for example 7d. Finds rules that are on but fail. Needs 'Auditing and health monitoring' in Sentinel's settings, and query access." };
        var command = Health(context, "Find AUTO DISABLED, disabled, misconfigured and outdated rules.", async (workbench, parse, cancellationToken) =>
        {
            TimeSpan? period = parse.GetValue(runs) is { } text ? Durations.ParseFlexible(text) : null;
            var history = period is { } wanted ? RuleRuns.ReadAsync(workbench.Kql, wanted, cancellationToken) : null;
            var templates = workbench.Sentinel.TemplateVersionsAsync(cancellationToken);
            var list = await workbench.Sentinel.ListAsync(cancellationToken);
            if (await templates is not { } versions)
            {
                context.Host.Error.WriteLine("note: The installed rule templates could not be read, so rules with an older version are not listed.");
                versions = new Dictionary<string, string>();
            }

            var issues = RuleHealth.Sorted([.. RuleHealth.Check(list.Rules), .. RuleTemplates.Check(list.Rules, versions)]);
            if (history is null)
            {
                return (issues, list.Rules.Count, [list.Warning]);
            }

            var known = await history;
            return (RuleHealth.Sorted([.. issues, .. RuleRuns.Check(list.Rules, known.Runs, period!.Value, context.Host.Time.GetUtcNow())]), list.Rules.Count, [list.Warning, known.Warning]);
        });
        command.Options.Add(runs);
        return command;
    }

    /// <param name="check">Returns what was found, how many rules were read, and why something could not be.</param>
    public static Command Health(CommandContext context, string description, Func<Workbench, ParseResult, CancellationToken, Task<(IReadOnlyList<HealthIssue> Issues, int Rules, string?[] Warnings)>> check)
    {
        var format = CommandContext.Format("table", "json");
        var fail = new Option<bool>("--fail-on-issues") { Description = "The same as --fail-on warning." };
        var failOn = new Option<string?>("--fail-on")
        {
            Description = "Exit with 1 on a critical issue, which means that a rule has stopped detecting, or also on a warning, such as a rule that someone turned off. For scheduled checks: critical or warning.",
        };
        failOn.AcceptOnlyFromAmong("critical", "warning");
        var command = new Command("health", description) { failOn, fail, format };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var (issues, rules, warnings) = await check(context.Open(parse), parse, cancellationToken);
            if (parse.GetValue(format) == "json")
            {
                context.WriteJson(ToJson(issues));
            }
            else
            {
                context.WriteTable(["Level", "Issue", "Rule", "Detail", "ID"], issues.Select(i => new[] { i.Level.ToString().ToUpperInvariant(), i.Issue, i.RuleName, i.Detail, i.RuleId }));
                context.Host.Out.WriteLine(
                    $"{rules} rules checked. {issues.Count(i => i.Level == HealthLevel.Critical)} critical, {issues.Count(i => i.Level == HealthLevel.Warning)} warnings, {issues.Count(i => i.Level == HealthLevel.Info)} notes.");
            }

            Array.ForEach(warnings, w => Warn(context, w));
            HealthLevel? limit = parse.GetValue(failOn) is { } level ? Enum.Parse<HealthLevel>(level, ignoreCase: true) : parse.GetValue(fail) ? HealthLevel.Warning : null;

            // A check that did not see every rule cannot say that all is well.
            return limit is not null && (warnings.Any(w => w is not null) || issues.Any(i => i.Level <= limit)) ? 1 : 0;
        });
        return command;
    }

    public static JsonArray ToJson(IEnumerable<HealthIssue> issues) => CommandContext.ToArray(issues.Select(i => new JsonObject
    {
        ["level"] = i.Level.ToString().ToLowerInvariant(),
        ["issue"] = i.Issue,
        ["detail"] = i.Detail,
        ["ruleId"] = i.RuleId,
        ["ruleName"] = i.RuleName,
        ["kind"] = i.Kind,
    }));
}
