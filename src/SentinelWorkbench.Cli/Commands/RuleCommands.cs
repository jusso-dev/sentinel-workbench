using System.CommandLine;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.GitOps;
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
        Health(context),
    };

    private static Argument<string> Id() => new("id") { Description = "Rule ID (the last part of its Azure resource ID)." };

    private static Command List(CommandContext context)
    {
        var format = CommandContext.Format("table", "json");
        var kind = new Option<string?>("--kind") { Description = $"Only this kind: {string.Join(", ", RuleKinds.All)}." };
        var search = new Option<string?>("--search") { Description = "Only rules whose name or query contains this text." };
        var command = new Command("list", "List analytics rules.") { kind, search, format };
        context.Handle(command, async (parse, cancellationToken) =>
        {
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

    private static void Warn(CommandContext context, string? warning)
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
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var rule = await context.Open(parse).Sentinel.GetAsync(parse.GetValue(id)!, cancellationToken);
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
            var rule = await context.Open(parse).Sentinel.SetEnabledAsync(parse.GetValue(id)!, enabled, cancellationToken);
            context.Host.Out.WriteLine($"{Text.Printable(rule.CleanDisplayName)} is {Status(rule)}.");
            return 0;
        });
        return command;
    }

    private static Option<string> FileOption() => new("--file", "-f") { Description = "Rule YAML file.", Required = true };

    private static async Task<Plan> PlanFile(Workbench workbench, RuleDocument document, CancellationToken cancellationToken)
    {
        var live = await workbench.Sentinel.ListAsync(cancellationToken);
        var matching = live.Rules.Where(r => r.Id.Equals(document.Id, StringComparison.OrdinalIgnoreCase))
            .Select(r => new LiveRule(RuleDocument.From(r), r.IsAutoDisabled, r.Etag)).ToList();
        return Planner.Build([document], new LiveRules(matching, live.Warning is null ? [] : [live.Warning]) { PreviewRulesUnread = live.Warning }, null);
    }

    private static Command Diff(CommandContext context)
    {
        var file = FileOption();
        var command = new Command("diff", "Compare a rule file with the live rule.") { file };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var document = RuleRepository.ReadSingle(Path.GetFullPath(parse.GetValue(file)!, context.Host.WorkingDirectory), RuleSource.Sentinel);
            context.Host.Out.Write(PlanRenderer.Text(await PlanFile(context.Open(parse), document, cancellationToken)));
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
            var document = RuleRepository.ReadSingle(Path.GetFullPath(parse.GetValue(file)!, context.Host.WorkingDirectory), RuleSource.Sentinel);
            if (GitOpsCommands.PrintFindings(context, RuleValidator.Validate(document)))
            {
                return 1;
            }

            var workbench = context.Open(parse);
            var plan = await PlanFile(workbench, document, cancellationToken);
            context.Host.Out.Write(PlanRenderer.Text(plan));
            if (!plan.HasChanges || parse.GetValue(dryRun))
            {
                return 0;
            }

            // Naming one rule on the command line is an explicit request, so an auto-disabled rule is turned back on.
            return context.Host.Confirm("Apply this change?", parse.GetValue(yes))
                ? await GitOpsCommands.ApplyPlan(context, workbench, plan, new ApplyOptions(ReenableAutoDisabled: true), cancellationToken)
                : 1;
        });
        return command;
    }

    private static Command Export(CommandContext context)
    {
        var id = new Option<string?>("--id") { Description = "Export only this rule." };
        var directory = new Option<string>("--dir", "-d") { Description = "Folder to write to.", DefaultValueFactory = _ => "exported-rules" };
        var command = new Command("export", "Save rules as YAML and .kql files. Existing files are never overwritten.") { id, directory };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            var rules = parse.GetValue(id) is { } one
                ? [await workbench.Sentinel.GetAsync(one, cancellationToken)]
                : (await workbench.Sentinel.ListAsync(cancellationToken)).Rules;
            var target = Path.GetFullPath(parse.GetValue(directory)!, context.Host.WorkingDirectory);
            foreach (var rule in rules)
            {
                context.Host.Out.WriteLine(Puller.Export(target, RuleDocument.From(rule)));
            }

            context.Host.Out.WriteLine($"{rules.Count} rules exported.");
            return 0;
        });
        return command;
    }

    private static Command Health(CommandContext context)
    {
        var format = CommandContext.Format("table", "json");
        var fail = new Option<bool>("--fail-on-issues") { Description = "Exit with 1 if any critical issue or warning is found." };
        var command = new Command("health", "Find AUTO DISABLED, disabled and misconfigured rules.") { fail, format };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var list = await context.Open(parse).Sentinel.ListAsync(cancellationToken);
            var issues = RuleHealth.Check(list.Rules);
            if (parse.GetValue(format) == "json")
            {
                context.WriteJson(ToJson(issues));
            }
            else
            {
                context.WriteTable(["Level", "Issue", "Rule", "Detail", "ID"], issues.Select(i => new[] { i.Level.ToString().ToUpperInvariant(), i.Issue, i.RuleName, i.Detail, i.RuleId }));
                context.Host.Out.WriteLine(
                    $"{list.Rules.Count} rules checked. {issues.Count(i => i.Level == HealthLevel.Critical)} critical, {issues.Count(i => i.Level == HealthLevel.Warning)} warnings, {issues.Count(i => i.Level == HealthLevel.Info)} notes.");
            }

            Warn(context, list.Warning);
            return parse.GetValue(fail) && issues.Any(i => i.Level != HealthLevel.Info) ? 1 : 0;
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
