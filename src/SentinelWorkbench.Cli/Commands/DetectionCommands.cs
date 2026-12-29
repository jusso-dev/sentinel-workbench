using System.CommandLine;
using System.Net;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Defender;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Http;
using SentinelWorkbench.Output;

namespace SentinelWorkbench.Cli.Commands;

internal static class DetectionCommands
{
    public static Command Build(CommandContext context) => new("detections", "Work with Defender XDR custom detections.")
    {
        List(context),
        Get(context),
        Create(context),
        Update(context),
        SetEnabled(context, true),
        SetEnabled(context, false),
        Delete(context),
        Status(context),
        RuleCommands.Health(context, "Find custom detections that Defender turned off, that are disabled, or that read too little.", async (workbench, _, cancellationToken) =>
        {
            var rules = await workbench.Defender.ListAsync(cancellationToken);
            return (Sentinel.RuleHealth.Check(rules), rules.Count, []);
        }),
        Migrate(context),
    };

    private static Argument<string> Id() => new("id") { Description = "The detection's ID, or its full name in quotes." };

    private static string Label(DetectionRule rule) => rule.IsAutoDisabled ? "AUTO DISABLED" : rule.Status;

    private static Command List(CommandContext context)
    {
        var format = CommandContext.Format("table", "json");
        var status = new Option<string?>("--status") { Description = "Only rules with this status." };
        status.AcceptOnlyFromAmong(DetectionRule.Enabled, DetectionRule.Disabled, DetectionRule.AutoDisabled);
        var command = new Command("list", "List custom detections.") { status, format };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var rules = (await context.Open(parse).Defender.ListAsync(cancellationToken))
                .Where(r => parse.GetValue(status) is not { } s || r.Status == s).ToList();
            if (parse.GetValue(format) == "json")
            {
                context.WriteJson(CommandContext.ToArray(rules.Select(r => r.Raw)));
                return 0;
            }

            context.WriteTable(["Status", "Severity", "Runs", "Name", "Modified", "ID"], rules.Select(r => new[]
            {
                Label(r), r.Severity, r.Frequency == "PT0S" ? "continuous" : r.Frequency, r.DisplayName, r.LastModified?.ToString("yyyy-MM-dd"), r.Id,
            }));
            context.Host.Out.WriteLine($"{rules.Count} custom detections.");
            return 0;
        });
        return command;
    }

    private static Command Get(CommandContext context)
    {
        var id = Id();
        var format = CommandContext.Format("yaml", "json", "kql");
        var command = new Command("get", "Show one custom detection.") { id, format };
        command.Aliases.Add("show");
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var rule = await RuleLookup.DefenderAsync(context.Open(parse), parse.GetValue(id)!, cancellationToken);
            switch (parse.GetValue(format))
            {
                case "json": context.WriteJson(rule.Raw); break;
                case "kql": context.Host.Out.WriteLine(Text.Printable(rule.Query, keepLines: true)); break;
                default: context.Host.Out.Write(RuleDocument.From(rule).ToYaml(null)); break;
            }

            return 0;
        });
        return command;
    }

    private static Option<string> FileOption() => new("--file", "-f") { Description = "Custom detection YAML file.", Required = true };

    private static Command Create(CommandContext context)
    {
        var file = FileOption();
        var yes = CommandContext.Yes();
        var command = new Command("create", "Create a custom detection from a file.") { file, yes };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            if (GitOpsCommands.ReadRule(context, workbench, parse.GetValue(file)!, RuleSource.Defender) is not { } document)
            {
                return 1;
            }

            var actions = DetectionRule.ActionsIn(document.Body);
            if (actions.Count > 0 && !context.Host.Confirm($"This rule acts without an analyst ({string.Join(", ", actions)}). Continue?", parse.GetValue(yes)))
            {
                return 1;
            }

            if (Planner.TwinNote(document, (await workbench.Defender.ListAsync(cancellationToken)).Select(RuleDocument.From)) is { } twin && !context.Host.Confirm($"{Text.Printable(twin)} Continue?", parse.GetValue(yes)))
            {
                return 1;
            }

            var rule = await workbench.Defender.CreateAsync(document.ToPayload(), cancellationToken);
            context.Host.Out.WriteLine($"{Text.Printable(rule.DisplayName)} was created with status {rule.Status}.");
            await RuleCommands.WarnAlsoOn(context, workbench, document, cancellationToken);
            return 0;
        });
        return command;
    }

    private static Command Update(CommandContext context)
    {
        var file = FileOption();
        var dryRun = new Option<bool>("--dry-run") { Description = "Show the change without making it." };
        var yes = CommandContext.Yes();
        var command = new Command("update", "Update a custom detection from a file, after showing what will change.") { file, dryRun, yes };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            if (GitOpsCommands.ReadRule(context, workbench, parse.GetValue(file)!, RuleSource.Defender) is not { } document)
            {
                return 1;
            }

            DetectionRule live;
            try
            {
                live = await workbench.Defender.GetAsync(document.Id, cancellationToken);
            }
            catch (ApiException ex) when (ex.Status == HttpStatusCode.NotFound)
            {
                throw new WorkbenchException($"There is no custom detection with the ID '{document.Id}'.", ex, "Run 'detections list' to see the IDs, or 'detections create' to add this one.");
            }

            var plan = Planner.BuildOne(document, new LiveRules([LiveRule.From(live)], []));
            return await GitOpsCommands.ApplyOne(context, workbench, plan, parse.GetValue(dryRun), parse.GetValue(yes), cancellationToken);
        });
        return command;
    }

    private static Command SetEnabled(CommandContext context, bool enabled)
    {
        var id = Id();
        var command = new Command(enabled ? "enable" : "disable", enabled ? "Turn a custom detection on." : "Turn a custom detection off.") { id };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            var found = await RuleLookup.DefenderAsync(workbench, parse.GetValue(id)!, cancellationToken);
            var (rule, unread) = await LiveCheck.SetDefenderAsync(workbench, found.Id, enabled, cancellationToken);
            context.Host.Out.WriteLine($"{Text.Printable(rule.DisplayName)} is {Label(rule)}.");
            RuleCommands.Warn(context, unread);
            await RuleCommands.WarnAlsoOn(context, workbench, RuleDocument.From(rule), cancellationToken);
            return 0;
        });
        return command;
    }

    private static Command Delete(CommandContext context)
    {
        var id = Id();
        var yes = CommandContext.Yes();
        var command = new Command("delete", "Delete a custom detection.") { id, yes };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            var rule = await RuleLookup.DefenderAsync(workbench, parse.GetValue(id)!, cancellationToken);
            if (!context.Host.Confirm($"Delete '{Text.Printable(rule.DisplayName)}' ({rule.Id})?", parse.GetValue(yes)))
            {
                return 1;
            }

            await workbench.Defender.DeleteAsync(rule.Id, cancellationToken);
            context.Host.Out.WriteLine("Deleted.");
            return 0;
        });
        return command;
    }

    private static Command Status(CommandContext context)
    {
        var command = new Command("status", "Count custom detections by status and list any that Defender turned off.");
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var rules = await context.Open(parse).Defender.ListAsync(cancellationToken);
            foreach (var group in rules.GroupBy(Label).OrderBy(g => g.Key, StringComparer.Ordinal))
            {
                context.Host.Out.WriteLine($"{group.Count(),5}  {group.Key}");
            }

            foreach (var rule in rules.Where(r => r.IsAutoDisabled))
            {
                context.Host.Out.WriteLine($"AUTO DISABLED: {Text.Printable(rule.DisplayName)} [{rule.Id}]");
            }

            return 0;
        });
        return command;
    }

    private static Command Migrate(CommandContext context)
    {
        var format = CommandContext.Format("table", "json");
        var rule = new Option<string?>("--rule") { Description = "A Sentinel rule, by its ID or its full name in quotes. Shows every gap for that rule." };
        var directory = new Option<string?>("--scaffold") { Description = "With --rule, write a disabled custom detection to this folder." };
        var command = new Command("migrate", "Compare Sentinel rules with Defender custom detections and convert them.") { rule, directory, format };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            var output = context.Host.Out;
            var reading = workbench.Sentinel.AutomationRulesAsync(cancellationToken);
            var detections = await workbench.Defender.ListAsync(cancellationToken);
            var automation = await reading;
            if (parse.GetValue(rule) is not { } id)
            {
                if (parse.GetValue(directory) is not null)
                {
                    throw new WorkbenchException("--scaffold needs --rule, so each conversion is reviewed on its own.");
                }

                var list = await workbench.Sentinel.ListAsync(cancellationToken);
                var assessments = list.Rules.Select(r => Migration.Assess(r, detections, automation)).ToList();
                RuleCommands.Warn(context, list.Warning);
                RuleCommands.Warn(context, automation is null ? "The automation rules could not be read. One that is limited to certain rules stops working when such a rule is converted, and the list cannot say which those are." : null);
                if (parse.GetValue(format) == "json")
                {
                    context.WriteJson(CommandContext.ToArray(assessments.Select(ToJson)));
                    return 0;
                }

                context.WriteTable(["Verdict", "Sentinel rule", "Kind", "In Defender", "To resolve", "ID"], assessments.Select(a => new[]
                {
                    a.Verdict, a.DisplayName, a.Kind, InDefender(a), string.Join("; ", a.Gaps.Where(g => g.Level != GapLevel.Info).Select(g => g.Title).Distinct()), a.RuleId,
                }));
                output.WriteLine($"{assessments.Count(a => a.Verdict == "ready")} ready, {assessments.Count(a => a.Verdict == "needs changes")} need changes, {assessments.Count(a => a.Verdict == "not eligible")} not eligible.");
                if (assessments.Count(a => a.BothOn) is > 0 and var both)
                {
                    output.WriteLine($"{both} {(both == 1 ? "rule is" : "rules are")} on in both products, so both raise alerts. Turn the Sentinel rule off once you trust the custom detection.");
                }

                return 0;
            }

            var source = await RuleLookup.SentinelAsync(workbench, id, cancellationToken);
            var assessment = Migration.Assess(source, detections, automation);
            if (parse.GetValue(format) == "json")
            {
                context.WriteJson(ToJson(assessment));
            }
            else
            {
                output.WriteLine($"{Text.Printable(assessment.DisplayName)} ({assessment.Kind}): {assessment.Verdict}");
                if (assessment.MatchingDetectionId is { } match)
                {
                    output.WriteLine($"  There is a custom detection for this already: {match}{(assessment.BothOn ? ". Both are on, so both raise alerts. Turn one of them off." : "")}");
                }

                foreach (var gap in assessment.Gaps)
                {
                    output.WriteLine($"  {gap.Level.ToString().ToUpperInvariant(),-7} {gap.Title}: {Text.Printable(gap.Detail)}");
                }
            }

            if (parse.GetValue(directory) is { } folder)
            {
                var path = Puller.Export(Path.GetFullPath(folder, context.Host.WorkingDirectory), Migration.Scaffold(source));
                context.Host.Error.WriteLine($"Wrote {path} with status: disabled. Review it, then run 'sentinel-workbench detections create --file {path}'. When you turn it on, turn the Sentinel rule off, or both raise alerts.");
            }

            return 0;
        });
        return command;
    }

    /// <summary>The ID of the detection that a rule has there, unless it is the same one, and whether both are on.</summary>
    private static string InDefender(MigrationAssessment rule) => rule.MatchingDetectionId is not { } id ? ""
        : (id.Equals(rule.RuleId, StringComparison.OrdinalIgnoreCase) ? "yes" : id) + (rule.BothOn ? ", both on" : "");

    public static JsonObject ToJson(MigrationAssessment assessment) => new()
    {
        ["ruleId"] = assessment.RuleId,
        ["displayName"] = assessment.DisplayName,
        ["kind"] = assessment.Kind,
        ["verdict"] = assessment.Verdict,
        ["matchingDetectionId"] = assessment.MatchingDetectionId,
        ["bothOn"] = assessment.BothOn,
        ["gaps"] = CommandContext.ToArray(assessment.Gaps.Select(g => new JsonObject { ["level"] = g.Level.ToString().ToLowerInvariant(), ["title"] = g.Title, ["detail"] = g.Detail })),
    };
}
