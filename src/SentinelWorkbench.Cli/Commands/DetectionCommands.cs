using System.CommandLine;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Defender;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Output;

namespace SentinelWorkbench.Cli.Commands;

internal static class DetectionCommands
{
    public static Command Build(CommandContext context) => new("detections", "Work with Defender XDR custom detections.")
    {
        List(context),
        Get(context),
        Write(context, create: true),
        Write(context, create: false),
        SetEnabled(context, true),
        SetEnabled(context, false),
        Delete(context),
        Status(context),
        Migrate(context),
    };

    private static Argument<string> Id() => new("id") { Description = "Custom detection ID." };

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
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var rule = await context.Open(parse).Defender.GetAsync(parse.GetValue(id)!, cancellationToken);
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

    private static Command Write(CommandContext context, bool create)
    {
        var file = new Option<string>("--file", "-f") { Description = "Custom detection YAML file.", Required = true };
        var yes = CommandContext.Yes();
        var command = new Command(create ? "create" : "update", create ? "Create a custom detection from a file." : "Update a custom detection from a file.") { file, yes };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var document = RuleRepository.ReadSingle(Path.GetFullPath(parse.GetValue(file)!, context.Host.WorkingDirectory), RuleSource.Defender);
            if (GitOpsCommands.PrintFindings(context, RuleValidator.Validate(document)))
            {
                return 1;
            }

            var actions = DetectionRule.ActionsIn(document.Body);
            if (actions.Count > 0 && !context.Host.Confirm($"This rule acts without an analyst ({string.Join(", ", actions)}). Continue?", parse.GetValue(yes)))
            {
                return 1;
            }

            var defender = context.Open(parse).Defender;
            var rule = create
                ? await defender.CreateAsync(document.ToPayload(), cancellationToken)
                : await defender.UpdateAsync(document.Id, document.ToPayload(), cancellationToken);
            context.Host.Out.WriteLine($"{Text.Printable(rule.DisplayName)} was {(create ? "created" : "updated")} with status {rule.Status}.");
            return 0;
        });
        return command;
    }

    private static Command SetEnabled(CommandContext context, bool enabled)
    {
        var id = Id();
        var command = new Command(enabled ? "enable" : "disable", enabled ? "Turn a custom detection on." : "Turn a custom detection off.") { id };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var rule = await context.Open(parse).Defender.SetEnabledAsync(parse.GetValue(id)!, enabled, cancellationToken);
            context.Host.Out.WriteLine($"{Text.Printable(rule.DisplayName)} is {Label(rule)}.");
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
            var defender = context.Open(parse).Defender;
            var rule = await defender.GetAsync(parse.GetValue(id)!, cancellationToken);
            if (!context.Host.Confirm($"Delete '{Text.Printable(rule.DisplayName)}' ({rule.Id})?", parse.GetValue(yes)))
            {
                return 1;
            }

            await defender.DeleteAsync(rule.Id, cancellationToken);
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
        var rule = new Option<string?>("--rule") { Description = "Sentinel rule ID. Shows every gap for that rule." };
        var directory = new Option<string?>("--scaffold") { Description = "With --rule, write a disabled custom detection to this folder." };
        var command = new Command("migrate", "Compare Sentinel rules with Defender custom detections and convert them.") { rule, directory, format };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            var output = context.Host.Out;
            var detections = await workbench.Defender.ListAsync(cancellationToken);
            if (parse.GetValue(rule) is not { } id)
            {
                if (parse.GetValue(directory) is not null)
                {
                    throw new WorkbenchException("--scaffold needs --rule, so each conversion is reviewed on its own.");
                }

                var assessments = (await workbench.Sentinel.ListAsync(cancellationToken)).Rules.Select(r => Migration.Assess(r, detections)).ToList();
                if (parse.GetValue(format) == "json")
                {
                    context.WriteJson(CommandContext.ToArray(assessments.Select(ToJson)));
                    return 0;
                }

                context.WriteTable(["Verdict", "Sentinel rule", "Kind", "In Defender", "To resolve", "ID"], assessments.Select(a => new[]
                {
                    a.Verdict, a.DisplayName, a.Kind, a.MatchingDetectionId ?? "", string.Join("; ", a.Gaps.Where(g => g.Level != GapLevel.Info).Select(g => g.Title).Distinct()), a.RuleId,
                }));
                output.WriteLine($"{assessments.Count(a => a.Verdict == "ready")} ready, {assessments.Count(a => a.Verdict == "needs changes")} need changes, {assessments.Count(a => a.Verdict == "not eligible")} not eligible.");
                return 0;
            }

            var source = await workbench.Sentinel.GetAsync(id, cancellationToken);
            var assessment = Migration.Assess(source, detections);
            if (parse.GetValue(format) == "json")
            {
                context.WriteJson(ToJson(assessment));
            }
            else
            {
                output.WriteLine($"{Text.Printable(assessment.DisplayName)} ({assessment.Kind}): {assessment.Verdict}");
                if (assessment.MatchingDetectionId is { } match)
                {
                    output.WriteLine($"  A custom detection with the same name or query already exists: {match}");
                }

                foreach (var gap in assessment.Gaps)
                {
                    output.WriteLine($"  {gap.Level.ToString().ToUpperInvariant(),-7} {gap.Title}: {Text.Printable(gap.Detail)}");
                }
            }

            if (parse.GetValue(directory) is { } folder)
            {
                var path = Puller.Export(Path.GetFullPath(folder, context.Host.WorkingDirectory), Migration.Scaffold(source));
                context.Host.Error.WriteLine($"Wrote {path} with status: disabled. Review it, then run 'sentinel-workbench detections create --file {path}'.");
            }

            return 0;
        });
        return command;
    }

    public static JsonObject ToJson(MigrationAssessment assessment) => new()
    {
        ["ruleId"] = assessment.RuleId,
        ["displayName"] = assessment.DisplayName,
        ["kind"] = assessment.Kind,
        ["verdict"] = assessment.Verdict,
        ["matchingDetectionId"] = assessment.MatchingDetectionId,
        ["gaps"] = CommandContext.ToArray(assessment.Gaps.Select(g => new JsonObject { ["level"] = g.Level.ToString().ToLowerInvariant(), ["title"] = g.Title, ["detail"] = g.Detail })),
    };
}
