using System.CommandLine;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Kql;
using SentinelWorkbench.Output;

namespace SentinelWorkbench.Cli.Commands;

internal static class GitOpsCommands
{
    public static Command Build(CommandContext context) => new("gitops", "Keep detections in Git and deploy them from there.")
    {
        Init(context),
        Pull(context),
        Validate(context),
        Plan(context),
        Apply(context),
    };

    /// <summary>Prints findings in the file:line: form that editors and CI logs link to. Returns true if any is an error.</summary>
    public static bool PrintFindings(CommandContext context, IReadOnlyList<Finding> findings)
    {
        // One damaged file can have hundreds of thousands, and each can quote a long word.
        const int Most = 100, Longest = 2000;
        var counts = new Dictionary<string, (int Shown, int Errors, int Warnings)>();
        foreach (var finding in findings)
        {
            var count = counts.GetValueOrDefault(finding.File);
            if (count.Shown == Most)
            {
                counts[finding.File] = finding.IsError ? count with { Errors = count.Errors + 1 } : count with { Warnings = count.Warnings + 1 };
                continue;
            }

            counts[finding.File] = count with { Shown = count.Shown + 1 };
            var message = finding.Message.Length > Longest ? finding.Message[..Longest] + "..." : finding.Message;
            (finding.IsError ? context.Host.Error : context.Host.Out)
                .WriteLine($"{finding.File}:{finding.Line}: {(finding.IsError ? "error" : "warning")}: {Text.Printable(message)}");
        }

        foreach (var (file, (_, errors, warnings)) in counts.Where(c => c.Value.Errors + c.Value.Warnings > 0))
        {
            (errors > 0 ? context.Host.Error : context.Host.Out).WriteLine($"{file}: only the first {Most} are shown. There are {errors:N0} more errors and {warnings:N0} more warnings in this file.");
        }

        return findings.Any(f => f.IsError);
    }

    /// <summary>Reads and checks the rule file given to a command. Returns null after printing why it cannot be used.</summary>
    public static RuleDocument? ReadRule(CommandContext context, Workbench workbench, string file, RuleSource source, bool validate = true)
    {
        var findings = new List<Finding>();
        var document = RuleRepository.ReadSingle(file, context.Host.WorkingDirectory, workbench.Config, source, findings);
        if (document is not null && validate)
        {
            findings.AddRange(RuleValidator.Validate(document));
        }

        return PrintFindings(context, findings) ? null : document;
    }

    private static Option<string?> SourceOption()
    {
        var option = new Option<string?>("--source") { Description = "Only sentinel or only defender. Defaults to gitops.sources in the config." };
        option.AcceptOnlyFromAmong("sentinel", "defender");
        return option;
    }

    private static IReadOnlyList<RuleSource>? Sources(ParseResult parse, Option<string?> option) =>
        parse.GetValue(option) is { } source ? [RuleSources.Parse(source)] : null;

    private static Option<string?> BaseRefOption() => new("--base-ref")
    {
        Description = "Git revision to compare with, so changes made in Git can be told apart from changes made in the portal. Defaults to HEAD.",
    };

    private static Command Init(CommandContext context)
    {
        var provider = new Option<string>("--provider") { Description = "github, azdo or both.", DefaultValueFactory = _ => "both" };
        provider.AcceptOnlyFromAmong(Scaffolder.Providers);
        var directory = new Option<string>("--dir", "-d") { Description = "Repository folder.", DefaultValueFactory = _ => "." };
        var force = new Option<bool>("--force") { Description = "Replace pipeline files that already exist, to bring them up to date. In sentinel-workbench.yaml, only the settings you give here are changed." };
        var tenant = new Option<string?>("--tenant-id") { Description = "Entra tenant ID." };
        var subscription = new Option<string?>("--subscription-id") { Description = "Azure subscription ID." };
        var resourceGroup = new Option<string?>("--resource-group") { Description = "Resource group of the workspace." };
        var workspace = new Option<string?>("--workspace") { Description = "Log Analytics workspace name." };
        var workspaceId = new Option<string?>("--workspace-id") { Description = "Log Analytics Workspace ID (GUID). Looked up in Azure when you leave it out." };
        var clientId = new Option<string?>("--client-id") { Description = "App registration for desktop sign-in. 'auth setup' creates one." };
        var command = new Command("init", "Create the folder layout, config file and pipelines.") { provider, directory, force, tenant, subscription, resourceGroup, workspace, workspaceId, clientId };
        context.Handle(command, (parse, _) =>
        {
            var config = Scaffolder.ConfigTemplate(
                parse.GetValue(tenant), parse.GetValue(subscription), parse.GetValue(resourceGroup), parse.GetValue(workspace), parse.GetValue(workspaceId), parse.GetValue(clientId));
            var root = Path.GetFullPath(parse.GetValue(directory)!, context.Host.WorkingDirectory);
            var results = Scaffolder.Write(root, Scaffolder.Files(parse.GetValue(provider)!, config, EmbeddedFiles.Template), parse.GetValue(force));
            foreach (var result in results)
            {
                context.Host.Out.WriteLine($"{(result.Written ? "wrote  " : "kept   ")} {result.Path}");
            }

            if (results.Any(r => r is { Written: true, Path: Config.WorkbenchConfig.FileName }))
            {
                context.Host.Out.WriteLine("\nNext: fill in sentinel-workbench.yaml, run 'sentinel-workbench auth doctor', then 'sentinel-workbench gitops pull'.");
            }
            else
            {
                KeepSettings(context.Host, Path.Combine(root, Config.WorkbenchConfig.FileName), parse.GetValue(force),
                [
                    (null, "tenantId", parse.GetValue(tenant)), ("workspace", "subscriptionId", parse.GetValue(subscription)), ("workspace", "resourceGroup", parse.GetValue(resourceGroup)),
                    ("workspace", "name", parse.GetValue(workspace)), ("workspace", "workspaceId", parse.GetValue(workspaceId)), ("auth", "clientId", parse.GetValue(clientId)),
                ]);
            }

            return Task.FromResult(0);
        });
        return command;
    }

    /// <summary>The config file is already there. With --force, the settings that were given are changed in it, and nothing else is.</summary>
    private static void KeepSettings(CliHost host, string path, bool force, (string? Section, string Key, string? Value)[] settings)
    {
        var given = settings.Where(s => s.Value is not null).ToList();
        if (given.Count == 0)
        {
            return;
        }

        var text = force ? TextFile.Read(path) : null;
        foreach (var (section, key, value) in given)
        {
            text = text is null ? null : Config.ConfigEditor.Set(text, section, key, value!);
        }

        var names = string.Join(", ", given.Select(s => s.Section is null ? s.Key : $"{s.Section}.{s.Key}"));
        if (text is not null)
        {
            File.WriteAllText(path, text);
            host.Out.WriteLine($"changed  {names} in {Config.WorkbenchConfig.FileName}");
            return;
        }

        host.Error.WriteLine($"warning: {Config.WorkbenchConfig.FileName} is already here, so {names} was not changed. {(force ? "Its layout is not one this command can change safely, so edit the file." : "Edit the file, or add --force.")}");
    }

    private static Command Pull(CommandContext context)
    {
        var source = SourceOption();
        var dryRun = new Option<bool>("--dry-run") { Description = "List what would be written without writing it." };
        var force = new Option<bool>("--force") { Description = "Also replace files with changes that are not committed to Git. Those changes are lost." };
        var command = new Command("pull", "Save live rules to Git-friendly YAML and .kql files.") { source, dryRun, force };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            var config = Sources(parse, source) is { } only ? workbench.Config with { Sources = only } : workbench.Config;
            var live = await LiveRules.FetchAsync(workbench.Sentinel, workbench.Defender, config.Sources, cancellationToken);
            var uncommitted = parse.GetValue(force) ? UncommittedFiles.None : await UncommittedFiles.FindAsync(context.Host.Processes, config, cancellationToken);
            var results = Puller.Run(config, live, parse.GetValue(dryRun), uncommitted);
            foreach (var result in results.Where(r => r.Outcome != PullOutcome.Unchanged))
            {
                var label = result.Outcome switch { PullOutcome.KeptLocal => "kept", PullOutcome.OnlyInGit => "git only", _ => result.Outcome.ToString().ToLowerInvariant() };
                context.Host.Out.WriteLine($"{label,-9}{result.File}{(result.Note is null ? "" : $"  ({result.Note})")}");
            }

            foreach (var warning in live.Warnings)
            {
                context.Host.Error.WriteLine($"warning: {warning}");
            }

            int Count(PullOutcome outcome) => results.Count(r => r.Outcome == outcome);
            context.Host.Out.WriteLine(
                $"{(parse.GetValue(dryRun) ? "Dry run: " : "")}{Count(PullOutcome.Created)} created, {Count(PullOutcome.Updated)} updated, {Count(PullOutcome.Unchanged)} unchanged, {Count(PullOutcome.KeptLocal)} kept, {Count(PullOutcome.OnlyInGit)} only in Git.");
            return 0;
        });
        return command;
    }

    private static Command Validate(CommandContext context)
    {
        var live = new Option<bool>("--live") { Description = "Also ask the service to compile each query. Needs query access." };
        var command = new Command("validate", "Check every rule file. Exits with 1 if there is an error.") { live };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            var config = workbench.Config;
            var set = RuleRepository.Load(config);
            var findings = RuleValidator.Validate(set).ToList();
            (int, WorkbenchException?) asked = default;
            if (parse.GetValue(live))
            {
                // Nothing new is learnt about a rule that has an error already.
                var broken = findings.Where(f => f.IsError).Select(f => f.File).ToHashSet();
                var questions = set.Rules.Where(r => r.Query is not null && !broken.Contains(r.File!) && !broken.Contains(r.QueryFile ?? "")).Select(r => LiveCheck.Question.Of(r, r.QueryFile ?? r.File!)).ToList();
                asked = await LiveCheck.AskAsync(workbench, questions, findings, cancellationToken);
                findings = [.. findings.OrderBy(f => f.File, StringComparer.Ordinal).ThenBy(f => f.Line)];
            }

            var failed = KqlCommands.Report(context, findings, asked);
            if (config.FilePath is null)
            {
                context.Host.Out.WriteLine($"warning: no {Config.WorkbenchConfig.FileName} was found, so defaults were used.");
            }
            else if (config.HasPlaceholders)
            {
                context.Host.Out.WriteLine($"{Path.GetFileName(config.FilePath)}:1: warning: Replace the all-zero IDs with your own before running plan or apply.");
            }

            foreach (var missing in config.FilePath is null ? [] : RuleRepository.MissingFolders(config))
            {
                context.Host.Out.WriteLine($"warning: {missing}");
            }

            foreach (var (file, version) in PipelineVersions.OlderThan(config.RootDirectory, CliHost.Version))
            {
                context.Host.Out.WriteLine($"note: {file} uses version {version} of this program, and this is {CliHost.Version}. To update it, run 'gitops init --provider {(file.Contains(".github/", StringComparison.Ordinal) ? "github" : "azdo")} --force' and check the difference in Git. If you have changed the file yourself, set SENTINEL_WORKBENCH_VERSION to v{CliHost.Version} there instead.");
            }

            context.Host.Out.WriteLine($"{set.Rules.Count} rules checked. {findings.Count(f => f.IsError)} errors, {findings.Count(f => !f.IsError)} warnings.");
            return failed ? 1 : 0;
        });
        return command;
    }

    private static Command Plan(CommandContext context)
    {
        var format = new Option<string>("--format") { Description = "text, markdown (for pull request comments) or json.", DefaultValueFactory = _ => "text" };
        format.AcceptOnlyFromAmong("text", "markdown", "json");
        var source = SourceOption();
        var baseRef = BaseRefOption();
        var commentFile = new Option<string?>("--comment-file") { Description = "Also write a pull request comment to this file. It is shortened to fit, while the output here is always complete." };
        var commit = new Option<string?>("--comment-commit") { Description = "With --comment-file or --format markdown, say which commit the plan is for. A comment can be older than the last push." };
        var detailed = new Option<bool>("--detailed-exitcode") { Description = "Exit with 2 when there are changes, for scheduled drift checks." };
        var command = new Command("plan", "Show how Git and the tenant differ. Changes nothing.") { format, source, baseRef, commentFile, commit, detailed };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var (plan, _) = await context.Open(parse).PlanAsync(context.Host, parse.GetValue(baseRef), Sources(parse, source), cancellationToken);
            if (parse.GetValue(commentFile) is { } file)
            {
                await File.WriteAllTextAsync(Path.GetFullPath(file, context.Host.WorkingDirectory), PlanRenderer.Markdown(plan, commit: parse.GetValue(commit)), cancellationToken);
            }

            switch (parse.GetValue(format))
            {
                case "json": context.WriteJson(PlanRenderer.Json(plan)); break;
                case "markdown": context.Host.Out.Write(PlanRenderer.Markdown(plan, commit: parse.GetValue(commit))); break;
                default: context.Host.Out.Write(PlanRenderer.Text(plan)); break;
            }

            return parse.GetValue(detailed) && plan.HasChanges ? 2 : 0;
        });
        return command;
    }

    private static Command Apply(CommandContext context)
    {
        var source = SourceOption();
        var baseRef = BaseRefOption();
        var dryRun = new Option<bool>("--dry-run") { Description = "Show what would happen without changing anything." };
        var prune = new Option<bool>("--prune") { Description = "Delete rules that are in the tenant but not in Git. Off by default." };
        var maxPrune = new Option<int>("--max-prune") { Description = "Stop if --prune would delete more rules than this.", DefaultValueFactory = _ => 10 };
        var reenable = new Option<bool>("--reenable-auto-disabled") { Description = "Turn AUTO DISABLED rules back on even if their query and schedule have not changed." };
        var yes = CommandContext.Yes();
        var command = new Command("apply", "Make the tenant match Git.") { source, baseRef, dryRun, prune, maxPrune, reenable, yes };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            var options = new ApplyOptions(parse.GetValue(dryRun), parse.GetValue(prune), parse.GetValue(maxPrune), parse.GetValue(reenable));
            var (plan, desired) = await workbench.PlanAsync(context.Host, parse.GetValue(baseRef), Sources(parse, source), cancellationToken);
            context.Host.Out.Write(PlanRenderer.Text(plan));
            if (!plan.HasChanges)
            {
                return 0;
            }

            Applier.CheckPrune(plan, desired.Rules, options);
            if (!options.DryRun && !context.Host.Confirm(options.Prune ? "Apply these changes, including deletions?" : "Apply these changes?", parse.GetValue(yes)))
            {
                return 1;
            }

            return await ApplyPlan(context, workbench, plan, options, cancellationToken);
        });
        return command;
    }

    /// <summary>Shows what one rule file would change, asks, and makes the change.</summary>
    public static async Task<int> ApplyOne(CommandContext context, Workbench workbench, Plan plan, bool dryRun, bool yes, CancellationToken cancellationToken)
    {
        context.Host.Out.Write(PlanRenderer.Text(plan));
        if (!plan.HasChanges || dryRun)
        {
            return 0;
        }

        var actions = plan.Items.SelectMany(i => i.AutomatedActions).ToList();
        var question = (actions.Count == 0 ? "" : $"This rule acts without an analyst ({string.Join(", ", actions)}). ") + "Apply this change?";

        // Naming one rule on the command line is an explicit request, so an auto-disabled rule is turned back on.
        if (!context.Host.Confirm(question, yes) || await ApplyPlan(context, workbench, plan, new ApplyOptions(ReenableAutoDisabled: true), cancellationToken) != 0)
        {
            return 1;
        }

        foreach (var turnedOn in plan.Items.Where(i => i.Desired is { IsEnabled: true } && i.Live?.Document.IsEnabled != true))
        {
            await RuleCommands.WarnAlsoOn(context, workbench, turnedOn.Desired!, cancellationToken);
        }

        return 0;
    }

    public static async Task<int> ApplyPlan(CommandContext context, Workbench workbench, Plan plan, ApplyOptions options, CancellationToken cancellationToken)
    {
        var output = context.Host.Out;
        output.WriteLine(options.DryRun ? "\nDry run, nothing was changed:" : "\nApplying:");
        var results = new List<ApplyResult>();
        try
        {
            await new Applier(workbench.Sentinel, workbench.Defender, (rule, token) => LiveCheck.RequireWorkingAsync(workbench, rule, token)).RunAsync(plan, options, result =>
            {
                results.Add(result);
                output.WriteLine($"  {result.Outcome.ToString().ToLowerInvariant(),-8} {result.Item.Source.Key(),-9} {Text.Printable(result.Item.DisplayName)}{(result.Detail is null ? "" : ": " + Text.Printable(result.Detail))}");
            }, cancellationToken);
        }
        catch (OperationCanceledException ex) when (!options.DryRun)
        {
            // With Ctrl+C, or because the job of a pipeline was cancelled. A request that was sent cannot be taken back.
            var all = plan.Changes.ToList();
            var made = results.Count(r => r.Outcome is ApplyOutcome.Created or ApplyOutcome.Updated or ApplyOutcome.Deleted);
            throw new WorkbenchException($"Stopped after {made:N0} of {all.Count:N0} {(all.Count == 1 ? "change" : "changes")}." +
                (results.Count < all.Count ? $" The change to '{all[results.Count].DisplayName}' was on its way, and may have been made too." : ""), ex,
                "Run the same command again. It compares first, and only makes the changes that are left.");
        }

        output.WriteLine(string.Join(", ", Enum.GetValues<ApplyOutcome>().Select(o => $"{results.Count(r => r.Outcome == o)} {o.ToString().ToLowerInvariant()}")) + ".");
        return results.Any(r => r.Outcome == ApplyOutcome.Failed) ? 1 : 0;
    }
}
