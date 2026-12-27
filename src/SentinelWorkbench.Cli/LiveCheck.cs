using SentinelWorkbench.Cli.Commands;
using SentinelWorkbench.Common;
using SentinelWorkbench.Defender;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Kql;
using SentinelWorkbench.Output;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Cli;

/// <summary>Asks Log Analytics or Defender whether a rule's query works, before a change that depends on it.</summary>
internal static class LiveCheck
{
    /// <summary>
    /// What the service finds wrong with a rule's query, without fetching rows. It knows its tables and what they return. Nothing
    /// is found when it cannot be asked, such as for someone who may change rules but not run queries, because that says nothing
    /// about the query.
    /// </summary>
    public static async Task<IReadOnlyList<string>> ProblemsAsync(Workbench workbench, RuleDocument rule, CancellationToken cancellationToken)
    {
        if (rule.Query is not { } query)
        {
            return [];
        }

        var findings = new List<Finding>();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            await KqlCommands.DryRun(workbench, rule.Source == RuleSource.Sentinel ? KqlEngine.LogAnalytics : KqlEngine.Hunting, query, "", rule, findings, deadline.Token);
        }
        catch (Exception ex) when (ex is WorkbenchException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            return [];
        }

        return [.. findings.Where(f => f.IsError).Select(f => f.Message)];
    }

    public static async Task<AlertRule> SetSentinelAsync(Workbench workbench, string id, bool enabled, CancellationToken cancellationToken)
    {
        if (enabled && await workbench.Sentinel.GetAsync(id, cancellationToken) is { IsAutoDisabled: true } rule)
        {
            await RequireWorkingAsync(workbench, RuleDocument.From(rule), cancellationToken);
        }

        return await workbench.Sentinel.SetEnabledAsync(id, enabled, cancellationToken);
    }

    public static async Task<DetectionRule> SetDefenderAsync(Workbench workbench, string id, bool enabled, CancellationToken cancellationToken)
    {
        if (enabled && await workbench.Defender.GetAsync(id, cancellationToken) is { IsAutoDisabled: true } rule)
        {
            await RequireWorkingAsync(workbench, RuleDocument.From(rule), cancellationToken);
        }

        return await workbench.Defender.SetEnabledAsync(id, enabled, cancellationToken);
    }

    /// <summary>A rule that was turned off for failing would only fail again, while its status says that it is detecting.</summary>
    public static async Task RequireWorkingAsync(Workbench workbench, RuleDocument rule, CancellationToken cancellationToken)
    {
        if (await ProblemsAsync(workbench, WithoutAlertText(rule), cancellationToken) is { Count: > 0 } problems)
        {
            throw new WorkbenchException($"'{Text.Printable(rule.DisplayName)}' was not turned on. {(rule.Source == RuleSource.Sentinel ? "Sentinel" : "Defender")} turned it off because it kept failing, and its query still does not work. {string.Join(' ', problems)}",
                fix: "Correct the query first, on the rule's page or in its file.");
        }
    }

    /// <summary>A rule still runs when a column for its alert text or a response action is missing, so that is no reason to keep it off.</summary>
    private static RuleDocument WithoutAlertText(RuleDocument rule)
    {
        var body = rule.Body.CloneObject();
        body.Remove("alertDetailsOverride");
        body.Obj("detectionAction")?.Remove("automatedActions");
        foreach (var name in new[] { "title", "description", "customDetails" })
        {
            body.Obj("detectionAction", "alertTemplate")?.Remove(name);
        }

        return rule with { Body = body };
    }
}
