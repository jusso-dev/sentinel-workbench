using System.Net;
using SentinelWorkbench.Cli.Commands;
using SentinelWorkbench.Common;
using SentinelWorkbench.Defender;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Http;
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
    /// about the query. The second value then says so.
    /// </summary>
    public static async Task<(IReadOnlyList<string> Problems, string? Unchecked)> ProblemsAsync(Workbench workbench, RuleDocument rule, CancellationToken cancellationToken)
    {
        if (rule.Query is not { } query)
        {
            return ([], null);
        }

        var findings = new List<Finding>();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            var question = Question.Of(rule, "");
            KqlCommands.AddAnswer(question, await workbench.Kql.DryRunAsync(question.Engine, query, deadline.Token), null, findings);
        }
        catch (ApiException ex) when (ex.Status == HttpStatusCode.BadRequest)
        {
            return ([KqlCommands.Rejected(ex)], null);
        }
        catch (Exception ex) when (ex is WorkbenchException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            return ([], $"Whether its query works now was not checked. {(ex is WorkbenchException ? ex.Message : "The service did not answer in time.")}");
        }

        return ([.. findings.Where(f => f.IsError).Select(f => f.Message)], null);
    }

    /// <param name="File">Where the query is, for findings.</param>
    /// <param name="Rule">The rule it belongs to, or null for a query by itself.</param>
    public sealed record Question(KqlEngine Engine, string Query, string File, RuleDocument? Rule)
    {
        public static Question Of(RuleDocument rule, string file) => new(rule.Source == RuleSource.Sentinel ? KqlEngine.LogAnalytics : KqlEngine.Hunting, rule.Query!, file, rule);
    }

    /// <summary>
    /// Has the service compile many queries, and adds what is wrong to the findings. A query that takes too long, or that only
    /// this once got no answer, is a finding of its own. When no other could be answered either, the rest is left out.
    /// </summary>
    /// <returns>How many queries were not checked, and why. Whoever calls this has to report it, after the findings.</returns>
    public static async Task<(int Unchecked, WorkbenchException? Reason)> AskAsync(Workbench workbench, IReadOnlyList<Question> questions, List<Finding> findings, CancellationToken cancellationToken)
    {
        var answers = new (KqlResult? Result, WorkbenchException? Problem)[questions.Count];
        await Task.WhenAll(
            // Log Analytics runs five queries at a time for one person, which leaves one for whoever is waiting for this:
            // https://learn.microsoft.com/azure/azure-monitor/fundamentals/service-limits#user-query-throttling.
            AskEngineAsync(KqlEngine.LogAnalytics, atOnce: 4),
            // Advanced hunting counts calls and processor time for the whole tenant.
            AskEngineAsync(KqlEngine.Hunting, atOnce: 1));

        // In order, because an answer can also take back a guess that was made without the service.
        for (var i = 0; i < questions.Count; i++)
        {
            KqlCommands.AddAnswer(questions[i], answers[i].Result, answers[i].Problem is { } problem && !StopsAll(problem) ? problem : null, findings);
        }

        var missing = answers.Count(a => a.Result is null && (a.Problem is null || StopsAll(a.Problem)));
        return (missing, answers.Select(a => a.Problem).FirstOrDefault(p => p is not null && StopsAll(p)));

        async Task AskEngineAsync(KqlEngine engine, int atOnce)
        {
            var stopped = false;
            await Parallel.ForEachAsync(Enumerable.Range(0, questions.Count).Where(i => questions[i].Engine == engine),
                new ParallelOptions { MaxDegreeOfParallelism = atOnce, CancellationToken = cancellationToken }, async (i, token) =>
                {
                    if (Volatile.Read(ref stopped))
                    {
                        return;
                    }

                    try
                    {
                        answers[i].Result = await workbench.Kql.DryRunAsync(engine, questions[i].Query, token);
                    }
                    catch (WorkbenchException ex)
                    {
                        answers[i].Problem = ex;
                        if (StopsAll(ex))
                        {
                            Volatile.Write(ref stopped, true);
                        }
                    }
                });
        }
    }

    /// <summary>True for a missing role, a failed sign-in, no connection, or a service that keeps asking to slow down. It is about one query when that was refused or took too long.</summary>
    private static bool StopsAll(WorkbenchException ex) =>
        ex is ApiException api ? api.IsAccessDenied || api.Status == HttpStatusCode.TooManyRequests : ex.InnerException is not (ApiException or OperationCanceledException);

    /// <returns>The rule, and why its query was not checked before it came back on, or null.</returns>
    public static async Task<(AlertRule Rule, string? Unchecked)> SetSentinelAsync(Workbench workbench, string id, bool enabled, CancellationToken cancellationToken)
    {
        string? unread = null;
        if (enabled && await workbench.Sentinel.GetAsync(id, cancellationToken) is { IsAutoDisabled: true } rule)
        {
            unread = await RequireWorkingAsync(workbench, RuleDocument.From(rule), cancellationToken);
        }

        return (await workbench.Sentinel.SetEnabledAsync(id, enabled, cancellationToken), unread);
    }

    /// <inheritdoc cref="SetSentinelAsync"/>
    public static async Task<(DetectionRule Rule, string? Unchecked)> SetDefenderAsync(Workbench workbench, string id, bool enabled, CancellationToken cancellationToken)
    {
        string? unread = null;
        if (enabled && await workbench.Defender.GetAsync(id, cancellationToken) is { IsAutoDisabled: true } rule)
        {
            unread = await RequireWorkingAsync(workbench, RuleDocument.From(rule), cancellationToken);
        }

        return (await workbench.Defender.SetEnabledAsync(id, enabled, cancellationToken), unread);
    }

    /// <summary>
    /// The rule of the other product that looks for the same as this one and is on as well, or null. This is only advice, so
    /// nobody has to wait long for it, and nothing fails without access to the other product.
    /// </summary>
    public static async Task<RuleDocument?> AlsoOnAsync(Workbench workbench, RuleDocument rule, CancellationToken cancellationToken)
    {
        if (!rule.IsEnabled)
        {
            return null;
        }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            return new Twins(rule.Source == RuleSource.Sentinel
                ? [.. (await workbench.Defender.ListAsync(deadline.Token)).Select(RuleDocument.From)]
                : [.. (await workbench.Sentinel.ListAsync(deadline.Token)).Rules.Select(RuleDocument.From)]).Of(rule);
        }
        catch (Exception ex) when (ex is WorkbenchException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            return null;
        }
    }

    /// <summary>A rule that was turned off for failing would only fail again, while its status says that it is detecting.</summary>
    /// <returns>Why that could not be checked, or null.</returns>
    public static async Task<string?> RequireWorkingAsync(Workbench workbench, RuleDocument rule, CancellationToken cancellationToken)
    {
        var (problems, unread) = await ProblemsAsync(workbench, WithoutAlertText(rule), cancellationToken);
        if (problems.Count > 0)
        {
            throw new WorkbenchException($"'{Text.Printable(rule.DisplayName)}' was not turned on. {(rule.Source == RuleSource.Sentinel ? "Sentinel" : "Defender")} turned it off because it kept failing, and its query still does not work. {string.Join(' ', problems)}",
                fix: "Correct the query first, on the rule's page or in its file.");
        }

        return unread;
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
