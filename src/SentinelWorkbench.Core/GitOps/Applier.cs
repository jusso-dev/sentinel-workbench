using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Defender;
using SentinelWorkbench.Diagnostics;
using SentinelWorkbench.Http;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.GitOps;

public sealed record ApplyOptions(bool DryRun = false, bool Prune = false, int MaxPrune = 10, bool ReenableAutoDisabled = false);

public enum ApplyOutcome
{
    Created,
    Updated,
    Deleted,
    Skipped,
    Failed,
}

public sealed record ApplyResult(PlanItem Item, ApplyOutcome Outcome, string? Detail = null);

/// <param name="requireWorking">Throws when the query of a rule does not work, and says why when that could not be checked. Asked before a rule that Microsoft turned off is turned back on.</param>
public sealed class Applier(SentinelClient sentinel, DefenderClient defender, Func<RuleDocument, CancellationToken, Task<string?>>? requireWorking = null)
{
    /// <summary>Checks the blast radius before anything is written. Throws when a prune looks like a mistake.</summary>
    public static void CheckPrune(Plan plan, IReadOnlyList<RuleDocument> desired, ApplyOptions options)
    {
        if (!options.Prune)
        {
            return;
        }

        var doomed = plan.Items.Where(IsPrunable).ToList();
        foreach (var source in doomed.Select(i => i.Source).Distinct())
        {
            if (!desired.Any(r => r.Source == source))
            {
                throw new WorkbenchException($"Refusing to prune: Git has no {source.Key()} rules, so this would delete every one in the tenant. Check the folder path, or run 'gitops pull' first.");
            }
        }

        if (doomed.Count > options.MaxPrune)
        {
            throw new WorkbenchException($"Refusing to prune: {doomed.Count} rules would be deleted and the limit is {options.MaxPrune}. Raise it with --max-prune if this is intended.");
        }
    }

    public async Task<IReadOnlyList<ApplyResult>> RunAsync(Plan plan, ApplyOptions options, Action<ApplyResult>? progress, CancellationToken cancellationToken)
    {
        var results = new List<ApplyResult>();
        var advice = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in plan.Changes)
        {
            ApplyResult result;
            try
            {
                result = await ApplyAsync(item, options, cancellationToken);
            }
            catch (WorkbenchException ex)
            {
                // Carry on, so one bad rule does not block the others. The command still exits with an error.
                var fix = ex is ApiException api && AccessDiagnosis.For(api) is { } diagnosis ? diagnosis.Fix : ex.Fix;
                
                // Without a role, every rule fails for the same reason.
                result = new(item, ApplyOutcome.Failed, fix is null ? ex.Message : $"{ex.Message} {(advice.Add(fix) ? fix : "See the advice above.")}");
            }

            results.Add(result);
            progress?.Invoke(result);
        }

        return results;
    }

    private static bool IsPrunable(PlanItem item) =>
        item.Change is ChangeKind.Deleted or ChangeKind.Unmanaged && !RuleKinds.IsTemplateManaged(item.RuleKind ?? "");

    private async Task<ApplyResult> ApplyAsync(PlanItem item, ApplyOptions options, CancellationToken cancellationToken)
    {
        string? unread = null;
        switch (item.Change)
        {
            case ChangeKind.Deleted or ChangeKind.Unmanaged:
                if (!IsPrunable(item))
                {
                    return new(item, ApplyOutcome.Skipped, $"{item.RuleKind} rules are managed by Microsoft and are never pruned.");
                }

                if (!options.Prune)
                {
                    return new(item, ApplyOutcome.Skipped, "Not in Git. Use --prune to delete it.");
                }

                if (!options.DryRun)
                {
                    await (item.Source == RuleSource.Sentinel
                        ? sentinel.DeleteAsync(item.Id, item.RuleKind!, cancellationToken)
                        : defender.DeleteAsync(item.Id, cancellationToken));
                }

                return new(item, ApplyOutcome.Deleted);

            case ChangeKind.AutoDisabled when !item.CanBeRepair && !options.ReenableAutoDisabled:
                return new(item, ApplyOutcome.Skipped, item.Note);

            // A dry run asks too, because this only reads and decides what would happen.
            case ChangeKind.AutoDisabled when item.Desired!.IsEnabled && requireWorking is not null:
                unread = await requireWorking(item.Desired, cancellationToken);
                break;
        }

        var detail = options.DryRun ? null : await WriteAsync(item, cancellationToken);
        return new(item, item.Change == ChangeKind.Added ? ApplyOutcome.Created : ApplyOutcome.Updated, unread is null || detail is null ? unread ?? detail : $"{unread} {detail}");
    }

    /// <summary>Returns anything the user should know about a write that went through.</summary>
    private async Task<string?> WriteAsync(PlanItem item, CancellationToken cancellationToken)
    {
        var rule = item.Desired!;
        var payload = rule.ToPayload();
        if (rule.Source == RuleSource.Sentinel)
        {
            await sentinel.PutAsync(rule.Id, rule.Kind!, payload, item.Live?.Etag, cancellationToken);
        }
        else if (item.Change == ChangeKind.Added)
        {
            await defender.CreateAsync(payload, cancellationToken);
        }
        else
        {
            // PATCH keeps anything left out, so a description removed in Git has to be cleared explicitly.
            if (item.Live!.Document.Body.ContainsKey("description"))
            {
                payload.TryAdd("description", "");
            }

            await CheckUnchangedAsync(item.Live, cancellationToken);
            return CheckRemoved(rule, await defender.UpdateAsync(rule.Id, payload, cancellationToken));
        }

        return null;
    }

    /// <summary>
    /// Microsoft says that settings left out of an update keep their value, and does not say whether that includes the parts
    /// of detectionAction. The answer holds the whole detection, so look there for settings the file no longer has.
    /// </summary>
    private static string? CheckRemoved(RuleDocument desired, DetectionRule updated)
    {
        if (!updated.Raw.ContainsKey("id"))
        {
            return null;
        }

        const string Actions = "detectionAction.automatedActions.";
        var kept = RuleCanonical.Compare(RuleDocument.From(updated), desired).Where(f => f.Desired is null).Select(f => f.Path).ToList();
        var actions = kept.Where(p => p.StartsWith(Actions, StringComparison.Ordinal)).Select(p => p[Actions.Length..]).ToList();
        return actions.Count > 0
            ? throw new WorkbenchException($"Defender saved the update, but the detection still has response actions that are not in the file: {string.Join(", ", actions)}. Remove them in the Defender portal.")
            : kept.Count == 0 ? null : $"Defender kept settings that are not in the file: {string.Join(", ", kept)}.";
    }

    /// <summary>
    /// Sentinel rejects a stale write by its etag. Graph has nothing similar, so the detection is read again just before
    /// it is written. Both the time and the content must differ, so a rule that was saved with no change still applies.
    /// </summary>
    private async Task CheckUnchangedAsync(LiveRule planned, CancellationToken cancellationToken)
    {
        var current = await defender.GetAsync(planned.Document.Id, cancellationToken);
        if (current.LastModified != planned.LastModified && !(current.IsAutoDisabled == planned.AutoDisabled && RuleCanonical.AreEqual(RuleDocument.From(current), planned.Document)))
        {
            throw new RuleChangedException(current.DisplayName);
        }
    }
}
