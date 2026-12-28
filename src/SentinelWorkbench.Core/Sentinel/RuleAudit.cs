using System.Globalization;
using SentinelWorkbench.Common;
using SentinelWorkbench.Kql;

namespace SentinelWorkbench.Sentinel;

/// <summary>The last change that somebody made to a rule in the tenant.</summary>
/// <param name="By">A person or an application, or null when that is not known.</param>
public sealed record RuleChange(DateTimeOffset At, string? By, bool IsDeletion = false)
{
    public override string ToString() =>
        $"{(IsDeletion ? "Deleted" : "Last changed")} in the tenant on {At.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)} UTC{(string.IsNullOrWhiteSpace(By) ? "" : $" by {By.Trim()}")}.";
}

/// <summary>
/// Who changed or deleted Sentinel rules, which ARM does not say. Sentinel keeps a record of that in the workspace when
/// "Auditing and health monitoring" is on: https://learn.microsoft.com/azure/sentinel/audit-table-reference.
/// </summary>
public static class RuleAudit
{
    private static readonly TimeSpan Period = TimeSpan.FromDays(30);

    /// <summary>It is only an extra, so nobody should have to wait long for it.</summary>
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    private const string Delete = "Microsoft.SecurityInsights/alertRules/Delete";

    private const string Query = $"""
        _SentinelAudit()
        | where OperationName in~ ("Microsoft.SecurityInsights/alertRules/Write", "{Delete}") and Status =~ "Success"
        | extend RuleId = tolower(tostring(split(SentinelResourceId, "/")[-1])), Caller = tostring(ExtendedProperties["CallerName"])
        | summarize arg_max(TimeGenerated, OperationName, Caller) by RuleId
        """;

    /// <summary>The last recorded change of each rule by its ID. Empty when there is no record, or it cannot be read.</summary>
    public static async Task<IReadOnlyDictionary<string, RuleChange>> ReadAsync(KqlClient kql, CancellationToken cancellationToken)
    {
        var changes = new Dictionary<string, RuleChange>(StringComparer.OrdinalIgnoreCase);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(Patience);
        try
        {
            var result = await kql.RunAsync(KqlEngine.LogAnalytics, Query, Period, deadline.Token);
            foreach (var row in result.Rows)
            {
                var cells = result.Columns.Zip(row).ToDictionary(c => c.First.Name, c => KqlCells.Text(c.Second));
                if (DateTimeOffset.TryParse(cells.GetValueOrDefault("TimeGenerated"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time))
                {
                    changes[cells.GetValueOrDefault("RuleId", "")] = new(time, cells.GetValueOrDefault("Caller"), Delete.Equals(cells.GetValueOrDefault("OperationName"), StringComparison.OrdinalIgnoreCase));
                }
            }
        }
        catch (Exception ex) when (ex is WorkbenchException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            // Not turned on, or no access to the logs. The plan is complete without it.
        }

        return changes;
    }
}
