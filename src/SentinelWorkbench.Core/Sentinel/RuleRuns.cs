using System.Globalization;
using System.Net;
using SentinelWorkbench.Common;
using SentinelWorkbench.Http;
using SentinelWorkbench.Kql;

namespace SentinelWorkbench.Sentinel;

/// <summary>How the runs of one rule went.</summary>
/// <param name="Missed">Time windows that no run ever searched, because every try failed.</param>
/// <param name="Problem">Why the last run that failed did so.</param>
/// <param name="Dropped">Entities that alerts lack because their mapping did not fit.</param>
public sealed record RuleRun(string RuleId, DateTimeOffset First, DateTimeOffset? LastSuccess, DateTimeOffset? LastFailure, DateTimeOffset? LastMissed, long Missed, string? Problem, long Dropped);

/// <param name="Warning">Why the runs are not known, or not all of them. Null when they are.</param>
public sealed record RuleRunList(IReadOnlyList<RuleRun> Runs, string? Warning);

/// <summary>
/// Finds rules that are on but whose runs fail. Sentinel turns a rule off after many errors of a lasting kind, such as a missing
/// table, and never for one that may pass, such as a timeout. It can keep a record of each run in the workspace:
/// https://learn.microsoft.com/azure/sentinel/monitor-analytics-rule-integrity and
/// https://learn.microsoft.com/azure/sentinel/troubleshoot-analytics-rules.
/// </summary>
public static class RuleRuns
{
    /// <summary>Sentinel tries a scheduled run six times on the same time window, and then goes on with the next one.</summary>
    private const int Tries = 6;

    /// <summary>For an NRT rule the next run, a minute later, also covers a window that failed. That goes on for an hour.</summary>
    private static readonly TimeSpan NrtRetries = TimeSpan.FromHours(1);

    private static readonly string Query = $"""
        _SentinelHealth()
        | where SentinelResourceType =~ "Analytics Rule"
        | where Reason != "The analytics rule is disabled and was not executed."
        | extend RuleId = tolower(tostring(split(SentinelResourceId, "/")[-1])), Window = tostring(ExtendedProperties["QueryStartTimeUTC"]), Worked = Status =~ "Success"
        | extend FailedAt = iff(Worked, datetime(null), TimeGenerated)
        | summarize First = min(TimeGenerated), Successes = countif(Worked), Failures = countif(not(Worked)), LastSuccess = maxif(TimeGenerated, Worked), arg_max(FailedAt, Description), Dropped = sum(tolong(ExtendedProperties["EntitiesDroppedDueToMappingIssuesAmount"])) by RuleId, Window
        | extend IsMissed = Successes == 0 and Failures >= {Tries}
        | summarize First = min(First), LastSuccess = max(LastSuccess), LastMissed = maxif(FailedAt, IsMissed), Missed = countif(IsMissed), Dropped = sum(Dropped), arg_max(FailedAt, Description) by RuleId
        """;

    public static async Task<RuleRunList> ReadAsync(KqlClient kql, TimeSpan period, CancellationToken cancellationToken)
    {
        const string TurnOn = "Sentinel only keeps such records once 'Auditing and health monitoring' is turned on in its settings, and starts from then.";
        try
        {
            var result = await kql.RunAsync(KqlEngine.LogAnalytics, Query, period, cancellationToken);
            if (result.IsPartial)
            {
                // A rule that is missing may have run, and one whose errors are here may work again.
                return new([], $"Only a part of the records of rule runs could be read, so nothing is concluded from them. Try a shorter period. {result.Warning}");
            }

            return new([.. result.Rows.Select(r => Read(result.Columns, r))],
                result.Rows.Count == 0 ? $"There is no record of any rule run in the last {KqlLookback.Describe(period)}. {TurnOn}" : result.Warning);
        }
        catch (ApiException ex) when (ex.Status == HttpStatusCode.BadRequest)
        {
            // The table is only created with the first record.
            return new([], $"The records of rule runs could not be read. {TurnOn} Log Analytics said: {ex.ApiMessage}");
        }
        catch (WorkbenchException ex)
        {
            return new([], $"The records of rule runs could not be read. {ex.Message}{(ex.Fix is null ? "" : " " + ex.Fix)}");
        }
    }

    /// <summary>What is wrong with the runs of rules that are on.</summary>
    public static IReadOnlyList<HealthIssue> Check(IEnumerable<AlertRule> rules, IReadOnlyList<RuleRun> runs, TimeSpan period, DateTimeOffset now)
    {
        var issues = new List<HealthIssue>();
        var known = runs.ToDictionary(r => r.RuleId, StringComparer.OrdinalIgnoreCase);
        foreach (var rule in rules.Where(r => r.Enabled && RuleKinds.HasQuery(r.Kind)))
        {
            void Add(HealthLevel level, string issue, string detail) => issues.Add(new(rule.Id, rule.CleanDisplayName, rule.Kind, level, issue, detail));

            if (!known.TryGetValue(rule.Id, out var run))
            {
                if (ShouldHaveRun(rule, runs, now))
                {
                    Add(HealthLevel.Warning, "No runs recorded", $"This rule is on, but Sentinel has no record that it ran in the last {KqlLookback.Describe(period)}, while it has for others.");
                }

                continue;
            }

            var reason = string.IsNullOrWhiteSpace(run.Problem) ? "" : $" The last error was: {run.Problem.Trim()}";
            if (HasStopped(rule, run))
            {
                Add(HealthLevel.Critical, "Runs are failing",
                    $"{(run.LastSuccess is { } last ? $"No run has worked since {Time(last)}" : $"No run has worked in the last {KqlLookback.Describe(period)}")}, so this rule detects nothing although it is on.{reason}");
            }
            else if (rule.Kind == RuleKinds.Scheduled && run.Missed > 0)
            {
                var since = run.LastSuccess > run.LastMissed ? "Its runs work again." : "The rule was changed after that and has not run without an error yet.";
                Add(HealthLevel.Warning, "Missed time windows",
                    $"{(run.Missed == 1 ? "1 time window was" : $"{run.Missed:N0} time windows were")} never searched in the last {KqlLookback.Describe(period)}, because all {Tries} tries failed. The last one was at {Time(run.LastMissed!.Value)}. {since}{reason}");
            }

            if (run.Dropped > 0)
            {
                Add(HealthLevel.Info, "Entities left out", $"Alerts of the last {KqlLookback.Describe(period)} lack {run.Dropped:N0} {(run.Dropped == 1 ? "entity" : "entities")}, because what the query returned did not fit the entity mapping.");
            }
        }

        return issues;

        static string Time(DateTimeOffset time) => time.UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + " UTC";
    }

    /// <summary>Not when somebody changed the rule after its last error, because that may have been the repair.</summary>
    private static bool HasStopped(AlertRule rule, RuleRun run) => !(rule.LastModified > run.LastFailure) && (rule.Kind == RuleKinds.Nrt
        ? run.LastFailure - (run.LastSuccess ?? run.First) >= NrtRetries
        : run.LastMissed is { } missed && !(run.LastSuccess > missed));

    /// <summary>Only when it had the time for two runs since the first record and since its last change, because it may have been off until then.</summary>
    private static bool ShouldHaveRun(AlertRule rule, IReadOnlyList<RuleRun> runs, DateTimeOffset now)
    {
        if (runs.Count == 0 || rule.LastModified is not { } changed)
        {
            return false;
        }

        var frequency = rule.Kind == RuleKinds.Nrt ? TimeSpan.FromMinutes(1) : Durations.TryParseIso(rule.Properties.Str("queryFrequency"), out var set) ? set : TimeSpan.MaxValue / 4;
        var first = runs.Min(r => r.First);
        return now - (changed > first ? changed : first) > (2 * frequency) + TimeSpan.FromHours(1);
    }

    private static RuleRun Read(IReadOnlyList<KqlColumn> columns, System.Text.Json.Nodes.JsonNode?[] row)
    {
        var cells = columns.Zip(row).ToDictionary(c => c.First.Name, c => KqlCells.Text(c.Second));
        return new(cells.GetValueOrDefault("RuleId", ""), Time("First") ?? default, Time("LastSuccess"), Time("FailedAt"), Time("LastMissed"), Count("Missed"), cells.GetValueOrDefault("Description"), Count("Dropped"));

        DateTimeOffset? Time(string name) => DateTimeOffset.TryParse(cells.GetValueOrDefault(name), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var time) ? time : null;
        long Count(string name) => long.TryParse(cells.GetValueOrDefault(name), CultureInfo.InvariantCulture, out var count) ? count : 0;
    }
}
