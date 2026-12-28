using SentinelWorkbench.Common;
using SentinelWorkbench.Kql;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.GitOps;

/// <summary>Works out what a rule would do with the result of its query, so it can be tried before it is deployed.</summary>
public static class RuleTrigger
{
    /// <summary>
    /// The time a rule reads each time it runs. Null when it has none of its own: an NRT or continuous rule looks at events as
    /// they arrive, and for a custom detection over Sentinel's tables Graph v1.0 does not say.
    /// </summary>
    public static TimeSpan? Window(RuleDocument rule)
    {
        if (rule.Source == RuleSource.Sentinel)
        {
            return rule.Kind == RuleKinds.Scheduled && Durations.TryParseIso(rule.Body.Str("queryPeriod"), out var period) ? period : null;
        }

        return Durations.TryParseIso(rule.Body.Str("schedule", "frequency"), out var frequency) && rule.Query is { } query
            ? RuleValidator.DefenderLookback(frequency, KqlAnalysis.Run(query)) : null;
    }

    /// <summary>
    /// The most alerts from one run, for scheduled rules (https://learn.microsoft.com/azure/sentinel/scheduled-rules-overview) and
    /// for custom detections (https://learn.microsoft.com/defender-xdr/custom-detection-rules).
    /// </summary>
    private const int MostAlerts = 150;

    /// <summary>How many alerts one run raises for this many rows, when that is not simply one. Null when there is nothing to add.</summary>
    public static string? Volume(RuleDocument rule, int rows)
    {
        if (rule.Source == RuleSource.Defender)
        {
            return rows > MostAlerts ? $"One run raises {MostAlerts} alerts at most, so some of these rows would not get one. Narrow the query down first." : null;
        }

        if (rule.Kind != RuleKinds.Scheduled || rule.Body.Str("eventGroupingSettings", "aggregationKind") != "AlertPerResult" || rows < 2)
        {
            return null;
        }

        return rows <= MostAlerts ? $"Each row gets an alert of its own, so that is {rows:N0} alerts."
            : $"One run raises {MostAlerts} alerts at most: one for each of the first {MostAlerts - 1} rows, and a last one that sums up all {rows:N0}. Narrow the query down first.";
    }

    public static bool IsContinuous(RuleDocument rule) => rule.Kind == RuleKinds.Nrt || rule.Body.Str("schedule", "frequency") == "PT0S";

    /// <summary>Whether this many rows raise an alert, and why. Only scheduled Sentinel rules have a threshold.</summary>
    public static (bool Alerts, string Reason) Judge(RuleDocument rule, int rows)
    {
        var threshold = rule.Body.Int("triggerThreshold") ?? 0;
        return (rule.Kind == RuleKinds.Scheduled ? rule.Body.Str("triggerOperator") : null) switch
        {
            "LessThan" => (rows < threshold, $"It alerts on fewer than {threshold:N0} rows."),
            "Equal" => (rows == threshold, $"It alerts on exactly {threshold:N0} rows."),
            "NotEqual" => (rows != threshold, $"It alerts on any number of rows other than {threshold:N0}."),
            _ when threshold > 0 && rule.Kind == RuleKinds.Scheduled => (rows > threshold, $"It alerts on more than {threshold:N0} rows."),
            _ => (rows > 0, "It alerts on any row."),
        };
    }
}
