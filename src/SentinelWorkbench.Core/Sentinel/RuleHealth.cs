using SentinelWorkbench.Common;
using SentinelWorkbench.Defender;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Kql;

namespace SentinelWorkbench.Sentinel;

public enum HealthLevel
{
    Critical,
    Warning,
    Info,
}

public sealed record HealthIssue(string RuleId, string RuleName, string Kind, HealthLevel Level, string Issue, string Detail);

/// <summary>Finds rules that are not detecting anything, or that behave differently in the Defender portal.</summary>
public static class RuleHealth
{
    public static IReadOnlyList<HealthIssue> Check(IEnumerable<AlertRule> rules)
    {
        var issues = new List<HealthIssue>();
        foreach (var rule in rules)
        {
            void Add(HealthLevel level, string issue, string detail) =>
                issues.Add(new(rule.Id, rule.CleanDisplayName, rule.Kind, level, issue, detail));

            if (rule.IsAutoDisabled)
            {
                Add(HealthLevel.Critical, "AUTO DISABLED",
                    $"Sentinel turned this rule off after repeated permanent failures. {rule.Properties.Str("description")?.Trim()}".TrimEnd());
            }
            else if (!rule.Enabled && RuleKinds.HasQuery(rule.Kind))
            {
                Add(HealthLevel.Warning, "Disabled", "This rule is off and creates no alerts.");
            }
            else if (!rule.Enabled && rule.Kind == RuleKinds.Fusion)
            {
                Add(HealthLevel.Info, "Fusion is off", "Expected once a workspace is onboarded to Defender, where the XDR correlation engine replaces Fusion.");
            }

            if (rule.Kind == RuleKinds.IncidentCreation && rule.Enabled)
            {
                Add(HealthLevel.Info, "Not supported in the Defender portal", "Microsoft incident creation rules are deactivated when the workspace is onboarded.");
            }

            if (RuleKinds.HasQuery(rule.Kind))
            {
                CheckQueryRule(rule, Add);
            }
        }

        return Sorted(issues);
    }

    /// <summary>The same for custom detections. Graph v1.0 says whether Defender turned one off, but not why or how its last run went.</summary>
    public static IReadOnlyList<HealthIssue> Check(IEnumerable<DetectionRule> rules)
    {
        var issues = new List<HealthIssue>();
        foreach (var rule in rules)
        {
            void Add(HealthLevel level, string issue, string detail) => issues.Add(new(rule.Id, rule.DisplayName, "", level, issue, detail));

            if (rule.IsAutoDisabled)
            {
                Add(HealthLevel.Critical, "AUTO DISABLED", "Defender turned this rule off, so it creates no alerts. Check that its query still works, then turn it back on.");
            }
            else if (rule.Status == DetectionRule.Disabled)
            {
                Add(HealthLevel.Warning, "Disabled", "This rule is off and creates no alerts.");
            }

            if (string.IsNullOrWhiteSpace(rule.Query))
            {
                Add(HealthLevel.Critical, "No query", "The rule has no KQL query.");
            }

            issues.AddRange(Problems(rule));
            if (rule.Raw.Obj("detectionAction", "alertTemplate", "entityMappings") is not { Count: > 0 })
            {
                Add(HealthLevel.Info, "No entity mappings", NoEntities);
            }
        }

        return Sorted(issues);
    }

    public static IReadOnlyList<HealthIssue> Sorted(IEnumerable<HealthIssue> issues) =>
        [.. issues.OrderBy(i => i.Level).ThenBy(i => i.RuleName, StringComparer.OrdinalIgnoreCase)];

    private const string NoEntities = "Alerts carry no entities, which weakens correlation and investigation.";

    /// <summary>What can stop a rule from detecting while it looks fine. Whether it is on is left out, because its status says that.</summary>
    public static IReadOnlyList<HealthIssue> Problems(AlertRule rule)
    {
        var issues = new List<HealthIssue>();
        if (RuleKinds.HasQuery(rule.Kind))
        {
            CheckQueryRule(rule, (level, issue, detail) => issues.Add(new(rule.Id, rule.CleanDisplayName, rule.Kind, level, issue, detail)));
        }

        return [.. issues.Where(i => i.Level != HealthLevel.Info)];
    }

    public static IReadOnlyList<HealthIssue> Problems(DetectionRule rule)
    {
        if (rule.Query is not { } query)
        {
            return [];
        }

        var issues = new List<HealthIssue>();
        void Add(string issue, string detail) => issues.Add(new(rule.Id, rule.DisplayName, "", HealthLevel.Warning, issue, detail));

        var analysis = KqlAnalysis.Run(query);
        if (analysis.Replaced is { } replaced)
        {
            Add(ReplacedIssue, replaced.Message);
        }

        foreach (var renamed in analysis.Renamed)
        {
            Add(RenamedIssue, renamed.Message);
        }

        if (Durations.TryParseIso(rule.Frequency, out var frequency) && RuleValidator.DefenderLookback(frequency, analysis) is { } covered && KqlLookback.BeyondRule(query, covered) is { } back)
        {
            Add(LookbackIssue, LookbackDetail(back, covered));
        }

        return issues;
    }

    private const string ReplacedIssue = "Replaced table";

    private const string RenamedIssue = "Renamed value";

    private const string LookbackIssue = "Lookback too short";

    private static string LookbackDetail(TimeSpan back, TimeSpan covered) =>
        $"The query looks back {KqlLookback.Describe(back)}, but the rule only gives it the last {KqlLookback.Describe(covered)}. It counts or compares events over that time, so its result is wrong.";

    private static void CheckQueryRule(AlertRule rule, Action<HealthLevel, string, string> add)
    {
        var properties = rule.Properties;
        if (string.IsNullOrWhiteSpace(rule.Query))
        {
            add(HealthLevel.Critical, "No query", "The rule has no KQL query.");
        }
        else
        {
            var analysis = KqlAnalysis.Run(rule.Query);
            if (analysis.Replaced is { } replaced)
            {
                add(HealthLevel.Warning, ReplacedIssue, replaced.Message);
            }

            foreach (var renamed in analysis.Renamed)
            {
                add(HealthLevel.Warning, RenamedIssue, renamed.Message);
            }
        }

        if (Durations.TryParseIso(properties.Str("queryFrequency"), out var frequency) && Durations.TryParseIso(properties.Str("queryPeriod"), out var period) && period < frequency)
        {
            add(HealthLevel.Warning, "Coverage gap", $"It runs every {KqlLookback.Describe(frequency)} but only looks back {KqlLookback.Describe(period)}, so some events are never checked.");
        }

        if (rule.Query is { } query && Durations.TryParseIso(properties.Str("queryPeriod"), out var covered) && KqlLookback.BeyondRule(query, covered) is { } back)
        {
            add(HealthLevel.Warning, LookbackIssue, LookbackDetail(back, covered));
        }

        if (properties.Bool("incidentConfiguration", "createIncident") == false)
        {
            add(HealthLevel.Warning, "Alerts hidden in Defender", "Incident creation is off. Alerts without an incident are not visible in the Defender portal.");
        }

        if (properties.Bool("incidentConfiguration", "groupingConfiguration", "reopenClosedIncident") == true)
        {
            add(HealthLevel.Info, "Reopen setting ignored", "The Defender portal does not reopen closed incidents. New alerts create a new incident.");
        }

        if (properties.Arr("entityMappings") is not { Count: > 0 })
        {
            add(HealthLevel.Info, "No entity mappings", NoEntities);
        }
    }
}
