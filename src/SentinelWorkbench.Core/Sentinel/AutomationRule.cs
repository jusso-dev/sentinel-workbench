using System.Text.Json.Nodes;
using SentinelWorkbench.Common;

namespace SentinelWorkbench.Sentinel;

/// <summary>
/// A Sentinel automation rule, as far as it matters to analytics rules. It can be limited to some of them, which it names by ID:
/// https://learn.microsoft.com/rest/api/securityinsights/automation-rules/list.
/// </summary>
/// <param name="RuleIds">The analytics rules that it is limited to. Empty when it applies to others too.</param>
public sealed record AutomationRule(string DisplayName, bool Enabled, IReadOnlyList<string> RuleIds)
{
    public static AutomationRule From(JsonObject raw)
    {
        var logic = raw.Obj("properties", "triggeringLogic");
        var ids = new List<string>();
        foreach (var condition in logic.Arr("conditions") ?? [])
        {
            Collect(condition, ids);
        }

        return new(raw.Str("properties", "displayName") ?? raw.Str("name") ?? "", logic.Bool("isEnabled") ?? false, [.. ids.Distinct(StringComparer.OrdinalIgnoreCase)]);
    }

    public bool Names(string ruleId) => RuleIds.Contains(ruleId, StringComparer.OrdinalIgnoreCase);

    /// <summary>Conditions can hold others, joined by "and" or "or". One that leaves a rule out, such as NotContains, does not name it.</summary>
    private static void Collect(JsonNode? condition, List<string> ids)
    {
        var properties = condition.Obj("conditionProperties");
        if (properties.Str("propertyName") is "IncidentRelatedAnalyticRuleIds" or "AlertAnalyticRuleIds" && properties.Str("operator")?.StartsWith("Not", StringComparison.OrdinalIgnoreCase) != true)
        {
            ids.AddRange(properties.Strings("propertyValues").Select(v => v.TrimEnd('/').Split('/')[^1]).Where(v => v.Length > 0));
        }

        foreach (var inner in properties.Arr("innerConditions") ?? [])
        {
            Collect(inner, ids);
        }
    }
}
