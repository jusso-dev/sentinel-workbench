using SentinelWorkbench.Common;

namespace SentinelWorkbench.Sentinel;

/// <summary>
/// Finds rules that were made from a template which has changed since. The Azure portal shows a badge for that, which nobody
/// sees who works from Git. From https://learn.microsoft.com/azure/sentinel/manage-analytics-rule-templates.
/// </summary>
public static class RuleTemplates
{
    /// <param name="versions">The version of each installed template by its ID.</param>
    public static IReadOnlyList<HealthIssue> Check(IEnumerable<AlertRule> rules, IReadOnlyDictionary<string, string> versions)
    {
        var issues = new List<HealthIssue>();
        foreach (var rule in rules)
        {
            // Rules from before October 2021 do not say which version they have, and one from scratch has no template.
            if (rule.Properties.Str("alertRuleTemplateName") is not { } template || !versions.TryGetValue(template, out var latest)
                || Parse(rule.Properties.Str("templateVersion")) is not { } own || Parse(latest) is not { } now || now <= own)
            {
                continue;
            }

            // Microsoft says to take over a new major version, and that any other is "nice to have".
            var essential = now.Major > own.Major;
            issues.Add(new(rule.Id, rule.CleanDisplayName, rule.Kind, essential ? HealthLevel.Warning : HealthLevel.Info, "Template updated",
                $"Its template is at version {latest}, and this rule was made from {rule.Properties.Str("templateVersion")}. {(essential ? "Microsoft changed something essential, which can affect what the rule finds" : "The change is a small improvement")}. " +
                "To compare them, open the rule in the portal and choose 'Review and update'. If you change it there, run 'gitops pull' after."));
        }

        return issues;
    }

    /// <summary>Such as 1.0.2. A version can also have fewer parts, or be any text, which cannot be compared.</summary>
    private static Version? Parse(string? text) =>
        Version.TryParse(text?.Contains('.') == false ? text + ".0" : text, out var version)
            ? new(version.Major, version.Minor, Math.Max(0, version.Build), Math.Max(0, version.Revision)) : null;
}
