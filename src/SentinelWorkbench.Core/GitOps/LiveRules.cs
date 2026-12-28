using SentinelWorkbench.Defender;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.GitOps;

/// <param name="Etag">Sentinel's version tag. Defender has none, so <see cref="LastModified"/> is used instead.</param>
public sealed record LiveRule(RuleDocument Document, bool AutoDisabled, string? Etag)
{
    public DateTimeOffset? LastModified { get; init; }

    /// <summary>Only Defender says so.</summary>
    public string? LastModifiedBy { get; init; }

    public static LiveRule From(AlertRule rule) => new(RuleDocument.From(rule), rule.IsAutoDisabled, rule.Etag) { LastModified = rule.LastModified };

    public static LiveRule From(DetectionRule rule) => new(RuleDocument.From(rule), rule.IsAutoDisabled, null) { LastModified = rule.LastModified, LastModifiedBy = rule.LastModifiedBy };
}

/// <summary>Everything currently deployed for the chosen sources.</summary>
public sealed record LiveRules(IReadOnlyList<LiveRule> Rules, IReadOnlyList<string> Warnings)
{
    /// <summary>Why the NRT, ML and Threat Intelligence rules, and some settings of others, are missing from <see cref="Rules"/>, or null when all is there.</summary>
    public string? PreviewRulesUnread { get; init; }

    /// <summary>True when this rule may exist in the tenant even though it is not in <see cref="Rules"/>.</summary>
    public bool MayHaveMissed(RuleDocument rule) => PreviewRulesUnread is not null && rule.Source == RuleSource.Sentinel && RuleKinds.IsPreviewOnly(rule.Kind ?? "");

    /// <summary>True when this rule cannot be compared, because it, or settings its file has, may not have been read.</summary>
    public bool CannotCompare(RuleDocument rule) => MayHaveMissed(rule) || (PreviewRulesUnread is not null && rule.PreviewSettings.Any(rule.Body.ContainsKey));

    /// <summary>Any failure is thrown, never treated as an empty tenant, so a plan cannot be built on missing data.</summary>
    public static async Task<LiveRules> FetchAsync(SentinelClient sentinel, DefenderClient defender, IReadOnlyList<RuleSource> sources, CancellationToken cancellationToken)
    {
        var sentinelRules = sources.Contains(RuleSource.Sentinel) ? sentinel.ListAsync(cancellationToken) : null;
        var defenderRules = sources.Contains(RuleSource.Defender) ? defender.ListAsync(cancellationToken) : null;
        var rules = new List<LiveRule>();
        var warnings = new List<string>();
        string? unread = null;
        if (sentinelRules is not null)
        {
            var list = await sentinelRules;
            rules.AddRange(list.Rules.Select(LiveRule.From));
            if (list.Warning is not null)
            {
                warnings.Add(list.Warning);
                unread = list.Warning;
            }
        }

        if (defenderRules is not null)
        {
            rules.AddRange((await defenderRules).Select(LiveRule.From));
        }

        return new LiveRules(rules, warnings) { PreviewRulesUnread = unread };
    }
}
