using SentinelWorkbench.Defender;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.GitOps;

public sealed record LiveRule(RuleDocument Document, bool AutoDisabled, string? Etag);

/// <summary>Everything currently deployed for the chosen sources.</summary>
public sealed record LiveRules(IReadOnlyList<LiveRule> Rules, IReadOnlyList<string> Warnings)
{
    /// <summary>Any failure is thrown, never treated as an empty tenant, so a plan cannot be built on missing data.</summary>
    public static async Task<LiveRules> FetchAsync(SentinelClient sentinel, DefenderClient defender, IReadOnlyList<RuleSource> sources, CancellationToken cancellationToken)
    {
        var sentinelRules = sources.Contains(RuleSource.Sentinel) ? sentinel.ListAsync(cancellationToken) : null;
        var defenderRules = sources.Contains(RuleSource.Defender) ? defender.ListAsync(cancellationToken) : null;
        var rules = new List<LiveRule>();
        var warnings = new List<string>();
        if (sentinelRules is not null)
        {
            var list = await sentinelRules;
            rules.AddRange(list.Rules.Select(r => new LiveRule(RuleDocument.From(r), r.IsAutoDisabled, r.Etag)));
            if (list.Warning is not null)
            {
                warnings.Add(list.Warning);
            }
        }

        if (defenderRules is not null)
        {
            rules.AddRange((await defenderRules).Select(r => new LiveRule(RuleDocument.From(r), r.IsAutoDisabled, null)));
        }

        return new LiveRules(rules, warnings);
    }
}
