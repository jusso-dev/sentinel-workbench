namespace SentinelWorkbench.GitOps;

/// <summary>
/// Finds the rule of the other product that one was made from, or the other way around, among those that are on. That happens when
/// a rule was converted to a custom detection and nobody turned the original off. A converted rule keeps the ID. Those from before
/// 0.20.2 have another one, and mostly the same name or query.
/// </summary>
/// <param name="others">The rules of the other product. The ones that are off are left out.</param>
public sealed class Twins(IReadOnlyCollection<RuleDocument> others)
{
    private readonly Dictionary<string, RuleDocument> _byId = Index(others, r => r.Id, StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, RuleDocument> _byName = Index(others, r => r.DisplayName, StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, RuleDocument> _byQuery = Index(others, Query, StringComparer.Ordinal);

    public RuleDocument? Of(RuleDocument rule) =>
        _byId.GetValueOrDefault(rule.Id) ?? _byName.GetValueOrDefault(rule.DisplayName) ?? (Query(rule) is { } query ? _byQuery.GetValueOrDefault(query) : null);

    public static string Note(RuleDocument twin) =>
        $"The {(twin.Source == RuleSource.Sentinel ? "Sentinel rule" : "custom detection")} '{twin.DisplayName}' is on too, so both may raise alerts for the same events. Turn one of them off.";

    private static string? Query(RuleDocument rule) => string.IsNullOrWhiteSpace(rule.Query) ? null : RuleCanonical.NormaliseQuery(rule.Query);

    private static Dictionary<string, RuleDocument> Index(IEnumerable<RuleDocument> rules, Func<RuleDocument, string?> key, StringComparer comparer)
    {
        var index = new Dictionary<string, RuleDocument>(comparer);
        foreach (var rule in rules.Where(r => r.IsEnabled))
        {
            if (key(rule) is { } value)
            {
                index.TryAdd(value, rule);
            }
        }

        return index;
    }
}
