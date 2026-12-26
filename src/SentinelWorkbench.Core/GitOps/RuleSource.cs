using SentinelWorkbench.Common;

namespace SentinelWorkbench.GitOps;

public enum RuleSource
{
    Sentinel,
    Defender,
}

public static class RuleSources
{
    public static RuleSource Parse(string text) => text.ToLowerInvariant() switch
    {
        "sentinel" => RuleSource.Sentinel,
        "defender" => RuleSource.Defender,
        _ => throw new WorkbenchException($"Unknown rule source '{text}'. Use sentinel or defender."),
    };

    public static string Key(this RuleSource source) => source == RuleSource.Sentinel ? "sentinel" : "defender";
}
