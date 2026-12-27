using System.Text.Json.Nodes;
using SentinelWorkbench.Common;

namespace SentinelWorkbench.Sentinel;

public static class RuleKinds
{
    public const string Scheduled = "Scheduled";
    public const string Nrt = "NRT";
    public const string Fusion = "Fusion";
    public const string Ml = "MLBehaviorAnalytics";
    public const string ThreatIntelligence = "ThreatIntelligence";
    public const string IncidentCreation = "MicrosoftSecurityIncidentCreation";

    public static readonly string[] All = [Scheduled, Nrt, Fusion, Ml, ThreatIntelligence, IncidentCreation];

    /// <summary>Kinds missing from the stable 2025-09-01 schema. Microsoft only documents them in preview versions.</summary>
    public static bool IsPreviewOnly(string kind) => kind is Nrt or Ml or ThreatIntelligence;

    /// <summary>
    /// Settings that only the preview versions have, for the kinds that the stable one does document. The stable version leaves
    /// them out of what it returns, and a write replaces the whole rule.
    /// </summary>
    public static IReadOnlyList<string> PreviewSettings(string kind) => kind switch
    {
        Scheduled => ["subTechniques", "sentinelEntitiesMappings"],
        Fusion => ["sourceSettings", "scenarioExclusionPatterns"],
        _ => [],
    };

    public static bool HasQuery(string kind) => kind is Scheduled or Nrt;

    /// <summary>Kinds where Microsoft owns everything except the on/off switch.</summary>
    public static bool IsTemplateManaged(string kind) => kind is Fusion or Ml or ThreatIntelligence;
}

/// <summary>A Sentinel analytics rule as returned by ARM.</summary>
public sealed class AlertRule(JsonObject raw)
{
    public const string AutoDisabledPrefix = "AUTO DISABLED";

    public JsonObject Raw { get; } = raw;

    public JsonObject Properties => Raw.Obj("properties") ?? [];

    public string Id => Raw.Str("name") ?? "";

    public string Kind => Raw.Str("kind") ?? "";

    public string? Etag => Raw.Str("etag");

    public string DisplayName => Properties.Str("displayName") ?? Id;

    public bool Enabled => Properties.Bool("enabled") ?? false;

    public string? Severity => Properties.Str("severity");

    public string? Query => Properties.Str("query");

    public DateTimeOffset? LastModified => Properties.Date("lastModifiedUtc");

    /// <summary>
    /// ARM has no auto-disabled flag. Sentinel turns the rule off and puts "AUTO DISABLED" at the start of its name.
    /// </summary>
    public bool IsAutoDisabled => !Enabled && DisplayName.StartsWith(AutoDisabledPrefix, StringComparison.OrdinalIgnoreCase);

    public string CleanDisplayName => WithoutPrefix(DisplayName);

    public static string WithoutPrefix(string name) =>
        name.StartsWith(AutoDisabledPrefix, StringComparison.OrdinalIgnoreCase)
            ? name[AutoDisabledPrefix.Length..].TrimStart(' ', '-', ':')
            : name;
}
