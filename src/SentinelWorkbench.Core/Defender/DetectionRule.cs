using System.Text.Json.Nodes;
using SentinelWorkbench.Common;

namespace SentinelWorkbench.Defender;

/// <summary>A Defender XDR custom detection as returned by Microsoft Graph v1.0.</summary>
public sealed class DetectionRule(JsonObject raw)
{
    public const string Enabled = "enabled";
    public const string Disabled = "disabled";
    public const string AutoDisabled = "autoDisabled";

    /// <summary>Properties Graph sets itself.</summary>
    public static readonly string[] ReadOnlyProperties = ["createdBy", "createdDateTime", "lastModifiedBy", "lastModifiedDateTime"];

    public JsonObject Raw { get; } = raw;

    public string Id => Raw.Str("id") ?? "";

    public string DisplayName => Raw.Str("displayName") ?? Id;

    public string Status => Raw.Str("status") ?? "unknown";

    public bool IsEnabled => Status == Enabled;

    public bool IsAutoDisabled => Status == AutoDisabled;

    public string? Query => Raw.Str("queryCondition", "queryText");

    public string? Frequency => Raw.Str("schedule", "frequency");

    public string? Severity => Raw.Str("detectionAction", "alertTemplate", "severity");

    public DateTimeOffset? LastModified => Raw.Date("lastModifiedDateTime");

    /// <summary>Name of the person or application.</summary>
    public string? LastModifiedBy => Raw.Str("lastModifiedBy");

    /// <summary>Response actions that run without an analyst, such as isolateDevices.</summary>
    public IReadOnlyList<string> AutomatedActions => ActionsIn(Raw);

    public static IReadOnlyList<string> ActionsIn(JsonObject rule) =>
        [.. (rule.Obj("detectionAction", "automatedActions") ?? []).Where(p => p.Value is JsonArray { Count: > 0 }).Select(p => p.Key).Order()];
}
