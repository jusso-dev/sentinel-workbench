using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Defender;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.GitOps;

/// <summary>
/// One rule as stored in Git. For Sentinel, <see cref="Body"/> holds the ARM "properties". For Defender it holds
/// the Graph resource without its ID. The query is part of the body once loaded.
/// </summary>
public sealed record RuleDocument(RuleSource Source, string Id, string? Kind, JsonObject Body)
{
    public const string ApiVersion = "sentinel-workbench/v1";

    /// <summary>Repository-relative path of the YAML file, or null for a rule that came from the tenant.</summary>
    public string? File { get; init; }

    public string? QueryFile { get; init; }

    /// <summary>Notes for people and for "library update". Never sent to a tenant, and never counted as a difference.</summary>
    public JsonObject? Metadata { get; init; }

    public YamlDocument? Yaml { get; init; }

    public string DisplayName => Body.Str("displayName") is { Length: > 0 } name ? name : Id;

    /// <summary>What to call its files. The ID can come from the tenant, so it is not safe to use as it is either.</summary>
    public string FileName => RuleRepository.Slug(DisplayName) is { Length: > 0 } name ? name : RuleRepository.Slug(Id) is { Length: > 0 } id ? id : "rule";

    public string? Query => Source == RuleSource.Sentinel ? Body.Str("query") : Body.Str("queryCondition", "queryText");

    /// <summary>The same rule with another query.</summary>
    public RuleDocument WithQuery(string query)
    {
        var body = Body.CloneObject();
        if (Source == RuleSource.Sentinel)
        {
            body["query"] = query;
        }
        else
        {
            body["queryCondition"] = new JsonObject { ["queryText"] = query };
        }

        return this with { Body = body, QueryFile = null };
    }

    /// <summary>True when the rule would run. A Sentinel rule that does not say is on, as in <see cref="ToPayload"/>.</summary>
    public bool IsEnabled => Source == RuleSource.Sentinel ? Body.Bool("enabled") != false : Body.Str("status") == DetectionRule.Enabled;

    /// <summary>The settings of this rule that only Microsoft's preview API has.</summary>
    public IReadOnlyList<string> PreviewSettings => Source == RuleSource.Sentinel ? RuleKinds.PreviewSettings(Kind ?? "") : [];

    /// <summary>The same rule with the given settings of another version of it, where that has them.</summary>
    public RuleDocument WithSettingsOf(RuleDocument other, IEnumerable<string> names)
    {
        var body = Body.CloneObject();
        foreach (var name in names)
        {
            if (other.Body[name] is { } value)
            {
                body[name] = value.DeepClone();
            }
        }

        return this with { Body = body };
    }

    public string Key => $"{Source}/{Id.ToLowerInvariant()}";

    public static RuleDocument From(AlertRule rule) =>
        new(RuleSource.Sentinel, rule.Id, rule.Kind, Clean(SentinelClient.Writable(rule.Kind, rule.Properties), rule));

    public static RuleDocument From(DetectionRule rule)
    {
        var body = rule.Raw.CloneObject();
        foreach (var name in DetectionRule.ReadOnlyProperties)
        {
            body.Remove(name);
        }

        body.Remove("id");
        if (rule.IsAutoDisabled)
        {
            // autoDisabled is a state only Defender can set, so in a file it has to be plain disabled.
            body["status"] = DetectionRule.Disabled;
        }

        RemoveAnnotations(body);
        EntityTypes.NormaliseDetectionCase(body);
        return new(RuleSource.Defender, rule.Id, null, RemoveEmpty(body));
    }

    /// <summary>Template-managed kinds keep their name for readability, although it is never sent back.</summary>
    private static JsonObject Clean(JsonObject properties, AlertRule rule)
    {
        properties["displayName"] = rule.CleanDisplayName;
        EntityTypes.NormaliseCase(properties);
        return RemoveEmpty(properties);
    }

    private static JsonObject RemoveEmpty(JsonObject obj)
    {
        foreach (var (key, value) in obj.ToList())
        {
            if (value is JsonObject child)
            {
                RemoveEmpty(child);
            }

            if (value is null or JsonObject { Count: 0 } or JsonArray { Count: 0 })
            {
                obj.Remove(key);
            }
        }

        return obj;
    }

    private static void RemoveAnnotations(JsonNode? node)
    {
        if (node is JsonObject obj)
        {
            foreach (var (key, value) in obj.ToList())
            {
                if (key.Contains("@odata.", StringComparison.Ordinal))
                {
                    obj.Remove(key);
                }
                else
                {
                    RemoveAnnotations(value);
                }
            }
        }
        else if (node is JsonArray array)
        {
            foreach (var item in array)
            {
                RemoveAnnotations(item);
            }
        }
    }

    private static readonly string[] SentinelOrder =
    [
        "displayName", "description", "enabled", "severity", "queryFile", "queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold",
        "tactics", "techniques", "subTechniques", "entityMappings", "customDetails", "alertDetailsOverride", "eventGroupingSettings",
        "suppressionEnabled", "suppressionDuration", "incidentConfiguration",
    ];

    private static readonly string[] DefenderOrder = ["displayName", "description", "status", "queryFile", "schedule", "detectionAction"];

    /// <summary>Renders the YAML file. The query goes in a separate .kql file when a file name is given.</summary>
    public string ToYaml(string? queryFileName)
    {
        var body = Body.CloneObject();
        if (queryFileName is not null)
        {
            body.Remove(Source == RuleSource.Sentinel ? "query" : "queryCondition");
            body["queryFile"] = queryFileName;
        }

        var root = new JsonObject { ["apiVersion"] = ApiVersion, ["source"] = Source.Key(), ["id"] = Id };
        if (Kind is not null)
        {
            root["kind"] = Kind;
        }

        var order = Source == RuleSource.Sentinel ? SentinelOrder : DefenderOrder;
        foreach (var name in order.Where(body.ContainsKey).Concat(body.Select(p => p.Key).Except(order).Order(StringComparer.Ordinal)))
        {
            root[name] = body[name]?.DeepClone();
        }

        if (Metadata is not null)
        {
            root["metadata"] = Metadata.DeepClone();
        }

        return YamlWriter.Write(root);
    }

    /// <summary>The body for a write, with the values ARM insists on filled in when the file leaves them out.</summary>
    public JsonObject ToPayload()
    {
        var payload = Body.CloneObject();
        if (Source == RuleSource.Defender)
        {
            payload["id"] = Id;
            return payload;
        }

        payload.TryAdd("enabled", true);
        if (RuleKinds.HasQuery(Kind!))
        {
            payload.TryAdd("suppressionEnabled", false);
            payload.TryAdd("suppressionDuration", RuleCanonical.DefaultSuppression);
            if (payload.Obj("incidentConfiguration", "groupingConfiguration") is { } grouping && grouping.Bool("enabled") == false)
            {
                grouping.TryAdd("reopenClosedIncident", false);
                grouping.TryAdd("lookbackDuration", "PT5H");
                grouping.TryAdd("matchingMethod", "AllEntities");
            }
        }

        return payload;
    }
}
