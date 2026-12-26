using System.Text.Json;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.GitOps;

public sealed record FieldChange(string Path, string? Live, string? Desired);

/// <summary>
/// Reduces a rule to a form where equal rules compare equal. Without this, null fields, defaults the service
/// fills in, list order and duration spelling would all be reported as drift.
/// </summary>
public static class RuleCanonical
{
    public const string DefaultSuppression = "PT5H";

    private static readonly string[] DurationKeys = ["queryFrequency", "queryPeriod", "suppressionDuration", "lookbackDuration", "frequency"];

    public static JsonObject Of(RuleDocument rule)
    {
        var body = rule.Body.CloneObject();
        if (rule.Source == RuleSource.Sentinel)
        {
            if (RuleKinds.IsTemplateManaged(rule.Kind ?? ""))
            {
                body = SentinelClient.Writable(rule.Kind!, body);
            }

            body["kind"] = rule.Kind;
            body.TryAdd("enabled", true);
            RemoveSentinelDefaults(body);
        }
        else if (body.Obj("detectionAction", "alertTemplate") is { } template && template.Str("severity") is { } severity)
        {
            template["severity"] = severity.ToLowerInvariant();
        }

        return Normalise(body, null) as JsonObject ?? [];
    }

    public static IReadOnlyList<FieldChange> Compare(RuleDocument live, RuleDocument desired)
    {
        var changes = new List<FieldChange>();
        Walk(Of(live), Of(desired), "", changes);
        return changes;
    }

    public static bool AreEqual(RuleDocument a, RuleDocument b) => JsonNode.DeepEquals(Of(a), Of(b));

    public static string NormaliseQuery(string query) =>
        string.Join('\n', query.ReplaceLineEndings("\n").Split('\n').Select(l => l.TrimEnd())).Trim('\n');

    private static void RemoveSentinelDefaults(JsonObject body)
    {
        RemoveIf(body, "suppressionEnabled", v => v.Bool() == false);
        RemoveIf(body, "suppressionDuration", v => Durations.Canonical(v.Str() ?? "") == DefaultSuppression);
        RemoveIf(body, "eventGroupingSettings", v => v.Str("aggregationKind") is null or "SingleAlert");
        if (body.Obj("incidentConfiguration") is { } incidents)
        {
            // Grouping settings have no effect while grouping is off, so the portal's stored defaults are noise.
            RemoveIf(incidents, "groupingConfiguration", v => v.Bool("enabled") != true);
            RemoveIf(incidents, "createIncident", v => v.Bool() == true);
        }

        static void RemoveIf(JsonObject obj, string key, Func<JsonNode?, bool> isDefault)
        {
            if (obj.TryGetPropertyValue(key, out var value) && isDefault(value))
            {
                obj.Remove(key);
            }
        }
    }

    private static JsonNode? Normalise(JsonNode? node, string? key)
    {
        switch (node)
        {
            case JsonObject obj:
                var result = new JsonObject();
                foreach (var (name, value) in obj.OrderBy(p => p.Key, StringComparer.Ordinal))
                {
                    if (Normalise(value, name) is { } child)
                    {
                        result[name] = child;
                    }
                }

                return result.Count == 0 ? null : result;
            case JsonArray array:
                // No list in either schema depends on order.
                var items = array.Select(i => Normalise(i, null)).Where(i => i is not null).OrderBy(i => i.ToText(), StringComparer.Ordinal).ToArray();
                return items.Length == 0 ? null : new JsonArray(items);
            case JsonValue value when value.GetValueKind() == JsonValueKind.String:
                var text = value.GetValue<string>();
                if (key is "query" or "queryText")
                {
                    return NormaliseQuery(text);
                }

                text = DurationKeys.Contains(key) ? Durations.Canonical(text) : text.ReplaceLineEndings("\n").Trim();
                return text.Length == 0 ? null : JsonValue.Create(text);
            default:
                return node?.DeepClone();
        }
    }

    private static void Walk(JsonNode? live, JsonNode? desired, string path, List<FieldChange> changes)
    {
        if (JsonNode.DeepEquals(live, desired))
        {
            return;
        }

        if (live is JsonObject or null && desired is JsonObject or null && (live ?? desired) is JsonObject)
        {
            var left = live as JsonObject ?? [];
            var right = desired as JsonObject ?? [];
            foreach (var key in left.Select(p => p.Key).Union(right.Select(p => p.Key)).Order(StringComparer.Ordinal))
            {
                Walk(left[key], right[key], path.Length == 0 ? key : $"{path}.{key}", changes);
            }

            return;
        }

        changes.Add(new(path, Display(live), Display(desired)));
    }

    private static string? Display(JsonNode? node) => node is null ? null : node.Str() ?? node.ToText();
}
