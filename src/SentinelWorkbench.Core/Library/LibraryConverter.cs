using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Defender;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Library;

/// <summary>Turns a library rule into the format this tool deploys. It is always disabled unless the caller enables it.</summary>
public static class LibraryConverter
{
    private static readonly Dictionary<string, string> Operators = new() { ["gt"] = "GreaterThan", ["lt"] = "LessThan", ["eq"] = "Equal", ["ne"] = "NotEqual" };

    /// <summary>The library's impacted assets, which name one column that identifies what was affected.</summary>
    private static readonly Dictionary<(string Type, string Identifier), (string Group, string Column)> Assets = new()
    {
        [("device", "deviceId")] = ("hosts", "deviceIdColumn"),
        [("device", "deviceName")] = ("hosts", "nameColumn"),
        [("user", "aadObjectId")] = ("accounts", "aadUserIdColumn"),
        [("user", "accountObjectId")] = ("accounts", "aadUserIdColumn"),
        [("user", "accountSid")] = ("accounts", "sidColumn"),
        [("user", "accountUpn")] = ("accounts", "upnColumn"),
        [("mailbox", "recipientEmailAddress")] = ("mailboxes", "primaryAddressColumn"),
    };

    /// <param name="Dropped">What the target cannot hold, in words an engineer can act on.</param>
    public sealed record Result(RuleDocument Document, IReadOnlyList<string> Dropped);

    public static Result Convert(LibraryItem item, RuleSource target, string? commit)
    {
        var (document, dropped) = target == RuleSource.Sentinel ? (Sentinel(item), []) : Defender(item);
        return new(document with { Metadata = Metadata(item, document, commit) }, dropped);
    }

    private static RuleDocument Sentinel(LibraryItem item)
    {
        var raw = item.Raw;
        var body = new JsonObject
        {
            ["displayName"] = item.Name,
            ["description"] = item.Description,
            ["enabled"] = false,
            ["severity"] = item.Severity,
            ["query"] = item.Query,
            ["queryFrequency"] = raw.Str("query_frequency"),
            ["queryPeriod"] = raw.Str("query_period"),
            ["triggerOperator"] = raw.Str("trigger_operator") is { } name ? Operators.GetValueOrDefault(name, name) : null,
            ["triggerThreshold"] = raw["trigger_threshold"]?.DeepClone(),
            ["tactics"] = item.Tactics.ToJsonArray(),
        };

        // Sentinel keeps T1053 and T1053.005 in separate lists.
        var techniques = item.Techniques.Select(t => t.Split('.')[0]).Distinct().ToList();
        if (techniques.Count > 0)
        {
            body["techniques"] = techniques.ToJsonArray();
        }

        if (item.Techniques.Where(t => t.Contains('.')).ToList() is { Count: > 0 } subTechniques)
        {
            body["subTechniques"] = subTechniques.ToJsonArray();
        }

        var mappings = new JsonArray();
        foreach (var mapping in raw.Arr("entity_mappings") ?? [])
        {
            var fields = new JsonArray();
            foreach (var field in mapping.Arr("field_mappings") ?? [])
            {
                fields.Add((JsonNode)new JsonObject { ["identifier"] = field.Str("identifier"), ["columnName"] = field.Str("column_name") });
            }

            mappings.Add((JsonNode)new JsonObject { ["entityType"] = mapping.Str("entity_type"), ["fieldMappings"] = fields });
        }

        if (mappings.Count > 0)
        {
            body["entityMappings"] = mappings;
        }

        return new(RuleSource.Sentinel, item.Id, RuleKinds.Scheduled, body);
    }

    private static (RuleDocument Document, List<string> Dropped) Defender(LibraryItem item)
    {
        var settings = item.Raw.Obj("defender_xdr");
        var sentinel = Sentinel(item);
        var document = Migration.Scaffold(new AlertRule(new JsonObject { ["name"] = item.Id, ["kind"] = RuleKinds.Scheduled, ["properties"] = sentinel.Body.DeepClone() })) with { Id = item.Id };
        var template = document.Body.Obj("detectionAction", "alertTemplate")!;

        document.Body["schedule"]!["frequency"] = settings.Str("period") switch
        {
            "0" => "PT0S",
            "1H" => "PT1H",
            "3H" => "PT3H",
            "12H" => "PT12H",
            "24H" => "P1D",
            _ => document.Body.Str("schedule", "frequency"),
        };
        if (settings.Str("recommended_actions") is { Length: > 0 } actions)
        {
            template["recommendedActions"] = actions.Trim();
        }

        // Defender lists techniques under a tactic. The library names the main one, and publishes its own Defender
        // rules with every technique under it, so this follows the author instead of guessing.
        if (settings.Str("category") is { Length: > 0 } category)
        {
            template["tactics"] = Migration.Tactics([category, .. item.Tactics.Where(t => t != category)], item.Techniques, category);
        }

        var entities = template.Obj("entityMappings") ?? [];
        foreach (var asset in settings.Arr("impacted_assets") ?? [])
        {
            if (asset.Str("column") is { } column && Assets.TryGetValue((asset.Str("type") ?? "", asset.Str("identifier") ?? ""), out var place))
            {
                if (entities[place.Group] is not JsonArray { Count: > 0 } group)
                {
                    entities[place.Group] = group = new JsonArray(new JsonObject());
                }

                group[0]![place.Column] = column;
            }
        }

        if (entities.Count > 0 && entities.Parent is null)
        {
            template["entityMappings"] = entities;
        }

        var dropped = (item.Raw.Arr("entity_mappings") ?? [])
            .SelectMany(m => (m.Arr("field_mappings") ?? []).Select(f => (Type: m.Str("entity_type") ?? "", Identifier: f.Str("identifier") ?? "", Column: f.Str("column_name"))))
            .Where(p => EntityTypes.Convert(p.Type, p.Identifier, p.Column) is null)
            .Select(p => $"{p.Type} {p.Identifier}").Distinct().ToList();
        return (document, dropped);
    }

    private static JsonObject Metadata(LibraryItem item, RuleDocument document, string? commit)
    {
        var metadata = new JsonObject
        {
            ["library"] = LibrarySource.Name,
            ["version"] = item.Version,
            ["status"] = item.Status,
            ["commit"] = commit,
            ["fingerprint"] = Fingerprint(document),
        };
        foreach (var (key, values) in new[] { ("ismControls", item.IsmControls), ("advisories", item.Advisories), ("references", item.References), ("falsePositives", item.FalsePositives) })
        {
            if (values.Count > 0)
            {
                metadata[key] = values.ToJsonArray();
            }
        }

        foreach (var key in metadata.Where(p => p.Value is null).Select(p => p.Key).ToList())
        {
            metadata.Remove(key);
        }

        return metadata;
    }

    /// <summary>Changes when the detection changes. Turning a rule on or off does not count, because that is a local choice.</summary>
    public static string Fingerprint(RuleDocument document)
    {
        var content = RuleCanonical.Of(document);
        content.Remove("enabled");
        content.Remove("status");
        return Fingerprint(content.ToText());
    }

    public static string Fingerprint(string text) =>
        System.Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(text)))[..16];
}
