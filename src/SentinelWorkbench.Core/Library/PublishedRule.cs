using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SentinelWorkbench.Common;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Library;

/// <summary>
/// Reads the rule format of https://github.com/Azure/Azure-Sentinel, which most community rules for Sentinel use. It differs
/// from the API in names, in the spelling of times and operators, and in keeping techniques and sub-techniques in one list.
/// </summary>
public static partial class PublishedRule
{
    private static readonly Dictionary<string, string> Operators = new(StringComparer.OrdinalIgnoreCase) { ["gt"] = "GreaterThan", ["lt"] = "LessThan", ["eq"] = "Equal", ["ne"] = "NotEqual" };

    /// <summary>Settings that have the same name and shape in both formats.</summary>
    private static readonly string[] Same =
        ["severity", "triggerThreshold", "tactics", "entityMappings", "sentinelEntitiesMappings", "customDetails", "alertDetailsOverride", "eventGroupingSettings", "suppressionEnabled"];

    /// <summary>True for a file in this format, to tell someone who put one in a detection folder what to do with it.</summary>
    public static bool Matches(JsonObject file) => !file.ContainsKey("apiVersion") && (file.ContainsKey("relevantTechniques") || file.ContainsKey("requiredDataConnectors"));

    /// <summary>Why a file holds no rule, or null when it does. The repository also has hunting queries, and notes that a rule has moved.</summary>
    public static string? NotARule(JsonObject file)
    {
        if (Find(file, "query") is null)
        {
            var text = Description(file);
            return text?.Contains("moved to", StringComparison.OrdinalIgnoreCase) == true ? $"The rule is not in this file any more. {text}" : "It has no query.";
        }

        var isScheduled = new[] { "queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold" }.Any(n => Find(file, n) is not null);
        return !isScheduled && !RuleKinds.Nrt.Equals(Find(file, "kind").Str(), StringComparison.OrdinalIgnoreCase)
            ? "It is a hunting query, not a rule. Run it with 'kql run'." : null;
    }

    /// <summary>Converts a file to a rule that is switched off. The result still has to be validated.</summary>
    public static RuleDocument Convert(JsonObject file)
    {
        var id = Find(file, "id").Str();
        if (!Guid.TryParse(id, out var guid))
        {
            throw new WorkbenchException("It has no valid 'id'.");
        }

        var kind = Find(file, "kind").Str() ?? RuleKinds.Scheduled;
        kind = RuleKinds.All.FirstOrDefault(k => k.Equals(kind, StringComparison.OrdinalIgnoreCase)) ?? kind;
        if (!RuleKinds.HasQuery(kind))
        {
            throw new WorkbenchException($"It is a {kind} rule. Only Scheduled and NRT rules can be imported.");
        }

        var body = new JsonObject
        {
            ["displayName"] = (Find(file, "name") ?? Find(file, "displayName")).Str()?.Trim(),
            ["description"] = Description(file),
            ["enabled"] = false,
            ["query"] = Find(file, "query").Str()?.ReplaceLineEndings("\n").TrimEnd(),
        };
        foreach (var name in Same)
        {
            body[name] = Find(file, name)?.DeepClone();
        }

        if (kind == RuleKinds.Scheduled)
        {
            body["queryFrequency"] = Time(Find(file, "queryFrequency"));
            body["queryPeriod"] = Time(Find(file, "queryPeriod"));
            body["triggerOperator"] = Find(file, "triggerOperator").Str() is { } name ? Operators.GetValueOrDefault(name, name) : null;
        }
        else
        {
            body.Remove("triggerThreshold");
        }

        body["suppressionDuration"] = Time(Find(file, "suppressionDuration"));
        if (Find(file, "incidentConfiguration")?.DeepClone() is { } incidents)
        {
            body["incidentConfiguration"] = incidents;
            if (incidents.Obj("groupingConfiguration") is { } grouping && grouping.ContainsKey("lookbackDuration"))
            {
                grouping["lookbackDuration"] = Time(grouping["lookbackDuration"]);
            }
        }

        // Sentinel keeps T1078 and T1078.004 in separate lists.
        var all = new[] { "relevantTechniques", "techniques", "subTechniques" }.SelectMany(n => Find(file, n).Strings()).Select(t => t.Trim()).Distinct().ToList();
        body["techniques"] = all.Select(t => t.Split('.')[0]).Distinct().ToJsonArray();
        body["subTechniques"] = all.Where(t => t.Contains('.')).ToJsonArray();
        foreach (var empty in body.Where(p => p.Value is null or JsonArray { Count: 0 }).Select(p => p.Key).ToList())
        {
            body.Remove(empty);
        }

        EntityTypes.NormaliseCase(body);
        return new(RuleSource.Sentinel, guid.ToString(), kind, body) { Metadata = Metadata(file, guid) };
    }

    private static JsonObject Metadata(JsonObject file, Guid id)
    {
        var metadata = new JsonObject { ["template"] = id.ToString() };
        if (Find(file, "version") is JsonValue version)
        {
            metadata["templateVersion"] = version.Str() ?? version.ToText();
        }

        var tables = (Find(file, "requiredDataConnectors") as JsonArray ?? []).SelectMany(c => c.Strings("dataTypes")).Distinct().ToList();
        if (tables.Count > 0)
        {
            metadata["needsData"] = tables.ToJsonArray();
        }

        return metadata;
    }

    /// <summary>Capitals are ignored, because published rules are not consistent about them.</summary>
    private static JsonNode? Find(JsonObject file, string name) => file[name] ?? file.FirstOrDefault(p => p.Key.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;

    /// <summary>Most descriptions are wrapped in quotes inside a block of text, which would show up in every alert.</summary>
    private static string? Description(JsonObject file)
    {
        var text = Find(file, "description").Str()?.Trim();
        return text is ['\'', .., '\''] ? text[1..^1].Trim() : text;
    }

    /// <summary>Turns 1d, 5h or 30m into the form the API takes. Anything else is left for validation to report.</summary>
    private static JsonNode? Time(JsonNode? value) => value.Str() is { } text && ShortTime().IsMatch(text) ? Durations.ToIso(Durations.ParseFlexible(text.Trim())) : value?.DeepClone();

    [GeneratedRegex(@"^\s*\d{1,4}[mhdMHD]\s*\z")]
    private static partial Regex ShortTime();
}
