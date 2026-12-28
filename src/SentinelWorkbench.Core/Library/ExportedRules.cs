using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SentinelWorkbench.Common;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Library;

/// <param name="Name">The name of the rule, to tell it from the others in the file.</param>
/// <param name="Document">Null when the rule cannot be used. <paramref name="Problem"/> then says why.</param>
public sealed record ExportedRule(string Name, RuleDocument? Document, string? Problem, IReadOnlyList<string> Notes);

/// <summary>
/// Reads the JSON file that "Export" on the Analytics page of Sentinel makes, which is an ARM template with a rule in each
/// resource: https://learn.microsoft.com/azure/sentinel/import-export-analytics-rules. The settings are the ones of the API.
/// </summary>
public static partial class ExportedRules
{
    /// <summary>A page of the portal can be exported at once, so this is larger than other files.</summary>
    public const long MaxBytes = 20 * 1024 * 1024;

    private static readonly JsonDocumentOptions Options = new() { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip, AllowDuplicateProperties = false };

    /// <returns>The rules in the file, or none when it holds something else.</returns>
    public static IReadOnlyList<ExportedRule> Read(string text)
    {
        JsonNode? root;
        try
        {
            root = JsonNode.Parse(text, documentOptions: Options);
        }
        catch (JsonException ex)
        {
            throw new WorkbenchException($"It is not valid JSON. Look at line {(ex.LineNumber ?? 0) + 1}.", ex);
        }

        var resources = (root.Arr("resources") ?? []).OfType<JsonObject>().ToList();
        // The name of such an action holds the ID of its rule, somewhere between other parts.
        var withPlaybook = resources.Where(r => IsType(r, "/alertRules/actions")).SelectMany(r => (r.Str("name") ?? "").Split(['/', '\'', ',', '(', ')', '[', ']', ' '])).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return [.. resources.Where(r => IsType(r, "/alertRules")).Select(r => Read(r, withPlaybook))];
    }

    private static bool IsType(JsonObject resource, string end) => resource.Str("type")?.EndsWith(end, StringComparison.OrdinalIgnoreCase) == true;

    private static ExportedRule Read(JsonObject resource, HashSet<string> withPlaybook)
    {
        // Such as [concat(parameters('workspace'),'/Microsoft.SecurityInsights/11111111-2222-3333-4444-555555555555')].
        var id = RuleId().Match(resource.Str("name") ?? "");
        var name = resource.Str("properties", "displayName") ?? (id.Success ? id.Groups[1].Value : "rule without a name");
        ExportedRule Refuse(string problem) => new(name, null, problem, []);
        if (!id.Success)
        {
            return Refuse("Its 'name' does not end in the ID of a rule.");
        }

        var kind = resource.Str("kind") ?? "";
        if (!RuleKinds.HasQuery(kind))
        {
            return Refuse($"It is a {(kind.Length == 0 ? "rule without a kind" : kind + " rule")}. Only Scheduled and NRT rules can be imported.");
        }

        if (Resolve(resource.Obj("properties")?.DeepClone(), "", out var expression) is not JsonObject properties)
        {
            return Refuse(expression ?? "It has no properties.");
        }

        var notes = new List<string>();
        if (properties.Remove("startTimeUtc", out var start) && start is not null)
        {
            notes.Add("Its start time is left out, because the stable API has no such setting.");
        }

        if (withPlaybook.Contains(id.Groups[1].Value))
        {
            notes.Add("The file attaches a playbook to this rule. That is left out.");
        }

        var rule = new AlertRule(new JsonObject { ["name"] = id.Groups[1].Value, ["kind"] = kind, ["properties"] = properties });
        return new(name, RuleDocument.From(rule), null, notes);
    }

    /// <summary>
    /// A template writes a text that starts with "[" as "[[". One in single brackets is an expression, whose value is only known
    /// when Azure deploys the template.
    /// </summary>
    private static JsonNode? Resolve(JsonNode? node, string path, out string? problem)
    {
        problem = null;
        switch (node)
        {
            case JsonObject map:
                foreach (var (key, value) in map.ToList())
                {
                    if (Resolve(value, path.Length == 0 ? key : $"{path}.{key}", out problem) is var resolved && problem is not null)
                    {
                        return null;
                    }

                    if (!ReferenceEquals(resolved, value))
                    {
                        map[key] = resolved;
                    }
                }

                return map;
            case JsonArray list:
                for (var i = 0; i < list.Count; i++)
                {
                    if (Resolve(list[i], path, out problem) is var resolved && problem is not null)
                    {
                        return null;
                    }

                    if (!ReferenceEquals(resolved, list[i]))
                    {
                        list[i] = resolved;
                    }
                }

                return list;
            default:
                var text = node.Str();
                if (text is ['[', '[', ..])
                {
                    return JsonValue.Create(text[1..]);
                }

                problem = text is ['[', .., ']'] ? $"'{path}' is an expression of the template, whose value is only known when it is deployed. Put the value itself there." : null;
                return node;
        }
    }

    [GeneratedRegex(@"(?:^|/)([A-Za-z0-9][A-Za-z0-9._-]{0,199})(?:'\s*\)\s*\])?\z")]
    private static partial Regex RuleId();
}
