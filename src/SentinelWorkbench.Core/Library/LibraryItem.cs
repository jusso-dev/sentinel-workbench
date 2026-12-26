using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SentinelWorkbench.Common;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Kql;

namespace SentinelWorkbench.Library;

public enum LibraryKind
{
    Rule,

    /// <summary>For an analyst to run by hand. Never deployed as a rule.</summary>
    Hunting,
}

/// <summary>One published detection rule or hunting query, in the library's own format.</summary>
public sealed partial record LibraryItem(LibraryKind Kind, string Id, string Name, string Path, JsonObject Raw)
{
    public const string Production = "production";

    public string Description => (Raw.Str("description") ?? "").Trim();

    public string? Version => Raw.Str("version");

    public string? Severity => Raw.Str("severity");

    /// <summary>production, experimental or deprecated. Hunting queries have none.</summary>
    public string? Status => Raw.Str("status");

    public string Query { get; } = (Raw.Str("query") ?? "").ReplaceLineEndings("\n").TrimEnd();

    public IReadOnlyList<RuleSource> Targets { get; } =
        [.. Raw.Strings("targets").Select(t => t switch { "sentinel" => RuleSource.Sentinel, "defender_xdr" => RuleSource.Defender, _ => (RuleSource?)null }).OfType<RuleSource>()];

    public IReadOnlyList<string> Tactics => Raw.Strings("tactics");

    public IReadOnlyList<string> Techniques => Raw.Strings("techniques");

    /// <summary>Controls from the Australian Government Information Security Manual, such as ISM-1621.</summary>
    public IReadOnlyList<string> IsmControls => Raw.Strings("ism_controls");

    public IReadOnlyList<string> Advisories => Raw.Strings("advisories");

    public IReadOnlyList<string> Tables => Raw.Strings("tables");

    public IReadOnlyList<string> References => Raw.Strings("references");

    public IReadOnlyList<string> FalsePositives => Raw.Strings("false_positives");

    /// <summary>File name without its extension, which people also use to refer to an item.</summary>
    public string FileName => System.IO.Path.GetFileNameWithoutExtension(Path);

    /// <summary>Log Analytics tables use TimeGenerated and Defender tables use Timestamp, so the query says where it runs.</summary>
    public KqlEngine Engine => KqlAnalysis.Run(Query).Words.Contains("TimeGenerated") ? KqlEngine.LogAnalytics : KqlEngine.Hunting;

    public static LibraryItem Parse(LibraryKind kind, string path, string text)
    {
        var raw = YamlDocument.Parse(text, path).Root;
        var id = raw.Str("id");
        if (id is null || !IdPattern().IsMatch(id))
        {
            throw new WorkbenchException($"{path}: 'id' must be a GUID.");
        }

        var item = new LibraryItem(kind, id.ToLowerInvariant(), raw.Str("name")?.Trim() ?? "", path, raw);
        return item.Name.Length > 0 && item.Query.Length > 0 ? item : throw new WorkbenchException($"{path}: 'name' and 'query' are required.");
    }

    public bool Matches(string reference) =>
        reference.Equals(Id, StringComparison.OrdinalIgnoreCase) || reference.Equals(Name, StringComparison.OrdinalIgnoreCase) || reference.Equals(FileName, StringComparison.OrdinalIgnoreCase);

    [GeneratedRegex(@"^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\z")]
    private static partial Regex IdPattern();
}

/// <summary>Every option narrows the result. Values in a list are compared without regard to case.</summary>
public sealed record LibraryFilter(
    LibraryKind? Kind = null, string? Search = null, string? Severity = null, string? Status = null, RuleSource? Target = null,
    string? Tactic = null, string? Technique = null, string? IsmControl = null, string? Advisory = null)
{
    public bool IsEmpty => this == new LibraryFilter();

    public bool Includes(LibraryItem item) =>
        (Kind is null || item.Kind == Kind)
        && Same(Severity, item.Severity)
        && Same(Status, item.Status)
        && (Target is not { } target || item.Targets.Contains(target))
        && (Tactic is null || item.Tactics.Contains(Tactic, StringComparer.OrdinalIgnoreCase))
        && (Technique is null || item.Techniques.Any(t => t.Equals(Technique, StringComparison.OrdinalIgnoreCase) || t.StartsWith(Technique + ".", StringComparison.OrdinalIgnoreCase)))
        && (IsmControl is null || item.IsmControls.Contains(IsmControl, StringComparer.OrdinalIgnoreCase))
        && (Advisory is null || item.Advisories.Any(a => a.Contains(Advisory, StringComparison.OrdinalIgnoreCase)))
        && (Search is null || new[] { item.Name, item.Description, item.Query, item.FileName }.Any(t => t.Contains(Search, StringComparison.OrdinalIgnoreCase)));

    private static bool Same(string? wanted, string? actual) => wanted is null || wanted.Equals(actual, StringComparison.OrdinalIgnoreCase);
}
