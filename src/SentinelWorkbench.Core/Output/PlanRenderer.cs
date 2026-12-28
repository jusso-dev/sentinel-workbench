using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SentinelWorkbench.GitOps;

namespace SentinelWorkbench.Output;

public static partial class PlanRenderer
{
    /// <summary>Lets the pipelines find and update their earlier comment instead of adding a new one each run.</summary>
    public const string Marker = "<!-- sentinel-workbench-plan -->";

    private const int MaxValueLength = 120;

    /// <summary>For the part of a long value that changed. It has room for a few entity mappings or response actions.</summary>
    private const int MaxChangeLength = 300;

    /// <summary>How much of what stayed the same is shown on both sides of a change.</summary>
    private const int Context = 30;

    public static string Label(ChangeKind change) => change switch
    {
        ChangeKind.AutoDisabled => "AUTO DISABLED",
        ChangeKind.InSync => "in sync",
        _ => change.ToString().ToLowerInvariant(),
    };

    public static string Summary(Plan plan)
    {
        var parts = Enum.GetValues<ChangeKind>().Where(k => plan.Count(k) > 0).Select(k => $"{plan.Count(k)} {Label(k)}").ToList();
        return parts.Count == 0 ? "No rules found." : string.Join(", ", parts) + ".";
    }

    public static string Text(Plan plan)
    {
        var output = new StringBuilder();
        foreach (var item in plan.Changes)
        {
            output.AppendLine($"{Label(item.Change),-14} {item.Source.Key(),-9} {Output.Text.Printable(item.DisplayName)}  [{item.Id}]");
            if (item.File is not null)
            {
                output.AppendLine($"    file: {item.File}");
            }

            foreach (var note in Notes(item))
            {
                output.AppendLine($"    note: {note}");
            }

            output.Append(Fields(item.Fields));
        }

        foreach (var warning in plan.Warnings)
        {
            output.AppendLine($"warning: {warning}");
        }

        output.AppendLine(Summary(plan));
        return output.ToString();
    }

    /// <summary>One line for each setting, and a line-by-line difference for queries.</summary>
    public static string Fields(IEnumerable<FieldChange> fields)
    {
        var output = new StringBuilder();
        foreach (var field in fields)
        {
            if (!IsQuery(field))
            {
                var (live, desired) = Values(field);
                output.AppendLine($"    {field.Path}: {live} -> {desired}");
                continue;
            }

            output.AppendLine("    query:");
            foreach (var line in LineDiff.Between(field.Live ?? "", field.Desired ?? ""))
            {
                output.AppendLine("      " + Output.Text.Printable(Output.Text.Reveal(line)));
            }
        }

        return output.ToString();
    }

    /// <summary>
    /// Renders a pull request comment. GitHub rejects comments over 65,536 characters, so later details are
    /// dropped once the limit is near. The summary table always comes first.
    /// </summary>
    /// <param name="commit">The commit it is about. A comment stays when a later push fails, and would then look up to date.</param>
    public static string Markdown(Plan plan, int maxLength = 60_000, string? commit = null)
    {
        var output = new StringBuilder();
        output.Append(Marker).Append("\n## Sentinel Workbench plan\n\n");
        output.Append(plan.HasChanges ? Summary(plan) : "No changes. Git and the tenant match.").Append("\n\n");
        if (!string.IsNullOrWhiteSpace(commit))
        {
            output.Append("For commit ").Append(Escape(commit.Trim() is { Length: > 10 } full ? full[..10] : commit.Trim())).Append(".\n\n");
        }

        foreach (var warning in plan.Warnings)
        {
            output.Append("> **Warning:** ").Append(Escape(warning)).Append("\n\n");
        }

        if (!plan.HasChanges)
        {
            return output.ToString();
        }

        // The details below are folded, and the end of a long comment is cut off. So what matters most is in the table, and first.
        var changes = plan.Changes.OrderBy(i => i.Consequences.Count == 0).ToList();
        var hasConsequences = changes.Any(i => i.Consequences.Count > 0);
        output.Append(hasConsequences ? "| Change | Source | Rule | What to check | File |\n| --- | --- | --- | --- | --- |\n" : "| Change | Source | Rule | File |\n| --- | --- | --- | --- |\n");
        var shown = 0;
        foreach (var item in changes)
        {
            var row = $"| {Label(item.Change)} | {item.Source.Key()} | {Escape(item.DisplayName)} | {(hasConsequences ? $"{Escape(string.Join(' ', item.Consequences))} | " : "")}{(item.File is null ? "" : Escape(item.File))} |\n";
            if (output.Length + row.Length > maxLength * 3 / 4)
            {
                output.Append($"\n{changes.Count - shown} more changes are not listed. See the pipeline log.\n");
                return output.ToString();
            }

            output.Append(row);
            shown++;
        }

        output.Append('\n');
        foreach (var item in changes)
        {
            var details = Details(item);
            if (details.Length == 0)
            {
                continue;
            }

            if (output.Length + details.Length > maxLength - 200)
            {
                output.Append("Some details were left out to stay under the comment size limit. See the pipeline log for the full plan.\n");
                break;
            }

            output.Append(details);
        }

        return output.ToString();
    }

    public static JsonObject Json(Plan plan)
    {
        var summary = new JsonObject();
        foreach (var kind in Enum.GetValues<ChangeKind>())
        {
            summary[Key(kind)] = plan.Count(kind);
        }

        var items = new JsonArray();
        foreach (var item in plan.Changes)
        {
            var fields = new JsonArray();
            foreach (var field in item.Fields)
            {
                fields.Add((JsonNode)new JsonObject { ["path"] = field.Path, ["live"] = field.Live, ["desired"] = field.Desired });
            }

            items.Add((JsonNode)new JsonObject
            {
                ["change"] = Key(item.Change),
                ["source"] = item.Source.Key(),
                ["id"] = item.Id,
                ["displayName"] = item.DisplayName,
                ["kind"] = item.RuleKind,
                ["file"] = item.File,
                ["note"] = item.Note,
                ["unclear"] = item.IsUnclear,
                ["changed"] = item.Changed is not { } changed ? null : new JsonObject { ["at"] = changed.At.UtcDateTime.ToString("O"), ["by"] = changed.By, ["deleted"] = changed.IsDeletion },
                ["automatedActions"] = item.AutomatedActions.ToArrayNode(),
                ["consequences"] = item.Consequences.ToArrayNode(),
                ["fields"] = fields,
            });
        }

        return new JsonObject
        {
            ["hasChanges"] = plan.HasChanges,
            ["summary"] = summary,
            ["changes"] = items,
            ["warnings"] = plan.Warnings.ToArrayNode(),
        };
    }

    private static JsonArray ToArrayNode(this IEnumerable<string> values) => Common.JsonNodes.ToJsonArray(values);

    private static string Key(ChangeKind kind) => char.ToLowerInvariant(kind.ToString()[0]) + kind.ToString()[1..];

    private static string Details(PlanItem item)
    {
        var notes = Notes(item).ToList();
        if (notes.Count == 0 && item.Fields.Count == 0)
        {
            return "";
        }

        var output = new StringBuilder();
        output.Append("<details><summary>").Append(Label(item.Change)).Append(": ").Append(Html(item.DisplayName)).Append("</summary>\n\n");
        foreach (var note in notes)
        {
            output.Append(Escape(note)).Append("\n\n");
        }

        var values = item.Fields.Where(f => !IsQuery(f)).ToList();
        if (values.Count > 0)
        {
            output.Append("| Setting | Tenant | Git |\n| --- | --- | --- |\n");
            foreach (var field in values)
            {
                var (live, desired) = Values(field);
                output.Append($"| {Escape(field.Path)} | {Escape(live)} | {Escape(desired)} |\n");
            }

            output.Append('\n');
        }

        foreach (var field in item.Fields.Where(IsQuery))
        {
            var diff = string.Join('\n', LineDiff.Between(field.Live ?? "", field.Desired ?? "").Select(l => Output.Text.Printable(Output.Text.Reveal(l))));
            var fence = "```";
            while (diff.Contains(fence, StringComparison.Ordinal))
            {
                fence += "`";
            }

            output.Append(fence).Append("diff\n").Append(diff).Append('\n').Append(fence).Append("\n\n");
        }

        return output.Append("</details>\n\n").ToString();
    }

    private static IEnumerable<string> Notes(PlanItem item)
    {
        if (item.Note is not null)
        {
            yield return item.Note;
        }

        if (item.Changed is not null)
        {
            yield return item.Changed.ToString();
        }

        if (item.AlsoOnNote is { } both)
        {
            yield return both;
        }

        if (item.AutomatedActions.Count > 0)
        {
            yield return $"This rule acts without an analyst: {string.Join(", ", item.AutomatedActions)}.";
        }
    }

    private static bool IsQuery(FieldChange field) => field.Path is "query" or "queryCondition.queryText";

    /// <summary>
    /// Both sides of a change. Of long values it shows the part that is different, because the start of a description or of a list
    /// of entity mappings is often the same, and a reviewer would see the same text twice.
    /// </summary>
    private static (string Live, string Desired) Values(FieldChange field)
    {
        if (field.Live is null || field.Desired is null)
        {
            return (field.Live is null ? "(not set)" : Output.Text.Shorten(Shown(field.Live), MaxValueLength), field.Desired is null ? "(not set)" : Output.Text.Shorten(Shown(field.Desired), MaxValueLength));
        }

        var (live, desired) = (Shown(field.Live), Shown(field.Desired));
        if (live == desired)
        {
            // Only the line breaks or tabs are different, and those are printed as spaces.
            (live, desired) = (Shown(WithBreaks(field.Live)), Shown(WithBreaks(field.Desired)));
        }

        if (live.Length <= MaxValueLength && desired.Length <= MaxValueLength)
        {
            return (live, desired);
        }

        var start = live.AsSpan().CommonPrefixLength(desired);
        var end = 0;
        while (end < Math.Min(live.Length, desired.Length) - start && live[^(end + 1)] == desired[^(end + 1)])
        {
            end++;
        }

        return (Part(live), Part(desired));

        string Part(string text)
        {
            var from = start <= Context ? 0 : start - Context;
            var to = end <= Context ? text.Length : text.Length - end + Context;

            // Not in the middle of an emoji.
            from -= from > 0 && char.IsLowSurrogate(text[from]) ? 1 : 0;
            to += to < text.Length && char.IsLowSurrogate(text[to]) ? 1 : 0;
            var part = text[from..to];
            return (from > 0 ? "..." : "") + (part.Length > MaxChangeLength ? Output.Text.Shorten(part, MaxChangeLength) : part + (to < text.Length ? "..." : ""));
        }

        static string Shown(string value) => Output.Text.Printable(Output.Text.Reveal(value));

        static string WithBreaks(string value) => value.Replace("\r", "\\r", StringComparison.Ordinal).Replace("\n", "\\n", StringComparison.Ordinal).Replace("\t", "\\t", StringComparison.Ordinal);
    }

    /// <summary>Rule names come from the tenant, so they must not be able to add markup, links or mentions.</summary>
    private static string Escape(string text)
    {
        var output = new StringBuilder();
        foreach (var c in Unlinked(text))
        {
            if (c is '<' or '>' or '&')
            {
                output.Append(System.Net.WebUtility.HtmlEncode(c.ToString()));
            }
            else
            {
                if (c is '|' or '`' or '*' or '_' or '[' or ']' or '\\' or '#' or '!' or '~')
                {
                    output.Append('\\');
                }

                output.Append(c);
            }
        }

        return output.ToString();
    }

    private static string Html(string text) => System.Net.WebUtility.HtmlEncode(Unlinked(text));

    /// <summary>
    /// GitHub turns bare web addresses, email addresses and mentions into links by itself. A zero-width space stops that and
    /// leaves the text looking the same.
    /// </summary>
    private static string Unlinked(string text) => LinkStart().Replace(Output.Text.Printable(text), "$&\u200B");

    [GeneratedRegex(@":(?=//)|\bwww(?=\.)|@", RegexOptions.IgnoreCase)]
    private static partial Regex LinkStart();
}
