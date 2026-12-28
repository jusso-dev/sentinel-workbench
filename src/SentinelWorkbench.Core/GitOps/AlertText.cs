using System.Text;
using SentinelWorkbench.Common;
using SentinelWorkbench.Kql;

namespace SentinelWorkbench.GitOps;

/// <summary>The names and descriptions that a rule's alerts would get from the rows of its query.</summary>
/// <param name="Name">For the first row. Null when the name is the same for every alert, or there is no row.</param>
/// <param name="Problems">Why Sentinel would not use them. Whole sentences.</param>
public sealed record AlertText(string? Name, IReadOnlyList<string> Problems)
{
    /// <summary>These are from https://learn.microsoft.com/azure/sentinel/customize-alert-details#service-limits.</summary>
    private const int MostValues = 50;
    private const int MostNameBytes = 256;
    private const int MostDescriptionBytes = 5 * 1024;

    public static AlertText Of(RuleDocument rule, KqlResult result)
    {
        if (rule.Source == RuleSource.Defender)
        {
            return new(Fill(rule.Body.Str("detectionAction", "alertTemplate", "title"), result).FirstOrDefault(), []);
        }

        var names = Fill(rule.Body.Str("alertDetailsOverride", "alertDisplayNameFormat"), result);
        var descriptions = Fill(rule.Body.Str("alertDetailsOverride", "alertDescriptionFormat"), result);
        return new(names.FirstOrDefault(), [.. Check(names, "name", MostNameBytes, "256 bytes"), .. Check(descriptions, "description", MostDescriptionBytes, "5 KB")]);
    }

    private static IEnumerable<string> Check(IReadOnlyList<string> values, string what, int most, string limit)
    {
        if (values.Distinct().Count() is > MostValues and var count)
        {
            yield return $"These rows give {count:N0} different alert {what}s. With more than {MostValues} from one run, Sentinel uses none of them, and every alert gets the rule's own {what}. Narrow the query down, or take the column that varies most out of the {what}.";
        }

        if (values.Count(v => Encoding.UTF8.GetByteCount(v) > most) is > 0 and var tooLong)
        {
            yield return $"{(tooLong == 1 ? "1 row gives" : $"{tooLong:N0} rows give")} an alert {what} of more than {limit}, which Sentinel does not use.";
        }
    }

    /// <summary>The text for each row. Empty when it names no column, or one that the query does not return, which is reported elsewhere.</summary>
    private static List<string> Fill(string? format, KqlResult result)
    {
        var columns = result.Columns.Select((c, i) => (c.Name, i)).GroupBy(c => c.Name).ToDictionary(g => g.Key, g => g.First().i);
        var placeholders = RuleValidator.Placeholder().Matches(format ?? "");
        return placeholders.Count == 0 || !placeholders.All(m => columns.ContainsKey(m.Groups[1].Value.Trim())) ? []
            : [.. result.Rows.Select(row => RuleValidator.Placeholder().Replace(format!, m => columns[m.Groups[1].Value.Trim()] is var i && i < row.Length ? KqlCells.Text(row[i]) : ""))];
    }
}
