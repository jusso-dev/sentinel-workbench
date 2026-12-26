using System.Globalization;

namespace SentinelWorkbench.Kql;

/// <summary>
/// Finds how far back a query itself looks. Both services also take a time range beside the query and use the shorter of
/// the two, so without this a query for the last 14 days could silently search only one.
/// </summary>
public static class KqlLookback
{
    /// <summary>Older dates are used for arithmetic, such as datetime(1970-01-01), and not to search that far back.</summary>
    private static readonly TimeSpan Oldest = TimeSpan.FromDays(730);

    /// <summary>The longest ago() or datetime() in the query, or null when it has none that can be read.</summary>
    public static TimeSpan? Longest(string query, DateTimeOffset now)
    {
        var tokens = KqlLexer.Tokenise(query, []).Where(t => t.Kind != KqlTokenKind.Comment).ToList();
        var named = new Dictionary<string, TimeSpan>(StringComparer.Ordinal);
        TimeSpan? longest = null;
        for (var i = 0; i + 3 < tokens.Count; i++)
        {
            // let lookback = 14d;
            if (tokens[i].Is("let") && tokens[i + 2].Is("=") && Length(tokens[i + 3]) is { } value)
            {
                named[tokens[i + 1].Text] = value;
            }
            else if (tokens[i].Is("ago") && tokens[i + 1].Is("(") && tokens[i + 3].Is(")"))
            {
                Add(Length(tokens[i + 2]) ?? (named.TryGetValue(tokens[i + 2].Text, out var known) ? known : null));
            }
            else if (tokens[i].Is("datetime") && tokens[i + 1].Is("("))
            {
                var start = tokens[i + 1].Start + 1;
                var end = query.IndexOf(')', start);
                if (end > 0 && DateTimeOffset.TryParse(query.AsSpan(start, end - start).Trim().Trim("\"'"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date))
                {
                    Add(now - date);
                }
            }
        }

        return longest;

        void Add(TimeSpan? span)
        {
            if (span > TimeSpan.Zero && span <= Oldest && !(span <= longest))
            {
                longest = span;
            }
        }
    }

    /// <summary>Such as "14 days" or "90 minutes".</summary>
    public static string Describe(TimeSpan span)
    {
        var (count, unit) = span.TotalDays >= 2 ? (span.TotalDays, "day") : span.TotalHours >= 2 ? (span.TotalHours, "hour") : (span.TotalMinutes, "minute");
        var rounded = Math.Ceiling(count);
        return $"{rounded.ToString("N0", CultureInfo.InvariantCulture)} {unit}{(rounded == 1 ? "" : "s")}";
    }

    /// <summary>Reads a literal such as 14d, 1.5h or 90m.</summary>
    private static TimeSpan? Length(KqlToken token)
    {
        if (token.Kind != KqlTokenKind.Number || token.Text.Length < 2 || !double.TryParse(token.Text.AsSpan(0, token.Text.Length - 1), NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var amount) || amount > 100_000)
        {
            return null;
        }

        return token.Text[^1] switch { 'd' => TimeSpan.FromDays(amount), 'h' => TimeSpan.FromHours(amount), 'm' => TimeSpan.FromMinutes(amount), 's' => TimeSpan.FromSeconds(amount), _ => null };
    }
}
