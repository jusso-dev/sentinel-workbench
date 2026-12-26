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

    /// <summary>
    /// How far back a rule's query filters the time of its events, when that is further than the rule reads. Null when the
    /// rule covers it. Only TimeGenerated and Timestamp count, because "AccountCreated > ago(90d)" needs no old events.
    /// Also null when the query looks at each event by itself, because then the filter is only wider than it has to be.
    /// </summary>
    public static TimeSpan? BeyondRule(string query, TimeSpan covered)
    {
        var tokens = KqlLexer.Tokenise(query, []).Where(t => t.Kind != KqlTokenKind.Comment).ToList();
        var lengths = new Dictionary<string, TimeSpan>(StringComparer.Ordinal);
        var moments = new Dictionary<string, TimeSpan>(StringComparer.Ordinal);
        var filters = new HashSet<TimeSpan>();
        var end = -1;
        for (var i = 0; i < tokens.Count; i++)
        {
            var declared = i > 2 && tokens[i - 1].Is("=") && tokens[i - 3].Is("let") ? tokens[i - 2].Text : null;
            if (declared is not null && Length(tokens[i]) is { } length)
            {
                lengths[declared] = length;
                continue;
            }

            var isAgo = tokens[i].Is("ago") && i + 3 < tokens.Count && tokens[i + 1].Is("(") && tokens[i + 3].Is(")");
            TimeSpan? back = isAgo
                ? Length(tokens[i + 2]) ?? (lengths.TryGetValue(tokens[i + 2].Text, out var known) ? known : null)
                : moments.TryGetValue(tokens[i].Text, out var moment) ? moment : null;
            if (back is null)
            {
                continue;
            }

            if (declared is not null)
            {
                // let start = ago(14d);
                moments[declared] = back.Value;
            }
            else if (FiltersEventTime(tokens, i) || (end >= 0 && i == end + 3 && tokens[i - 1].Is(".") && tokens[i - 2].Is(".")))
            {
                // The second part is the other end of "between (ago(7d) .. ago(1d))".
                filters.Add(back.Value);
                end = isAgo ? i + 3 : i;
            }
        }

        // Sentinel runs rules 5 minutes late to allow for slow data, so a difference that small is on purpose.
        return filters.Count > 0 && filters.Max() is var longest && longest > covered + TimeSpan.FromMinutes(5) && (filters.Count > 1 || Combines(tokens)) ? longest : null;
    }

    /// <summary>True when the answer depends on which events are read together, and not on each event by itself.</summary>
    public static bool CombinesEvents(string query) => Combines(KqlLexer.Tokenise(query, []));

    private static bool Combines(List<KqlToken> tokens) => tokens.Any(t => t.Kind == KqlTokenKind.Word && Combining.Contains(t.Text));

    private static readonly HashSet<string> Combining = ["summarize", "make-series", "distinct", "join", "lookup", "scan", "evaluate", "count", "top", "prev", "next"];

    /// <summary>True for TimeGenerated > ago(1d), TimeGenerated between (ago(1d) .. now()) and on TimeGenerated from ago(1d).</summary>
    private static bool FiltersEventTime(List<KqlToken> tokens, int at)
    {
        var i = at - 1;
        while (i >= 0 && (tokens[i].Text is "(" or ">" or "=" or "<" or "!" || tokens[i].Is("between") || tokens[i].Is("from")))
        {
            i--;
        }

        return i >= 0 && i < at - 1 && tokens[i].Text is "TimeGenerated" or "Timestamp";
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
