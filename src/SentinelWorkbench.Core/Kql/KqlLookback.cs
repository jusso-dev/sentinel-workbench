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

    /// <summary>The furthest that ago(), now() or datetime() goes back in the query, or null when it has none that can be read.</summary>
    public static TimeSpan? Longest(string query, DateTimeOffset now)
    {
        var tokens = KqlLexer.Tokenise(query, []).Where(t => t.Kind != KqlTokenKind.Comment).ToList();
        var times = new KqlTimes(tokens);
        TimeSpan? longest = null;
        for (var i = 0; i < tokens.Count; i++)
        {
            times.Declare(i);
            if (times.MomentAt(i) is { } moment)
            {
                Add(moment.Value);
                i = moment.Next - 1;
            }
            else if (tokens[i].Is("datetime") && i + 1 < tokens.Count && tokens[i + 1].Is("("))
            {
                var start = tokens[i + 1].Start + 1;
                // No date is longer than this.
                var end = query.IndexOf(')', start, Math.Min(100, query.Length - start));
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
        var times = new KqlTimes(tokens);
        var filters = new HashSet<TimeSpan>();
        var end = -1;
        for (var i = 0; i < tokens.Count; i++)
        {
            times.Declare(i);
            if (times.MomentAt(i) is not { } moment)
            {
                continue;
            }

            // The second part is the other end of "between (ago(7d) .. ago(1d))".
            if (FiltersEventTime(tokens, i) || (end >= 0 && i == end + 3 && tokens[i - 1].Is(".") && tokens[i - 2].Is(".")))
            {
                // now() is where every rule stops reading.
                if (moment.Value > TimeSpan.Zero)
                {
                    filters.Add(moment.Value);
                }

                end = moment.Next - 1;
            }

            i = moment.Next - 1;
        }

        // Sentinel runs rules 5 minutes late to allow for slow data, so a difference that small is on purpose. A rule cannot read
        // much more than 14 days, and one that learns from 14 days and looks at the hour after them works well enough.
        var allowed = covered >= TimeSpan.FromDays(14) ? TimeSpan.FromDays(1) : TimeSpan.FromMinutes(5);
        return filters.Count > 0 && filters.Max() is var longest && longest > covered + allowed && (filters.Count > 1 || Combines(tokens)) ? longest : null;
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
}
