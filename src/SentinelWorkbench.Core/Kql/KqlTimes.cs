using System.Globalization;

namespace SentinelWorkbench.Kql;

/// <summary>
/// Works out lengths of time and moments in a query, such as "2 * delay + 14d" and "startofday(ago(lookback))", with the names
/// that "let" gave them so far. What depends on the data, or on anything else that is not known here, is not read.
/// </summary>
internal sealed class KqlTimes(List<KqlToken> tokens)
{
    /// <summary>Far more brackets than anybody writes, and few enough to be read safely.</summary>
    private const int MostNested = 20;
    private const double MostDays = 100_000;

    private readonly Dictionary<string, TimeSpan> lengths = new(StringComparer.Ordinal);
    private readonly Dictionary<string, TimeSpan> moments = new(StringComparer.Ordinal);

    /// <summary>Remembers "let lookback = 14d;" and "let start = ago(lookback);" when one starts here.</summary>
    public void Declare(int at)
    {
        if (!Is(at, "let") || !Is(at + 2, "="))
        {
            return;
        }

        var name = tokens[at + 1].Text;
        var (length, moment) = (Length(at + 3, 0), Moment(at + 3, 0));
        lengths.Remove(name);
        moments.Remove(name);
        if (length is { } l && IsEnd(l.Next))
        {
            lengths[name] = l.Value;
        }
        else if (moment is { } m && IsEnd(m.Next))
        {
            moments[name] = m.Value;
        }
    }

    /// <summary>How long ago the moment that starts here was, and the token after it. Null when none starts here.</summary>
    public (TimeSpan Value, int Next)? MomentAt(int at) => Moment(at, 0);

    private (TimeSpan Value, int Next)? Moment(int at, int depth)
    {
        if (depth > MostNested || at >= tokens.Count || tokens[at].Kind != KqlTokenKind.Word)
        {
            return null;
        }

        (TimeSpan Value, int Next) moment;
        if (moments.TryGetValue(tokens[at].Text, out var known))
        {
            moment = (known, at + 1);
        }
        else if (!Is(at + 1, "("))
        {
            return null;
        }
        else if (Is(at, "now") && Is(at + 2, ")"))
        {
            moment = (TimeSpan.Zero, at + 3);
        }
        else if ((Is(at, "ago") || Is(at, "now")) && Length(at + 2, depth + 1) is { } length && Is(length.Next, ")"))
        {
            moment = (Is(at, "ago") ? length.Value : -length.Value, length.Next + 1);
        }
        else if (Rounding.Contains(tokens[at].Text) && Moment(at + 2, depth + 1) is { } inner && Closing(inner.Next) is { } close)
        {
            // The start of a day is a little earlier. Leaving that out never makes a query look back further than it does.
            moment = (inner.Value, close + 1);
        }
        else
        {
            return null;
        }

        while ((Is(moment.Next, "-") || Is(moment.Next, "+")) && Product(moment.Next + 1, depth + 1) is { } change
            && Checked(moment.Value.TotalDays + (Is(moment.Next, "-") ? 1 : -1) * change.Value.TotalDays) is not null)
        {
            moment = (Is(moment.Next, "-") ? moment.Value + change.Value : moment.Value - change.Value, change.Next);
        }

        return moment;
    }

    private static readonly HashSet<string> Rounding = ["startofday", "startofweek", "startofmonth", "startofyear", "bin", "todatetime"];

    /// <summary>The bracket that closes a call whose first argument ends here. The others are plain, such as the 1d of bin(ago(7d), 1d).</summary>
    private int? Closing(int at)
    {
        if (Is(at, ","))
        {
            at += Is(at + 1, "-") ? 3 : 2;
        }

        return Is(at, ")") ? at : null;
    }

    private (TimeSpan Value, int Next)? Length(int at, int depth)
    {
        var negative = Is(at, "-");
        if (Product(negative ? at + 1 : at, depth) is not { } sum)
        {
            return null;
        }

        sum.Value = negative ? -sum.Value : sum.Value;
        while (Is(sum.Next, "-") || Is(sum.Next, "+"))
        {
            // Half of a sum says nothing about the whole.
            if (Product(sum.Next + 1, depth) is not { } next || Checked(sum.Value.TotalDays + next.Value.TotalDays) is null || Checked(sum.Value.TotalDays - next.Value.TotalDays) is null)
            {
                return null;
            }

            sum = (Is(sum.Next, "-") ? sum.Value - next.Value : sum.Value + next.Value, next.Next);
        }

        return sum;
    }

    /// <summary>Such as 14d, lookback, 2 * lookback or lookback * 2.</summary>
    private (TimeSpan Value, int Next)? Product(int at, int depth)
    {
        if (Number(at) is { } first)
        {
            return Is(at + 1, "*") && Single(at + 2, depth) is { } times && Checked(times.Value.TotalDays * first) is not null ? (times.Value * first, times.Next) : null;
        }

        if (Single(at, depth) is not { } length)
        {
            return null;
        }

        if (!Is(length.Next, "*"))
        {
            return length;
        }

        return Number(length.Next + 1) is { } factor && Checked(length.Value.TotalDays * factor) is not null ? (length.Value * factor, length.Next + 2) : null;
    }

    private (TimeSpan Value, int Next)? Single(int at, int depth)
    {
        if (depth > MostNested || at >= tokens.Count)
        {
            return null;
        }

        if (tokens[at].Kind == KqlTokenKind.Number)
        {
            return KqlLexer.Duration(tokens[at].Text) is { } length ? (length, at + 1) : null;
        }

        if (tokens[at].Kind == KqlTokenKind.Word && lengths.TryGetValue(tokens[at].Text, out var known))
        {
            return (known, at + 1);
        }

        // timespan(14d), totimespan(14d), or only the brackets.
        var open = Is(at, "timespan") || Is(at, "totimespan") || Is(at, "time") ? at + 1 : at;
        return Is(open, "(") && Length(open + 1, depth + 1) is { } inner && Is(inner.Next, ")") ? (inner.Value, inner.Next + 1) : null;
    }

    private double? Number(int at) =>
        at < tokens.Count && tokens[at].Kind == KqlTokenKind.Number
        && double.TryParse(tokens[at].Text, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var number) ? number : null;

    private static double? Checked(double days) => Math.Abs(days) <= MostDays ? days : null;

    private bool Is(int at, string text) => at < tokens.Count && tokens[at].Is(text);

    private bool IsEnd(int at) => at >= tokens.Count || Is(at, ";");
}
