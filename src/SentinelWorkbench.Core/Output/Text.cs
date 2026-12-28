using System.Text;

namespace SentinelWorkbench.Output;

public static class Text
{
    /// <summary>Characters that cannot be seen, and that make a line show in another order than it is in.</summary>
    public const string DirectionMarks = "\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069";

    /// <summary>Never seen, whatever is around them. A zero-width space or a byte order mark often comes along with copied text.</summary>
    private const string Unseen = "\u00AD\u115F\u1160\u180E\u200B\u2060\u2061\u2062\u2063\u2064\u3164\uFEFF\uFFA0";

    /// <summary>These join letters in Arabic, Persian and Hindi, and the parts of an emoji. Between plain characters they do nothing.</summary>
    private const string Joiners = "\u061C\u200C\u200D\u200E\u200F";

    private const string OtherSpaces = "\u00A0\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A\u202F\u205F";

    /// <summary>True for a character that a reader cannot see, and that makes a value different from the one it looks like.</summary>
    public static bool IsUnseen(string value, int index) =>
        Unseen.Contains(value[index])
        || (Joiners.Contains(value[index]) && IsPlainAt(value, index - 1) && IsPlainAt(value, index + 1))
        // Tag characters, which spell out text that is not shown.
        || (char.IsSurrogatePair(value, index) && char.ConvertToUtf32(value, index) is >= 0xE0000 and <= 0xE007F);

    /// <summary>True for a character that looks like a space and is not equal to one, between plain characters. French has them before a colon, for example.</summary>
    public static bool IsOtherSpace(string value, int index) => OtherSpaces.Contains(value[index]) && IsPlainAt(value, index - 1) && IsPlainAt(value, index + 1);

    public static bool HasVisible(string value) => value.Any(c => !char.IsWhiteSpace(c) && !Unseen.Contains(c) && !Joiners.Contains(c) && !DirectionMarks.Contains(c));

    private static bool IsPlainAt(string value, int index) => index < 0 || index >= value.Length || char.IsAscii(value[index]);

    /// <summary>Shows what cannot be seen as text such as [U+202E], so that whoever reviews a query sees what runs.</summary>
    public static string Reveal(string value)
    {
        if (Ascii.IsValid(value))
        {
            return value;
        }

        var output = new StringBuilder(value.Length);
        for (var i = 0; i < value.Length; i++)
        {
            if (!DirectionMarks.Contains(value[i]) && !IsUnseen(value, i))
            {
                output.Append(value[i]);
                continue;
            }

            output.Append($"[U+{char.ConvertToUtf32(value, i):X4}]");
            i += char.IsSurrogatePair(value, i) ? 1 : 0;
        }

        return output.ToString();
    }

    /// <summary>
    /// Removes control characters before printing. Incident titles and log values can be chosen by an attacker,
    /// and escape sequences could otherwise rewrite what the analyst sees in the terminal.
    /// </summary>
    public static string Printable(string? value, bool keepLines = false)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "";
        }

        var output = new StringBuilder(value.Length);
        foreach (var c in value)
        {
            if (c == '\n' && keepLines)
            {
                output.Append(c);
            }
            else if (c is '\n' or '\r' or '\t')
            {
                output.Append(' ');
            }
            else if (!char.IsControl(c) && !DirectionMarks.Contains(c))
            {
                output.Append(c);
            }
        }

        return output.ToString();
    }

    public static string Shorten(string value, int width) => value.Length <= width ? value : value[..Whole(value, Math.Max(1, width - 3))] + "...";

    /// <summary>Breaks a text into lines, between words where that is possible.</summary>
    public static IReadOnlyList<string> Wrap(string value, int width)
    {
        var lines = new List<string>();
        var rest = value.AsSpan().TrimEnd();
        while (rest.Length > width)
        {
            var space = rest[..(width + 1)].LastIndexOf(' ');
            var end = space > 0 ? space : Whole(rest, width);
            lines.Add(rest[..end].TrimEnd().ToString());
            rest = rest[end..].TrimStart();
        }

        lines.Add(rest.ToString());
        return lines;
    }

    /// <summary>One less when a character such as an emoji, which takes two places, would be cut in half there.</summary>
    private static int Whole(ReadOnlySpan<char> value, int length) => length > 1 && char.IsHighSurrogate(value[length - 1]) ? length - 1 : length;
}

public static class Table
{
    private const int Gap = 2;

    /// <summary>What people copy into the next command. Half of it is of no use, so it is shown as a whole or not at all.</summary>
    private static readonly string[] Identifiers = ["ID", "Short name"];

    /// <summary>
    /// Prints aligned columns. When the terminal is narrow, long texts go on in the next line and nothing is lost. If that is not
    /// enough, the identifiers are left out.
    /// </summary>
    /// <returns>The heading of the column that was left out, or null.</returns>
    public static string? Write(TextWriter output, IReadOnlyList<string> headers, IEnumerable<IReadOnlyList<string?>> rows, int width)
    {
        const int Readable = 24;
        var cells = Cells(rows);
        var columns = Enumerable.Range(0, headers.Count).ToList();
        var widths = Natural(headers, cells);
        string? left = null;
        if (!Shrink(columns.Where(c => !Identifiers.Contains(headers[c])), Readable))
        {
            left = headers.FirstOrDefault(Identifiers.Contains);
            columns.RemoveAll(c => Identifiers.Contains(headers[c]));
            widths = Natural(headers, cells);
            Shrink(columns, 12);
        }

        Line(output, columns.Select(c => (Text.Shorten(headers[c], widths[c]), widths[c])));
        Line(output, columns.Select(c => (new string('-', widths[c]), widths[c])));
        foreach (var row in cells)
        {
            var lines = columns.Select(c => Text.Wrap(c < row.Length ? row[c] : "", widths[c])).ToList();
            for (var i = 0; i < lines.Max(l => l.Count); i++)
            {
                Line(output, columns.Select((c, at) => (i < lines[at].Count ? lines[at][i] : "", widths[c])));
            }
        }

        return left;

        bool Shrink(IEnumerable<int> which, int least)
        {
            var list = which.ToList();
            while (columns.Sum(c => widths[c]) + (Gap * (columns.Count - 1)) > width)
            {
                var widest = list.MaxBy(c => widths[c]);
                if (list.Count == 0 || widths[widest] <= least)
                {
                    return false;
                }

                widths[widest]--;
            }

            return true;
        }
    }

    /// <summary>The same for the result of a query, which can hold anything. Each row stays on one line, and what does not fit is cut off.</summary>
    public static void WriteData(TextWriter output, IReadOnlyList<string> headers, IEnumerable<IReadOnlyList<string?>> rows, int width)
    {
        var cells = Cells(rows);
        var widths = Natural(headers, cells);
        while (widths.Sum() + (Gap * (widths.Length - 1)) > width && widths.Max() > 12)
        {
            widths[Array.IndexOf(widths, widths.Max())]--;
        }

        Row([.. headers]);
        Row([.. widths.Select(w => new string('-', w))]);
        cells.ForEach(Row);

        void Row(string[] row) => Line(output, widths.Select((w, i) => (Text.Shorten(i < row.Length ? row[i] : "", w), w)));
    }

    private static List<string[]> Cells(IEnumerable<IReadOnlyList<string?>> rows) => [.. rows.Select(r => r.Select(c => Text.Printable(c)).ToArray())];

    private static int[] Natural(IReadOnlyList<string> headers, List<string[]> cells) =>
        [.. headers.Select((h, i) => Math.Max(h.Length, cells.Count == 0 ? 0 : cells.Max(r => i < r.Length ? r[i].Length : 0)))];

    private static void Line(TextWriter output, IEnumerable<(string Text, int Width)> cells) =>
        output.WriteLine(string.Concat(cells.Select(c => c.Text.PadRight(c.Width + Gap))).TrimEnd());
}

public static class Csv
{
    public static void Write(TextWriter output, IReadOnlyList<string> headers, IEnumerable<IReadOnlyList<(string Text, bool IsText)>> rows)
    {
        WriteRow(output, headers.Select(h => (h, true)));
        foreach (var row in rows)
        {
            WriteRow(output, row);
        }
    }

    private static void WriteRow(TextWriter output, IEnumerable<(string Text, bool IsText)> cells) =>
        output.Write(string.Join(',', cells.Select(c => Cell(c.Text, c.IsText))) + "\r\n");

    /// <summary>
    /// Text starting with = + - or @ gets a leading apostrophe, because spreadsheets run it as a formula and log
    /// data can be written by an attacker. Numbers are left as they are.
    /// </summary>
    public static string Cell(string value, bool isText)
    {
        if (isText && value.Length > 0 && value[0] is ('=' or '+' or '-' or '@' or '\t' or '\r'))
        {
            value = "'" + value;
        }

        return value.AsSpan().ContainsAny(",\"\r\n") ? $"\"{value.Replace("\"", "\"\"")}\"" : value;
    }
}
