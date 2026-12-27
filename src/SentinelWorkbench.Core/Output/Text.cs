using System.Text;

namespace SentinelWorkbench.Output;

public static class Text
{
    /// <summary>Characters that cannot be seen, and that make a line show in another order than it is in.</summary>
    public const string DirectionMarks = "\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069";

    /// <summary>Shows direction marks as text such as [U+202E], so that whoever reviews a query sees what runs.</summary>
    public static string Reveal(string value) =>
        value.AsSpan().ContainsAny(DirectionMarks) ? string.Concat(value.Select(c => DirectionMarks.Contains(c) ? $"[U+{(int)c:X4}]" : c.ToString())) : value;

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

    public static string Shorten(string value, int width) => value.Length <= width ? value : value[..Math.Max(1, width - 3)] + "...";
}

public static class Table
{
    /// <summary>Prints aligned columns. The widest columns shrink first when the terminal is narrow.</summary>
    public static void Write(TextWriter output, IReadOnlyList<string> headers, IEnumerable<IReadOnlyList<string?>> rows, int width)
    {
        var cells = rows.Select(r => r.Select(c => Text.Printable(c)).ToArray()).ToList();
        var widths = headers.Select((h, i) => Math.Max(h.Length, cells.Count == 0 ? 0 : cells.Max(r => i < r.Length ? r[i].Length : 0))).ToArray();
        const int Gap = 2;
        while (widths.Sum() + (Gap * (widths.Length - 1)) > width && widths.Max() > 12)
        {
            widths[Array.IndexOf(widths, widths.Max())]--;
        }

        WriteRow(headers);
        WriteRow([.. widths.Select(w => new string('-', w))]);
        foreach (var row in cells)
        {
            WriteRow(row);
        }

        void WriteRow(IReadOnlyList<string> row)
        {
            var line = new StringBuilder();
            for (var i = 0; i < widths.Length; i++)
            {
                line.Append(Text.Shorten(i < row.Count ? row[i] : "", widths[i]).PadRight(widths[i] + Gap));
            }

            output.WriteLine(line.ToString().TrimEnd());
        }
    }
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
