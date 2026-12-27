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
