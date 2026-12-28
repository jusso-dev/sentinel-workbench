using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace SentinelWorkbench.Kql;

public enum KqlTokenKind
{
    Word,
    Number,
    String,
    Symbol,
    Comment,
}

/// <param name="Start">Where the token begins in the query text.</param>
public readonly record struct KqlToken(KqlTokenKind Kind, string Text, int Line, int Column, int Start)
{
    public bool Is(string text) => Kind is KqlTokenKind.Symbol or KqlTokenKind.Word && string.Equals(Text, text, StringComparison.Ordinal);
}

public sealed record KqlIssue(bool IsError, int Line, int Column, string Message);

/// <summary>
/// A small tokeniser for Kusto Query Language. It understands enough (strings, comments, brackets, operators)
/// to catch broken files locally. The service remains the authority on whether a query is valid.
/// </summary>
public static partial class KqlLexer
{
    private const string SmartQuotes = "\u2018\u2019\u201C\u201D";
    private const string LongDashes = "\u2010\u2011\u2012\u2013\u2014\u2015\u2212";

    /// <summary>
    /// Kusto reads these as spaces, but .NET does not. A zero-width space often comes along when a query is copied from a web
    /// page. From TextFacts.cs in https://github.com/microsoft/Kusto-Query-Language.
    /// </summary>
    private const string MoreSpaces = "\u200B\u180E\uFEFF";

    public static List<KqlToken> Tokenise(string text, List<KqlIssue> issues)
    {
        var tokens = new List<KqlToken>();
        int i = 0, line = 1, lineStart = 0;
        while (i < text.Length)
        {
            var c = text[i];
            var column = i - lineStart + 1;
            if (c == '\n')
            {
                line++;
                lineStart = ++i;
                continue;
            }

            if (char.IsWhiteSpace(c) || MoreSpaces.Contains(c))
            {
                i++;
                continue;
            }

            if (c == '/' && Peek(1) == '/')
            {
                var end = text.IndexOf('\n', i);
                end = end < 0 ? text.Length : end;
                tokens.Add(new(KqlTokenKind.Comment, text[i..end].TrimEnd(), line, column, i));
                CheckDirection(tokens[^1]);
                i = end;
                continue;
            }

            if (StartsString(out var prefix))
            {
                var start = i;
                var startLine = line;
                i += prefix;
                var closed = ReadString(prefix > 0 && text[(start)..(start + prefix)].Contains('@'));
                tokens.Add(new(KqlTokenKind.String, text[start..i], startLine, column, start));
                CheckDirection(tokens[^1]);
                CheckUnseen(tokens[^1], prefix);
                if (!closed)
                {
                    issues.Add(new(true, startLine, column, "This string is never closed."));
                }

                continue;
            }

            if (char.IsAsciiLetter(c) || c is '_' or '$')
            {
                var start = i;
                while (i < text.Length && (char.IsAsciiLetterOrDigit(text[i]) || text[i] is '_' or '$'
                    || (text[i] == '-' && IsHyphenatedOperator(text, start, i))))
                {
                    i++;
                }

                tokens.Add(new(KqlTokenKind.Word, text[start..i], line, column, start));
                continue;
            }

            if (char.IsAsciiDigit(c))
            {
                // A name can start with a digit too, such as 5_Min_Count.
                var start = i;
                var plain = true;
                while (i < text.Length && (char.IsAsciiLetterOrDigit(text[i]) || text[i] == '_' || (plain && text[i] == '.' && i + 1 < text.Length && char.IsAsciiDigit(text[i + 1]))))
                {
                    plain &= text[i] == '.' || char.IsAsciiDigit(text[i]);
                    i++;
                }

                var value = text[start..i];
                tokens.Add(new(plain || NumberText().IsMatch(value) || Duration(value) is not null ? KqlTokenKind.Number : KqlTokenKind.Word, value, line, column, start));
                continue;
            }

            var width = char.IsSurrogatePair(text, i) ? 2 : 1;
            if (c > '\u007E' || char.IsControl(c))
            {
                var hidden = char.IsControl(c) || char.GetUnicodeCategory(text, i) == UnicodeCategory.Format;
                issues.Add(new(!char.IsLetter(text, i), line, column, Unexpected(text.Substring(i, width), hidden)));
                if (hidden)
                {
                    // What is around it is judged as it looks.
                    i += width;
                    continue;
                }
            }

            tokens.Add(new(KqlTokenKind.Symbol, text.Substring(i, width), line, column, i));
            i += width;
        }

        return tokens;

        void CheckDirection(KqlToken token)
        {
            if (token.Text.AsSpan().IndexOfAny(Output.Text.DirectionMarks) is >= 0 and var at)
            {
                issues.Add(new(false, token.Line, token.Column, $"There is a hidden character here (U+{(int)token.Text[at]:X4}) that changes the direction of text, so this can look different from what runs."));
            }
        }

        // A value like this is valid, so the query runs, and never matches. It is reported once for each string.
        void CheckUnseen(KqlToken token, int prefix)
        {
            var value = token.Text;
            if (Ascii.IsValid(value))
            {
                return;
            }

            if (value.Contains('\uFFFD'))
            {
                issues.Add(new(false, token.Line, token.Column, "This text has a '\uFFFD' in it. That stands for a character that was lost when a file was saved in one encoding and read in another, so the text may never match."));
            }

            var found = Enumerable.Range(0, value.Length).Where(n => Output.Text.IsUnseen(value, n) || Output.Text.IsOtherSpace(value, n)).ToList();

            // Text with nothing else in it is there to look for the character itself, or to replace it.
            if (found.Count == 0 || !Output.Text.HasVisible(value[prefix..].Trim('"', '\'', '`')))
            {
                return;
            }

            var (at, before) = (found[0], value[..found[0]]);
            var code = char.ConvertToUtf32(value, at);
            var written = code > 0xFFFF ? $"\\U{code:X8}" : $"\\u{code:X4}";
            var breaks = before.Count(c => c == '\n');
            issues.Add(new(false, token.Line + breaks, breaks == 0 ? token.Column + at : at - before.LastIndexOf('\n'),
                (Output.Text.IsUnseen(value, at) ? $"This text has a character that cannot be seen (U+{code:X4}), so it may never match." : $"This text has a character that only looks like a space (U+{code:X4}), so it may never match.")
                + $" It often comes along when a value is copied. {(Output.Text.IsUnseen(value, at) ? "Delete it" : "Replace it with a space")}, or write {written} if it is meant."));
        }

        char Peek(int offset) => i + offset < text.Length ? text[i + offset] : '\0';

        // Strings may be prefixed: @ (verbatim), h or H (hidden from telemetry), or both.
        bool StartsString(out int prefixLength)
        {
            prefixLength = 0;
            while (prefixLength < 2 && Peek(prefixLength) is '@' or 'h' or 'H')
            {
                prefixLength++;
            }

            for (; prefixLength >= 0; prefixLength--)
            {
                if (Peek(prefixLength) is '"' or '\'' || (Peek(prefixLength) == '`' && Peek(prefixLength + 1) == '`' && Peek(prefixLength + 2) == '`'))
                {
                    return true;
                }
            }

            prefixLength = 0;
            return false;
        }

        bool ReadString(bool verbatim)
        {
            var quote = text[i];
            if (quote == '`')
            {
                var end = text.IndexOf("```", i + 3, StringComparison.Ordinal);
                var stop = end < 0 ? text.Length : end + 3;
                for (; i < stop; i++)
                {
                    if (text[i] == '\n')
                    {
                        line++;
                        lineStart = i + 1;
                    }
                }

                return end >= 0;
            }

            for (i++; i < text.Length && text[i] != '\n'; i++)
            {
                if (!verbatim && text[i] == '\\' && Peek(1) is not ('\n' or '\0'))
                {
                    i++;
                }
                else if (text[i] == quote)
                {
                    if (verbatim && Peek(1) == quote)
                    {
                        i++;
                        continue;
                    }

                    i++;
                    return true;
                }
            }

            return false;
        }
    }

    /// <summary>
    /// Kusto only has plain letters, digits and ASCII symbols outside of strings and comments. None of the queries that Microsoft
    /// publishes has anything else there.
    /// </summary>
    private static string Unexpected(string character, bool hidden) =>
        hidden ? $"There is a hidden character here (U+{char.ConvertToUtf32(character, 0):X4}). It often comes along when a query is copied from a page or a chat. Delete it."
        : SmartQuotes.Contains(character, StringComparison.Ordinal) ? "Curly quotes are not valid in KQL. Replace them with straight quotes."
        : LongDashes.Contains(character, StringComparison.Ordinal) ? "A long dash is not valid in KQL. Replace it with '-'."
        : char.IsLetter(character, 0) ? $"'{character}' is not a plain letter. A name that has one needs brackets and quotes, such as ['name']."
        : $"'{character}' is not valid in KQL, except in quotes.";

    /// <summary>Reads a length of time such as 14d, 1.5h or 90minutes, or returns null. The units are from Kusto's TokenParser.cs.</summary>
    public static TimeSpan? Duration(string text)
    {
        var letters = text.AsSpan().IndexOfAnyExcept("0123456789.");
        return letters > 0 && Units.TryGetValue(text[letters..], out var unit)
            && double.TryParse(text.AsSpan(0, letters), NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var amount) && amount <= 100_000 ? amount * unit : null;
    }

    private static readonly Dictionary<string, TimeSpan> Units = new (string[] Names, TimeSpan Unit)[]
    {
        (["d", "day", "days"], TimeSpan.FromDays(1)),
        (["h", "hr", "hrs", "hour", "hours"], TimeSpan.FromHours(1)),
        (["m", "min", "minute", "minutes"], TimeSpan.FromMinutes(1)),
        (["s", "sec", "second", "seconds"], TimeSpan.FromSeconds(1)),
        (["ms", "milli", "millis", "millisec", "millisecond", "milliseconds"], TimeSpan.FromMilliseconds(1)),
        (["micro", "micros", "microsec", "microsecond", "microseconds"], TimeSpan.FromMicroseconds(1)),
        (["tick", "ticks", "nano", "nanos", "nanosec", "nanosecond", "nanoseconds"], TimeSpan.FromTicks(1)),
    }.SelectMany(u => u.Names.Select(n => (n, u.Unit))).ToDictionary(u => u.n, u => u.Unit, StringComparer.Ordinal);

    /// <summary>1e5, the start of 1e-5, and 0x1F.</summary>
    [GeneratedRegex(@"^(\d+(\.\d+)?[eE]\d*|0[xX][0-9a-fA-F]+)\z")]
    private static partial Regex NumberText();

    /// <summary>Operators such as mv-expand contain a hyphen, while a-b elsewhere is subtraction.</summary>
    private static bool IsHyphenatedOperator(string text, int start, int hyphen) =>
        KqlOperators.HyphenPrefixes.Contains(text[start..hyphen]) && hyphen + 1 < text.Length && char.IsAsciiLetter(text[hyphen + 1]);
}

public static class KqlOperators
{
    /// <summary>Tabular operators that can follow a pipe.</summary>
    public static readonly HashSet<string> Tabular =
    [
        "as", "assert-schema", "consume", "count", "distinct", "evaluate", "extend", "externaldata", "facet", "filter", "find", "fork", "getschema",
        "graph-mark-components", "graph-match", "graph-shortest-paths", "graph-to-table", "graph-where-edges", "graph-where-nodes", "invoke", "join", "limit", "lookup", "macro-expand",
        "make-graph", "make-series", "mv-apply", "mv-expand", "mvapply", "mvexpand", "order", "parse", "parse-kv", "parse-where", "partition",
        "project", "project-away", "project-by-names", "project-keep", "project-rename", "project-reorder", "project-smart", "reduce", "render", "sample",
        "sample-distinct", "scan", "search", "serialize", "sort", "summarize", "take", "top", "top-hitters", "top-nested", "union", "where",
    ];

    /// <summary>What can stand before a hyphen inside an operator, such as "graph" and "graph-to" for graph-to-table.</summary>
    public static readonly HashSet<string> HyphenPrefixes = [.. Tabular.SelectMany(o => o.Select((c, i) => (c, i)).Where(p => p.c == '-').Select(p => o[..p.i]))];
}
