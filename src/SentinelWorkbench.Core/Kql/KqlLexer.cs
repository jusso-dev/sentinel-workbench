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
public static class KqlLexer
{
    private const string SmartQuotes = "\u2018\u2019\u201C\u201D";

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

            if (char.IsWhiteSpace(c) || c == '\uFEFF')
            {
                i++;
                continue;
            }

            if (c == '/' && Peek(1) == '/')
            {
                var end = text.IndexOf('\n', i);
                end = end < 0 ? text.Length : end;
                tokens.Add(new(KqlTokenKind.Comment, text[i..end].TrimEnd(), line, column, i));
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
                var start = i;
                while (i < text.Length && (char.IsAsciiLetterOrDigit(text[i]) || (text[i] == '.' && i + 1 < text.Length && char.IsAsciiDigit(text[i + 1]))))
                {
                    i++;
                }

                tokens.Add(new(KqlTokenKind.Number, text[start..i], line, column, start));
                continue;
            }

            if (SmartQuotes.Contains(c))
            {
                issues.Add(new(true, line, column, "Curly quotes are not valid in KQL. Replace them with straight quotes."));
            }

            tokens.Add(new(KqlTokenKind.Symbol, c.ToString(), line, column, i));
            i++;
        }

        return tokens;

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

    /// <summary>Operators such as mv-expand contain a hyphen, while a-b elsewhere is subtraction.</summary>
    private static bool IsHyphenatedOperator(string text, int start, int hyphen) =>
        KqlOperators.HyphenPrefixes.Contains(text[start..hyphen]) && hyphen + 1 < text.Length && char.IsAsciiLetter(text[hyphen + 1]);
}

public static class KqlOperators
{
    public static readonly HashSet<string> HyphenPrefixes = ["mv", "project", "make", "parse", "top", "sample", "graph", "partition"];

    /// <summary>Tabular operators that can follow a pipe.</summary>
    public static readonly HashSet<string> Tabular =
    [
        "as", "consume", "count", "distinct", "evaluate", "extend", "externaldata", "facet", "filter", "find", "fork", "getschema",
        "graph-mark-components", "graph-match", "graph-shortest-paths", "graph-to-table", "invoke", "join", "limit", "lookup", "macro-expand",
        "make-graph", "make-series", "mv-apply", "mv-expand", "mvapply", "mvexpand", "order", "parse", "parse-kv", "parse-where", "partition",
        "project", "project-away", "project-by-names", "project-keep", "project-rename", "project-reorder", "reduce", "render", "sample",
        "sample-distinct", "scan", "search", "serialize", "sort", "summarize", "take", "top", "top-hitters", "top-nested", "union", "where",
    ];
}
