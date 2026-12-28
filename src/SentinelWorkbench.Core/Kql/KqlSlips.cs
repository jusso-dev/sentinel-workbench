using SentinelWorkbench.Common;

namespace SentinelWorkbench.Kql;

/// <summary>
/// Finds slips of the pen that can be seen from a few words, wherever they are in a query. Like <see cref="KqlMistakes"/> it only
/// reports what can never be right. What is allowed is from https://github.com/microsoft/Kusto-Query-Language, QueryParser.cs
/// and KustoFacts.cs. That also has "like" and "&lt;&gt;", which the documentation leaves out.
/// </summary>
internal static class KqlSlips
{
    private static readonly string[] JoinKinds =
    [
        "innerunique", "inner", "leftouter", "rightouter", "fullouter", "leftanti", "anti", "leftantisemi", "rightanti", "rightantisemi", "leftsemi", "rightsemi",
    ];

    /// <summary>Operators that often follow a table. Others, such as "as", can also be names.</summary>
    private static readonly HashSet<string> Common = ["where", "extend", "project", "summarize", "distinct", "take", "limit", "join"];

    /// <summary>Functions whose arguments are plain values with a comma in between.</summary>
    private static readonly HashSet<string> Plain =
    [
        "ago", "bin", "iff", "iif", "dcount", "dcountif", "countif", "sum", "avg", "min", "max", "arg_max", "arg_min", "make_set", "make_list", "take_any", "isempty", "isnotempty", "isnull", "isnotnull",
        "tolower", "toupper", "tostring", "toint", "tolong", "todouble", "strcat", "strlen", "split", "substring", "extract", "replace_string", "replace_regex", "coalesce", "case",
        "parse_json", "format_datetime", "datetime_diff", "datetime_add", "startofday", "endofday",
    ];

    /// <param name="tokens">Without comments, and with every bracket closed.</param>
    public static void Check(List<KqlToken> tokens, List<KqlIssue> issues)
    {
        KqlToken? At(int i) => i >= 0 && i < tokens.Count ? tokens[i] : null;
        bool Is(int i, string text) => At(i)?.Is(text) == true;
        bool Adjacent(int i, string first, string second) => Is(i, first) && Is(i + 1, second) && tokens[i].Start + 1 == tokens[i + 1].Start;

        for (var i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i];
            void Report(string message) => issues.Add(new(true, token.Line, token.Column, message));
            var starts = i == 0 || Is(i - 1, ";");

            if (token.Is("#") && token.Column == 1 && starts)
            {
                Report("'#' does not start a comment in KQL. Use '//'.");
            }
            else if (Adjacent(i, "-", "-") && starts)
            {
                Report("'--' does not start a comment in KQL. Use '//'.");
            }
            else if (Adjacent(i, "/", "*"))
            {
                Report("KQL has no comments between '/*' and '*/'. Start each line of one with '//'.");
            }
            else if (starts && token.Kind == KqlTokenKind.Word && token.Text.Equals("select", StringComparison.OrdinalIgnoreCase) && At(i + 1) is { } column && (column.Kind == KqlTokenKind.Word || column.Is("*")))
            {
                Report("This is SQL. In KQL the table comes first, such as SigninLogs | where ResultType != 0 | project UserPrincipalName.");
            }
            else if (starts && token.Kind == KqlTokenKind.Word && !KqlOperators.Tabular.Contains(token.Text) && !token.Is("let") && At(i + 1) is { Kind: KqlTokenKind.Word } first && Common.Contains(first.Text))
            {
                Report($"A pipe is missing between '{token.Text}' and '{first.Text}'.");
            }
            else if (token.Is(";") && Is(i + 1, "|"))
            {
                Report("The query ends at this ';', so what follows the next pipe has no table. Take the ';' out.");
            }
            else if (token.Is(",") && Is(i + 1, ","))
            {
                Report("There are two commas in a row. Something is missing between them, or one is too many.");
            }
            else if (token.Is(",") && Is(i + 1, "by"))
            {
                Report("Take out the comma before 'by'.");
            }
            else if (token.Is("|") && Is(i + 1, "count") && Is(i + 2, "by"))
            {
                Report("'count' has no 'by'. Use 'summarize count() by' instead.");
            }
            else if (token.Is("let") && Adjacent(i + 2, "=", "="))
            {
                Report("'let' gives something a name with one '='.");
            }
            else if (token.Is("null") && Is(i - 1, "=") && (Is(i - 2, "=") || Is(i - 2, "!")) && !Is(i + 1, "("))
            {
                Report(Is(i - 2, "!") ? "Nothing can be compared with null. Use isnotnull() or, for text, isnotempty()." : "Nothing can be compared with null. Use isnull() or, for text, isempty().");
            }
            else if (token.Is("matches") && At(i - 1) is { } left && (left.Kind == KqlTokenKind.Word || left.Is(")") || left.Is("]")) && At(i + 1) is { Kind: KqlTokenKind.String })
            {
                Report("'matches' needs 'regex' after it.");
            }
            else if (token.Is("join") && Is(i - 1, "|"))
            {
                JoinKind(tokens, i, issues);
            }
            else if (token.Is("between") && (Is(i - 1, "!") || At(i - 1) is { Text: ")" or "]" } || (At(i - 1) is { Kind: KqlTokenKind.Word } word && !Is(i - 2, "|") && word.Text is not ("and" or "or" or "by"))) && !HasRange(tokens, i + 1))
            {
                Report("'between' needs brackets and two dots, such as between (ago(7d) .. ago(1d)).");
            }
            else if (token.Kind == KqlTokenKind.Word && Is(i + 1, "(") && !Is(i - 1, "."))
            {
                Call(tokens, i, issues);
            }
        }
    }

    private static void JoinKind(List<KqlToken> tokens, int join, List<KqlIssue> issues)
    {
        if (join + 3 < tokens.Count && tokens[join + 1].Is("kind") && tokens[join + 2].Is("=") && tokens[join + 3] is { Kind: KqlTokenKind.Word } kind
            && !JoinKinds.Contains(kind.Text, StringComparer.OrdinalIgnoreCase))
        {
            issues.Add(new(true, kind.Line, kind.Column, $"There is no join of the kind '{kind.Text}'. {(Spelling.Closest(kind.Text, JoinKinds) is { } close ? $"Did you mean '{close}'?" : $"Use one of: {string.Join(", ", JoinKinds)}.")}"));
        }
    }

    /// <summary>True for "(a .. b)", which starts here.</summary>
    private static bool HasRange(List<KqlToken> tokens, int open)
    {
        if (open >= tokens.Count || !tokens[open].Is("("))
        {
            return false;
        }

        var depth = 0;
        for (var i = open; i + 1 < tokens.Count; i++)
        {
            if (i - open > KqlAnalysis.Far || depth > KqlAnalysis.Deep)
            {
                // Too far to tell, so nothing is said.
                return true;
            }

            depth += Depth(tokens[i]);
            if (depth == 0)
            {
                return false;
            }

            if (depth == 1 && tokens[i].Is(".") && tokens[i + 1].Is("."))
            {
                return true;
            }
        }

        return false;
    }

    private static void Call(List<KqlToken> tokens, int name, List<KqlIssue> issues)
    {
        var function = tokens[name];
        if (!Plain.Contains(function.Text))
        {
            return;
        }

        var (depth, arguments) = (0, 1);
        for (var i = name + 1; i + 1 < tokens.Count; i++)
        {
            if (i - name > KqlAnalysis.Far || depth > KqlAnalysis.Deep)
            {
                return;
            }

            depth += Depth(tokens[i]);
            if (depth == 0)
            {
                break;
            }

            if (depth != 1)
            {
                continue;
            }

            if (tokens[i].Is("|"))
            {
                // A query, whose words follow other rules.
                return;
            }

            arguments += tokens[i].Is(",") ? 1 : 0;
            if (i > name + 1 && KqlMistakes.Touching(tokens, i))
            {
                var (value, next) = (tokens[i], tokens[i + 1]);
                issues.Add(new(true, value.Line, value.Column, value.Kind == KqlTokenKind.Number && KqlLexer.Duration(value.Text + next.Text) is not null
                    ? $"Write '{value.Text}{next.Text}' without a space." : $"A comma is missing between '{value.Text}' and '{next.Text}'."));
                return;
            }
        }

        if (function.Text is "iff" or "iif" && arguments != 3)
        {
            issues.Add(new(true, function.Line, function.Column, $"'{function.Text}' needs three values: a condition, what to return when it is true, and what to return when it is not."));
        }
    }

    private static int Depth(KqlToken token) => token.Kind != KqlTokenKind.Symbol ? 0 : token.Text is "(" or "[" or "{" ? 1 : token.Text is ")" or "]" or "}" ? -1 : 0;
}
