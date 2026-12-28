using SentinelWorkbench.Common;

namespace SentinelWorkbench.Kql;

/// <summary>
/// Finds everyday mistakes that would only show up when the rule is deployed. It only reports what can never be right, because
/// a check that rejects a good query is worse than one that misses a bad one. The service remains the authority.
/// </summary>
internal static class KqlMistakes
{
    /// <summary>Operators that mean nothing without something after them. Others, such as count and serialize, can stand alone.</summary>
    private static readonly HashSet<string> NeedsMore =
        ["where", "filter", "extend", "project", "project-away", "project-keep", "project-rename", "summarize", "distinct", "join", "lookup", "take", "limit", "top", "mv-expand", "mv-apply", "parse", "parse-where", "evaluate", "invoke"];

    /// <summary>Operators that have an opposite with a "!" in front. SQL writes "not" there.</summary>
    private static readonly HashSet<string> Negated = ["in", "has", "has_cs", "contains", "contains_cs", "startswith", "startswith_cs", "endswith", "endswith_cs", "between"];

    /// <summary>Operators that take a list with commas in between.</summary>
    private static readonly HashSet<string> Lists = ["extend", "project", "project-away", "project-keep", "project-rename", "summarize", "distinct"];

    /// <summary>Words that stand between two values, or beside one, without a comma.</summary>
    private static readonly HashSet<string> Joining =
    [
        .. Negated, "and", "or", "not", "is", "null", "by", "asc", "desc", "nulls", "first", "last", "matches", "regex", "like", "notlike", "likecs", "notlikecs", "has_any", "has_all",
        "hasprefix", "hasprefix_cs", "hassuffix", "hassuffix_cs", "containscs", "notcontains", "notcontainscs", "to", "on", "of", "with", "kind", "typeof",
    ];

    /// <summary>Text comparisons, for a word that looks like one of them.</summary>
    private static readonly string[] Comparisons =
        ["has", "contains", "startswith", "endswith", "has_any", "has_all", "has_cs", "contains_cs", "startswith_cs", "endswith_cs", "hasprefix", "hassuffix", "matches regex", "between", "and", "or"];

    /// <param name="tokens">Without comments, and with every bracket closed.</param>
    public static void Check(List<KqlToken> tokens, List<KqlIssue> issues)
    {
        // The operator that is being read, for each open bracket.
        var operators = new Stack<string?>([null]);
        for (var i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i];
            KqlToken? before = i > 0 ? tokens[i - 1] : null;
            KqlToken? after = i + 1 < tokens.Count ? tokens[i + 1] : null;
            void Report(string message) => issues.Add(new(true, token.Line, token.Column, message));

            if (token.Is("let") && before is { } last && !last.Is(";") && !last.Is("{") && after is { Kind: KqlTokenKind.Word })
            {
                issues.Add(new(true, last.Line, last.Column, "Put ';' at the end of this statement, before the next 'let'."));
                operators.Pop();
                operators.Push(null);
            }
            else if (token.Is("|"))
            {
                operators.Pop();
                operators.Push(after?.Text);
                if (after is { Text: "sort" or "order" or "top" } sorts && !HasBy(tokens, i + 2))
                {
                    issues.Add(new(true, sorts.Line, sorts.Column, $"'{sorts.Text}' needs 'by', such as {(sorts.Is("top") ? "top 10 by TimeGenerated" : sorts.Text + " by TimeGenerated")}."));
                }
            }
            else if (token.Is(";"))
            {
                operators.Pop();
                operators.Push(null);
            }
            else if (token.Is("(") || token.Is("[") || token.Is("{"))
            {
                // Brackets that only group, as in "where (a or b)", are still part of the same condition.
                var groups = token.Is("(") && before is { } left && (left.Kind == KqlTokenKind.Symbol || left.Text is "where" or "filter" or "and" or "or" or "not");
                operators.Push(groups ? operators.Peek() : null);
            }
            else if ((token.Is(")") || token.Is("]") || token.Is("}")) && operators.Count > 1)
            {
                operators.Pop();
            }

            FromSql(tokens, i, Report);
            var ends = after is null || after.Value.Is("|") || after.Value.Is(";");
            if ((token.Is("and") || token.Is("or")) && after is { } second && (second.Is("and") || second.Is("or")))
            {
                Report($"'{token.Text}' is followed by '{second.Text}'. Take one of them out.");
            }
            else if ((token.Is("and") || token.Is("or") || token.Is("by")) && (ends || after!.Value.Is(")")))
            {
                Report($"Nothing follows '{token.Text}'.");
            }
            else if (token.Is(",") && ends)
            {
                Report("Nothing follows this comma.");
            }
            else if (token.Is("=") && (ends || after!.Value.Is(")")))
            {
                Report("Nothing follows this '='.");
            }
            else if (before?.Is("|") == true && ends && NeedsMore.Contains(token.Text))
            {
                Report($"Nothing follows '{token.Text}'.");
            }
            else if (after is not null && operators.Peek() is { } open && (Lists.Contains(open) || open is "where" or "filter" or "sort" or "order" or "top")
                && (token.Text is "asc" or "desc" or "first" or "last" || Touching(tokens, i)) && AnotherStarts(tokens, i + 1))
            {
                // Files with several queries are run one at a time in the portal. A "let" is reported by itself, as a ';' that is missing.
                if (!tokens[i + 1].Is("let"))
                {
                    issues.Add(new(true, tokens[i + 1].Line, 1, "Another query starts here. Only one can run at a time, so keep each by itself."));
                    operators.Pop();
                    operators.Push(null);
                }
            }
            else if (after is { } follower && operators.Peek() is { } inside && (Lists.Contains(inside) || inside is "where" or "filter") && Touching(tokens, i))
            {
                Report(inside is "where" or "filter" ? Instead(token, follower) : follower.Is("as") ? "'as' does not name a column in KQL. Put the name in front, such as Name = count()."
                    : $"A comma is missing between '{token.Text}' and '{follower.Text}'.");
            }
            else if (operators.Peek() is "where" or "filter")
            {
                Condition(token, before, after, Report);
                if (token.Kind == KqlTokenKind.String && before is { Text: "and" or "or" or "where" or "filter" } joins && (after is null || after is { Text: "and" or "or" or "|" or ";" or ")" }))
                {
                    Report($"{token.Text} is only a text here, and not a condition. Write what it is compared with again{(joins.Is("or") ? ", or put all the values in one list, such as in (\"a\", \"b\") or has_any (\"a\", \"b\")" : "")}.");
                }
            }
            else if (operators.Peek() is "sort" or "order" or "top" && after is { Kind: KqlTokenKind.Word, Text: not "granny" } direction && token.Kind != KqlTokenKind.Number && Touching(tokens, i))
            {
                issues.Add(new(true, direction.Line, direction.Column, $"'{direction.Text}' is not expected here. {(direction.Text.StartsWith('d') ? "Did you mean 'desc'?" : direction.Text.StartsWith('a') ? "Did you mean 'asc'?" : "Put a comma between two columns.")}"));
            }
            else if (token.Is("=") && before is { } name && operators.Peek() is { } list && Lists.Contains(list) && (name.Is(",") || (name.Is(list) && i > 1 && tokens[i - 2].Is("|"))))
            {
                Report("A name is missing in front of this '='.");
            }
            else if (operators.Peek() is "summarize" && token.Is("count") && after?.Is("by") == true && before is { } start && (start.Is("summarize") || start.Is("=") || start.Is(",")))
            {
                Report("'count' needs brackets here: count().");
            }
            else if (token.Is("let") && i + 4 < tokens.Count && tokens[i + 2].Is("=") && tokens[i + 3] is { Kind: KqlTokenKind.Number or KqlTokenKind.String } value
                && tokens[i + 4] is { Kind: KqlTokenKind.Word } next && !Joining.Contains(next.Text) && i + 5 < tokens.Count && tokens[i + 5].Is("|"))
            {
                issues.Add(new(true, value.Line, value.Column, $"Put ';' after this value. The next statement starts {(next.Line > value.Line ? "on the line below" : $"with '{next.Text}'")}."));
            }
        }
    }

    /// <summary>Kusto's grammar requires it: https://github.com/microsoft/Kusto-Query-Language, QueryGrammar.cs.</summary>
    private static bool HasBy(List<KqlToken> tokens, int from)
    {
        var depth = 0;
        for (var i = from; i < tokens.Count && depth >= 0; i++)
        {
            if (i - from > KqlAnalysis.Far || depth > KqlAnalysis.Deep)
            {
                // Too far to tell, so nothing is said.
                return true;
            }

            if (depth == 0 && (tokens[i].Is("|") || tokens[i].Is(";")))
            {
                return false;
            }

            if (depth == 0 && tokens[i].Is("by"))
            {
                return true;
            }

            depth += tokens[i].Kind != KqlTokenKind.Symbol ? 0 : tokens[i].Text is "(" or "[" or "{" ? 1 : tokens[i].Text is ")" or "]" or "}" ? -1 : 0;
        }

        return false;
    }

    /// <summary>
    /// True for a table at the start of a line with its own pipe, for an operator there that a query can start with, and for "let".
    /// </summary>
    private static bool AnotherStarts(List<KqlToken> tokens, int i)
    {
        var (word, next) = (tokens[i], i + 1 < tokens.Count ? tokens[i + 1] : (KqlToken?)null);
        return word.Kind == KqlTokenKind.Word && word.Line > tokens[i - 1].Line && next is { } second
            && (word.Is("let") ? second.Kind == KqlTokenKind.Word && i + 2 < tokens.Count && (tokens[i + 2].Is("=") || tokens[i + 2].Is("("))
                : word.Column == 1 && (second.Is("|") || (word.Text is "union" or "search" or "find" or "print" or "range" or "externaldata" or "datatable" && !second.Is(",") && !second.Is("="))));
    }

    /// <summary>True when a value ends here and another starts, with nothing in between. That is never right in a list or a condition.</summary>
    internal static bool Touching(List<KqlToken> tokens, int i)
    {
        var (token, next) = (tokens[i], tokens[i + 1]);

        // The first word after a pipe is the operator. Two texts in a row are one text.
        var ends = token.Kind switch
        {
            KqlTokenKind.Word => !Joining.Contains(token.Text) && !(i > 0 && tokens[i - 1].Is("|")),
            KqlTokenKind.Symbol => token.Text is ")" or "]",
            _ => true,
        };
        var starts = next.Kind == KqlTokenKind.Word ? !Joining.Contains(next.Text) : next.Kind != KqlTokenKind.Symbol && !(token.Kind == KqlTokenKind.String && next.Kind == KqlTokenKind.String);

        // Such as "hint.strategy = shuffle", which comes before the list.
        var isHint = i >= 4 && tokens[i - 1].Is("=") && tokens[i - 3].Is(".") && tokens[i - 4].Is("hint");
        return ends && starts && !isHint;
    }

    /// <summary>What to do about a word that follows a value in a condition.</summary>
    private static string Instead(KqlToken value, KqlToken word) =>
        word.Kind != KqlTokenKind.Word || KqlLexer.Duration(value.Text + word.Text) is not null ? $"'and' or 'or' is missing before '{word.Text}'."
        : word.Text.Equals("notin", StringComparison.OrdinalIgnoreCase) ? $"'{word.Text}' is not KQL. Use '!in'."
        : Spelling.Closest(word.Text, Comparisons) is { } close ? $"'{word.Text}' is not a KQL operator. Did you mean '{close}'?"
        : $"'and' or 'or' is missing before '{word.Text}'.";

    /// <summary>What SQL and most programming languages write in another way.</summary>
    private static void FromSql(List<KqlToken> tokens, int i, Action<string> report)
    {
        KqlToken? Next(int offset) => i + offset < tokens.Count ? tokens[i + offset] : null;
        var token = tokens[i];
        KqlToken? before = i > 0 ? tokens[i - 1] : null;

        // Something with a value stands in front, and not a word that starts or joins conditions.
        var follows = before is { } left && (left.Kind is KqlTokenKind.String or KqlTokenKind.Number || left.Text is ")" or "]" || (left.Kind == KqlTokenKind.Word && left.Text is not ("where" or "filter" or "and" or "or" or "not" or "by" or "on")));
        if (token.Is("&") && !(before is { } first && first.Is("&") && first.Start + 1 == token.Start))
        {
            report("'&&' is not KQL. Use 'and'.");
        }
        else if (token.Is("is") && follows && Next(1) is { } then && (then.Is("null") || (then.Is("not") && Next(2)?.Is("null") == true)))
        {
            report(then.Is("null") ? "'is null' is not KQL. Use isnull() or, for text, isempty()." : "'is not null' is not KQL. Use isnotnull() or, for text, isnotempty().");
        }
        else if (token.Is("not") && before?.Is("is") != true && Next(1) is { Kind: KqlTokenKind.Word } what)
        {
            report(follows && Negated.Contains(what.Text) ? $"'not {what.Text}' is not KQL. Use '!{what.Text}'." : "'not' needs brackets, such as not(a == 1).");
        }
    }

    private static void Condition(KqlToken token, KqlToken? before, KqlToken? after, Action<string> report)
    {
        // The parts of ==, =~, != and so on are next to each other.
        if (token.Is("=") && after is { } arrow && arrow.Is(">") && arrow.Start == token.Start + 1)
        {
            report("'=>' is not a comparison. Use '>='.");
        }
        else if (token.Is("=") && !Joined(before, token) && !(after is { } next && Joined(token, next)))
        {
            report("'=' gives a column a value. To compare, use '==', or '=~' to ignore capitals.");
        }
        else if (token.Is("in") && after is { } values && !values.Is("(") && !values.Is("~") && before is { } left && !left.Is("where") && !left.Is("|"))
        {
            report("'in' needs its values in brackets, such as in (\"a\", \"b\").");
        }

        static bool Joined(KqlToken? first, KqlToken second) =>
            first is { Kind: KqlTokenKind.Symbol, Text: "=" or "!" or "<" or ">" or "~" } one && second is { Kind: KqlTokenKind.Symbol, Text: "=" or "~" or ">" } && one.Start + 1 == second.Start;
    }
}
