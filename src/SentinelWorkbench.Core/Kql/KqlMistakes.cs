namespace SentinelWorkbench.Kql;

/// <summary>
/// Finds everyday mistakes that would only show up when the rule is deployed. It only reports what can never be right, because
/// a check that rejects a good query is worse than one that misses a bad one. The service remains the authority.
/// </summary>
internal static class KqlMistakes
{
    /// <summary>Operators that mean nothing without something after them. Others, such as count and serialize, can stand alone.</summary>
    private static readonly HashSet<string> NeedsMore =
        ["where", "filter", "extend", "project", "project-away", "project-keep", "project-rename", "summarize", "distinct", "join", "lookup", "take", "limit", "top", "mv-expand", "parse"];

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
            else if (operators.Peek() is "where" or "filter")
            {
                Condition(token, before, after, Report);
            }
            else if (operators.Peek() is "summarize" && token.Is("count") && after?.Is("by") == true && before is { } start && (start.Is("summarize") || start.Is("=") || start.Is(",")))
            {
                Report("'count' needs brackets here: count().");
            }
            else if (token.Is("let") && i + 4 < tokens.Count && tokens[i + 2].Is("=") && tokens[i + 3] is { Kind: KqlTokenKind.Number or KqlTokenKind.String } value
                && tokens[i + 4] is { Kind: KqlTokenKind.Word } next && next.Line > value.Line && i + 5 < tokens.Count && tokens[i + 5].Is("|"))
            {
                issues.Add(new(true, value.Line, value.Column, "Put ';' after this value. The next statement starts on the line below."));
            }
        }
    }

    private static void Condition(KqlToken token, KqlToken? before, KqlToken? after, Action<string> report)
    {
        // The parts of ==, =~, != and so on are next to each other.
        if (token.Is("=") && !Joined(before, token) && !(after is { } next && Joined(token, next)))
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
