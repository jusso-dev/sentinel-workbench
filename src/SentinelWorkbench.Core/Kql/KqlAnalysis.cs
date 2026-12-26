namespace SentinelWorkbench.Kql;

/// <summary>
/// The columns a query returns, worked out from its last project, summarize or distinct. Null when the source
/// table decides the columns, because table schemas are only known by the service.
/// </summary>
public sealed record KqlColumns(HashSet<string> Names, bool IsExact);

public sealed record KqlAnalysis(IReadOnlyList<KqlIssue> Issues, KqlColumns? Columns, IReadOnlySet<string> Words, IReadOnlySet<string> Operators, bool HasComments)
{
    public bool HasErrors => Issues.Any(i => i.IsError);

    public static KqlAnalysis Run(string query)
    {
        var issues = new List<KqlIssue>();
        var all = KqlLexer.Tokenise(query, issues);
        var tokens = all.Where(t => t.Kind != KqlTokenKind.Comment).ToList();
        var operators = new HashSet<string>(StringComparer.Ordinal);
        KqlColumns? columns = null;

        if (tokens.Count == 0)
        {
            issues.Add(new(true, 1, 1, "The query is empty."));
        }
        else
        {
            CheckBrackets(tokens, issues);
            CheckPipes(tokens, issues, operators);
            if (!issues.Any(i => i.IsError))
            {
                columns = ColumnInference.Infer(tokens);
            }
        }

        return new KqlAnalysis(
            [.. issues.OrderBy(i => i.Line).ThenBy(i => i.Column)],
            columns,
            tokens.Where(t => t.Kind == KqlTokenKind.Word).Select(t => t.Text).ToHashSet(StringComparer.Ordinal),
            operators,
            all.Count != tokens.Count);
    }

    private static void CheckBrackets(List<KqlToken> tokens, List<KqlIssue> issues)
    {
        var open = new Stack<KqlToken>();
        foreach (var token in tokens.Where(t => t.Kind == KqlTokenKind.Symbol))
        {
            if (token.Text is "(" or "[" or "{")
            {
                open.Push(token);
            }
            else if (token.Text is ")" or "]" or "}")
            {
                var expected = token.Text switch { ")" => "(", "]" => "[", _ => "{" };
                if (open.Count == 0)
                {
                    issues.Add(new(true, token.Line, token.Column, $"'{token.Text}' has no matching '{expected}'."));
                    return;
                }

                var start = open.Pop();
                if (start.Text != expected)
                {
                    issues.Add(new(true, token.Line, token.Column, $"'{token.Text}' does not match '{start.Text}' opened on line {start.Line}."));
                    return;
                }
            }
        }

        foreach (var token in open)
        {
            issues.Add(new(true, token.Line, token.Column, $"'{token.Text}' is never closed."));
        }
    }

    private static void CheckPipes(List<KqlToken> tokens, List<KqlIssue> issues, HashSet<string> operators)
    {
        if (tokens[0].Is("|"))
        {
            issues.Add(new(true, tokens[0].Line, tokens[0].Column, "The query starts with a pipe. Put a table name first."));
        }

        for (var i = 0; i < tokens.Count; i++)
        {
            if (!tokens[i].Is("|"))
            {
                continue;
            }

            if (i + 1 == tokens.Count || tokens[i + 1].Kind == KqlTokenKind.Symbol)
            {
                issues.Add(new(true, tokens[i].Line, tokens[i].Column, "Nothing follows this pipe."));
                continue;
            }

            var next = tokens[i + 1];
            if (KqlOperators.Tabular.Contains(next.Text))
            {
                operators.Add(next.Text);
                continue;
            }

            var close = KqlOperators.Tabular.FirstOrDefault(o => o.Equals(next.Text, StringComparison.OrdinalIgnoreCase))
                ?? KqlOperators.Tabular.Where(o => Distance(o, next.Text) <= (o.Length > 4 ? 2 : 1)).MinBy(o => Distance(o, next.Text));
            issues.Add(new(true, next.Line, next.Column, $"'{next.Text}' is not a KQL operator.{(close is null ? "" : $" Did you mean '{close}'?")}"));
        }

        if (tokens.Any(t => t.Is("union")))
        {
            operators.Add("union");
        }
    }

    private static int Distance(string a, string b)
    {
        var row = Enumerable.Range(0, b.Length + 1).ToArray();
        for (var i = 1; i <= a.Length; i++)
        {
            var previous = row[0];
            row[0] = i;
            for (var j = 1; j <= b.Length; j++)
            {
                var above = row[j];
                row[j] = Math.Min(Math.Min(row[j] + 1, row[j - 1] + 1), previous + (a[i - 1] == b[j - 1] ? 0 : 1));
                previous = above;
            }
        }

        return row[b.Length];
    }
}

/// <summary>Follows the pipeline of the final statement and tracks which columns are left at the end.</summary>
internal static class ColumnInference
{
    private static readonly HashSet<string> Unchanged =
        ["where", "filter", "sort", "order", "top", "take", "limit", "serialize", "as", "sample", "render", "consume", "project-reorder"];

    public static KqlColumns? Infer(List<KqlToken> tokens)
    {
        var statement = Split(tokens, ";").LastOrDefault(s => s.Count > 0);
        if (statement is null)
        {
            return null;
        }

        HashSet<string>? names = null;
        var exact = true;
        foreach (var stage in Split(statement, "|").Skip(1))
        {
            if (stage.Count == 0)
            {
                return null;
            }

            var arguments = stage[1..];
            switch (stage[0].Text)
            {
                case var op when Unchanged.Contains(op):
                    break;
                case "project":
                    names = [];
                    exact = AddNames(arguments, names, false);
                    break;
                case "extend":
                    if (names is not null)
                    {
                        exact &= AddNames(arguments, names, false);
                    }

                    break;
                case "distinct":
                    if (arguments.Count == 1 && arguments[0].Is("*"))
                    {
                        break;
                    }

                    names = [];
                    exact = AddNames(arguments, names, false);
                    break;
                case "summarize":
                    var groups = SplitWord(arguments, "by");
                    if (groups[0].Any(t => t.Is("*")) && groups[0].Any(t => t.Text is "arg_max" or "arg_min" or "take_any" or "any"))
                    {
                        // arg_max(X, *) keeps every input column.
                        names = null;
                        break;
                    }

                    names = [];
                    exact = AddNames(groups[0], names, true);
                    exact &= groups.Count == 1 || AddNames(groups[1], names, false);
                    break;
                case "count":
                    names = ["Count"];
                    exact = true;
                    break;
                case "project-away" when names is not null:
                    if (arguments.Any(t => t.Is("*")))
                    {
                        return null;
                    }

                    names.ExceptWith(arguments.Where(t => t.Kind == KqlTokenKind.Word).Select(t => t.Text));
                    break;
                case "project-rename" when names is not null:
                    foreach (var item in Split(arguments, ","))
                    {
                        if (item.Count == 3 && item[1].Is("="))
                        {
                            names.Remove(item[2].Text);
                            names.Add(item[0].Text);
                        }
                    }

                    break;
                case "project-away" or "project-rename":
                    break;
                default:
                    // join, union, evaluate, parse and similar bring in columns that cannot be known here.
                    names = null;
                    break;
            }
        }

        return names is null ? null : new KqlColumns(names, exact);
    }

    /// <summary>Returns false when a name had to be guessed, so callers warn rather than fail.</summary>
    private static bool AddNames(List<KqlToken> tokens, HashSet<string> names, bool aggregates)
    {
        var exact = true;
        foreach (var raw in Split(tokens, ","))
        {
            var item = raw.Where(t => t.Text is not ("asc" or "desc")).ToList();
            if (item.Count == 0)
            {
                continue;
            }

            var assignment = TopLevelAssignment(item);
            if (assignment > 0)
            {
                foreach (var token in item[..assignment].Where(t => t.Kind == KqlTokenKind.Word))
                {
                    names.Add(token.Text);
                }
            }
            else if (item.Count == 1 && item[0].Kind == KqlTokenKind.Word)
            {
                names.Add(item[0].Text);
            }
            else if (item.Count > 3 && item[0].Is("bin") && item[2].Kind == KqlTokenKind.Word && item[3].Is(","))
            {
                names.Add(item[2].Text);
            }
            else if (aggregates && item.Count >= 3 && item[0].Text is "arg_max" or "arg_min")
            {
                foreach (var token in item[1..].Where(t => t.Kind == KqlTokenKind.Word))
                {
                    names.Add(token.Text);
                }
            }
            else
            {
                exact = false;
                foreach (var token in item.Where(t => t.Kind == KqlTokenKind.Word))
                {
                    names.Add(token.Text);
                }
            }
        }

        return exact;
    }

    private static int TopLevelAssignment(List<KqlToken> item)
    {
        var depth = 0;
        for (var i = 0; i < item.Count; i++)
        {
            depth += item[i].Text switch { "(" or "[" or "{" => 1, ")" or "]" or "}" => -1, _ => 0 };
            if (depth == 0 && i > 0 && item[i].Is("=")
                && !(i + 1 < item.Count && item[i + 1].Text is "=" or "~") && !(item[i - 1].Text is "=" or "!" or "<" or ">"))
            {
                return i;
            }
        }

        return -1;
    }

    private static List<List<KqlToken>> SplitWord(List<KqlToken> tokens, string word)
    {
        var depth = 0;
        for (var i = 0; i < tokens.Count; i++)
        {
            depth += tokens[i].Text switch { "(" or "[" or "{" => 1, ")" or "]" or "}" => -1, _ => 0 };
            if (depth == 0 && tokens[i].Kind == KqlTokenKind.Word && tokens[i].Text == word)
            {
                return [tokens[..i], tokens[(i + 1)..]];
            }
        }

        return [tokens];
    }

    private static List<List<KqlToken>> Split(List<KqlToken> tokens, string separator)
    {
        var parts = new List<List<KqlToken>> { new() };
        var depth = 0;
        foreach (var token in tokens)
        {
            if (token.Kind == KqlTokenKind.Symbol)
            {
                depth += token.Text switch { "(" or "[" or "{" => 1, ")" or "]" or "}" => -1, _ => 0 };
                if (depth == 0 && token.Text == separator)
                {
                    parts.Add([]);
                    continue;
                }
            }

            parts[^1].Add(token);
        }

        return parts;
    }
}
