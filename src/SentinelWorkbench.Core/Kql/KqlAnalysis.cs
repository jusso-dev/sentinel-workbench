using SentinelWorkbench.Common;

namespace SentinelWorkbench.Kql;

/// <summary>
/// The columns a query returns, worked out from its last project, summarize or distinct. Null when the source
/// table decides the columns, because table schemas are only known by the service.
/// </summary>
public sealed record KqlColumns(HashSet<string> Names, bool IsExact);

public sealed record KqlAnalysis(IReadOnlyList<KqlIssue> Issues, KqlColumns? Columns, IReadOnlySet<string> Words, IReadOnlySet<string> Operators, bool HasComments)
{
    public bool HasErrors => Issues.Any(i => i.IsError);

    /// <summary>Where the query reads every table, with "search *" or "union *", or null.</summary>
    public KqlToken? EveryTable { get; private init; }

    /// <summary>Where each result of the query starts. Most queries have one. None means that it only declares names.</summary>
    public IReadOnlyList<KqlToken> Results { get; private init; } = [];

    /// <summary>
    /// Functions that the query reads from as if they were tables, and that somebody saved in the workspace, such as the ASIM parser
    /// imAuthentication. Those that come with Sentinel start with an underscore and are not in here.
    /// </summary>
    public IReadOnlyList<string> SavedFunctions { get; private init; } = [];

    /// <summary>Functions that come with Sentinel, such as _GetWatchlist and the parser _Im_Dns. They start with an underscore, as some columns do.</summary>
    public IReadOnlyList<string> BuiltInFunctions { get; private init; } = [];

    /// <summary>Where the query calls a function that only Defender's advanced hunting has, or null.</summary>
    public KqlToken? HuntingFunction { get; private init; }

    /// <summary>Says that the query reads a table which Microsoft has replaced, or null. Also one of the <see cref="Issues"/>.</summary>
    public KqlIssue? Replaced { get; private init; }

    /// <summary>Comparisons with a value that Microsoft has renamed. Also part of the <see cref="Issues"/>.</summary>
    public IReadOnlyList<KqlIssue> Renamed { get; private init; } = [];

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
            if (!issues.Any(i => i.IsError))
            {
                KqlMistakes.Check(tokens, issues);
                KqlSlips.Check(tokens, issues);
            }

            CheckPipes(tokens, issues, operators);
            if (!issues.Any(i => i.IsError))
            {
                columns = ColumnInference.Infer(tokens);
            }
        }

        var replaced = FindReplaced(tokens);
        if (replaced is not null)
        {
            issues.Add(replaced);
        }

        var renamed = KqlRenames.Find(tokens);
        var declared = Enumerable.Range(0, Math.Max(0, tokens.Count - 1)).Where(i => tokens[i].Is("let")).Select(i => tokens[i + 1].Text).ToHashSet(StringComparer.Ordinal);
        issues.AddRange(renamed);
        return new KqlAnalysis(
            [.. issues.OrderBy(i => i.Line).ThenBy(i => i.Column)],
            columns,
            tokens.Where(t => t.Kind == KqlTokenKind.Word).Select(t => t.Text).ToHashSet(StringComparer.Ordinal),
            operators,
            all.Count != tokens.Count)
        {
            EveryTable = FindEveryTable(tokens),
            Results = FindResults(tokens),
            Replaced = replaced,
            Renamed = renamed,
            HuntingFunction = FindHuntingFunction(tokens, declared),
            SavedFunctions = FindSavedFunctions(tokens, declared),
            BuiltInFunctions = [.. Enumerable.Range(0, tokens.Count).Where(i => IsBuiltInFunction(tokens, i, declared)).Select(i => tokens[i].Text).Distinct()],
        };
    }

    /// <summary>A name by itself is a column, and one after "let" is a function of the query's own.</summary>
    private static KqlToken? FindHuntingFunction(List<KqlToken> tokens, HashSet<string> declared)
    {
        for (var i = 0; i + 1 < tokens.Count; i++)
        {
            var name = tokens[i];
            if (KqlTables.HuntingFunctions.Contains(name.Text) && tokens[i + 1].Is("(") && !declared.Contains(name.Text))
            {
                return name;
            }
        }

        return null;
    }

    /// <summary>
    /// The first table that Microsoft has replaced. Nothing is said when the query names the new one too, because then it reads
    /// both, or gives the new one the old name.
    /// </summary>
    private static KqlIssue? FindReplaced(List<KqlToken> tokens)
    {
        foreach (var token in tokens.Where(t => t.Kind == KqlTokenKind.Word))
        {
            if (KqlTables.Replaced.TryGetValue(token.Text, out var table) && !tokens.Any(t => t.Is(table.By)))
            {
                return new(false, token.Line, token.Column, $"'{token.Text}' was replaced by '{table.By}'. {table.Detail}");
            }
        }

        return null;
    }

    private static bool IsBuiltInFunction(List<KqlToken> tokens, int i, HashSet<string> declared) =>
        tokens[i].Kind == KqlTokenKind.Word && tokens[i].Text.StartsWith('_') && !(i > 0 && tokens[i - 1].Is("let"))
        && (tokens[i].Text.StartsWith("_Im_", StringComparison.Ordinal) || tokens[i].Text.StartsWith("_ASim_", StringComparison.Ordinal)
            || (i + 1 < tokens.Count && tokens[i + 1].Is("(") && !declared.Contains(tokens[i].Text)));

    /// <summary>
    /// How many words a check looks ahead for the end of what starts at one. Far more than anybody writes. Without it, brackets in
    /// brackets make the time grow with the square of the length, and a pull request could keep a pipeline busy for hours.
    /// </summary>
    internal const int Far = 2000;

    /// <summary>The same for brackets in brackets.</summary>
    internal const int Deep = 50;

    private static List<string> FindSavedFunctions(List<KqlToken> tokens, HashSet<string> declared)
    {
        var found = new List<string>();
        var known = new HashSet<string>(StringComparer.Ordinal);
        var body = 0;
        for (var i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i];
            body += token.Is("{") ? 1 : token.Is("}") ? -1 : 0;
            if (token.Kind == KqlTokenKind.Word && !token.Text.StartsWith('_') && !declared.Contains(token.Text) && !Sources.Contains(token.Text) && !known.Contains(token.Text)
                && (IsParser(token.Text) || (i + 1 < tokens.Count && tokens[i + 1].Is("(") && IsReadFrom(i))))
            {
                found.Add(token.Text);
                known.Add(token.Text);
            }
        }

        return found;

        // The parsers of the ASIM model can stand without brackets. Tables of that model have names like ASimDnsActivityLogs.
        static bool IsParser(string name) => !name.Contains('_') && ((name.StartsWith("im", StringComparison.Ordinal) && name.Length > 2 && char.IsAsciiLetterUpper(name[2]))
            || (name.StartsWith("vim", StringComparison.Ordinal) && name.Length > 3 && char.IsAsciiLetterUpper(name[3]))
            || (name.StartsWith("ASim", StringComparison.Ordinal) && !name.EndsWith("Logs", StringComparison.Ordinal)));

        // A call at the start of a statement or straight after "union" or "invoke" gives rows. After "let x =" or "(", and in the
        // body of a function, which can also end with a single value, it does when a pipe follows.
        bool IsReadFrom(int at)
        {
            if (at == 0 || (tokens[at - 1].Is(";") && body == 0) || tokens[at - 1].Is("union") || tokens[at - 1].Is("invoke"))
            {
                return true;
            }

            var opens = tokens[at - 1].Is("(") || tokens[at - 1].Is(";") || tokens[at - 1].Is("{") || (at > 2 && tokens[at - 1].Is("=") && tokens[at - 3].Is("let"));
            var depth = 0;
            for (var i = at + 1; opens && i < Math.Min(tokens.Count, at + Far); i++)
            {
                depth += tokens[i].Kind != KqlTokenKind.Symbol ? 0 : tokens[i].Text is "(" or "[" or "{" ? 1 : tokens[i].Text is ")" or "]" or "}" ? -1 : 0;
                if (depth is 0 or > Deep)
                {
                    return depth == 0 && i + 1 < tokens.Count && tokens[i + 1].Is("|");
                }
            }

            return false;
        }
    }

    /// <summary>What Kusto itself has to start a query with, and that looks like a call.</summary>
    private static readonly HashSet<string> Sources =
        ["range", "datatable", "externaldata", "external_table", "table", "workspace", "app", "resource", "cluster", "database", "adx", "arg", "materialize", "view", "search", "find", "print", "union", "graph", "toscalar", "stored_query_result", "materialized_view"];

    /// <summary>Every statement that is not a declaration has a result of its own, and "fork" and "facet" split one into several.</summary>
    private static List<KqlToken> FindResults(List<KqlToken> tokens)
    {
        var found = new List<KqlToken>();
        var depth = 0;
        var (starts, counts) = (true, false);
        for (var i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i];
            if (starts && !token.Is(";"))
            {
                starts = false;
                counts = token.Text is not ("let" or "set" or "declare" or "alias" or "restrict");
                if (counts)
                {
                    found.Add(token);
                }
            }

            depth += token.Kind != KqlTokenKind.Symbol ? 0 : token.Text is "(" or "[" or "{" ? 1 : token.Text is ")" or "]" or "}" ? -1 : 0;
            starts |= depth == 0 && token.Is(";");
            if (counts && depth == 0 && token.Is("|") && i + 1 < tokens.Count && (tokens[i + 1].Is("fork") || tokens[i + 1].Is("facet")))
            {
                found.Add(tokens[i + 1]);
            }
        }

        return found;
    }

    private static KqlToken? FindEveryTable(List<KqlToken> tokens)
    {
        for (var i = 0; i < tokens.Count; i++)
        {
            if (tokens[i].Is("search") || tokens[i].Is("union"))
            {
                // Settings come first, as in "union isfuzzy=true *".
                var next = i + 1;
                while (next + 2 < tokens.Count && tokens[next].Kind == KqlTokenKind.Word && tokens[next + 1].Is("="))
                {
                    next += 3;
                }

                if (next < tokens.Count && tokens[next].Is("*"))
                {
                    return tokens[i];
                }
            }
        }

        return null;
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

    /// <summary>What SQL calls an operator, and what KQL does.</summary>
    private static readonly Dictionary<string, string> FromSql = new(StringComparer.OrdinalIgnoreCase)
        { ["select"] = "project", ["group"] = "summarize", ["rename"] = "project-rename", ["having"] = "where", ["explode"] = "mv-expand" };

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

            if (i + 1 < tokens.Count && tokens[i + 1].Is("|") && tokens[i].Start + 1 == tokens[i + 1].Start)
            {
                issues.Add(new(true, tokens[i].Line, tokens[i].Column, "'||' is not KQL. Use 'or'."));
                i++;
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

            var close = FromSql.GetValueOrDefault(next.Text) ?? Spelling.Closest(next.Text, KqlOperators.Tabular);
            issues.Add(new(true, next.Line, next.Column, $"'{next.Text}' is not a KQL operator.{(close is null ? "" : $" Did you mean '{close}'?")}"));
        }

        if (tokens.Any(t => t.Is("union")))
        {
            operators.Add("union");
        }
    }
}

/// <summary>Follows the pipeline of the final statement and tracks which columns are left at the end.</summary>
internal static class ColumnInference
{
    private static readonly HashSet<string> Unchanged =
        ["where", "filter", "sort", "order", "top", "take", "limit", "serialize", "as", "sample", "render", "consume", "project-reorder"];

    public static KqlColumns? Infer(List<KqlToken> tokens)
    {
        var statement = Split(JoinQuotedNames(tokens), ";").LastOrDefault(s => s.Count > 0);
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

            var arguments = SkipHints(stage[1..]);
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
                names.Add(DefaultName(item, aggregates));
                foreach (var token in item.Where(t => t.Kind == KqlTokenKind.Word))
                {
                    names.Add(token.Text);
                }
            }
        }

        return exact;
    }

    /// <summary>
    /// The name Kusto gives an expression that has none, such as count_, set_IPAddress or Location_city. See the
    /// default names in https://learn.microsoft.com/kusto/query/summarize-operator.
    /// </summary>
    private static string DefaultName(List<KqlToken> item, bool aggregate)
    {
        var function = item.Count > 2 && item[0].Kind == KqlTokenKind.Word && item[1].Is("(") ? item[0].Text : null;
        var start = function is null ? 0 : 2;
        var path = new List<string>();
        var end = start;
        for (; end < item.Count && (item[end].Kind != KqlTokenKind.Symbol || item[end].Text is "." or "[" or "]"); end++)
        {
            if (item[end].Kind != KqlTokenKind.Symbol)
            {
                path.Add(Unquote(item[end]));
            }
        }

        var column = string.Join('_', path);
        if (function is null || !aggregate)
        {
            return column;
        }

        return function switch
        {
            "countif" => "countif_",
            "make_set" or "make_set_if" => "set_" + column,
            "make_list" or "make_list_if" => "list_" + column,
            "make_bag" or "make_bag_if" => "bag_" + column,
            "buildschema" => "schema_" + column,
            "percentile" when end + 1 < item.Count && item[end].Is(",") => $"percentile_{column}_{item[end + 1].Text}",
            _ => $"{function}_{column}",
        };
    }

    /// <summary>Drops "hint.strategy=shuffle" and similar, which come before the first column.</summary>
    private static List<KqlToken> SkipHints(List<KqlToken> arguments)
    {
        while (arguments.Count >= 5 && arguments[0].Is("hint") && arguments[1].Is(".") && arguments[3].Is("="))
        {
            arguments = arguments[5..];
        }

        return arguments;
    }

    /// <summary>Turns ["My column"] into one word. A bracket straight after a value, as in Tags["x"], is an index instead.</summary>
    private static List<KqlToken> JoinQuotedNames(List<KqlToken> tokens)
    {
        var result = new List<KqlToken>(tokens.Count);
        for (var i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i];
            if (token.Is("[") && i + 2 < tokens.Count && tokens[i + 1].Kind == KqlTokenKind.String && tokens[i + 2].Is("]") && !IsIndex(i))
            {
                result.Add(token with { Kind = KqlTokenKind.Word, Text = Unquote(tokens[i + 1]) });
                i += 2;
            }
            else
            {
                result.Add(token);
            }
        }

        return result;

        bool IsIndex(int bracket) => bracket > 0 && tokens[bracket - 1] is var before
            && (before.Kind == KqlTokenKind.Word || before.Text is ")" or "]")
            && before.Line == tokens[bracket].Line && before.Column + before.Text.Length == tokens[bracket].Column;
    }

    private static string Unquote(KqlToken token) =>
        token.Kind == KqlTokenKind.String && token.Text.Length > 1 && token.Text[0] is '"' or '\'' ? token.Text[1..^1] : token.Text;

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
