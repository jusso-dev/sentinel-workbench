using SentinelWorkbench.Kql;
using SentinelWorkbench.Output;

namespace SentinelWorkbench.Tests;

public sealed class KqlTests
{
    [Theory]
    [InlineData("SigninLogs | where x == 'a | b' | take 5")]
    [InlineData("T | where path == @'C:\\temp\\' | project x")]
    [InlineData("T | where a == \"it's\" and b == 'say \"hi\"'")]
    [InlineData("T | where a == @\"double \"\"quoted\"\"\"")]
    [InlineData("T | where a == h'secret' or a == h@'secret'")]
    [InlineData("T | extend a = ```multi\nline | text```")]
    [InlineData("let x = 5; // a comment with ( and |\nT | mv-expand y | project-away z")]
    [InlineData("T | extend d = a-b, e = todynamic('{\"a\":[1]}')")]
    [InlineData("T\n| top 5 by x\n| join kind=inner (U | where y) on z")]
    [InlineData("union isfuzzy=true A, B | summarize count() by bin(TimeGenerated, 1h)")]
    public void Valid_queries_pass(string query) => Assert.Empty(KqlAnalysis.Run(query).Issues);

    [Theory]
    [InlineData("", 1, "empty")]
    [InlineData("// only a comment", 1, "empty")]
    [InlineData("T\n| where x == 'open", 2, "never closed")]
    [InlineData("T\n| where (x", 2, "'(' is never closed")]
    [InlineData("T | where x)", 1, "no matching")]
    [InlineData("T | where (x]", 1, "does not match")]
    [InlineData("T | | take 1", 1, "Nothing follows")]
    [InlineData("T |", 1, "Nothing follows")]
    [InlineData("| where x", 1, "starts with a pipe")]
    [InlineData("T\n\n| sumarize count()", 3, "Did you mean 'summarize'?")]
    [InlineData("T | Where x", 1, "Did you mean 'where'?")]
    [InlineData("T | where x == \u201Cy\u201D", 1, "Curly quotes")]
    public void Broken_queries_are_located(string query, int line, string message) =>
        Assert.Contains(KqlAnalysis.Run(query).Issues, i => i.IsError && i.Line == line && i.Message.Contains(message));

    [Theory]
    [InlineData("T | project A, B = tostring(C), D", "A,B,D", true)]
    [InlineData("T | project A | extend E = 1", "A,E", true)]
    [InlineData("T | summarize N = count(), arg_max(TimeGenerated, X) by User, bin(Hour, 1h)", "Hour,N,TimeGenerated,User,X", true)]
    [InlineData("T | summarize (A, B) = arg_max(C, D) by E", "A,B,E", true)]
    [InlineData("T | distinct A, B", "A,B", true)]
    [InlineData("T | count", "Count", true)]
    [InlineData("T | project A, B, C | project-away B | project-rename Z = C", "A,Z", true)]
    [InlineData("let q = U | project X; T | project A | where A > 1 | sort by A desc", "A", true)]
    [InlineData("T | summarize count() by A", "A,count,count_", false)]
    [InlineData("T | summarize hint.strategy=shuffle N = count() by A", "A,N", true)]
    [InlineData("T | summarize hint.shufflekey = A hint.num_partitions = 5 N = count() by A", "A,N", true)]
    [InlineData("T | project [\"Data Source\"] = Host, ['Event ID'], A | project-away A", "Data Source,Event ID", true)]
    [InlineData("T | project A = Tags[\"x\"], B = Rows[0]['y']", "A,B", true)]
    public void Final_columns_are_worked_out(string query, string names, bool exact)
    {
        var columns = KqlAnalysis.Run(query).Columns!;
        Assert.Equal(names, string.Join(',', columns.Names.Order(StringComparer.Ordinal)));
        Assert.Equal(exact, columns.IsExact);
    }

    /// <summary>The names come from the examples in Microsoft's summarize reference.</summary>
    [Theory]
    [InlineData("summarize count()", "count_")]
    [InlineData("summarize count(x)", "count_x")]
    [InlineData("summarize countif(x > 0)", "countif_")]
    [InlineData("summarize dcountif(x, x > 0)", "dcountif_x")]
    [InlineData("summarize make_set(x, 100)", "set_x")]
    [InlineData("summarize make_list(x)", "list_x")]
    [InlineData("summarize percentile(x, 55)", "percentile_x_55")]
    [InlineData("summarize max(x)", "max_x")]
    [InlineData("summarize N = count() by tostring(Attachments.name)", "Attachments_name")]
    [InlineData("project Location['city']", "Location_city")]
    public void Default_column_names_match_kusto(string stage, string name)
    {
        var columns = KqlAnalysis.Run("T | " + stage).Columns!;
        Assert.Contains(name, columns.Names);
        Assert.False(columns.IsExact);
    }

    [Theory]
    [InlineData("T")]
    [InlineData("T | where x | extend A = 1")]
    [InlineData("T | project A | join U on A")]
    [InlineData("T | summarize arg_max(TimeGenerated, *) by A")]
    [InlineData("T | project A | evaluate bag_unpack(A)")]
    public void Unknown_columns_are_not_guessed(string query) => Assert.Null(KqlAnalysis.Run(query).Columns);

    [Theory]
    [InlineData("=1+1", true, "'=1+1")]
    [InlineData("-5", false, "-5")]
    [InlineData("a,b", true, "\"a,b\"")]
    [InlineData("say \"hi\"", true, "\"say \"\"hi\"\"\"")]
    [InlineData("plain", true, "plain")]
    public void Csv_cells_are_quoted_and_formulas_defused(string value, bool isText, string expected) => Assert.Equal(expected, Csv.Cell(value, isText));

    [Fact]
    public void Terminal_output_drops_escape_sequences_and_bidi_overrides() =>
        Assert.Equal("[2Jhi there", Text.Printable("\u001b[2Jhi\u202E there"));

    [Fact]
    public void Diff_shows_changes_with_context()
    {
        var before = string.Join('\n', Enumerable.Range(1, 12).Select(i => $"line {i}"));
        Assert.Equal(["  ...", "  line 5", "  line 6", "  line 7", "- line 8", "+ line eight", "  line 9", "  line 10", "  line 11", "  ..."], LineDiff.Between(before, before.Replace("line 8", "line eight")));
        Assert.DoesNotContain(LineDiff.Between("same", "same"), l => l[0] != ' ');
    }
}
