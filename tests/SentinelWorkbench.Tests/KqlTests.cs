using SentinelWorkbench.Kql;
using SentinelWorkbench.Output;

namespace SentinelWorkbench.Tests;

public sealed class KqlTests
{
    /// <summary>
    /// A rule cannot be deployed, and "kql run" does not run, when a check finds an error. So a query that is only unusual must
    /// never have one, not even with what "--live" adds to it.
    /// </summary>
    [Fact]
    public void Unusual_queries_are_not_taken_for_mistakes()
    {
        using var stream = typeof(KqlTests).Assembly.GetManifestResourceStream("unusual.kql")!;
        var queries = new StreamReader(stream).ReadToEnd().ReplaceLineEndings("\n").Split("\n---\n")[1..];
        Assert.Equal(60, queries.Length);
        foreach (var query in queries)
        {
            Assert.True(!KqlAnalysis.Run(query).HasErrors, $"{query}\n{string.Join('\n', KqlAnalysis.Run(query).Issues.Select(i => i.Message))}");
            var probe = KqlClient.WithoutRows(query);
            Assert.True(!KqlAnalysis.Run(probe).HasErrors, $"{probe}\n{string.Join('\n', KqlAnalysis.Run(probe).Issues.Select(i => i.Message))}");
            Assert.EndsWith("\n| take 0", probe);
        }
    }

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
    [InlineData("T | where a =~ 'x' and b != 1 and c <= 2 and d >= 3 and e !~ 'y' and f in~ ('a') and g !in (1)")]
    [InlineData("T | where a in ((U | summarize n = count() by a | project a)) and (b == 1 or c == 2)")]
    [InlineData("T | where isnotempty(a)\n| extend b = iff(a == 1, 'x', 'y'), c = 2")]
    [InlineData("let f = (x: string) { T | where a == x };\nlet v = 5;\nf('a') | where b > v")]
    [InlineData("let f = () { let y = 1; T | where a == y }; f()")]
    [InlineData("T | make-series n = count() on t in range(ago(1d), now(), 1h) by a")]
    [InlineData("T | summarize n = count(), count() by count, a | sort by count")]
    [InlineData("T | summarize 5_Min_Count = count() by 3p, bin(t, 5min)\n| where 5_Min_Count > 5 and x == 1.5e-3 or y == 0x1F and z == 1e5")]
    [InlineData("T\n| summarize hint.strategy = shuffle count(), a = 1.5h by b\n| extend c = 'x' 'y', d = toscalar(U | count), e = f has g or h matches regex 'i'")]
    [InlineData("T | where not(a == 1) and b !in ('x') and isnull(c) // a && b || c is null")]
    [InlineData("T | where a has '&& x || y' and not (b == 1)\n| order by a asc, b\n| top toint(5) by c")]
    [InlineData("T | join (U | sort by x) on y | extend is = 1, top = 2 | where is == 1 and a <> 2")]
    [InlineData("T | count")]
    [InlineData("T | serialize | extend r = row_number()")]
    [InlineData("let a = 'x'\n  'y';\nT | where b == a")]
    // Spaces that Kusto accepts, and other characters where any are fine.
    [InlineData("\uFEFFT\n|\u200B where a\u200B == 1\n|\u00A0project a,\u200Bb\u200B")]
    [InlineData("T | where a == 'Contoso \u2013 \u00FCber' // caf\u00E9 \u2014 \U0001F600\n| extend ['caf\u00E9'] = 1")]
    public void Valid_queries_pass(string query) => Assert.Empty(KqlAnalysis.Run(query).Issues);

    [Theory]
    [InlineData("T where a == 1", "A pipe is missing between 'T' and 'where'.")]
    [InlineData("let x = 1;\nT summarize count()", "A pipe is missing between 'T' and 'summarize'.")]
    [InlineData("SELECT * FROM T", "This is SQL.")]
    [InlineData("T | select a", "'select' is not a KQL operator. Did you mean 'project'?")]
    [InlineData("T | group by a", "Did you mean 'summarize'?")]
    [InlineData("# note\nT | take 1", "'#' does not start a comment in KQL.")]
    [InlineData("-- note\nT | take 1", "'--' does not start a comment in KQL.")]
    [InlineData("T | take 1 /* note */", "KQL has no comments between '/*' and '*/'.")]
    [InlineData("T | where a == 1; | take 5", "The query ends at this ';'")]
    [InlineData("T | project a,, b", "There are two commas in a row.")]
    [InlineData("T | summarize count(), by a", "Take out the comma before 'by'.")]
    [InlineData("T | count by a", "'count' has no 'by'.")]
    [InlineData("T | summarize dcount(a) as b", "'as' does not name a column in KQL.")]
    [InlineData("T | extend = 1", "A name is missing in front of this '='.")]
    [InlineData("T | project a, = 1", "A name is missing in front of this '='.")]
    [InlineData("let x == 5; T | take x", "'let' gives something a name with one '='.")]
    [InlineData("let x = 5 T | take x", "Put ';' after this value. The next statement starts with 'T'.")]
    [InlineData("T | where a == null", "Use isnull()")]
    [InlineData("T | extend b = iff(a != null, 1, 2)", "Use isnotnull()")]
    [InlineData("T | where a startwith 'x'", "'startwith' is not a KQL operator. Did you mean 'startswith'?")]
    [InlineData("T | where a == 1 AND b == 2", "'AND' is not a KQL operator. Did you mean 'and'?")]
    [InlineData("T | where a notin ('x')", "'notin' is not KQL. Use '!in'.")]
    [InlineData("T | where a matches 'x.*'", "'matches' needs 'regex' after it.")]
    [InlineData("T | where a => 1", "'=>' is not a comparison. Use '>='.")]
    [InlineData("T | where a has 'x' or 'y'", "'y' is only a text here, and not a condition.")]
    [InlineData("T | where (a == 'x' or 'y') and b == 1", "'y' is only a text here, and not a condition.")]
    [InlineData("T | where t between (ago(1d) and now())", "'between' needs brackets and two dots")]
    [InlineData("T | where t !between ago(2d) .. ago(1d)", "'between' needs brackets and two dots")]
    [InlineData("T | join kind=iner (U) on a", "There is no join of the kind 'iner'. Did you mean 'inner'?")]
    [InlineData("T | join kind=outer (U) on a", "There is no join of the kind 'outer'.")]
    [InlineData("T | order by a dsc", "Did you mean 'desc'?")]
    [InlineData("T | top 5 by a b", "Put a comma between two columns.")]
    [InlineData("T | where t > ago(1 d)", "Write '1d' without a space.")]
    [InlineData("T | summarize count() by bin(t 1h)", "A comma is missing between 't' and '1h'.")]
    [InlineData("T | extend b = iif(a == 1, 'x')", "'iif' needs three values")]
    [InlineData("T | evaluate", "Nothing follows 'evaluate'.")]
    public void Slip_of_the_pen_is_explained(string query, string message)
    {
        // The first one is what "kql run" shows.
        var first = KqlAnalysis.Run(query).Issues.First(i => i.IsError);
        Assert.Contains(message, first.Message);
    }

    [Theory]
    [InlineData("A\n| top 5 by x\n\n// more\nB\n| take 1", 5, "Another query starts here.")]
    [InlineData("A\n| sort by x desc\nB\n| take 1", 3, "Another query starts here.")]
    [InlineData("A\n| project x\nunion B, C\n| take 1", 3, "Another query starts here.")]
    [InlineData("A\n| where x == 1\nprint y = 1", 3, "Another query starts here.")]
    [InlineData("A\n| sort by x\nlet y = 1;\nB\n| take 1", 2, "Put ';' at the end of this statement, before the next 'let'.")]
    [InlineData("A\n| project x\nlet y = 1;\nB\n| take 1", 2, "Put ';' at the end of this statement, before the next 'let'.")]
    [InlineData("A\n| project x\nunion\n| take 1", 3, "Another query starts here.")]
    [InlineData("A\n| project x\nunion, y", 2, "A comma is missing between 'x' and 'union'.")]
    [InlineData("A\n| top 5 by x\ny", 3, "Put a comma between two columns.")]
    public void Second_query_in_a_file_is_reported_once(string query, int line, string message)
    {
        var issue = Assert.Single(KqlAnalysis.Run(query).Issues);
        Assert.Equal((true, line), (issue.IsError, issue.Line));
        Assert.Contains(message, issue.Message);
    }

    /// <summary>Close to the mistakes above, and right. The grammar is in QueryParser.cs in https://github.com/microsoft/Kusto-Query-Language.</summary>
    [Theory]
    [InlineData("T | order by a granny-asc, b desc nulls last")]
    [InlineData("T | top 5 by toint(a) desc nulls first")]
    [InlineData("search 'x' or 'y'")]
    [InlineData("T | search 'x' and ('y' or 'z')")]
    [InlineData("T | where a has_any ('x', 'y') or b has 'x' 'y' or c == 'z'")]
    [InlineData("T | extend a = dynamic({\"b\": null}), c = coalesce(d, int(null)) | where tostring(a.b) == ''")]
    [InlineData("T | join kind=LeftOuter hint.strategy=broadcast (U) on $left.a == $right.b")]
    [InlineData("T | join (U) on a | join kind=anti (V) on a")]
    [InlineData("T | union kind=outer withsource=S U, V")]
    [InlineData("T | where a between (1 .. 5) and b !between (datetime(2026-01-01 10:00) .. now()) and tolower(c) == 'x'")]
    [InlineData("T | extend a = iff(b between (1 .. 2), iif(c, 1, 2), max_of(3, 4)), d = strcat('x' 'y', e)")]
    [InlineData("T | summarize arg_max(t, *), min(a) by bin(t, 1h), b | count as Total")]
    [InlineData("T | where a like 'x%' or a <> 'y' or b - -1 > 2 or c / 2 * 3 == 1")]
    [InlineData("T | extend a == 1, select = 2, null_count = 3 | project select, a = select")]
    [InlineData("let a = 5 * 2; let b = 'x' has 'y'; T | where c == a or b")]
    [InlineData("let where_from = 1; range x from 1 to 3 step 1 | extend y = where_from")]
    [InlineData("T | scan with (step s1: a => b = 1;)")]
    [InlineData("set notruncation;\nT | take 1")]
    public void Query_that_only_looks_like_a_slip_passes(string query) => Assert.Empty(KqlAnalysis.Run(query).Issues);

    [Fact]
    public void Character_that_was_lost_is_pointed_out()
    {
        var issue = Assert.Single(KqlAnalysis.Run("T\n| where User == 'm\uFFFDller@example.com' // \uFFFD").Issues);
        Assert.Equal((false, 2), (issue.IsError, issue.Line));
        Assert.Contains("a character that was lost", issue.Message);
    }

    /// <summary>From QueryGrammar.cs in https://github.com/microsoft/Kusto-Query-Language.</summary>
    [Fact]
    public void Every_operator_is_known_by_its_whole_name()
    {
        foreach (var name in KqlOperators.Tabular)
        {
            Assert.DoesNotContain(KqlAnalysis.Run($"T | {name} x").Issues, i => i.Message.Contains("is not a KQL operator"));
        }

        Assert.Superset(new HashSet<string> { "assert-schema", "graph-mark-components", "graph-shortest-paths", "graph-to-table", "graph-where-edges", "graph-where-nodes", "macro-expand", "project-by-names" }, KqlOperators.Tabular);
        Assert.Contains("Did you mean 'graph-to-table'?", Assert.Single(KqlAnalysis.Run("G | graph-to-tabel nodes").Issues).Message);
        Assert.Empty(KqlAnalysis.Run("T | extend d = graph_count-other, e = f-g-h").Issues);
    }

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
    [InlineData("T\n| project a, b c", 2, "A comma is missing between 'b' and 'c'.")]
    [InlineData("T\n| summarize count() by a,\n  b\n  c\n| take 5", 3, "A comma is missing between 'b' and 'c'.")]
    [InlineData("T\n| extend a = tostring(b) c = 1", 2, "A comma is missing between ')' and 'c'.")]
    [InlineData("T\n| where a == 1 b == 2", 2, "'and' or 'or' is missing before 'b'.")]
    [InlineData("T\n| where a == 'x'\n  isnotempty(b)", 2, "'and' or 'or' is missing before 'isnotempty'.")]
    [InlineData("T\n| project a, b\n\nU\n| take 5", 4, "Another query starts here.")]
    [InlineData("T\n| where a == 1 && b == 2", 2, "'&&' is not KQL. Use 'and'.")]
    [InlineData("T\n| where a == 1 || b == 2", 2, "'||' is not KQL. Use 'or'.")]
    [InlineData("T\n| where a is null", 2, "Use isnull() or, for text, isempty().")]
    [InlineData("T\n| where tolower(a) is not null and b == 1", 2, "Use isnotnull() or, for text, isnotempty().")]
    [InlineData("T\n| where a not in ('x')", 2, "'not in' is not KQL. Use '!in'.")]
    [InlineData("T\n| where a == 1 and b not contains 'x'", 2, "Use '!contains'.")]
    [InlineData("T\n| where not a == 1", 2, "'not' needs brackets, such as not(a == 1).")]
    [InlineData("T\n| sort TimeGenerated desc\n| take 5", 2, "'sort' needs 'by', such as sort by TimeGenerated.")]
    [InlineData("T | join (U | top 5 x) on y", 1, "'top' needs 'by', such as top 10 by TimeGenerated.")]
    [InlineData("T\n| project\u2013away x", 2, "A long dash is not valid in KQL. Replace it with '-'.")]
    [InlineData("T\n| extend a = b \u2212 c", 2, "A long dash")]
    [InlineData("T\n| \u2060where x", 2, "There is a hidden character here (U+2060).")]
    [InlineData("T\n| where x\u202E", 2, "There is a hidden character here (U+202E).")]
    [InlineData("T\n| where x \U0001F600", 2, "'\U0001F600' is not valid in KQL, except in quotes.")]
    [InlineData("T\n| where a = 1", 2, "To compare, use '=='")]
    [InlineData("T | where b == 2 and (a = 1 or c == 3)", 1, "To compare, use '=='")]
    [InlineData("T | where a == 1 and\n| take 5", 1, "Nothing follows 'and'")]
    [InlineData("T | where a == 1 or or b == 2", 1, "'or' is followed by 'or'")]
    [InlineData("T | where a in 'x'", 1, "'in' needs its values in brackets")]
    [InlineData("T | summarize count by a", 1, "'count' needs brackets here: count()")]
    [InlineData("T | summarize n = count() by a,\n| take 5", 1, "Nothing follows this comma")]
    [InlineData("T | summarize count() by", 1, "Nothing follows 'by'")]
    [InlineData("T | extend a =", 1, "Nothing follows this '='")]
    [InlineData("T\n| where\n| take 5", 2, "Nothing follows 'where'")]
    [InlineData("let a = 5\nT | where b > a", 1, "Put ';' after this value")]
    [InlineData("let a = ago(1d)\nlet b = 5;\nT | where c > a", 1, "before the next 'let'")]
    public void Broken_queries_are_located(string query, int line, string message) =>
        Assert.Contains(KqlAnalysis.Run(query).Issues, i => i.IsError && i.Line == line && i.Message.Contains(message));

    [Theory]
    // Nothing follows the pipe only because the character before "where" cannot be seen.
    [InlineData("T | \u2060where x", true, "hidden character here (U+2060)")]
    [InlineData("T | project\u2013away x", true, "long dash")]
    // These run, but a person who reads them sees something else.
    [InlineData("T | where a == 'x\u202E'", false, "(U+202E) that changes the direction of text")]
    [InlineData("T // \u2066 x", false, "(U+2066) that changes the direction of text")]
    [InlineData("T | where a == 'evil.example\u200B'", false, "cannot be seen (U+200B), so it may never match. It often comes along when a value is copied. Delete it, or write \\u200B")]
    [InlineData("T | where a == 'ad\u200Dmin'", false, "(U+200D)")]
    [InlineData("T | where a == 'x\U000E0041'", false, "write \\U000E0041")]
    [InlineData("T | where a == 'New\u00A0York'", false, "only looks like a space (U+00A0), so it may never match. It often comes along when a value is copied. Replace it with a space, or write \\u00A0")]
    [InlineData("T | where a in ('\uFEFFx\u200By', 'z')", false, "(U+FEFF)")]
    // Only the service can say for certain that it does not take another alphabet.
    [InlineData("T | where caf\u00E9 == 1", false, "brackets and quotes, such as ['name']")]
    // The same goes for what SQL writes in another way.
    [InlineData("T | where a == 1 && b == 2", true, "'&&'")]
    [InlineData("T | where a == 1 || b == 2", true, "'||'")]
    [InlineData("T | where a is not null", true, "'is not null'")]
    [InlineData("T | where a not in ('x')", true, "'not in'")]
    [InlineData("T | project a b", true, "comma")]
    [InlineData("T | project a\n\nU | project b", true, "Another query")]
    public void Characters_that_mislead_are_reported_once(string query, bool isError, string message)
    {
        var issue = Assert.Single(KqlAnalysis.Run(query).Issues);
        Assert.Equal(isError, issue.IsError);
        Assert.Contains(message, issue.Message);
    }

    [Theory]
    [InlineData("T | where a has '\u200B' or b has @\"\u200B\u200C\"")]
    [InlineData("T | extend a = replace_string(a, '\u00A0', ' ')")]
    [InlineData("T | where a has '\u0645\u06CC\u200C\u062E' or b == '\U0001F468\u200D\U0001F4BB'")]
    [InlineData("T | where a == 'Attention\u00A0\u00AB x \u00BB'")]
    [InlineData("T | where a == 'x\\u200B' // y\u200B")]
    public void Unseen_characters_that_are_meant_or_do_no_harm_are_left_alone(string query) => Assert.Empty(KqlAnalysis.Run(query).Issues);

    [Theory]
    [InlineData("ThreatIntelligenceIndicator\n| where Active", 1, "'ThreatIntelligenceIndicator' was replaced by 'ThreatIntelIndicators'.")]
    [InlineData("let a = 1;\nSigninLogs | join (ThreatIntelligenceIndicator) on X", 2, "'ThreatIntelIndicators'")]
    [InlineData("AADSignInEventsBeta | take 1", 1, "'EntraIdSignInEvents'")]
    [InlineData("AADSpnSignInEventsBeta | take 1", 1, "'EntraIdSpnSignInEvents'")]
    [InlineData("AIAgentsInfo\n| where AgentStatus == 'Published'", 1, "'AIAgentsInfo' was replaced by 'AgentsInfo'.")]
    public void Replaced_table_is_pointed_out(string query, int line, string message)
    {
        var issue = Assert.Single(KqlAnalysis.Run(query).Issues);
        Assert.Equal((false, line), (issue.IsError, issue.Line));
        Assert.Contains(message, issue.Message);
    }

    [Theory]
    [InlineData("union isfuzzy=true ThreatIntelligenceIndicator, ThreatIntelIndicators | take 1")]
    [InlineData("let ThreatIntelligenceIndicator = ThreatIntelIndicators | extend A = 1; ThreatIntelligenceIndicator | take 1")]
    [InlineData("AgentsInfo | summarize arg_max(Timestamp, *) by AgentId")]
    [InlineData("SigninLogs | where A == 'ThreatIntelligenceIndicator' // ThreatIntelligenceIndicator")]
    public void Query_that_also_reads_the_new_table_is_fine(string query) => Assert.Empty(KqlAnalysis.Run(query).Issues);

    /// <summary>Anyone who can open a pull request chooses what is checked. Each of these took minutes or hours at this length.</summary>
    [Theory]
    [InlineData("T | extend ", "_f(1),", "1")]
    [InlineData("T | extend ", "FileProfile(a),", "1")]
    [InlineData("T | extend a = ", "iff(", "1")]
    [InlineData("T | join ", "(f(", "1")]
    [InlineData("T | where ", "a between (", "1")]
    [InlineData("T ", "| sort (T ", "")]
    [InlineData("T | where ", "datetime( ", "")]
    [InlineData("AlertInfo | where ", "DetectionSource == 'MTP' or ", "1 == 1")]
    [InlineData("DeviceEvents | where ActionType in (", "'UsbDriveMount', ", "'x')")]
    [InlineData("DeviceEvents | where ActionType contains ", "('UsbDriveMount', ", "1")]
    [InlineData("T | ", "a", "")]
    public async Task Long_query_is_checked_in_time(string start, string repeated, string end)
    {
        var query = start + string.Concat(Enumerable.Repeat(repeated, 900_000 / repeated.Length)) + end;
        query += string.Concat(Enumerable.Repeat(")", Math.Max(0, query.Count(c => c == '(') - query.Count(c => c == ')'))));
        await Task.Run(() => (KqlAnalysis.Run(query), KqlLookback.Longest(query, DateTimeOffset.UtcNow), KqlLookback.BeyondRule(query, TimeSpan.FromHours(1)))).WaitAsync(TimeSpan.FromSeconds(40));
    }

    [Theory]
    [InlineData("DeviceEvents\n| where ActionType == 'UsbDriveMount'", 2, "the ActionType 'UsbDriveMount' to 'UsbDriveMounted'")]
    [InlineData("DeviceEvents | where ActionType =~ \"usbdriveunmount\"", 1, "'UsbDriveUnmounted'")]
    [InlineData("DeviceEvents\n| where ActionType !in~ ('A',\n'WriteProcessMemoryApiCall', 'B')", 3, "'WriteToLsassProcessMemory'")]
    [InlineData("AlertInfo | where DetectionSource != @'WindowsDefenderAtp'", 1, "the DetectionSource 'WindowsDefenderAtp' to 'EDR'")]
    [InlineData("AlertEvidence | where ServiceSource in ('Microsoft Defender ATP')", 1, "'Microsoft Defender for Endpoint'")]
    [InlineData("AlertInfo | where DetectionSource == 'MTP' or DetectionSource == 'MTP'", 1, "'Microsoft Defender XDR'")]
    public void Renamed_value_is_pointed_out(string query, int line, string message)
    {
        var issue = Assert.Single(KqlAnalysis.Run(query).Issues);
        Assert.Equal((false, line), (issue.IsError, issue.Line));
        Assert.Contains(message, issue.Message);
    }

    [Theory]
    [InlineData("DeviceEvents | where ActionType in ('UsbDriveMount', 'UsbDriveMounted')")]
    [InlineData("DeviceEvents | where ActionType contains 'UsbDriveMount' or ActionType startswith 'UsbDriveUnmount'")]
    [InlineData("AlertInfo | where DetectionSource has_any ('Defender for Cloud Apps')")]
    [InlineData("AlertInfo | extend DetectionSource = 'MTP' | extend A = iff(DetectionSource == 'EDR', 'MTP', 'AzureATP')")]
    [InlineData("AlertInfo | where Title == 'CustomDetection' or Title in ('MTP') // DetectionSource == 'MTP'")]
    [InlineData("Custom_CL | where ActionType == 'UsbDriveMount'")]
    [InlineData("print 'UsbDriveMount', ('MTP')")]
    public void Value_that_is_not_the_renamed_one_is_left_alone(string query) => Assert.Empty(KqlAnalysis.Run(query).Issues);

    [Theory]
    [InlineData("imAuthentication | where x", "imAuthentication")]
    [InlineData("imAuthentication(starttime=ago(1d)) | where x", "imAuthentication")]
    [InlineData("union isfuzzy=true vimDnsAzureFirewall, ASimWebSession | take 1", "vimDnsAzureFirewall,ASimWebSession")]
    [InlineData("MyLogons(7d) | where x", "MyLogons")]
    [InlineData("MyLogons()", "MyLogons")]
    [InlineData("let a = MyLogons() | where x; a | join kind=inner (Other(1) | take 5) on y", "MyLogons,Other")]
    [InlineData("union MyLogons(), T", "MyLogons")]
    [InlineData("T | invoke Enrich('x')", "Enrich")]
    [InlineData("_Im_Authentication(starttime=ago(1d)) | join (_GetWatchlist('vip')) on $left.a == $right.b", "")]
    [InlineData("ASimDnsActivityLogs | where x", "")]
    [InlineData("let f = (d:timespan) { T | where TimeGenerated > ago(d) }; f(1d) | take 1", "")]
    [InlineData("let a = ago(1d); let b = toscalar(T | count); let c = dynamic(['x']); T | where (isnotempty(x)) | extend y = strcat(a, b) | where x in ((U | project x))", "")]
    [InlineData("range x from 1 to 3 step 1 | where x", "")]
    [InlineData("let f = (s:string) { let t = trim(' ', s); iff(t == '', 'x', t) }; T | extend y = f(x) | summarize imNWS_mintime = min(x)", "")]
    [InlineData("let f = () { let d = 1d; MyLogons(d) | where x }; f() | join (T) on y", "MyLogons")]
    [InlineData("workspace('w').T | union (table('U') | take 1) | where image == 'imAuthentication'", "")]
    [InlineData("let a = materialize(T | take 1); datatable(x:int)[1] | join (a) on x", "")]
    public void Functions_saved_in_the_workspace_are_found(string query, string expected) => Assert.Equal(expected, string.Join(',', KqlAnalysis.Run(query).SavedFunctions));

    [Theory]
    [InlineData("DeviceEvents | where TimeGenerated > ago(1h) | extend A = tostring(AdditionalFields.Name)", "AdditionalFields in DeviceEvents is text there. Parse it before you use its parts: todynamic(tostring(AdditionalFields)).")]
    [InlineData("EmailEvents | extend A = AdditionalFields['x']", "AdditionalFields in EmailEvents")]
    [InlineData("DeviceInfo | mv-expand LoggedOnUsers", "LoggedOnUsers in DeviceInfo")]
    [InlineData("DeviceInfo | mv-expand User = LoggedOnUsers to typeof(dynamic) | take 1", "LoggedOnUsers in DeviceInfo")]
    [InlineData("DeviceNetworkInfo | mv-expand IPAddresses", "IPAddresses in DeviceNetworkInfo")]
    [InlineData("DeviceEvents | extend A = AdditionalFields.x | extend AdditionalFields = parse_json(AdditionalFields)", "AdditionalFields in DeviceEvents")]
    [InlineData("IdentityLogonEvents | where Port == '3389'", "Port in IdentityLogonEvents is a number there.")]
    [InlineData("IdentityQueryEvents | where DestinationPort in ('445', '139')", "DestinationPort in IdentityQueryEvents")]
    [InlineData("MessageUrlInfo | where ThreatTypes has 'Phish'", "MessageUrlInfo has no ThreatTypes there. Use a join with MessageEvents on TeamsMessageId.")]
    [InlineData("MessageEvents | project MessageSubject", "MessageEvents has no MessageSubject there. Use Subject. Microsoft's pages disagree about this column, so check with: MessageEvents | getschema.")]
    [InlineData("EmailPostDeliveryEvents | project ApproverUpn", "EmailPostDeliveryEvents has no ApproverUpn there in most tenants.")]
    [InlineData("AlertEvidence | project AzureResourceId", "AlertEvidence has no AzureResourceId there. Use ResourceID.")]
    [InlineData("EmailEvents | project LastEventExecutionTime", "EmailEvents has no LastEventExecutionTime there. Take it out.")]
    [InlineData("DeviceEvents | project Site_CF, SentinelScope_CF", "DeviceEvents has no custom columns there, so Site_CF cannot come from it.")]
    public void Query_that_depends_on_sentinels_copy_of_a_table_is_found(string query, string expected) =>
        Assert.StartsWith(expected, Assert.Single(DefenderSchema.Differences(query)));

    [Theory]
    [InlineData("DeviceEvents | extend A = parse_json(AdditionalFields).Name | where AdditionalFields has 'x'")]
    [InlineData("DeviceEvents | extend AdditionalFields = todynamic(AdditionalFields) | extend A = AdditionalFields.Name")]
    [InlineData("DeviceInfo | extend U = todynamic(LoggedOnUsers) | mv-expand U")]
    [InlineData("DeviceInfo | mv-expand U = parse_json(LoggedOnUsers)")]
    [InlineData("DeviceNetworkInfo | mvexpand parse_json(IPAddresses) | project A = IPAddresses.IPAddress")]
    [InlineData("MessageUrlInfo | join MessageEvents on TeamsMessageId | where ThreatTypes has 'Phish'")]
    [InlineData("CloudAppEvents | extend A = RawEventData.UserId, B = AdditionalFields.x")]
    [InlineData("IdentityLogonEvents | where Port == 3389 or toint(DestinationPort) in (445) or Protocol == 'Ntlm'")]
    [InlineData("EmailPostDeliveryEvents | extend A = column_ifexists('ApproverUpn', '')")]
    [InlineData("SigninLogs | project AzureResourceId | where Port == '1'")]
    [InlineData("DeviceEvents | where A == 'AdditionalFields.Name' // AdditionalFields.Name")]
    public void Query_that_works_in_both_places_is_left_alone(string query) => Assert.Empty(DefenderSchema.Differences(query));

    [Fact]
    public void Unseen_character_is_located()
    {
        var issue = Assert.Single(KqlAnalysis.Run("T\n| where a == ```x\ny\u200Bz```").Issues);
        Assert.Equal((3, 2), (issue.Line, issue.Column));
        Assert.Equal((2, 14), KqlAnalysis.Run("T\n| where a =='\u200Bz'").Issues.Select(i => (i.Line, i.Column)).Single());
    }

    [Theory]
    [InlineData("T | project A,\u200BB", "A,B", true)]
    [InlineData("T | summarize 5_Min_Count = count() by 3p", "3p,5_Min_Count", true)]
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

public sealed class TableTests
{
    private const string Id = "73e01a99-5cd7-4139-a149-9f2736ff2ab5";

    private static (string[] Lines, string? LeftOut) Print(int width, params string[][] rows)
    {
        var output = new StringWriter();
        var left = Table.Write(output, ["Status", "Name", "Detail", "ID"], rows, width);
        return (output.ToString().ReplaceLineEndings("\n").TrimEnd('\n').Split('\n'), left);
    }

    [Fact]
    public void Wide_window_shows_all_on_one_line() =>
        Assert.Equal(["Status  Name   Detail  ID", $"------  -----  ------  {new string('-', 36)}", $"on      Spray  Fine    {Id}"], Print(100, ["on", "Spray", "Fine", Id]).Lines);

    [Theory]
    [InlineData(120, true)]
    [InlineData(100, true)]
    [InlineData(90, false)]
    [InlineData(60, false)]
    public void Narrow_window_loses_no_text_and_never_shows_half_an_id(int width, bool showsId)
    {
        const string Name = "Password spray against Entra ID accounts", Detail = "The query looks back 14 days, but the rule only gives it the last hour, so its result is wrong.";
        var (lines, left) = Print(width, ["on", Name, Detail, Id], ["off", "Short", "Fine", Id]);
        Assert.All(lines, l => Assert.True(l.Length <= width, l));
        Assert.Equal((showsId, showsId ? null : "ID"), (lines.Any(l => l.Contains(Id)), left));
        Assert.DoesNotContain(lines, l => l.Contains("..."));
        Assert.True(showsId || !lines.Any(l => l.Contains(Id[..8])));

        // Reading a column from top to bottom gives the text back.
        var starts = lines[1].Select((c, i) => (c, i)).Where(p => p.c == '-' && (p.i == 0 || lines[1][p.i - 1] == ' ')).Select(p => p.i).Append(width).ToList();
        var row = lines.Skip(2).TakeWhile(l => !l.StartsWith("off", StringComparison.Ordinal)).Select(l => l.PadRight(width)).ToList();
        string Column(int c) => string.Join(' ', row.Select(l => l[starts[c]..starts[c + 1]].Trim())).Trim();
        Assert.Equal((Name, Detail), (Column(1), Column(2)));
    }

    [Theory]
    [InlineData("one two three", 7, "one two|three")]
    [InlineData("one two three", 8, "one two|three")]
    [InlineData("abcdefghij", 4, "abcd|efgh|ij")]
    [InlineData("ab\U0001F525cd", 3, "ab|\U0001F525c|d")]
    [InlineData("", 5, "")]
    [InlineData("fits", 4, "fits")]
    public void Text_is_wrapped_between_words_and_never_inside_a_character(string text, int width, string expected) =>
        Assert.Equal(expected, string.Join('|', Text.Wrap(text, width)));

    [Fact]
    public void Query_results_stay_on_one_line_for_each_row()
    {
        var output = new StringWriter();
        Table.WriteData(output, ["ID", "Command"], [["1", new string('x', 60) + "\U0001F525"], ["2", "short"]], 30);
        var lines = output.ToString().ReplaceLineEndings("\n").TrimEnd('\n').Split('\n');
        Assert.Equal(4, lines.Length);
        Assert.EndsWith("xxx...", lines[2]);
        Assert.Equal("ab...", Text.Shorten("ab\U0001F525cdef", 6));
    }
}
