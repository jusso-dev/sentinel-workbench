using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Http;

namespace SentinelWorkbench.Kql;

public enum KqlEngine
{
    LogAnalytics,
    Hunting,
}

public sealed record KqlColumn(string Name, string Type);

public sealed record KqlResult(IReadOnlyList<KqlColumn> Columns, IReadOnlyList<JsonNode?[]> Rows, string? Warning)
{
    /// <summary>True when the service stopped early, so that rows can be missing and sums can be wrong. The warning says why.</summary>
    public bool IsPartial { get; init; }

    /// <summary>True when there are as many rows as the service returns at most, so that there are mostly more.</summary>
    public bool IsCutOff { get; init; }
}

public sealed class KqlClient(ApiClient api, Func<CancellationToken, Task<string>> workspaceId, TimeProvider time)
{
    public static readonly TimeSpan DefaultRange = TimeSpan.FromHours(24);

    /// <summary>Both from https://learn.microsoft.com/graph/api/resources/security-api-overview. Some licences keep data for longer.</summary>
    private const int MaxHuntingRows = 100_000;

    /// <summary>From https://learn.microsoft.com/azure/azure-monitor/fundamentals/service-limits.</summary>
    private const int MaxLogRows = 500_000;
    private static readonly TimeSpan DefenderHistory = TimeSpan.FromDays(30);

    /// <summary>The range for a query when the user gives none: at least a day, and as far back as the query itself looks.</summary>
    public TimeSpan RangeFor(string query) => KqlLookback.Longest(query, time.GetUtcNow()) is { } own && own > DefaultRange ? own : DefaultRange;

    public async Task<KqlResult> RunAsync(KqlEngine engine, string query, TimeSpan? timespan, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            throw new WorkbenchException("The query is empty.");
        }

        var result = await RunOnAsync(engine, query, timespan, cancellationToken);
        List<string> warnings = [.. result.Warning is null ? [] : new[] { result.Warning }, .. Gaps(engine, query, timespan, result.Rows.Count)];
        return result with { Warning = warnings.Count == 0 ? null : string.Join(' ', warnings), IsCutOff = result.Rows.Count >= (engine == KqlEngine.Hunting ? MaxHuntingRows : MaxLogRows) };
    }

    private async Task<KqlResult> RunOnAsync(KqlEngine engine, string query, TimeSpan? timespan, CancellationToken cancellationToken)
    {
        try
        {
            return await SendAsync(engine, query, timespan, cancellationToken);
        }
        catch (ApiException ex) when (ex.Status == HttpStatusCode.BadRequest && engine == KqlEngine.LogAnalytics && KqlAnalysis.Run(query).HuntingFunction is { } function)
        {
            throw new WorkbenchException(ex.Message, ex, $"Run this against advanced hunting. {function.Text}() only exists there, and not in Log Analytics.");
        }
    }

    private Task<KqlResult> SendAsync(KqlEngine engine, string query, TimeSpan? timespan, CancellationToken cancellationToken) =>
        engine == KqlEngine.LogAnalytics ? RunLogsAsync(query, timespan, cancellationToken) : RunHuntingAsync(query, timespan, cancellationToken);

    /// <summary>Says when less was searched or returned than was asked for. Otherwise "no rows" looks like "it never happened".</summary>
    private IEnumerable<string> Gaps(KqlEngine engine, string query, TimeSpan? timespan, int rows)
    {
        // A minute is allowed for the time since the range was worked out.
        if (timespan is { } range && KqlLookback.Longest(query, time.GetUtcNow()) is { } own && own > range + TimeSpan.FromMinutes(1))
        {
            yield return $"Only the last {KqlLookback.Describe(range)} were searched, but the query looks back {KqlLookback.Describe(own)}. Use a longer time range to search it all.";
        }

        // All that reading the words of a query reports, apart from errors, is that a text is not what it looks like.
        var issues = new List<KqlIssue>();
        KqlLexer.Tokenise(query, issues);
        if (issues.Where(i => !i.IsError).ToList() is { Count: > 0 } misleading)
        {
            yield return $"Line {misleading[0].Line}: {misleading[0].Message}{(misleading.Count == 1 ? "" : $" The query has {misleading.Count - 1:N0} more like this.")}";
        }

        var analysis = KqlAnalysis.Run(query);
        if (analysis.Replaced is { } replaced)
        {
            yield return replaced.Message;
        }

        foreach (var renamed in analysis.Renamed)
        {
            yield return $"Line {renamed.Line}: {renamed.Message}";
        }

        if (engine != KqlEngine.Hunting)
        {
            if (rows >= MaxLogRows)
            {
                yield return $"Log Analytics returns {MaxLogRows:N0} rows at most, so there may be more. Summarise or filter the query to see the rest.";
            }

            yield break;
        }

        if (timespan > DefenderHistory && analysis.Words.Overlaps(KqlTables.Defender))
        {
            yield return "Defender keeps its own data for 30 days, or 90 with Microsoft 365 E5, so older events may be missing.";
        }

        if (rows >= MaxHuntingRows)
        {
            yield return $"Defender returns {MaxHuntingRows:N0} rows at most, so there may be more. Summarise or filter the query to see the rest.";
        }
    }

    /// <summary>
    /// Asks the service to compile the query and report its columns, returning no rows. This is what catches
    /// unknown tables, misspelt columns and type errors that the offline checks cannot see.
    /// </summary>
    public Task<KqlResult> DryRunAsync(KqlEngine engine, string query, CancellationToken cancellationToken) =>
        SendAsync(engine, WithoutRows(query), TimeSpan.FromHours(1), cancellationToken);

    /// <summary>
    /// Adds "take 0" to the last statement. A final semicolon and any comment after it would cut that off from the query.
    /// "render" only draws a chart and has to be the last operator, so it is left out.
    /// </summary>
    internal static string WithoutRows(string query)
    {
        var tokens = KqlLexer.Tokenise(query, []).Where(t => t.Kind != KqlTokenKind.Comment).ToList();
        while (tokens.Count > 0 && tokens[^1].Is(";"))
        {
            tokens.RemoveAt(tokens.Count - 1);
        }

        var end = tokens.Count == 0 ? query.Length : tokens[^1].Start + tokens[^1].Text.Length;
        var depth = 0;
        for (var i = tokens.Count - 1; i > 0; i--)
        {
            var token = tokens[i];
            depth += token.Kind != KqlTokenKind.Symbol ? 0 : token.Text is ")" or "]" or "}" ? 1 : token.Text is "(" or "[" or "{" ? -1 : 0;
            if (depth == 0 && (token.Is("|") || token.Is(";")))
            {
                // This is the last operator, or the last statement has only one part.
                end = token.Is("|") && i + 1 < tokens.Count && tokens[i + 1].Is("render") ? token.Start : end;
                break;
            }
        }

        return query[..end].TrimEnd() + "\n| take 0";
    }

    private async Task<KqlResult> RunLogsAsync(string query, TimeSpan? timespan, CancellationToken cancellationToken)
    {
        var body = new JsonObject { ["query"] = query };
        if (timespan is { } span)
        {
            body["timespan"] = Durations.ToIso(span);
        }

        var id = await workspaceId(cancellationToken);
        var response = await SendAsync(Operations.QueryLogs, $"/v1/workspaces/{Uri.EscapeDataString(id)}/query", body, "10 minutes, the most that Log Analytics allows", cancellationToken);
        if (response.Arr("tables") is not { Count: > 0 } tables || tables[0].Arr("rows") is not { } found)
        {
            throw NoResult("Log Analytics");
        }

        var columns = Columns(tables[0].Arr("columns"));
        var rows = found.OfType<JsonArray>()
            .Select(r => r.Select(v => v?.DeepClone()).ToArray()).ToList();

        // A query that hits a limit returns 200 with partial rows and an error object.
        var warning = response.Obj("error") is { } error ? $"Partial results: {error.Str("message") ?? error.Str("code")}" : null;
        return new KqlResult(columns, rows, tables.Count == 1 ? warning : string.Join(' ', new[] { warning, $"The query has {tables.Count:N0} results, and this is only the first. Run the others by themselves." }.OfType<string>())) { IsPartial = warning is not null };
    }

    private async Task<KqlResult> RunHuntingAsync(string query, TimeSpan? timespan, CancellationToken cancellationToken)
    {
        var body = new JsonObject { ["Query"] = query };
        if (timespan is { } span)
        {
            body["Timespan"] = Durations.ToIso(span);
        }

        var response = await SendAsync(Operations.Hunt, "/v1.0/security/runHuntingQuery", body, "3 minutes, the most that Defender allows", cancellationToken);
        var columns = Columns(response.Arr("schema"));
        if (response.Arr("results") is not { } found || (found.Count > 0 && response.Arr("schema") is null))
        {
            throw NoResult("Defender");
        }

        var rows = new List<JsonNode?[]>();
        foreach (var item in found)
        {
            if (item is JsonObject row)
            {
                // Microsoft's own examples return rows whose property casing differs from the schema.
                var values = new Dictionary<string, JsonNode?>(StringComparer.OrdinalIgnoreCase);
                foreach (var (key, value) in row)
                {
                    values[key] = value;
                }

                rows.Add([.. columns.Select(c => values.GetValueOrDefault(c.Name)?.DeepClone())]);
            }
        }

        return new KqlResult(columns, rows, null);
    }

    /// <summary>Taken for one without rows, a damaged answer would say that nothing happened, or that a rule raises no alert.</summary>
    private static WorkbenchException NoResult(string service) =>
        new($"The answer from {service} has no result in it, so it is not known what the query finds.", fix: "Run it again. If it keeps happening, check whether a proxy changes the answers.");

    private async Task<JsonObject> SendAsync(ApiOperation operation, string path, JsonObject body, string limit, CancellationToken cancellationToken)
    {
        try
        {
            return await api.SendAsync(operation, HttpMethod.Post, path, body, cancellationToken);
        }
        catch (ApiException ex) when (ex.Status == HttpStatusCode.GatewayTimeout)
        {
            throw new WorkbenchException($"The query was stopped. It ran for longer than {limit}.", ex,
                "Use a shorter time range, or filter on the time and on the columns that rule out the most rows before any join or summarize.");
        }
    }

    private static List<KqlColumn> Columns(JsonArray? columns) =>
        [.. (columns ?? []).Select(c => new KqlColumn(c.Str("name") ?? "", c.Str("type") ?? ""))];
}

public static class KqlCells
{
    public static string Text(JsonNode? value) => value switch
    {
        null => "",
        _ when value.GetValueKind() == JsonValueKind.String => value.GetValue<string>(),
        _ => value.ToText(),
    };
}
