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

public sealed record KqlResult(IReadOnlyList<KqlColumn> Columns, IReadOnlyList<JsonNode?[]> Rows, string? Warning);

public sealed class KqlClient(ApiClient api, Func<CancellationToken, Task<string>> workspaceId)
{
    public async Task<KqlResult> RunAsync(KqlEngine engine, string query, TimeSpan? timespan, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            throw new WorkbenchException("The query is empty.");
        }

        return engine == KqlEngine.LogAnalytics
            ? await RunLogsAsync(query, timespan, cancellationToken)
            : await RunHuntingAsync(query, timespan, cancellationToken);
    }

    /// <summary>
    /// Asks the service to compile the query and report its columns, returning no rows. This is what catches
    /// unknown tables, misspelt columns and type errors that the offline checks cannot see.
    /// </summary>
    public Task<KqlResult> DryRunAsync(KqlEngine engine, string query, CancellationToken cancellationToken) =>
        RunAsync(engine, WithoutRows(query), TimeSpan.FromHours(1), cancellationToken);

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
        var response = await api.SendAsync(Operations.QueryLogs, HttpMethod.Post, $"/v1/workspaces/{Uri.EscapeDataString(id)}/query", body, cancellationToken);
        if (response.Arr("tables") is not { Count: > 0 } tables)
        {
            throw new WorkbenchException("Log Analytics returned no result table.");
        }

        var columns = Columns(tables[0].Arr("columns"));
        var rows = (tables[0].Arr("rows") ?? []).OfType<JsonArray>()
            .Select(r => r.Select(v => v?.DeepClone()).ToArray()).ToList();

        // A query that hits a limit returns 200 with partial rows and an error object.
        var warning = response.Obj("error") is { } error ? $"Partial results: {error.Str("message") ?? error.Str("code")}" : null;
        return new KqlResult(columns, rows, warning);
    }

    private async Task<KqlResult> RunHuntingAsync(string query, TimeSpan? timespan, CancellationToken cancellationToken)
    {
        var body = new JsonObject { ["Query"] = query };
        if (timespan is { } span)
        {
            body["Timespan"] = Durations.ToIso(span);
        }

        var response = await api.SendAsync(Operations.Hunt, HttpMethod.Post, "/v1.0/security/runHuntingQuery", body, cancellationToken);
        var columns = Columns(response.Arr("schema"));
        var rows = new List<JsonNode?[]>();
        foreach (var item in response.Arr("results") ?? [])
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
