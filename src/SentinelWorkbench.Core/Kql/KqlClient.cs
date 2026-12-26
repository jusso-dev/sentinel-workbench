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
        RunAsync(engine, query.TrimEnd().TrimEnd(';') + "\n| take 0", TimeSpan.FromHours(1), cancellationToken);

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
