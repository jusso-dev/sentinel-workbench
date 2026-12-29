using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Cli.Commands;
using SentinelWorkbench.Common;
using SentinelWorkbench.Defender;
using SentinelWorkbench.Diagnostics;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Http;
using SentinelWorkbench.Incidents;
using SentinelWorkbench.Kql;
using SentinelWorkbench.Library;
using SentinelWorkbench.Output;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Cli.Web;

public sealed record HealthResponse(string Status, string Version);

public sealed record ErrorResponse(string Error, string? Fix);

public sealed record EnabledRequest(bool Enabled);

/// <param name="Target">sentinel or defender. Left out for a hunting query.</param>
public sealed record LibraryImportRequest(string Id, string? Target);

/// <param name="Original">The query the edit started from, so a change made by someone else is noticed.</param>
public sealed record QueryRequest(string Query, string? Etag, string? Original);

public sealed record CommentRequest(string Comment);

public sealed record KqlRequest(string Query, string Engine, string? Since);

/// <param name="Seen">The incident as the page shows it, so work done by someone else since then is not overwritten.</param>
public sealed record IncidentRequest(string? AssignedTo, bool Unassign, string? Status, string? Classification, string? Determination, string? ResolvingComment, IncidentState? Seen);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web)]
[JsonSerializable(typeof(HealthResponse))]
[JsonSerializable(typeof(ErrorResponse))]
[JsonSerializable(typeof(EnabledRequest))]
[JsonSerializable(typeof(LibraryImportRequest))]
[JsonSerializable(typeof(QueryRequest))]
[JsonSerializable(typeof(CommentRequest))]
[JsonSerializable(typeof(KqlRequest))]
[JsonSerializable(typeof(IncidentRequest))]
[JsonSerializable(typeof(JsonNode))]
[JsonSerializable(typeof(JsonObject))]
[JsonSerializable(typeof(JsonArray))]
public sealed partial class WebJson : JsonSerializerContext;

internal static class WebApi
{
    public static void Map(RouteGroupBuilder api, CliHost host, Workbench workbench)
    {
        api.MapGet("/status", () => Json(new JsonObject
        {
            ["version"] = CliHost.Version,
            ["workspace"] = workbench.Config.Workspace.Name,
            ["configFile"] = workbench.Config.FilePath,
            ["authMode"] = workbench.Config.AuthMode,
            ["canSignIn"] = workbench.Config is { ClientId: not null, TenantId: not null, AuthMode: "auto" or "browser" or "device-code" },
        }));
        api.MapGet("/me", async (CancellationToken cancellationToken) => Json(new JsonObject { ["user"] = await workbench.MeAsync(cancellationToken) }));
        api.MapPost("/sign-in", async (CancellationToken cancellationToken) =>
        {
            // What is still not covered shows up in the access checks, which the page runs next.
            var (token, _) = await workbench.SignInAsync(null, null, (user, step) => user.SignInWithBrowserAsync(step, url =>
            {
                if (!host.OpenBrowser(url))
                {
                    throw new AuthException("No browser could be opened.", "Run 'sentinel-workbench auth login' in a terminal.");
                }
            }, cancellationToken), cancellationToken);
            return Json(new JsonObject { ["user"] = TokenClaims.TryParse(token.Value)?.User });
        });
        api.MapGet("/doctor", async (CancellationToken cancellationToken) =>
        {
            // Whoever checks again has usually just changed something, and a token from before that would hide it.
            workbench.Tokens.Reset();
            return Json(AuthCommands.ToJson(await workbench.Doctor.RunAsync(cancellationToken)));
        });

        api.MapGet("/rules", (CancellationToken cancellationToken) => ListRulesAsync(workbench, cancellationToken));
        api.MapGet("/rules/runs", async (CancellationToken cancellationToken) =>
        {
            var period = TimeSpan.FromDays(7);
            var history = RuleRuns.ReadAsync(workbench.Kql, period, cancellationToken);
            var templates = workbench.Sentinel.TemplateVersionsAsync(cancellationToken);
            var rules = (await workbench.Sentinel.ListAsync(cancellationToken)).Rules;
            var known = await history;
            var installed = await templates;
            var updated = installed is null ? [] : RuleTemplates.Check(rules, installed);
            return Json(new JsonObject
            {
                ["issues"] = CommandContext.ToArray(RuleRuns.Check(rules, known.Runs, period, host.Time.GetUtcNow()).Concat(updated).Where(i => i.Level != HealthLevel.Info)
                    .Select(i => new JsonObject { ["ruleId"] = i.RuleId, ["title"] = i.Issue, ["detail"] = i.Detail, ["stopped"] = i.Level == HealthLevel.Critical })),
                ["warning"] = known.Warning,
                ["templates"] = installed is null ? "The installed rule templates could not be read, so rules with an older version are not marked." : null,
            });
        });
        api.MapGet("/rules/sentinel/{id}", async (string id, CancellationToken cancellationToken) =>
        {
            var rule = await workbench.Sentinel.GetAsync(id, cancellationToken);
            return Json(Detail(Row(rule), RuleDocument.From(rule)));
        });
        api.MapGet("/rules/defender/{id}", async (string id, CancellationToken cancellationToken) =>
        {
            var rule = await workbench.Defender.GetAsync(id, cancellationToken);
            return Json(Detail(Row(rule), RuleDocument.From(rule)));
        });
        api.MapPost("/rules/sentinel/{id}/enabled", async (string id, EnabledRequest body, CancellationToken cancellationToken) =>
        {
            var (rule, unread) = await LiveCheck.SetSentinelAsync(workbench, id, body.Enabled, cancellationToken);
            return Json(Unchecked(WithTwin(Row(rule), await LiveCheck.AlsoOnAsync(workbench, RuleDocument.From(rule), cancellationToken)), unread));
        });
        api.MapPost("/rules/defender/{id}/enabled", async (string id, EnabledRequest body, CancellationToken cancellationToken) =>
        {
            var (rule, unread) = await LiveCheck.SetDefenderAsync(workbench, id, body.Enabled, cancellationToken);
            return Json(Unchecked(WithTwin(Row(rule), await LiveCheck.AlsoOnAsync(workbench, RuleDocument.From(rule), cancellationToken)), unread));
        });

        // Apart from the rule itself, because it reads every rule of the other product, and the page should not wait for that.
        api.MapGet("/rules/{source}/{id}/twin", async (string source, string id, CancellationToken cancellationToken) =>
            Json(WithTwin([], await LiveCheck.AlsoOnAsync(workbench, RuleSources.Parse(source) == RuleSource.Sentinel
                ? RuleDocument.From(await workbench.Sentinel.GetAsync(id, cancellationToken)) : RuleDocument.From(await workbench.Defender.GetAsync(id, cancellationToken)), cancellationToken))));
        api.MapPut("/rules/sentinel/{id}/query", async (string id, QueryRequest body, CancellationToken cancellationToken) =>
        {
            var unread = await CheckAsync(workbench, RuleDocument.From(await workbench.Sentinel.GetAsync(id, cancellationToken)), body.Query, cancellationToken);
            return Json(Unchecked(Row(await workbench.Sentinel.SetQueryAsync(id, body.Query, body.Etag, cancellationToken)), unread));
        });
        api.MapPut("/rules/defender/{id}/query", async (string id, QueryRequest body, CancellationToken cancellationToken) =>
        {
            var original = body.Original ?? throw new WorkbenchException("The request did not say which query was edited.");
            var unread = await CheckAsync(workbench, RuleDocument.From(await workbench.Defender.GetAsync(id, cancellationToken)), body.Query, cancellationToken);
            return Json(Unchecked(Row(await workbench.Defender.SetQueryAsync(id, body.Query, original, cancellationToken)), unread));
        });

        api.MapGet("/incidents", async (string? severity, string? status, string? owner, string? since, int? limit, CancellationToken cancellationToken) =>
        {
            var filter = new IncidentFilter(Blank(severity), Blank(status), await workbench.OwnerAsync(Blank(owner), cancellationToken), Blank(since) is { } period ? Durations.ParseFlexible(period) : null, limit ?? 100);
            var list = await workbench.Incidents.ListAsync(filter, cancellationToken);
            return Json(new JsonObject { ["incidents"] = CommandContext.ToArray(list.Items), ["warning"] = list.Warning("incidents") });
        });
        api.MapGet("/incidents/{id}", async (string id, CancellationToken cancellationToken) => Json(WithEvidence(await workbench.Incidents.GetAsync(id, cancellationToken))));
        api.MapPatch("/incidents/{id}", async (string id, IncidentRequest body, CancellationToken cancellationToken) =>
            Json(await workbench.Incidents.UpdateAsync(id, new IncidentUpdate(
                Blank(body.AssignedTo), body.Unassign, Blank(body.Status), Blank(body.Classification), Blank(body.Determination), Blank(body.ResolvingComment)),
                body.Seen ?? throw new WorkbenchException("The request did not say which version of the incident was changed."), cancellationToken)));
        api.MapPost("/incidents/{id}/comments", async (string id, CommentRequest body, CancellationToken cancellationToken) =>
        {
            // The page reads the incident again by itself. When that failed in here, a comment that was added looked as if it was not.
            await workbench.Incidents.CommentAsync(id, body.Comment, cancellationToken);
            return Json(new JsonObject());
        });

        // Kept in memory while the server runs, so moving between pages does not download the library again.
        LibrarySnapshot? library = null;
        async Task<LibrarySnapshot> LibraryAsync(bool refresh, CancellationToken cancellationToken) =>
            library = refresh || library is null ? await workbench.Library.LoadAsync(null, null, cancellationToken) : library;
        api.MapGet("/library", async (bool? refresh, CancellationToken cancellationToken) => Json(LibraryPage(workbench, await LibraryAsync(refresh == true, cancellationToken))));
        api.MapPost("/library/import", async (LibraryImportRequest body, CancellationToken cancellationToken) =>
        {
            LibraryCommands.RequireRepository(workbench.Config);
            var snapshot = await LibraryAsync(false, cancellationToken);
            var importer = new LibraryImporter(workbench.Config, snapshot);
            var change = importer.Plan([snapshot.Find(body.Id)], LibraryCommands.ParseTargets(Blank(body.Target)), new()).Single();
            if (change.Outcome is LibraryOutcome.Skipped or LibraryOutcome.Edited)
            {
                throw new WorkbenchException($"'{change.Item.Name}' was not saved. {change.Note}");
            }

            importer.Write(change);
            return Json(Local(change));
        });

        api.MapPost("/kql", async (KqlRequest body, CancellationToken cancellationToken) =>
        {
            var started = host.Time.GetTimestamp();
            var result = await workbench.Kql.RunAsync(KqlCommands.ParseEngine(body.Engine), body.Query, Blank(body.Since) is { } since ? Durations.ParseFlexible(since) : workbench.Kql.RangeFor(body.Query), cancellationToken);
            return Json(new JsonObject
            {
                ["columns"] = CommandContext.ToArray(result.Columns.Select(c => new JsonObject { ["name"] = c.Name, ["type"] = c.Type })),
                ["rows"] = new JsonArray([.. result.Rows.Select(r => (JsonNode)new JsonArray([.. r.Select(Exact)]))]),
                ["warning"] = result.Warning,
                ["milliseconds"] = (long)host.Time.GetElapsedTime(started).TotalMilliseconds,
            });
        });
        api.MapPost("/kql/validate", (KqlRequest body) => Json(new JsonObject
        {
            ["issues"] = CommandContext.ToArray(KqlAnalysis.Run(body.Query).Issues.Select(i => new JsonObject
            {
                ["error"] = i.IsError,
                ["line"] = i.Line,
                ["column"] = i.Column,
                ["message"] = i.Message,
            })),
        }));

        api.MapGet("/plan", async (CancellationToken cancellationToken) =>
            Json(PlanRenderer.Json((await workbench.PlanAsync(host, null, null, cancellationToken)).Plan)));
    }

    /// <summary>Turns expected failures into a status code, a message and a fix that the page can show.</summary>
    public static async ValueTask<object?> HandleErrors(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        try
        {
            return await next(context);
        }
        catch (WorkbenchException ex)
        {
            // Never pass an upstream 401 through: the page reads 401 as "the local session key is wrong".
            var status = ex switch
            {
                ApiException { IsAccessDenied: true } or AuthException => StatusCodes.Status403Forbidden,
                RuleChangedException or IncidentChangedException or IncidentMergedException => StatusCodes.Status409Conflict,
                ApiException api => (int)api.Status is >= 400 and < 500 ? (int)api.Status : StatusCodes.Status502BadGateway,
                _ => StatusCodes.Status400BadRequest,
            };
            return Results.Json(Describe(ex), WebJson.Default.ErrorResponse, statusCode: status);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or (IOException and not BadHttpRequestException))
        {
            // Such as a detection folder that cannot be written to.
            return Results.Json(new ErrorResponse(ex.Message, null), WebJson.Default.ErrorResponse, statusCode: StatusCodes.Status400BadRequest);
        }
    }

    private static ErrorResponse Describe(WorkbenchException ex) => ex switch
    {
        ApiException api when AccessDiagnosis.For(api) is { } diagnosis => new($"{ex.Message} {diagnosis.Summary}", diagnosis.Fix),
        _ => new(ex.Message, ex.Fix),
    };

    /// <summary>If one source fails the other is still shown, because the two use separate permission systems.</summary>
    private static async Task<IResult> ListRulesAsync(Workbench workbench, CancellationToken cancellationToken)
    {
        var rules = new JsonArray();
        var problems = new JsonArray();
        var sentinel = workbench.Sentinel.ListAsync(cancellationToken);
        var defender = workbench.Defender.ListAsync(cancellationToken);
        var read = new List<(JsonObject Row, RuleDocument Rule)>();
        try
        {
            var list = await sentinel;
            read.AddRange(list.Rules.Select(r => (Row(r), RuleDocument.From(r))));

            if (list.Warning is not null)
            {
                problems.Add((JsonNode)Problem("sentinel", new ErrorResponse(list.Warning, null)));
            }
        }
        catch (WorkbenchException ex)
        {
            problems.Add((JsonNode)Problem("sentinel", Describe(ex)));
        }

        try
        {
            read.AddRange((await defender).Select(r => (Row(r), RuleDocument.From(r))));
        }
        catch (WorkbenchException ex)
        {
            problems.Add((JsonNode)Problem("defender", Describe(ex)));
        }

        var bySource = read.ToLookup(r => r.Rule.Source, r => r.Rule);
        var (inSentinel, inDefender) = (new Twins([.. bySource[RuleSource.Sentinel]]), new Twins([.. bySource[RuleSource.Defender]]));
        foreach (var (row, rule) in read)
        {
            rules.Add((JsonNode)WithTwin(row, rule.IsEnabled ? (rule.Source == RuleSource.Sentinel ? inDefender : inSentinel).Of(rule) : null));
        }

        return Json(new JsonObject { ["rules"] = rules, ["problems"] = problems });

        static JsonObject Problem(string source, ErrorResponse error) => new() { ["source"] = source, ["error"] = error.Error, ["fix"] = error.Fix };
    }

    /// <summary>Adds the rule of the other product that is on as well, so that both may raise alerts.</summary>
    /// <summary>Adds why the query of a rule was not checked before it was saved or turned on, for the page to pass on.</summary>
    private static JsonObject Unchecked(JsonObject row, string? reason)
    {
        row["unchecked"] = reason;
        return row;
    }

    private static JsonObject WithTwin(JsonObject row, RuleDocument? twin)
    {
        row["alsoOn"] = twin is null ? null : new JsonObject { ["source"] = twin.Source.Key(), ["id"] = twin.Id, ["note"] = Twins.Note(twin) };
        return row;
    }

    private static JsonObject Row(AlertRule rule) => new()
    {
        ["source"] = "sentinel",
        ["id"] = rule.Id,
        ["name"] = rule.CleanDisplayName,
        ["kind"] = rule.Kind,
        ["severity"] = rule.Severity?.ToLowerInvariant(),
        ["status"] = rule.IsAutoDisabled ? "autoDisabled" : rule.Enabled ? "enabled" : "disabled",
        ["modified"] = rule.LastModified?.ToString("O"),
        ["query"] = rule.Query,
        ["problems"] = Problems(RuleHealth.Problems(rule)),
        // Every write changes the etag, so the page needs the new one before it can save again.
        ["etag"] = rule.Etag,
    };

    private static JsonObject Row(DetectionRule rule) => new()
    {
        ["source"] = "defender",
        ["id"] = rule.Id,
        ["name"] = rule.DisplayName,
        ["kind"] = rule.Frequency == "PT0S" ? "Continuous" : "Scheduled",
        ["severity"] = rule.Severity?.ToLowerInvariant(),
        ["status"] = rule.Status,
        ["modified"] = rule.LastModified?.ToString("O"),
        ["query"] = rule.Query,
        ["problems"] = Problems(RuleHealth.Problems(rule)),
        ["automatedActions"] = rule.AutomatedActions.ToJsonArray(),
    };

    private static JsonArray Problems(IEnumerable<HealthIssue> issues) =>
        CommandContext.ToArray(issues.Select(i => new JsonObject { ["title"] = i.Issue, ["detail"] = i.Detail }));

    private static JsonObject LibraryPage(Workbench workbench, LibrarySnapshot library)
    {
        var problems = library.Problems.ToList();
        LibraryImporter? importer = null;
        try
        {
            importer = new LibraryImporter(workbench.Config, library);
        }
        catch (WorkbenchException ex)
        {
            // The library can still be browsed. Only the comparison with local files is missing.
            problems.Add(ex.Message);
        }

        return new JsonObject
        {
            ["name"] = LibrarySource.Name,
            ["reference"] = library.Reference,
            ["commit"] = library.Commit,
            ["problems"] = problems.ToJsonArray(),
            ["items"] = CommandContext.ToArray(library.Items.Select(item =>
            {
                var row = LibraryCommands.ToJson(item);
                var targets = item.Kind == LibraryKind.Hunting ? new RuleSource?[] { null } : [.. item.Targets.Select(t => (RuleSource?)t)];
                row["local"] = CommandContext.ToArray(targets.Select(t => importer?.Local(item, t)).OfType<LibraryChange>().Select(Local));
                return row;
            })),
        };
    }

    private static JsonObject Local(LibraryChange change) => new()
    {
        ["target"] = change.Target?.Key(),
        ["file"] = change.File,
        ["state"] = change.Outcome switch { LibraryOutcome.Update => "update", LibraryOutcome.Edited => "edited", _ => "current" },
        ["note"] = change.Note,
    };

    /// <summary>Adds one merged list for the page to show, and drops the copies in each alert, which can be very large.</summary>
    private static JsonObject WithEvidence(JsonObject incident)
    {
        incident["evidence"] = CommandContext.ToArray(Evidence.From(incident).Select(e => e.ToJson()));
        foreach (var alert in (incident.Arr("alerts") ?? []).OfType<JsonObject>())
        {
            alert.Remove("evidence");
        }

        return incident;
    }

    private static JsonObject Detail(JsonObject row, RuleDocument document)
    {
        // As "gitops pull" would write it. The query is already in the response, so the YAML only names its file.
        row["yaml"] = document.ToYaml(document.Query is null ? null : document.FileName + ".kql");
        row["description"] = document.Body.Str("description");

        // So that "Open in KQL" searches what the rule does.
        row["window"] = RuleTrigger.Window(document) is { } window ? Durations.ToShort(window) : null;
        return row;
    }

    /// <summary>
    /// Stops a query from being saved to a live rule when it is broken, or when it breaks the rule around it, such as an entity
    /// that is mapped to a column the query no longer returns. What was already wrong with the rule does not stand in the way.
    /// </summary>
    /// <returns>Why the service was not asked about it, or null.</returns>
    private static async Task<string?> CheckAsync(Workbench workbench, RuleDocument rule, string query, CancellationToken cancellationToken)
    {
        if (KqlAnalysis.Run(query).Issues.FirstOrDefault(i => i.IsError) is { } issue)
        {
            throw new WorkbenchException($"The query was not saved. Line {issue.Line}: {issue.Message}");
        }

        static IEnumerable<string> Errors(RuleDocument document) => RuleValidator.Validate(document).Where(f => f.IsError).Select(f => f.Message);
        var updated = rule.WithQuery(query);
        var broken = Errors(updated).Except(Errors(rule)).ToList();
        string? unread = null;
        if (broken.Count == 0)
        {
            (var refused, unread) = await LiveCheck.ProblemsAsync(workbench, updated, cancellationToken);
            broken = refused.Count == 0 ? [] : [.. refused.Except((await LiveCheck.ProblemsAsync(workbench, rule, cancellationToken)).Problems)];
        }

        if (broken.Count > 0)
        {
            throw new WorkbenchException($"The query was not saved, because the rule would no longer work. {string.Join(' ', broken)}");
        }

        return unread;
    }

    /// <summary>
    /// Turns whole numbers that JavaScript cannot hold into text. Kusto's have 64 bits and JavaScript is exact up to 53, so the
    /// page would show an ID such as ProcessUniqueId with other digits at its end.
    /// </summary>
    internal static JsonNode? Exact(JsonNode? value)
    {
        const long Largest = (1L << 53) - 1;
        switch (value)
        {
            case JsonObject map:
                return new JsonObject(map.Select(p => KeyValuePair.Create(p.Key, Exact(p.Value))));
            case JsonArray list:
                return new JsonArray([.. list.Select(Exact)]);
            case JsonValue number when number.GetValueKind() == JsonValueKind.Number:
                var digits = number.ToJsonString();
                var isWhole = digits.AsSpan().TrimStart('-').IndexOfAnyExceptInRange('0', '9') < 0;
                return isWhole && !(long.TryParse(digits, System.Globalization.CultureInfo.InvariantCulture, out var whole) && whole is >= -Largest and <= Largest) ? JsonValue.Create(digits) : number.DeepClone();
            default:
                return value?.DeepClone();
        }
    }

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static IResult Json(JsonNode node) => Results.Text(node.ToText(), "application/json; charset=utf-8");
}
