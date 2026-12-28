using System.Text;
using System.Text.Json.Nodes;

namespace SentinelWorkbench.MockTenant;

/// <summary>
/// An in-memory stand-in for Entra ID, ARM, Microsoft Graph and Log Analytics on one loopback port. It keeps
/// state, so a change made through the tool can be read back. The data is invented.
/// </summary>
public sealed class MockServer : IAsyncDisposable
{
    private readonly WebApplication _app;

    private MockServer(WebApplication app) => _app = app;

    public Dictionary<string, JsonObject> AlertRules { get; } = Seed("alertRules.json", "name");

    public Dictionary<string, JsonObject> Detections { get; } = Seed("detections.json", "id");

    public Dictionary<string, JsonObject> Incidents { get; } = Seed("incidents.json", "id");

    /// <summary>Status the preview version of the rule list fails with, or null when it works.</summary>
    public int? PreviewListFailure { get; set; }

    /// <summary>ID of a Sentinel rule whose writes are refused, or null to accept every write.</summary>
    public string? RejectWritesTo { get; set; }

    /// <summary>What Sentinel recorded about the runs of its rules, summed up for each one, or null when it keeps no record.</summary>
    public List<RuleRunRow>? RuleRuns { get; set; } =
    [
        new("73e01a99-5cd7-4139-a149-9f2736ff2ab5", LastSuccess: 12),
        new("a4b7e2d1-93c6-4f0b-8f0f-6b7c8d9e0003", LastSuccess: 25, LastFailure: 1500, Missed: 2, Problem: "The query execution timed out."),
        new("c9d8e7f6-a5b4-4c3d-8e2f-1a2b3c4d0004", LastSuccess: 1),
    ];

    /// <param name="LastSuccess">In minutes before now, as is LastFailure.</param>
    public sealed record RuleRunRow(string Id, int? LastSuccess = null, int? LastFailure = null, int Missed = 0, string Problem = "", int Dropped = 0);

    /// <summary>Automation rules by name, each with the analytics rules that it is limited to. Null when they cannot be read.</summary>
    public Dictionary<string, string[]>? AutomationRules { get; set; } = new() { ["Tag every incident"] = [] };

    /// <summary>Installed rule templates by ID, with their version, or null when they cannot be read.</summary>
    public Dictionary<string, string>? Templates { get; set; } = new() { ["f71aba3d-28fb-450b-b192-4e76a83015c8"] = "1.0.0" };

    /// <summary>Who changed or deleted each rule last, or null when Sentinel keeps no record.</summary>
    public Dictionary<string, (DateTimeOffset At, string By, bool Deleted)>? RuleChanges { get; set; } = new()
    {
        ["73e01a99-5cd7-4139-a149-9f2736ff2ab5"] = (new(2026, 12, 18, 3, 12, 10, TimeSpan.Zero), "alex@example.com", false),
    };

    /// <summary>The detection library as GitHub would serve it, by path. Change it to act out a new version.</summary>
    public Dictionary<string, string> Library { get; } = LibraryArchive.Seed();

    /// <summary>App registrations by object ID, and the app IDs that have a service principal.</summary>
    public Dictionary<string, JsonObject> Apps { get; } = [];

    public HashSet<string> ServicePrincipals { get; } = [];

    /// <summary>How many times creating a service principal fails first, as Entra ID does while a new app replicates.</summary>
    public int ServicePrincipalFailures { get; set; }

    /// <summary>Hosts of the APIs that need multi-factor authentication, until a browser sign-in for that API brings the claims.</summary>
    public HashSet<string> NeedsStrongSignIn { get; } = [];

    /// <summary>Method and path of each API call, in order.</summary>
    public List<string> Calls { get; } = [];

    /// <summary>Graph permissions put in issued tokens. Remove some to see the access diagnostics.</summary>
    public List<string> GraphRoles { get; } =
        ["CustomDetection.ReadWrite.All", "SecurityIncident.ReadWrite.All", "SecurityAlert.Read.All", "ThreatHunting.Read.All"];

    private const string StrongClaims = """{"access_token":{"polids":{"essential":true,"Values":["policy-1"]}}}""";

    public string Url => _app.Urls.First();

    public static async Task<MockServer> StartAsync(int port = 0)
    {
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrelCore().ConfigureKestrel(o => o.Listen(System.Net.IPAddress.Loopback, port));
        builder.Services.AddRoutingCore();
        var app = builder.Build();
        var server = new MockServer(app);
        server.Map();
        await app.StartAsync();
        return server;
    }

    public Task WaitAsync() => _app.WaitForShutdownAsync();

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    private static Dictionary<string, JsonObject> Seed(string file, string key)
    {
        using var stream = typeof(MockServer).Assembly.GetManifestResourceStream(file)!;
        return JsonNode.Parse(stream)!.AsArray().Select(n => (JsonObject)n!.DeepClone()).ToDictionary(o => (string)o[key]!, StringComparer.OrdinalIgnoreCase);
    }

    private void Map()
    {
        _app.Use(async (context, next) =>
        {
            lock (Calls)
            {
                Calls.Add($"{context.Request.Method} {context.Request.Path}");
            }

            await next(context);
        });
        _app.MapPost("/{tenant}/oauth2/v2.0/token", async (HttpRequest request) =>
        {
            var form = await request.ReadFormAsync();
            var graph = form["scope"].ToString().Contains("graph.microsoft.com", StringComparison.Ordinal) || form.ContainsKey("code");
            var app = form["grant_type"] == "client_credentials";
            if (form["grant_type"] == "refresh_token" && NeedsStrongSignIn.Any(h => form["scope"].ToString().Contains(h, StringComparison.Ordinal)))
            {
                return Json(new JsonObject
                {
                    ["error"] = "interaction_required",
                    ["error_description"] = "AADSTS50076: Due to a configuration change made by your administrator, or because you moved to a new location, you must use multi-factor authentication to access the resource.\r\nTrace ID: 1",
                    ["claims"] = StrongClaims,
                }, 400);
            }

            return Json(new JsonObject
            {
                ["access_token"] = Token(graph ? GraphRoles : [], app),
                ["refresh_token"] = app ? null : "mock-refresh-token",
                ["expires_in"] = 3600,
                ["token_type"] = "Bearer",
            });
        });

        // Signs the browser straight in, as Entra does when there is already a session.
        _app.MapGet("/{tenant}/oauth2/v2.0/authorize", (string redirect_uri, string state, string scope, string? claims) =>
        {
            NeedsStrongSignIn.RemoveWhere(h => claims == StrongClaims && scope.Contains(h, StringComparison.Ordinal));
            return Results.Redirect($"{redirect_uri}/?code=mock-code&state={Uri.EscapeDataString(state)}");
        });

        const string Workspace = "/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{ws}";
        const string Rules = Workspace + "/providers/Microsoft.SecurityInsights/alertRules";
        _app.MapGet(Workspace, () => Json(new JsonObject { ["properties"] = new JsonObject { ["customerId"] = "11111111-2222-3333-4444-555555555555" } }));
        _app.MapGet(Workspace + "/providers/Microsoft.Authorization/permissions", () =>
            Json(List(new JsonObject { ["actions"] = new JsonArray("*/read", "Microsoft.SecurityInsights/*"), ["notActions"] = new JsonArray() })));
        _app.MapGet(Rules, (HttpRequest request) => IsPreview(request) && PreviewListFailure is { } status ? Error(status, "Failed", "Try later.") : Json(List([.. AlertRules.Values.Where(r => IsPreview(request) || !IsPreviewKind(r)).Select(r => InVersion(r, request))])));
        _app.MapGet(Rules + "/{id}", (string id, HttpRequest request) =>
            AlertRules.TryGetValue(id, out var rule) && (IsPreview(request) || !IsPreviewKind(rule)) ? Json(InVersion(rule, request)) : Error(404, "NotFound", $"Rule {id} was not found."));
        _app.MapPut(Rules + "/{id}", async (string id, HttpRequest request) =>
        {
            var body = (await JsonNode.ParseAsync(request.Body))!.AsObject();
            if (id == RejectWritesTo)
            {
                return Error(400, "BadRequest", "The query refers to a table that does not exist.");
            }

            if (IsPreviewKind(body) && !IsPreview(request))
            {
                return Error(400, "BadRequest", $"Kind {body["kind"]} is not supported in this API version.");
            }

            if (AlertRules.TryGetValue(id, out var current) && body["etag"] is { } etag && (string)etag! != (string)current["etag"]!)
            {
                return Error(409, "Conflict", "Newer instance of rule exists for this workspace.");
            }

            body = InVersion(body, request);
            body["name"] = id;
            body["etag"] = $"\"{Guid.NewGuid():N}\"";
            body["properties"]!["lastModifiedUtc"] = DateTimeOffset.UtcNow.ToString("O");
            AlertRules[id] = body;
            return Json(body);
        });
        _app.MapDelete(Rules + "/{id}", (string id) => AlertRules.Remove(id) ? Results.Ok() : Results.NoContent());

        _app.MapGet(Workspace + "/providers/Microsoft.SecurityInsights/automationRules", () => AutomationRules is null ? Error(403, "AuthorizationFailed", "No access.")
            : Json(List([.. AutomationRules.Select(a => new JsonObject
            {
                ["name"] = "a-" + a.Key,
                ["properties"] = new JsonObject
                {
                    ["displayName"] = a.Key,
                    ["triggeringLogic"] = new JsonObject
                    {
                        ["isEnabled"] = true,
                        ["conditions"] = a.Value.Length == 0 ? new JsonArray() : new JsonArray(new JsonObject
                        {
                            ["conditionType"] = "Property",
                            ["conditionProperties"] = new JsonObject
                            {
                                ["propertyName"] = "IncidentRelatedAnalyticRuleIds",
                                ["operator"] = "Contains",
                                ["propertyValues"] = new JsonArray([.. a.Value.Select(id => (JsonNode)$"/subscriptions/s/resourceGroups/r/providers/Microsoft.OperationalInsights/workspaces/w/providers/Microsoft.SecurityInsights/alertRules/{id}")]),
                            },
                        }),
                    },
                },
            })])));

        _app.MapGet(Workspace + "/providers/Microsoft.SecurityInsights/contentTemplates", () => Templates is null ? Error(403, "AuthorizationFailed", "No access.")
            : Json(List([new JsonObject { ["name"] = "w", ["properties"] = new JsonObject { ["contentId"] = "w", ["contentKind"] = "Workbooks", ["version"] = "9.0.0" } },
                .. Templates.Select(t => new JsonObject { ["name"] = "t-" + t.Key, ["properties"] = new JsonObject { ["contentId"] = t.Key, ["contentKind"] = "AnalyticsRule", ["version"] = t.Value } })])));

        _app.MapPost("/v1/workspaces/{id}/query", async (HttpRequest request) =>
        {
            var query = (string)(await JsonNode.ParseAsync(request.Body))!["query"]!;
            if (query.Contains("NoSuchTable", StringComparison.Ordinal))
            {
                return Error(400, "BadArgumentError", "The request had some invalid properties");
            }

            if (query.StartsWith("_Sentinel", StringComparison.Ordinal))
            {
                var isAudit = query.StartsWith("_SentinelAudit()", StringComparison.Ordinal);
                if (isAudit ? RuleChanges is null : RuleRuns is null)
                {
                    return Error(400, "BadArgumentError", "The request had some invalid properties");
                }

                if (isAudit)
                {
                    return Json(new JsonObject
                    {
                        ["tables"] = new JsonArray(new JsonObject
                        {
                            ["name"] = "PrimaryResult",
                            ["columns"] = new JsonArray(Column("RuleId", "string"), Column("TimeGenerated", "datetime"), Column("OperationName", "string"), Column("Caller", "string")),
                            ["rows"] = new JsonArray([.. RuleChanges!.Select(c => (JsonNode)new JsonArray(c.Key, c.Value.At.ToString("O"), $"Microsoft.SecurityInsights/alertRules/{(c.Value.Deleted ? "Delete" : "Write")}", c.Value.By))]),
                        }),
                    });
                }

                static JsonNode? Ago(int? minutes) => minutes is { } known ? DateTimeOffset.UtcNow.AddMinutes(-known).ToString("O") : null;
                string[] names = ["RuleId", "First", "LastSuccess", "LastMissed", "Missed", "Dropped", "FailedAt", "Description"];
                return Json(new JsonObject
                {
                    ["tables"] = new JsonArray(new JsonObject
                    {
                        ["name"] = "PrimaryResult",
                        ["columns"] = new JsonArray([.. names.Select(n => (JsonNode)Column(n, n is "RuleId" or "Description" ? "string" : n is "Missed" or "Dropped" ? "long" : "datetime"))]),
                        ["rows"] = new JsonArray([.. RuleRuns!.Select(r => (JsonNode)new JsonArray(r.Id, Ago(7 * 24 * 60), Ago(r.LastSuccess), r.Missed > 0 ? Ago(r.LastFailure) : null, r.Missed, r.Dropped, Ago(r.LastFailure), r.Problem))]),
                    }),
                });
            }

            var rows = query.EndsWith("take 0", StringComparison.Ordinal) ? new JsonArray() : new JsonArray(
                new JsonArray("2026-12-26T01:15:00Z", "alex@example.com", "203.0.113.24", 42),
                new JsonArray("2026-12-26T01:10:00Z", "=HYPERLINK(\"http://evil.example\")", "198.51.100.7", 17),
                new JsonArray("2026-12-26T00:55:00Z", "<img src=x onerror=alert(1)>", "192.0.2.18", 5));
            return Json(new JsonObject
            {
                ["tables"] = new JsonArray(new JsonObject
                {
                    ["name"] = "PrimaryResult",
                    ["columns"] = new JsonArray(Column("TimeGenerated", "datetime"), Column("UserPrincipalName", "string"), Column("IPAddress", "string"), Column("FailedAttempts", "long")),
                    ["rows"] = rows,
                }),
            });
        });

        _app.MapGet("/v1.0/security/rules/detectionRules", () => Allowed("CustomDetection") ?? Json(List([.. Detections.Values])));
        _app.MapGet("/v1.0/security/rules/detectionRules/{id}", (string id) =>
            Allowed("CustomDetection") ?? (Detections.TryGetValue(id, out var rule) ? Json(rule) : Error(404, "NotFound", "Rule not found.")));
        _app.MapPost("/v1.0/security/rules/detectionRules", async (HttpRequest request) =>
        {
            var body = (await JsonNode.ParseAsync(request.Body))!.AsObject();
            var id = (string)body["id"]!;
            return Detections.TryAdd(id, body) ? Json(body, 201) : Error(409, "Conflict", $"Rule {id} already exists.");
        });
        _app.MapPatch("/v1.0/security/rules/detectionRules/{id}", async (string id, HttpRequest request) =>
        {
            var result = await PatchAsync(Detections, id, request);
            if (Detections.TryGetValue(id, out var rule))
            {
                rule["lastModifiedDateTime"] = DateTimeOffset.UtcNow.ToString("O");
            }

            return result;
        });
        _app.MapDelete("/v1.0/security/rules/detectionRules/{id}", (string id) => Detections.Remove(id) ? Results.NoContent() : Error(404, "NotFound", "Rule not found."));
        _app.MapPost("/v1.0/security/runHuntingQuery", async (HttpRequest request) =>
        {
            if (Allowed("ThreatHunting") is { } refused)
            {
                return refused;
            }

            // A query that ends in "project" says itself which columns it returns. Otherwise it is what the rules here use.
            var query = (string)(await JsonNode.ParseAsync(request.Body))!["Query"]!;
            if (query.Contains("ProcessUniqueId", StringComparison.Ordinal))
            {
                // Windows makes this number from 64 bits, and it is mostly larger than a browser can count exactly.
                return Results.Text("""{"schema":[{"name":"ProcessUniqueId","type":"Int64"},{"name":"ProcessId","type":"Int64"},{"name":"AdditionalFields","type":"Dynamic"}],"results":[{"ProcessUniqueId":10133099161583617,"ProcessId":4242,"AdditionalFields":{"ParentId":-10133099161583619,"Score":0.5}}]}""", "application/json");
            }

            var projected = query.Split('|').Select(p => p.Trim()).LastOrDefault(p => p.StartsWith("project ", StringComparison.Ordinal));
            var columns = projected?["project ".Length..].Split(',').Select(c => c.Split('=')[0].Trim()) ?? ["Timestamp", "ReportId", "DeviceId", "DeviceName", "FileName", "AccountObjectId"];
            return Json(new JsonObject
            {
                ["schema"] = new JsonArray([.. columns.Select(c => (JsonNode)Column(c, c == "Timestamp" ? "DateTime" : "String"))]),
                ["results"] = new JsonArray(new JsonObject { ["timestamp"] = "2026-12-26T01:15:00Z", ["deviceName"] = "ws-042", ["fileName"] = "powershell.exe" }),
            });
        });

        _app.MapGet("/jusso-dev/sentinel-detections-au/tar.gz/{**reference}", (string reference) =>
            reference is "main" or "v1.0.0" ? Results.Bytes(LibraryArchive.Pack(Library), "application/x-gzip") : Results.Text("404: Not Found", statusCode: 404));

        _app.MapGet("/v1.0/applications", (HttpRequest request) => Json(List([.. Filter(Apps.Values, request)])));
        _app.MapPost("/v1.0/applications", async (HttpRequest request) =>
        {
            var body = (await JsonNode.ParseAsync(request.Body))!.AsObject();
            body["id"] = Guid.NewGuid().ToString();
            body["appId"] = Guid.NewGuid().ToString();
            Apps[(string)body["id"]!] = body;
            return Json(body, 201);
        });
        _app.MapPatch("/v1.0/applications/{id}", async (string id, HttpRequest request) => await PatchAsync(Apps, id, request));
        _app.MapGet("/v1.0/servicePrincipals", (HttpRequest request) =>
        {
            JsonObject[] scopes = [.. new[] { "CustomDetection", "SecurityIncident", "SecurityAlert", "ThreatHunting" }
                .SelectMany(name => new[] { $"{name}.Read.All", $"{name}.ReadWrite.All" })
                .Select(name => new JsonObject { ["id"] = $"id-of-{name}", ["value"] = name, ["type"] = "Admin" })];
            var graph = new JsonObject { ["appId"] = "00000003-0000-0000-c000-000000000000", ["oauth2PermissionScopes"] = new JsonArray([.. scopes]) };
            return Json(List([.. Filter([graph, .. ServicePrincipals.Select(id => new JsonObject { ["id"] = $"sp-{id}", ["appId"] = id })], request)]));
        });
        _app.MapPost("/v1.0/servicePrincipals", async (HttpRequest request) =>
        {
            var id = (string)(await JsonNode.ParseAsync(request.Body))!["appId"]!;
            if (ServicePrincipalFailures > 0)
            {
                ServicePrincipalFailures--;
                return Error(400, "Request_BadRequest", "The appId does not reference a valid application object.");
            }

            ServicePrincipals.Add(id);
            return Json(new JsonObject { ["id"] = $"sp-{id}", ["appId"] = id }, 201);
        });

        _app.MapGet("/v1.0/security/incidents", (HttpRequest request) => Allowed("SecurityIncident") ?? Json(List([.. Filter(Incidents.Values, request)])));
        _app.MapGet("/v1.0/security/alerts_v2", (HttpRequest request) =>
            Allowed("SecurityAlert") ?? Json(List([.. Filter(Incidents.Values.SelectMany(i => i["alerts"]!.AsArray()).Select(a => a!.AsObject()), request)])));
        _app.MapGet("/v1.0/security/incidents/{id}", (string id) =>
            Allowed("SecurityIncident") ?? (Incidents.TryGetValue(id, out var incident) ? Json(incident) : Error(404, "NotFound", "Incident not found.")));
        _app.MapPatch("/v1.0/security/incidents/{id}", async (string id, HttpRequest request) => await PatchAsync(Incidents, id, request));
        _app.MapPost("/v1.0/security/incidents/{id}/comments", async (string id, HttpRequest request) =>
        {
            if (!Incidents.ContainsKey(id))
            {
                return Error(404, "NotFound", "Incident not found.");
            }

            var comment = (string)(await JsonNode.ParseAsync(request.Body))!["comment"]!;
            var comments = Incidents[id]["comments"]!.AsArray();
            comments.Add(new JsonObject { ["comment"] = comment, ["createdByDisplayName"] = "Mock Analyst", ["createdDateTime"] = DateTimeOffset.UtcNow.ToString("O") });
            return Json(new JsonObject { ["value"] = comments.DeepClone() });
        });
    }

    private static async Task<IResult> PatchAsync(Dictionary<string, JsonObject> store, string id, HttpRequest request)
    {
        if (!store.TryGetValue(id, out var item))
        {
            return Error(404, "NotFound", $"{id} was not found.");
        }

        foreach (var (key, value) in (await JsonNode.ParseAsync(request.Body))!.AsObject())
        {
            item[key] = value?.DeepClone();
        }

        return Json(item);
    }

    private static IEnumerable<JsonObject> Filter(IEnumerable<JsonObject> items, HttpRequest request)
    {
        foreach (var clause in request.Query["$filter"].ToString().Split(" and ", StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = clause.Split(' ', 3);
            if (parts[1] == "eq")
            {
                items = items.Where(i => (string?)i[parts[0]] == parts[2].Trim('\'').Replace("''", "'"));
            }
            else if (parts[1] == "ge")
            {
                var start = DateTimeOffset.Parse(parts[2], System.Globalization.CultureInfo.InvariantCulture);
                items = items.Where(i => DateTimeOffset.Parse((string)i[parts[0]]!, System.Globalization.CultureInfo.InvariantCulture) >= start);
            }
        }

        return items;
    }

    private IResult? Allowed(string permission) =>
        GraphRoles.Any(r => r.StartsWith(permission, StringComparison.Ordinal)) ? null : Error(403, "Forbidden", "Missing application permission.");

    private static bool IsPreview(HttpRequest request) => request.Query["api-version"].ToString().EndsWith("-preview", StringComparison.Ordinal);

    private static bool IsPreviewKind(JsonObject rule) => (string?)rule["kind"] is "NRT" or "MLBehaviorAnalytics" or "ThreatIntelligence";

    /// <summary>The stable version neither returns nor stores what it does not document.</summary>
    private static JsonObject InVersion(JsonObject rule, HttpRequest request)
    {
        var copy = rule.DeepClone().AsObject();
        if (!IsPreview(request) && !IsPreviewKind(rule))
        {
            foreach (var name in new[] { "subTechniques", "sentinelEntitiesMappings", "sourceSettings", "scenarioExclusionPatterns" })
            {
                copy["properties"]!.AsObject().Remove(name);
            }
        }

        return copy;
    }

    private static JsonObject Column(string name, string type) => new() { ["name"] = name, ["type"] = type };

    private static JsonObject List(params JsonObject[] items) => new() { ["value"] = new JsonArray([.. items.Select(i => i.DeepClone())]) };

    private static IResult Json(JsonNode node, int status = 200) => Results.Text(node.ToJsonString(), "application/json", Encoding.UTF8, status);

    private static IResult Error(int status, string code, string message) =>
        Json(new JsonObject { ["error"] = new JsonObject { ["code"] = code, ["message"] = message } }, status);

    /// <summary>Unsigned, and only ever sent back to this server.</summary>
    private static string Token(IEnumerable<string> permissions, bool app)
    {
        var claims = new JsonObject { ["appid"] = "00000000-0000-0000-0000-00000000aaaa", ["app_displayname"] = "mock-app" };
        if (app)
        {
            claims["roles"] = new JsonArray([.. permissions.Select(r => (JsonNode)r!)]);
        }
        else
        {
            claims["upn"] = "alex@example.com";
            claims["scp"] = string.Join(' ', permissions);
        }

        return $"e30.{Convert.ToBase64String(Encoding.UTF8.GetBytes(claims.ToJsonString())).TrimEnd('=').Replace('+', '-').Replace('/', '_')}.x";
    }
}
