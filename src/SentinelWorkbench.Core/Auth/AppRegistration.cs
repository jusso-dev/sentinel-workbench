using System.Net;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Http;

namespace SentinelWorkbench.Auth;

/// <summary>What has to change in Entra ID for desktop sign-in to reach Defender data.</summary>
public sealed record AppPlan(string Name, IReadOnlyList<string> Permissions, IReadOnlyList<string> PermissionsToAdd, bool AddRedirect, bool AddServicePrincipal)
{
    /// <summary>The registration that already has this name, or null when a new one is needed.</summary>
    public JsonObject? Existing { get; init; }

    internal IReadOnlyDictionary<string, string> PermissionIds { get; init; } = new Dictionary<string, string>();

    public string? AppId => Existing.Str("appId");

    public bool IsNew => Existing is null;

    public bool IsComplete => !IsNew && !AddRedirect && !AddServicePrincipal && PermissionsToAdd.Count == 0;
}

/// <summary>
/// Creates the single-tenant app that "auth login" signs in to. It has no secret and only delegated permissions, so on
/// its own it can do nothing. Approving the permissions is left to an administrator.
/// </summary>
public sealed class AppRegistration(ApiClient graph, Func<TimeSpan, CancellationToken, Task>? delay = null)
{
    public const string RedirectUri = "http://localhost";
    private const string GraphAppId = "00000003-0000-0000-c000-000000000000";
    private readonly Func<TimeSpan, CancellationToken, Task> _delay = delay ?? Task.Delay;

    public static IReadOnlyList<string> Permissions(bool readOnly) => readOnly
        ? ["CustomDetection.Read.All", "SecurityIncident.Read.All", "SecurityAlert.Read.All", "ThreatHunting.Read.All"]
        : ["CustomDetection.ReadWrite.All", "SecurityIncident.ReadWrite.All", "SecurityAlert.Read.All", "ThreatHunting.Read.All"];

    public static string ConsentUrl(string tenantId, string appId) =>
        $"https://login.microsoftonline.com/{Uri.EscapeDataString(tenantId)}/adminconsent?client_id={Uri.EscapeDataString(appId)}";

    public async Task<AppPlan> PlanAsync(string name, IReadOnlyList<string> permissions, CancellationToken cancellationToken)
    {
        var ids = await PermissionIdsAsync(permissions, cancellationToken);
        var found = await ListAsync($"/v1.0/applications?$filter={Filter("displayName", name)}&$select=id,appId,displayName,publicClient,requiredResourceAccess", cancellationToken);
        if (found.Count > 1)
        {
            throw new WorkbenchException(
                $"{found.Count} app registrations are called '{name}' ({string.Join(", ", found.Select(a => a.Str("appId")))}).",
                fix: "Pass a different --name, or put the one you want in auth.clientId yourself.");
        }

        if (found.Count == 0)
        {
            return new(name, permissions, permissions, AddRedirect: true, AddServicePrincipal: true) { PermissionIds = ids };
        }

        var app = found[0];
        var held = GraphAccess(app).Where(a => a.Str("type") == "Scope").Select(a => a.Str("id")).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var principals = await ListAsync($"/v1.0/servicePrincipals?$filter={Filter("appId", app.Str("appId")!)}&$select=id", cancellationToken);
        return new(name, permissions, [.. permissions.Where(p => !held.Contains(ids[p]))],
            !app.Strings("publicClient", "redirectUris").Contains(RedirectUri), principals.Count == 0)
        {
            Existing = app,
            PermissionIds = ids,
        };
    }

    /// <summary>Returns the client ID, and a warning if the app was made but its enterprise app was not.</summary>
    public async Task<(string AppId, string? Warning)> ApplyAsync(AppPlan plan, CancellationToken cancellationToken)
    {
        var appId = plan.AppId;
        if (plan.Existing is null)
        {
            var created = await graph.SendAsync(Operations.WriteApps, HttpMethod.Post, "/v1.0/applications", new JsonObject
            {
                ["displayName"] = plan.Name,
                ["signInAudience"] = "AzureADMyOrg",
                ["publicClient"] = new JsonObject { ["redirectUris"] = new JsonArray((JsonNode)RedirectUri) },
                ["requiredResourceAccess"] = Access(null, plan),
            }, cancellationToken);
            appId = created.Str("appId") ?? throw new WorkbenchException("Microsoft Graph did not return the new app's client ID.");
        }
        else if (plan.AddRedirect || plan.PermissionsToAdd.Count > 0)
        {
            // Both properties are replaced as a whole, so everything already there is sent back.
            await graph.SendAsync(Operations.WriteApps, HttpMethod.Patch, $"/v1.0/applications/{Uri.EscapeDataString(plan.Existing.Str("id")!)}", new JsonObject
            {
                ["publicClient"] = new JsonObject { ["redirectUris"] = plan.Existing.Strings("publicClient", "redirectUris").Union([RedirectUri]).ToJsonArray() },
                ["requiredResourceAccess"] = Access(plan.Existing, plan),
            }, cancellationToken);
        }

        return (appId!, plan.AddServicePrincipal ? await AddServicePrincipalAsync(appId!, cancellationToken) : null);
    }

    /// <summary>A new app takes a few seconds to reach every Entra ID replica, so "no such app" is retried.</summary>
    private async Task<string?> AddServicePrincipalAsync(string appId, CancellationToken cancellationToken)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                await graph.SendAsync(Operations.WriteApps, HttpMethod.Post, "/v1.0/servicePrincipals", new JsonObject { ["appId"] = appId }, cancellationToken);
                return null;
            }
            catch (ApiException ex) when (ex.Status is HttpStatusCode.BadRequest or HttpStatusCode.NotFound && attempt < 4)
            {
                await _delay(TimeSpan.FromSeconds(attempt * 2), cancellationToken);
            }
            catch (ApiException ex)
            {
                return $"The enterprise app entry could not be created (HTTP {(int)ex.Status}: {ex.ApiMessage}). An administrator creates it when they approve the permissions.";
            }
            catch (WorkbenchException ex)
            {
                // Such as no answer in time. The app is there by now, and an error would leave its ID out.
                return $"It is not known whether the enterprise app entry was created. {ex.Message} An administrator creates it when they approve the permissions, if it is missing.";
            }
        }
    }

    private async Task<Dictionary<string, string>> PermissionIdsAsync(IReadOnlyList<string> permissions, CancellationToken cancellationToken)
    {
        var principals = await ListAsync($"/v1.0/servicePrincipals?$filter={Filter("appId", GraphAppId)}&$select=appId,oauth2PermissionScopes", cancellationToken);
        var ids = new Dictionary<string, string>();
        foreach (var scope in principals.FirstOrDefault().Arr("oauth2PermissionScopes") ?? [])
        {
            if (scope.Str("value") is { } value && permissions.Contains(value) && scope.Str("id") is { } id)
            {
                ids[value] = id;
            }
        }

        var missing = permissions.Where(p => !ids.ContainsKey(p)).ToArray();
        return missing.Length == 0 ? ids : throw new WorkbenchException(
            $"Microsoft Graph in this tenant does not offer {string.Join(", ", missing)}.",
            fix: "Check that this is a tenant in the global Azure cloud. These permissions are not available in other clouds.");
    }

    private static JsonArray Access(JsonObject? existing, AppPlan plan)
    {
        var all = (JsonArray?)existing.Arr("requiredResourceAccess")?.DeepClone() ?? [];
        var entry = all.OfType<JsonObject>().FirstOrDefault(r => r.Str("resourceAppId") == GraphAppId);
        if (entry is null)
        {
            entry = new JsonObject { ["resourceAppId"] = GraphAppId, ["resourceAccess"] = new JsonArray() };
            all.Add((JsonNode)entry);
        }

        var access = entry.Arr("resourceAccess") ?? [];
        foreach (var permission in plan.PermissionsToAdd)
        {
            access.Add((JsonNode)new JsonObject { ["id"] = plan.PermissionIds[permission], ["type"] = "Scope" });
        }

        entry["resourceAccess"] = access.Parent is null ? access : access.DeepClone();
        return all;
    }

    private static IEnumerable<JsonObject> GraphAccess(JsonObject app) =>
        (app.Arr("requiredResourceAccess") ?? []).OfType<JsonObject>()
            .Where(r => r.Str("resourceAppId") == GraphAppId)
            .SelectMany(r => (r.Arr("resourceAccess") ?? []).OfType<JsonObject>());

    private static string Filter(string property, string value) => Uri.EscapeDataString($"{property} eq '{value.Replace("'", "''")}'");

    private async Task<List<JsonObject>> ListAsync(string path, CancellationToken cancellationToken)
    {
        var items = new List<JsonObject>();
        await foreach (var item in graph.ListAsync(Operations.ReadApps, path, cancellationToken))
        {
            items.Add(item);
        }

        return items;
    }
}
