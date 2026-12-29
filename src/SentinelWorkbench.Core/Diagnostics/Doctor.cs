using System.Text.Json.Nodes;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Common;
using SentinelWorkbench.Config;
using SentinelWorkbench.Http;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Diagnostics;

public enum CheckStatus
{
    Pass,
    Warn,
    Fail,
    Skip,
}

public sealed record DoctorCheck(string Area, string Name, CheckStatus Status, string Detail, string? Fix = null);

public sealed record DoctorReport(IReadOnlyList<DoctorCheck> Checks)
{
    public bool Healthy => Checks.All(c => c.Status != CheckStatus.Fail);
}

/// <summary>Probes each API with cheap read-only calls. Every probe has a deadline, so nothing hangs silently.</summary>
public sealed class Doctor(ApiClient api, WorkbenchConfig config, TimeSpan? timeout = null)
{
    private const string AzureArea = "Azure (ARM)";
    private const string LogsArea = "Log Analytics";
    private const string GraphArea = "Defender (Graph)";
    private readonly TimeSpan _timeout = timeout ?? TimeSpan.FromSeconds(30);

    public async Task<DoctorReport> RunAsync(CancellationToken cancellationToken)
    {
        var groups = await Task.WhenAll(CheckArmAsync(cancellationToken), CheckLogsAsync(cancellationToken), CheckGraphAsync(cancellationToken));
        var checks = groups.SelectMany(g => g).ToList();

        var azureWorks = checks.Any(c => c.Area == AzureArea && c.Name == "Read analytics rules" && c.Status == CheckStatus.Pass);
        var graphFails = checks.Any(c => c.Area == GraphArea && c.Status == CheckStatus.Fail);
        if (azureWorks && graphFails)
        {
            checks.Add(new("Summary", "Azure RBAC and Defender RBAC disagree", CheckStatus.Warn,
                "Your Azure roles work, but Defender access does not. These are separate permission systems, and the Defender portal often shows this as an empty or stuck page.",
                "Apply the Defender fixes above. Changing Azure roles will not help."));
        }

        return new DoctorReport(checks);
    }

    private async Task<List<DoctorCheck>> CheckArmAsync(CancellationToken cancellationToken)
    {
        if (await TokenAsync(AzureArea, ApiResource.Arm, cancellationToken) is var token && token.Status == CheckStatus.Fail)
        {
            return [token];
        }

        if (!config.Workspace.IsComplete)
        {
            return [token, new(AzureArea, "Workspace", CheckStatus.Skip, "No workspace is configured.", "Set workspace.subscriptionId, resourceGroup and name in sentinel-workbench.yaml.")];
        }

        var scope = config.Workspace.ResourcePath;
        var checks = await Task.WhenAll(
            ProbeAsync(AzureArea, "Read workspace", Operations.ReadWorkspace, HttpMethod.Get, $"{scope}?api-version=2023-09-01", null, cancellationToken),
            ProbeAsync(AzureArea, "Read analytics rules", Operations.ReadAlertRules, HttpMethod.Get,
                $"{scope}/providers/Microsoft.SecurityInsights/alertRules?api-version={config.Workspace.ApiVersion}", null, cancellationToken),
            CheckWriteAsync(scope, cancellationToken));
        if (config.Workspace.WorkspaceId is not null && checks[0] is { Status: CheckStatus.Fail } denied && denied.Detail.StartsWith("HTTP 403", StringComparison.Ordinal))
        {
            checks[0] = denied with { Status = CheckStatus.Skip, Detail = "Not allowed, and not needed either, because workspace.workspaceId is set.", Fix = null };
        }

        return [token, .. checks];
    }

    /// <summary>Reads effective permissions instead of attempting a write.</summary>
    private async Task<DoctorCheck> CheckWriteAsync(string scope, CancellationToken cancellationToken)
    {
        const string Name = "Change analytics rules";
        var operation = Operations.WriteAlertRules;
        try
        {
            using var deadline = Deadline(cancellationToken);
            var entries = new JsonArray();
            await foreach (var entry in api.ListAsync(Operations.ReadPermissions, $"{scope}/providers/Microsoft.Authorization/permissions?api-version=2022-04-01", deadline.Token))
            {
                entries.Add((JsonNode)entry.DeepClone());
            }

            return AzurePermissions.Allows(new JsonObject { ["value"] = entries }, operation.AzureAction!)
                ? new(AzureArea, Name, CheckStatus.Pass, $"{operation.AzureAction} is allowed.")
                : new(AzureArea, Name, CheckStatus.Warn, $"Read-only: {operation.AzureAction} is not granted.",
                    $"Assign '{operation.AzureRole}' on the workspace's resource group if you need to enable, disable or apply rules.");
        }
        catch (Exception ex) when (ex is WorkbenchException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            return new(AzureArea, Name, CheckStatus.Skip, "Effective permissions could not be read, so write access is unknown.");
        }
    }

    private async Task<List<DoctorCheck>> CheckLogsAsync(CancellationToken cancellationToken)
    {
        var token = await TokenAsync(LogsArea, ApiResource.LogAnalytics, cancellationToken);
        if (token.Status == CheckStatus.Fail)
        {
            return [token];
        }

        var id = config.Workspace.WorkspaceId;
        if (id is null && config.Workspace.IsComplete)
        {
            try
            {
                using var deadline = Deadline(cancellationToken);
                id = await new SentinelClient(api, config.Workspace).GetWorkspaceIdAsync(deadline.Token);
            }
            catch (Exception ex) when (ex is WorkbenchException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
            {
                // The Azure checks report why the workspace cannot be read.
            }
        }

        if (id is null)
        {
            return [token, new(LogsArea, "Run a query", CheckStatus.Skip, "The workspace ID is not known, so the query API was not tested.",
                "Set workspace.workspaceId to the workspace's GUID (shown as Workspace ID in Azure).")];
        }

        var path = $"/v1/workspaces/{Uri.EscapeDataString(id)}/query";
        var query = await ProbeAsync(LogsArea, "Run a query", Operations.QueryLogs, HttpMethod.Post, path, new JsonObject { ["query"] = "print Probe = 1" }, cancellationToken);
        return query.Status == CheckStatus.Pass ? [token, query, await CheckRecordsAsync(path, cancellationToken)] : [token, query];
    }

    /// <summary>
    /// Whether Sentinel records how its rules run and who changes them, which is off until someone turns it on. Nothing fails
    /// without it, so it is never reported as a problem.
    /// </summary>
    private async Task<DoctorCheck> CheckRecordsAsync(string path, CancellationToken cancellationToken)
    {
        const string Name = "Records of rule runs and changes";
        var unknown = new DoctorCheck(LogsArea, Name, CheckStatus.Skip, "They could not be read, so it is not known whether Sentinel keeps them.");
        try
        {
            using var deadline = Deadline(cancellationToken);
            var answer = await api.SendAsync(Operations.QueryLogs, HttpMethod.Post, path, new JsonObject { ["query"] = "_SentinelHealth() | take 1", ["timespan"] = "P7D" }, deadline.Token);
            var rows = answer.Arr("tables") is [var table, ..] ? table.Arr("rows") : null;
            if (rows is { Count: > 0 })
            {
                return new(LogsArea, Name, CheckStatus.Pass, "Sentinel keeps them.");
            }

            if (rows is null || answer.ContainsKey("error"))
            {
                return unknown;
            }
        }
        catch (ApiException ex) when (ex.Status == System.Net.HttpStatusCode.BadRequest)
        {
            // The table is only created with the first record.
        }
        catch (Exception ex) when (ex is WorkbenchException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            return unknown;
        }

        return new(LogsArea, Name, CheckStatus.Skip, "Sentinel has kept none in the last 7 days.",
            "Turn on 'Auditing and health monitoring' in Sentinel's settings. It lets 'rules health --runs' find rules whose runs fail, and 'gitops plan' say who changed a rule.");
    }

    private async Task<List<DoctorCheck>> CheckGraphAsync(CancellationToken cancellationToken)
    {
        var token = await TokenAsync(GraphArea, ApiResource.Graph, cancellationToken);
        if (token.Status == CheckStatus.Fail)
        {
            return [token];
        }

        var checks = await Task.WhenAll(
            ProbeAsync(GraphArea, "Read custom detections", Operations.ReadDetections, HttpMethod.Get, "/v1.0/security/rules/detectionRules?$top=1", null, cancellationToken),
            ProbeAsync(GraphArea, "Read incidents", Operations.ReadIncidents, HttpMethod.Get, "/v1.0/security/incidents?$top=1", null, cancellationToken),
            ProbeAsync(GraphArea, "Read alerts", Operations.ReadAlerts, HttpMethod.Get, "/v1.0/security/alerts_v2?$top=1", null, cancellationToken),
            ProbeAsync(GraphArea, "Run advanced hunting", Operations.Hunt, HttpMethod.Post, "/v1.0/security/runHuntingQuery",
                new JsonObject { ["Query"] = "AlertInfo | take 1", ["Timespan"] = "PT1H" }, cancellationToken));

        var claims = TokenClaims.TryParse((await api.Tokens.GetTokenAsync(ApiResource.Graph, cancellationToken)).Value);
        return [token, .. checks, GraphWrite("Change custom detections", Operations.WriteDetections, claims), GraphWrite("Update incidents", Operations.WriteIncidents, claims)];
    }

    /// <summary>Write access is judged from the token alone, because Graph has no way to ask without writing.</summary>
    private static DoctorCheck GraphWrite(string name, ApiOperation operation, TokenClaims? claims)
    {
        var permission = operation.GraphPermissions[0];
        if (claims is null)
        {
            return new(GraphArea, name, CheckStatus.Skip, "The token's permissions could not be read.");
        }

        return claims.HasAny(operation.GraphPermissions)
            ? new(GraphArea, name, CheckStatus.Pass, claims.IsAppOnly
                ? $"The token carries {permission}."
                : $"The token carries {permission}. The user also needs '{operation.DefenderPermission}', which can only be confirmed by making a change.")
            : new(GraphArea, name, CheckStatus.Warn, $"Read-only: the token does not carry {permission}.", $"Consent to {permission} if you need write access.");
    }

    private async Task<DoctorCheck> TokenAsync(string area, ApiResource resource, CancellationToken cancellationToken)
    {
        try
        {
            using var deadline = Deadline(cancellationToken);
            var token = await api.Tokens.GetTokenAsync(resource, deadline.Token);
            var claims = TokenClaims.TryParse(token.Value);
            var who = claims?.User ?? claims?.AppName ?? claims?.AppId;
            var source = api.Tokens.Describe(resource);
            if (config.TenantId is { } expected && claims?.TenantId is { } actual
                && Guid.TryParse(expected, out _) && !string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase))
            {
                return new(area, "Sign-in", CheckStatus.Fail, $"Signed in to tenant {actual}, but the config expects {expected}.", $"Run 'az login --tenant {expected}'.");
            }

            return new(area, "Sign-in", CheckStatus.Pass, who is null ? source : $"{who} via {source}");
        }
        catch (AuthException ex)
        {
            return new(area, "Sign-in", CheckStatus.Fail, ex.Message, ex.Fix);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return new(area, "Sign-in", CheckStatus.Fail, $"No token after {_timeout.TotalSeconds:0} seconds.");
        }
    }

    private async Task<DoctorCheck> ProbeAsync(string area, string name, ApiOperation operation, HttpMethod method, string path, JsonNode? body, CancellationToken cancellationToken)
    {
        try
        {
            using var deadline = Deadline(cancellationToken);
            await api.SendAsync(operation, method, path, body, deadline.Token);
            return new(area, name, CheckStatus.Pass, "OK");
        }
        catch (ApiException ex)
        {
            return Refused(ex);
        }
        catch (WorkbenchException ex)
        {
            return new(area, name, CheckStatus.Fail, ex.Message, ex.Fix);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            // There was an answer when it was throttled, and the time to wait is longer than this.
            return ex.InnerException is ApiException answer ? Refused(answer)
                : new(area, name, CheckStatus.Fail, $"No answer after {_timeout.TotalSeconds:0} seconds.", "Check your network, proxy or private link settings.");
        }

        DoctorCheck Refused(ApiException ex) => AccessDiagnosis.For(ex) is { } diagnosis
            ? new(area, name, CheckStatus.Fail, $"HTTP {(int)ex.Status}. {diagnosis.Summary}", diagnosis.Fix)
            : new(area, name, CheckStatus.Fail, $"HTTP {(int)ex.Status}: {ex.ApiMessage}", ex.Status == System.Net.HttpStatusCode.NotFound && operation.Resource == ApiResource.Arm
                ? "Check the workspace settings, and that Microsoft Sentinel is enabled on that workspace." : ex.Fix);
    }

    private CancellationTokenSource Deadline(CancellationToken cancellationToken)
    {
        var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        source.CancelAfter(_timeout);
        return source;
    }
}

public static class AzurePermissions
{
    /// <summary>Evaluates the ARM permissions list: an entry allows an action unless its own notActions exclude it.</summary>
    public static bool Allows(JsonObject response, string action)
    {
        foreach (var entry in response.Arr("value") ?? [])
        {
            if (entry.Strings("actions").Any(p => Matches(p, action)) && !entry.Strings("notActions").Any(p => Matches(p, action)))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool Matches(string pattern, string action)
    {
        var parts = pattern.Split('*');
        if (parts.Length == 1)
        {
            return string.Equals(pattern, action, StringComparison.OrdinalIgnoreCase);
        }

        if (!action.StartsWith(parts[0], StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var position = parts[0].Length;
        foreach (var part in parts[1..^1])
        {
            var found = action.IndexOf(part, position, StringComparison.OrdinalIgnoreCase);
            if (found < 0)
            {
                return false;
            }

            position = found + part.Length;
        }

        return action.Length - position >= parts[^1].Length && action.EndsWith(parts[^1], StringComparison.OrdinalIgnoreCase);
    }
}
