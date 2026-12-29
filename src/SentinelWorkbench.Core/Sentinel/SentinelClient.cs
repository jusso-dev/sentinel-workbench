using System.Net;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Config;
using SentinelWorkbench.Diagnostics;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Http;

namespace SentinelWorkbench.Sentinel;

/// <param name="Warning">Set when the preview API could not be read, so <paramref name="Rules"/> lacks some rules and settings.</param>
public sealed record AlertRuleList(IReadOnlyList<AlertRule> Rules, string? Warning);

public sealed class SentinelClient(ApiClient api, WorkspaceSettings workspace)
{
    private static readonly string[] ReadOnlyProperties = ["lastModifiedUtc"];
    private static readonly string[] TemplateReadOnlyProperties = ["displayName", "description", "severity", "tactics", "techniques", "subTechniques"];

    /// <summary>
    /// Reads the stable API for the kinds it documents, and the preview API for NRT, ML and Threat Intelligence rules and for
    /// the settings in <see cref="RuleKinds.PreviewSettings"/>.
    /// If only the preview call fails, the stable rules are still returned along with a warning.
    /// </summary>
    public async Task<AlertRuleList> ListAsync(CancellationToken cancellationToken)
    {
        var stable = ReadAllAsync(workspace.ApiVersion, cancellationToken);
        var preview = ReadAllAsync(workspace.PreviewApiVersion, cancellationToken);
        var rules = (await stable).ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);
        string? warning = null;
        try
        {
            foreach (var rule in await preview)
            {
                if (RuleKinds.IsPreviewOnly(rule.Kind))
                {
                    rules[rule.Id] = rule;
                }
                else if (rules.TryGetValue(rule.Id, out var known))
                {
                    AddPreviewSettings(known, rule);
                }
            }
        }
        catch (ApiException ex)
        {
            warning = $"NRT, ML and Threat Intelligence rules, and the sub-techniques of other rules, may be missing: API version {workspace.PreviewApiVersion} failed with HTTP {(int)ex.Status}. " +
                (ex.Status is HttpStatusCode.BadRequest or HttpStatusCode.NotFound ? "Set workspace.previewApiVersion to a version your region supports." : AccessDiagnosis.For(ex)?.Fix ?? "Try again in a few minutes.");
        }

        return new AlertRuleList([.. rules.Values.OrderBy(r => r.CleanDisplayName, StringComparer.OrdinalIgnoreCase)], warning);
    }

    /// <summary>
    /// The version of each rule template that is installed in the workspace, by its ID. Null when they cannot be read in time:
    /// https://learn.microsoft.com/rest/api/securityinsights/content-templates/list.
    /// </summary>
    /// <param name="patience">How long to wait for all of them. Half a minute when left out.</param>
    public async Task<IReadOnlyDictionary<string, string>?> TemplateVersionsAsync(CancellationToken cancellationToken, TimeSpan? patience = null)
    {
        var versions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (await ReadExtraAsync(Operations.ReadTemplates, "contentTemplates", patience, cancellationToken) is not { } items)
        {
            return null;
        }

        foreach (var item in items)
        {
            if ("AnalyticsRule".Equals(item.Str("properties", "contentKind"), StringComparison.OrdinalIgnoreCase)
                && item.Str("properties", "contentId") is { } id && item.Str("properties", "version") is { } version)
            {
                versions[id] = version;
            }
        }

        return versions;
    }

    /// <summary>All automation rules, or null when they cannot be read in time.</summary>
    public async Task<IReadOnlyList<AutomationRule>?> AutomationRulesAsync(CancellationToken cancellationToken) =>
        await ReadExtraAsync(Operations.ReadAutomationRules, "automationRules", null, cancellationToken) is { } items ? [.. items.Select(AutomationRule.From)] : null;

    /// <summary>Reads a list that is only ever an extra, so nobody should have to wait long for it, and nothing fails without it.</summary>
    private async Task<List<JsonObject>?> ReadExtraAsync(ApiOperation operation, string name, TimeSpan? patience, CancellationToken cancellationToken)
    {
        var items = new List<JsonObject>();
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(patience ?? TimeSpan.FromSeconds(30));
        try
        {
            await foreach (var item in api.ListAsync(operation, $"{workspace.ResourcePath}/providers/Microsoft.SecurityInsights/{name}?api-version={workspace.ApiVersion}", deadline.Token))
            {
                items.Add(item);
            }
        }
        catch (Exception ex) when (ex is WorkbenchException || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested))
        {
            return null;
        }

        return items;
    }

    private async Task<List<AlertRule>> ReadAllAsync(string apiVersion, CancellationToken cancellationToken)
    {
        var rules = new List<AlertRule>();
        await foreach (var item in api.ListAsync(Operations.ReadAlertRules, $"{RulesPath}?api-version={apiVersion}", cancellationToken))
        {
            rules.Add(new AlertRule(item));
        }

        return rules;
    }

    public async Task<AlertRule> GetAsync(string id, CancellationToken cancellationToken)
    {
        AlertRule? stable = null;
        try
        {
            var rule = new AlertRule(await api.SendAsync(Operations.ReadAlertRules, HttpMethod.Get, RulePath(id, workspace.ApiVersion), null, cancellationToken));
            stable = RuleKinds.IsPreviewOnly(rule.Kind) ? null : rule;
            if (stable is not null && RuleKinds.PreviewSettings(stable.Kind).Count == 0)
            {
                return stable;
            }
        }
        catch (ApiException ex) when (ex.Status is HttpStatusCode.NotFound or HttpStatusCode.BadRequest)
        {
            // Preview-only kinds are not in the stable schema, so look there before reporting a missing rule.
        }

        try
        {
            var preview = new AlertRule(await api.SendAsync(Operations.ReadAlertRules, HttpMethod.Get, RulePath(id, workspace.PreviewApiVersion), null, cancellationToken));
            if (stable is null)
            {
                return preview;
            }

            AddPreviewSettings(stable, preview);
        }
        catch (ApiException ex) when (stable is not null && ex.Status is (HttpStatusCode.NotFound or HttpStatusCode.BadRequest))
        {
            // This region does not have the preview version. Any other failure is reported, because the rule would be
            // written back without the settings that were not read.
        }

        return stable!;
    }

    private static void AddPreviewSettings(AlertRule rule, AlertRule preview)
    {
        foreach (var name in RuleKinds.PreviewSettings(rule.Kind))
        {
            if (preview.Properties[name] is { } value and not JsonArray { Count: 0 })
            {
                rule.Properties[name] = value.DeepClone();
            }
        }
    }

    /// <summary>PUT replaces the whole rule. Passing the etag makes ARM reject the write if the rule changed since it was read.</summary>
    public async Task<AlertRule> PutAsync(string id, string kind, JsonObject properties, string? etag, CancellationToken cancellationToken)
    {
        var body = new JsonObject { ["kind"] = kind, ["properties"] = Writable(kind, properties) };
        if (etag is not null)
        {
            body["etag"] = etag;
        }

        try
        {
            return new AlertRule(await api.SendAsync(Operations.WriteAlertRules, HttpMethod.Put, RulePath(id, VersionFor(kind, properties)), body, cancellationToken));
        }
        catch (ApiException ex) when (etag is not null
            && (ex.Status == HttpStatusCode.PreconditionFailed || (ex.Status == HttpStatusCode.Conflict && ex.ApiMessage.Contains("Newer instance", StringComparison.OrdinalIgnoreCase))))
        {
            // If an answer was lost, the write is repeated and Azure compares it with our own first attempt. When the rule
            // already is what was asked for, there is no conflict to report.
            var live = await GetAsync(id, cancellationToken);
            var wanted = new AlertRule(new JsonObject { ["name"] = id, ["kind"] = kind, ["properties"] = properties.DeepClone() });
            return RuleCanonical.AreEqual(RuleDocument.From(live), RuleDocument.From(wanted)) ? live
                : throw new RuleChangedException(properties.Str("displayName") ?? id, ex);
        }
    }

    public Task DeleteAsync(string id, string kind, CancellationToken cancellationToken) =>
        api.SendAsync(Operations.DeleteAlertRules, HttpMethod.Delete, RulePath(id, VersionFor(kind)), null, cancellationToken);

    public async Task<AlertRule> SetEnabledAsync(string id, bool enabled, CancellationToken cancellationToken)
    {
        var rule = await GetAsync(id, cancellationToken);
        if (rule.Enabled == enabled)
        {
            return rule;
        }

        var properties = rule.Properties.CloneObject();
        properties["enabled"] = enabled;
        if (enabled && rule.IsAutoDisabled)
        {
            properties["displayName"] = rule.CleanDisplayName;
        }

        return await PutAsync(rule.Id, rule.Kind, properties, rule.Etag, cancellationToken);
    }

    public async Task<AlertRule> SetQueryAsync(string id, string query, string? etag, CancellationToken cancellationToken)
    {
        var rule = await GetAsync(id, cancellationToken);
        if (!RuleKinds.HasQuery(rule.Kind))
        {
            throw new WorkbenchException($"{rule.Kind} rules have no KQL query to edit.");
        }

        var properties = rule.Properties.CloneObject();
        properties["query"] = query;
        return await PutAsync(rule.Id, rule.Kind, properties, etag ?? rule.Etag, cancellationToken);
    }

    /// <summary>Found once and then kept, because every query needs it.</summary>
    private string? _workspaceId;

    /// <summary>Finds the workspace GUID that the Log Analytics query API needs.</summary>
    public async Task<string> GetWorkspaceIdAsync(CancellationToken cancellationToken)
    {
        if ((workspace.WorkspaceId ?? _workspaceId) is { } known)
        {
            return known;
        }

        var body = await api.SendAsync(Operations.ReadWorkspace, HttpMethod.Get, $"{workspace.ResourcePath}?api-version=2023-09-01", null, cancellationToken);
        return _workspaceId = body.Str("properties", "customerId") ?? throw new WorkbenchException("The workspace response had no customerId. Set workspace.workspaceId.");
    }

    public static JsonObject Writable(string kind, JsonObject properties)
    {
        var result = properties.CloneObject();
        foreach (var name in RuleKinds.IsTemplateManaged(kind) ? ReadOnlyProperties.Concat(TemplateReadOnlyProperties) : ReadOnlyProperties)
        {
            result.Remove(name);
        }

        return result;
    }

    private string RulesPath => $"{workspace.ResourcePath}/providers/Microsoft.SecurityInsights/alertRules";

    private string RulePath(string id, string apiVersion) => $"{RulesPath}/{Uri.EscapeDataString(id)}?api-version={apiVersion}";

    /// <param name="properties">What is written. An empty setting counts too, because only the preview version can clear it.</param>
    private string VersionFor(string kind, JsonObject? properties = null) =>
        RuleKinds.IsPreviewOnly(kind) || RuleKinds.PreviewSettings(kind).Any(n => properties?[n] is not null) ? workspace.PreviewApiVersion : workspace.ApiVersion;
}
