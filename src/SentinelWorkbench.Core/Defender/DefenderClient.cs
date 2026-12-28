using System.Net;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Http;

namespace SentinelWorkbench.Defender;

public sealed class DefenderClient(ApiClient api)
{
    private const string RulesPath = "/v1.0/security/rules/detectionRules";
    private static readonly string[] UpdatableProperties = ["displayName", "description", "status", "queryCondition", "schedule", "detectionAction"];

    public async Task<IReadOnlyList<DetectionRule>> ListAsync(CancellationToken cancellationToken)
    {
        var rules = new List<DetectionRule>();
        await foreach (var item in api.ListAsync(Operations.ReadDetections, RulesPath, cancellationToken))
        {
            rules.Add(new DetectionRule(item));
        }

        return [.. rules.OrderBy(r => r.DisplayName, StringComparer.OrdinalIgnoreCase)];
    }

    public async Task<DetectionRule> GetAsync(string id, CancellationToken cancellationToken) =>
        new(await api.SendAsync(Operations.ReadDetections, HttpMethod.Get, RulePath(id), null, cancellationToken));

    public async Task<DetectionRule> CreateAsync(JsonObject rule, CancellationToken cancellationToken)
    {
        var body = Pick(rule, ["id", .. UpdatableProperties]);
        return new(await api.SendAsync(Operations.WriteDetections, HttpMethod.Post, RulesPath, body, cancellationToken));
    }

    public async Task<DetectionRule> UpdateAsync(string id, JsonObject changes, CancellationToken cancellationToken) =>
        new(await api.SendAsync(Operations.WriteDetections, HttpMethod.Patch, RulePath(id), Pick(changes, UpdatableProperties), cancellationToken));

    /// <summary>Uses "status". The older isEnabled property is deprecated and is not part of the v1.0 resource.</summary>
    public Task<DetectionRule> SetEnabledAsync(string id, bool enabled, CancellationToken cancellationToken) =>
        UpdateAsync(id, new JsonObject { ["status"] = enabled ? DetectionRule.Enabled : DetectionRule.Disabled }, cancellationToken);

    /// <summary>
    /// Changes only the query. Graph has no version tag for detections, so the query the edit started from is compared
    /// with the live one first. A change made in the instant between that read and the write can still be missed.
    /// </summary>
    public async Task<DetectionRule> SetQueryAsync(string id, string query, string original, CancellationToken cancellationToken)
    {
        var current = await GetAsync(id, cancellationToken);
        if (RuleCanonical.NormaliseQuery(current.Query ?? "") != RuleCanonical.NormaliseQuery(original))
        {
            throw new RuleChangedException(current.DisplayName);
        }

        return await UpdateAsync(id, new JsonObject { ["queryCondition"] = new JsonObject { ["queryText"] = query } }, cancellationToken);
    }

    /// <summary>
    /// One that is not there any more counts as deleted, as it does for Azure. A request that a gateway gave up on is repeated,
    /// and the first may have gone through.
    /// </summary>
    public async Task DeleteAsync(string id, CancellationToken cancellationToken)
    {
        try
        {
            await api.SendAsync(Operations.WriteDetections, HttpMethod.Delete, RulePath(id), null, cancellationToken);
        }
        catch (ApiException ex) when (ex.Status == HttpStatusCode.NotFound)
        {
            // Gone already.
        }
    }

    private static string RulePath(string id) => $"{RulesPath}/{Uri.EscapeDataString(id)}";

    private static JsonObject Pick(JsonObject source, IEnumerable<string> names)
    {
        var result = new JsonObject();
        foreach (var name in names)
        {
            if (source.TryGetPropertyValue(name, out var value))
            {
                result[name] = value?.DeepClone();
            }
        }

        return result;
    }
}
