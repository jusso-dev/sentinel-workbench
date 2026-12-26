using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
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

    public Task<DetectionRule> SetQueryAsync(string id, string query, CancellationToken cancellationToken) =>
        UpdateAsync(id, new JsonObject { ["queryCondition"] = new JsonObject { ["queryText"] = query } }, cancellationToken);

    public Task DeleteAsync(string id, CancellationToken cancellationToken) =>
        api.SendAsync(Operations.WriteDetections, HttpMethod.Delete, RulePath(id), null, cancellationToken);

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
