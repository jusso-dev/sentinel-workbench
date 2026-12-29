using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Http;

namespace SentinelWorkbench.Incidents;

public sealed record IncidentFilter(string? Severity = null, string? Status = null, string? Owner = null, TimeSpan? Since = null, int Limit = 50)
{
    /// <summary>Owner value that means "nobody is assigned".</summary>
    public const string Unassigned = "none";

    /// <summary>Stands for the person who is signed in. It has to be replaced by their name before it gets here.</summary>
    public const string Me = "me";

    /// <summary>Status value that means "someone still has to finish this".</summary>
    public const string Open = "open";
}

public sealed record IncidentUpdate(string? AssignedTo = null, bool Unassign = false, string? Status = null, string? Classification = null, string? Determination = null, string? ResolvingComment = null);

/// <param name="CheckedOnly">Set when the search for unassigned items stopped early, to how many of the newest were checked.</param>
public sealed record IncidentList(IReadOnlyList<JsonObject> Items, int? CheckedOnly)
{
    /// <summary>What to tell the user when older items were not looked at, or null when the list is complete.</summary>
    public string? Warning(string noun) => CheckedOnly is null ? null
        : $"Only the newest {CheckedOnly:N0} {noun} were checked, because Microsoft Graph cannot search for ones without an owner. Older ones may be missing. Narrow it down by period, status or severity to check them all.";
}

/// <summary>Unified incidents and alerts through Microsoft Graph v1.0.</summary>
public sealed class IncidentClient(ApiClient api, TimeProvider time)
{
    private const string IncidentsPath = "/v1.0/security/incidents";
    private const string AlertsPath = "/v1.0/security/alerts_v2";

    /// <summary>
    /// How many items to read when looking for unassigned ones. That is 40 requests at most, well inside the 150 a minute
    /// that Microsoft Graph allows for security data.
    /// </summary>
    public const int MaxChecked = 2000;

    /// <summary>How many items one list can have.</summary>
    public const int MaxListed = 1000;

    public static readonly string[] Severities = ["high", "medium", "low", "informational"];
    public static readonly string[] Statuses = ["active", "inProgress", "resolved", "redirected", "awaitingAction"];

    /// <summary>
    /// What is left to do. An incident that a colleague works on is easily missed among the active ones, and one that is
    /// awaitingAction is held up by us: Microsoft's Defender Experts set that when they need something.
    /// </summary>
    private static readonly string[] OpenStatuses = ["active", "inProgress", "awaitingAction"];
    public static readonly string[] StatusFilters = [IncidentFilter.Open, .. Statuses];
    public static readonly string[] SettableStatuses = ["active", "inProgress", "resolved"];
    public static readonly string[] AlertStatuses = ["new", "inProgress", "resolved"];
    public static readonly string[] Classifications = ["truePositive", "falsePositive", "informationalExpectedActivity"];

    public static readonly string[] Determinations =
    [
        "apt", "malware", "securityPersonnel", "securityTesting", "unwantedSoftware", "other", "multiStagedAttack", "compromisedAccount",
        "phishing", "maliciousUserActivity", "notMalicious", "notEnoughDataToValidate", "confirmedActivity", "lineOfBusinessApplication",
    ];

    /// <summary>
    /// What an incident of each classification can have turned out to be, from
    /// https://learn.microsoft.com/defender-xdr/api-update-incidents. The page of an incident in app.js offers the same. The last
    /// ones of the first two are older values, which Microsoft no longer offers.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, string[]> DeterminationsOf = new Dictionary<string, string[]>
    {
        ["truePositive"] = ["multiStagedAttack", "maliciousUserActivity", "compromisedAccount", "phishing", "malware", "unwantedSoftware", "other", "apt"],
        ["informationalExpectedActivity"] = ["securityTesting", "confirmedActivity", "lineOfBusinessApplication", "other", "securityPersonnel"],
        ["falsePositive"] = ["notMalicious", "notEnoughDataToValidate", "other"],
    };

    /// <summary>From https://learn.microsoft.com/defender-xdr/manage-incidents.</summary>
    private const int MaxCommentLength = 30_000;

    public Task<IncidentList> ListAsync(IncidentFilter filter, CancellationToken cancellationToken) =>
        IncidentFilter.Open.Equals(filter.Status, StringComparison.OrdinalIgnoreCase) ? ListOpenAsync(filter, cancellationToken)
        : ReadAsync(Operations.ReadIncidents, IncidentsPath, filter, StatusFilters, 50, cancellationToken);

    /// <summary>
    /// Asks for each status by itself, because Microsoft only documents filters for one value. The answers are newest first, so
    /// the newest of all are among the newest of each.
    /// </summary>
    private async Task<IncidentList> ListOpenAsync(IncidentFilter filter, CancellationToken cancellationToken)
    {
        var lists = await Task.WhenAll(OpenStatuses.Select(async status =>
        {
            try
            {
                return await ReadAsync(Operations.ReadIncidents, IncidentsPath, filter with { Status = status }, Statuses, 50, cancellationToken);
            }
            catch (ApiException ex) when (ex.Status == System.Net.HttpStatusCode.BadRequest && status == "awaitingAction")
            {
                // The newest of the three. A tenant that does not know it has none, and still has the others.
                return new IncidentList([], null);
            }
        }));

        // An incident that changes status in between can be in two answers.
        var items = lists.SelectMany(l => l.Items).DistinctBy(i => i.Str("id")).OrderByDescending(i => i.Date("createdDateTime")).Take(filter.Limit);
        return new([.. items], lists.Max(l => l.CheckedOnly));
    }

    public Task<IncidentList> ListAlertsAsync(IncidentFilter filter, CancellationToken cancellationToken) =>
        ReadAsync(Operations.ReadAlerts, AlertsPath, filter, AlertStatuses, 100, cancellationToken);

    /// <summary>
    /// One incident with all of its alerts. Microsoft does not say how many come with it. A list inside an answer can have a link to
    /// the rest of it, which is part of OData, and without that a large incident would lack alerts and nobody would know.
    /// </summary>
    public async Task<JsonObject> GetAsync(string id, CancellationToken cancellationToken)
    {
        const string Rest = "alerts@odata.nextLink";
        var incident = await SendAsync(Operations.ReadIncidents, HttpMethod.Get, id, "?$expand=alerts", null, cancellationToken);
        if (incident.Str(Rest) is { Length: > 0 } link && incident.Arr("alerts") is { } alerts)
        {
            var known = alerts.Select(a => a.Str("id")).ToHashSet(StringComparer.OrdinalIgnoreCase);
            await foreach (var alert in api.ListAsync(Operations.ReadIncidents, link, cancellationToken))
            {
                if (known.Add(alert.Str("id")))
                {
                    alerts.Add((JsonNode)alert.DeepClone());
                }
            }
        }

        incident.Remove(Rest);
        return incident;
    }

    /// <summary>
    /// The parts that analysts change, without the alerts, which can be large. Asked before each change, so this throws when the
    /// incident was merged into another one.
    /// </summary>
    public async Task<IncidentState> GetStateAsync(string id, CancellationToken cancellationToken)
    {
        var incident = await SendAsync(Operations.ReadIncidents, HttpMethod.Get, id, "", null, cancellationToken);
        return incident.Str("redirectIncidentId") is { Length: > 0 } into ? throw new IncidentMergedException(id, into) : IncidentState.Of(incident);
    }

    /// <param name="seen">
    /// The incident as the user last saw it, or null to skip the check. Graph has no version tag for incidents, so it is read
    /// again and compared first. A change made in the instant between that read and the write can still be missed.
    /// </param>
    public async Task<JsonObject> UpdateAsync(string id, IncidentUpdate update, IncidentState? seen, CancellationToken cancellationToken)
    {
        var body = Body(update);
        if (seen is not null)
        {
            if (seen.ChangesIn(await GetStateAsync(id, cancellationToken)) is { Count: > 0 } changes)
            {
                throw new IncidentChangedException(id, changes);
            }

            if (seen.LeavesStaleDetermination(update))
            {
                body["determination"] = "unknown";
            }
        }

        return await SendAsync(Operations.WriteIncidents, HttpMethod.Patch, id, "", body, cancellationToken);
    }

    /// <summary>Throws when a value is not one that can be set, so that a mistake is reported before anything is read or asked.</summary>
    public static void Check(IncidentUpdate update)
    {
        // The list of all determinations is long, and most do not go with the classification that was given.
        if (update.Classification is { } given && Find(given, Classifications) is { } known && update.Determination is { } cause && Find(cause, Determinations) is null)
        {
            throw new WorkbenchException($"'{cause}' is not a valid determination. For {known}, use one of: {string.Join(", ", DeterminationsOf[known])}.");
        }

        var body = Body(update);
        if (body.Str("classification") is { } classification && body.Str("determination") is { } determination && !DeterminationsOf[classification].Contains(determination))
        {
            throw new WorkbenchException($"'{determination}' does not go with '{classification}'.", fix: $"Use one of: {string.Join(", ", DeterminationsOf[classification])}.");
        }
    }

    private static JsonObject Body(IncidentUpdate update)
    {
        var body = new JsonObject();
        if (update.Unassign || IncidentFilter.Unassigned.Equals(update.AssignedTo, StringComparison.OrdinalIgnoreCase))
        {
            // Graph takes any text for an owner, and would give the incident to somebody called "none".
            body["assignedTo"] = null;
        }
        else if (update.AssignedTo is { } owner)
        {
            body["assignedTo"] = owner;
        }

        Set("status", update.Status, SettableStatuses);
        Set("classification", update.Classification, Classifications);
        Set("determination", update.Determination, Determinations);
        if (update.ResolvingComment is { Length: > 0 } comment)
        {
            body["resolvingComment"] = comment;
        }

        if (body.Count == 0)
        {
            throw new WorkbenchException("Nothing to update.");
        }

        return body;

        void Set(string property, string? value, string[] allowed)
        {
            if (value is not null)
            {
                body[property] = Match(property, value, allowed);
            }
        }
    }

    public async Task CommentAsync(string id, string comment, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(comment))
        {
            throw new WorkbenchException("The comment is empty.");
        }

        if (comment.Length > MaxCommentLength)
        {
            throw new WorkbenchException($"The comment is {comment.Length:N0} characters. Defender allows {MaxCommentLength:N0}.");
        }

        await GetStateAsync(id, cancellationToken);
        await SendAsync(Operations.WriteIncidents, HttpMethod.Post, id, "/comments", new JsonObject
        {
            ["@odata.type"] = "microsoft.graph.security.alertComment",
            ["comment"] = comment,
        }, cancellationToken);
    }

    private async Task<IncidentList> ReadAsync(ApiOperation operation, string path, IncidentFilter filter, string[] statuses, int pageSize, CancellationToken cancellationToken)
    {
        if (filter.Limit is < 1 or > MaxListed)
        {
            throw new WorkbenchException($"The limit must be between 1 and {MaxListed}.");
        }

        var clauses = new List<string>();
        if (filter.Severity is { } severity)
        {
            clauses.Add($"severity eq '{Match("severity", severity, Severities)}'");
        }

        if (filter.Status is { } status)
        {
            clauses.Add($"status eq '{Match("status", status, statuses)}'");
        }

        if (filter.Since is { } since)
        {
            clauses.Add($"createdDateTime ge {(time.GetUtcNow() - since).UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}");
        }

        // Unassigned is filtered here because Microsoft does not document null comparison for assignedTo.
        var unassigned = string.Equals(filter.Owner, IncidentFilter.Unassigned, StringComparison.OrdinalIgnoreCase);
        if (filter.Owner is { } owner && !unassigned)
        {
            clauses.Add($"assignedTo eq '{owner.Replace("'", "''")}'");
        }

        // When most items will be passed over, full pages mean far fewer requests.
        var query = $"?$top={(unassigned ? pageSize : Math.Min(pageSize, filter.Limit))}";
        if (clauses.Count > 0)
        {
            query += "&$filter=" + Uri.EscapeDataString(string.Join(" and ", clauses));
        }

        var items = new List<JsonObject>();
        var seen = 0;
        int? checkedOnly = null;
        await foreach (var item in api.ListAsync(operation, path + query, cancellationToken))
        {
            if (unassigned && seen++ == MaxChecked)
            {
                checkedOnly = MaxChecked;
                break;
            }

            if (unassigned && !string.IsNullOrEmpty(item.Str("assignedTo")))
            {
                continue;
            }

            items.Add(item);
            if (items.Count == filter.Limit)
            {
                break;
            }
        }

        // The API has no $orderby, so sort the page that came back.
        return new([.. items.OrderByDescending(i => i.Date("createdDateTime"))], checkedOnly);
    }

    /// <summary>
    /// Calls Graph about one incident. Sentinel numbers incidents by itself, and a ticket often has that number, so when there is no
    /// such incident the message says how to get from one to the other. The columns are from
    /// https://learn.microsoft.com/azure/azure-monitor/reference/tables/securityincident.
    /// </summary>
    private async Task<JsonObject> SendAsync(ApiOperation operation, HttpMethod method, string id, string suffix, JsonObject? body, CancellationToken cancellationToken)
    {
        try
        {
            return await api.SendAsync(operation, method, $"{IncidentsPath}/{Uri.EscapeDataString(id)}{suffix}", body, cancellationToken);
        }
        catch (ApiException ex) when (ex.Status == System.Net.HttpStatusCode.NotFound)
        {
            var isNumber = id.Length is > 0 and < 19 && id.All(char.IsAsciiDigit);
            throw new WorkbenchException($"Defender has no incident {(isNumber ? id : "with this ID")}.", ex, isNumber
                ? $"Sentinel numbers incidents by itself. If this is a number from there, run this query over a time range that includes the incident, to see the one in Defender: SecurityIncident | where IncidentNumber == {id} | summarize arg_max(TimeGenerated, ProviderIncidentId, Title)"
                : "An incident ID is a number. Run 'incidents list' to see them.");
        }
    }

    /// <summary>The Defender portal writes "True positive" for truePositive, so only the letters have to be the same.</summary>
    private static string? Find(string value, string[] allowed) =>
        allowed.FirstOrDefault(a => a.Equals(string.Concat(value.Where(char.IsLetter)), StringComparison.OrdinalIgnoreCase));

    private static string Match(string name, string value, string[] allowed) =>
        Find(value, allowed)
        ?? throw new WorkbenchException($"'{value}' is not a valid {name}. Use one of: {string.Join(", ", allowed)}.");
}
