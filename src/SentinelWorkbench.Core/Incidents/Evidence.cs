using System.Text.Json.Nodes;
using SentinelWorkbench.Common;

namespace SentinelWorkbench.Incidents;

/// <param name="Roles">Part played in the attack, such as attacker or compromised. Empty when Defender does not say.</param>
/// <param name="Remediation">What Defender did about it, such as blocked or pendingApproval. Null when there was nothing to do, or it does not say.</param>
/// <param name="Alerts">How many of the incident's alerts include it.</param>
public sealed record EvidenceItem(string Type, string Name, string? Detail, IReadOnlyList<string> Roles, string Verdict, string? Remediation, int Alerts)
{
    /// <summary>True when somebody may still have to act, because it was not dealt with, or not completely.</summary>
    public bool IsOpen => Remediation is not null && Evidence.IsOpen(Remediation);

    public JsonObject ToJson() => new()
    {
        ["type"] = Type,
        ["name"] = Name,
        ["detail"] = Detail,
        ["roles"] = Roles.ToJsonArray(),
        ["verdict"] = Verdict,
        ["remediation"] = Remediation,
        ["open"] = IsOpen,
        ["alerts"] = Alerts,
    };
}

/// <summary>
/// The users, devices, addresses and files behind an incident. Each alert carries its own list, so the same user can
/// appear many times. Property names come from https://learn.microsoft.com/graph/api/resources/security-alertevidence.
/// </summary>
public static class Evidence
{
    /// <summary>Worst first, so the item that matters most is at the top.</summary>
    private static readonly string[] Verdicts = ["malicious", "suspicious", "unknown", "noThreatsFound"];

    /// <summary>What is still open first. A status that Microsoft adds later counts as open, so that nothing is taken for done.</summary>
    private static readonly string[] OpenRemediations = ["active", "unremediated", "running", "pendingApproval", "declined", "partiallyRemediated"];
    private static readonly string[] DoneRemediations = ["notFound", "remediated", "prevented", "blocked"];

    internal static bool IsOpen(string remediation) => !DoneRemediations.Contains(remediation);

    /// <summary>Roles that say nothing about the attack.</summary>
    private static readonly string[] QuietRoles = ["unknown", "contextual", "unknownFutureValue"];

    private static readonly Dictionary<string, string> TypeNames = new()
    {
        ["activeDirectoryDomain"] = "Active Directory domain",
        ["ip"] = "IP address",
        ["url"] = "URL",
        ["dns"] = "Domain",
        ["analyzedMessage"] = "Email",
        ["submissionMail"] = "Reported email",
        ["mailCluster"] = "Email cluster",
        ["fileHash"] = "File hash",
        ["cloudApplication"] = "Cloud app",
        ["oauthApplication"] = "OAuth app",
        ["ioTDevice"] = "IoT device",
        ["aiAgent"] = "AI agent",
        ["sasToken"] = "SAS token",
        ["nic"] = "Network adapter",
        ["gitHubRepo"] = "GitHub repository",
        ["gitHubUser"] = "GitHub user",
        ["gitHubOrganization"] = "GitHub organisation",
    };

    public static IReadOnlyList<EvidenceItem> From(JsonObject incident)
    {
        var found = (incident.Arr("alerts") ?? []).SelectMany(alert => (alert.Arr("evidence") ?? []).OfType<JsonObject>().Select(item => (Alert: alert, Item: Read(item))));
        return [.. found
            .GroupBy(f => (f.Item.Type, Name: f.Item.Name.ToLowerInvariant(), f.Item.Detail))
            .Select(g => g.First().Item with
            {
                Roles = [.. g.SelectMany(f => f.Item.Roles).Distinct()],
                Verdict = g.Select(f => f.Item.Verdict).MinBy(Rank)!,

                // Blocked in one alert and active in another is not done.
                Remediation = g.Select(f => f.Item.Remediation).OfType<string>().MinBy(RemediationRank),
                Alerts = g.Select(f => f.Alert).Distinct().Count(),
            })
            .OrderBy(i => Rank(i.Verdict)).ThenBy(i => i.Remediation is null ? OpenRemediations.Length + 1 : RemediationRank(i.Remediation)).ThenByDescending(i => i.Alerts).ThenBy(i => i.Type, StringComparer.Ordinal).ThenBy(i => i.Name, StringComparer.OrdinalIgnoreCase)];
    }

    // A verdict Microsoft adds later sorts with the unknown ones.
    private static int Rank(string verdict) => Array.IndexOf(Verdicts, verdict) is >= 0 and var index ? index : 2;

    private static int RemediationRank(string remediation) =>
        Array.IndexOf(OpenRemediations, remediation) is >= 0 and var open ? open
        : Array.IndexOf(DoneRemediations, remediation) is >= 0 and var done ? OpenRemediations.Length + 2 + done
        : OpenRemediations.Length;

    private static EvidenceItem Read(JsonObject item)
    {
        var type = (item.Str("@odata.type") ?? "").Split('.')[^1];
        type = type.EndsWith("Evidence", StringComparison.Ordinal) ? type[..^"Evidence".Length] : type;
        var (name, detail) = Describe(type, item);
        return new(
            TypeNames.GetValueOrDefault(type) ?? Words(type),
            name is { Length: > 0 } ? name : "Name not given",
            detail is { Length: > 0 } ? detail : null,
            [.. item.Strings("roles").Except(QuietRoles)],
            item.Str("verdict") ?? "unknown",
            item.Str("remediationStatus") is { } status and not ("none" or "unknown" or "unknownFutureValue" or "") ? status : null,
            1);
    }

    private static (string? Name, string? Detail) Describe(string type, JsonObject item) => type switch
    {
        "user" => (Account(item.Obj("userAccount")), null),
        "device" => (item.Str("deviceDnsName") ?? item.Str("hostName"),
            Join(", ", item.Str("osPlatform"), item.Str("riskScore") is "high" or "medium" ? $"{item.Str("riskScore")} risk" : null)),
        "ip" => (item.Str("ipAddress"), item.Str("countryLetterCode")),
        "url" => (item.Str("url"), null),
        "file" => (item.Str("fileDetails", "fileName"), item.Str("fileDetails", "sha256") ?? item.Str("fileDetails", "sha1") ?? item.Str("fileDetails", "filePath")),
        "process" => (item.Str("imageFile", "fileName"), item.Str("processCommandLine")),
        "fileHash" => (item.Str("value"), item.Str("algorithm")),
        "malware" => (item.Str("name"), item.Str("category")),
        "mailbox" => (item.Str("primaryAddress") ?? item.Str("upn"), item.Str("displayName")),
        "analyzedMessage" => (item.Str("subject"), Mail(item.Str("p2Sender", "emailAddress") ?? item.Str("p1Sender", "emailAddress"), item.Str("recipientEmailAddress"))),
        "teamsMessage" => (item.Str("subject"), Mail(item.Str("senderFromAddress"), null)),
        "mailCluster" => (item.Str("query"), item.Int("emailCount") is { } count ? $"{count} emails" : null),
        "cloudApplication" => (item.Str("displayName"), item.Str("instanceName")),
        "oauthApplication" => (item.Str("displayName"), item.Str("publisher")),
        "securityGroup" => (item.Str("displayName") ?? item.Str("friendlyName"), item.Str("distinguishedName")),
        "servicePrincipal" => (item.Str("servicePrincipalName"), item.Str("appId")),
        "dns" => (item.Str("domainName"), null),
        "registryKey" => (Join("\\", item.Str("registryHive"), item.Str("registryKey")), null),
        "registryValue" => (Join("\\", item.Str("registryHive"), item.Str("registryKey")), Join(" = ", item.Str("registryValueName"), item.Str("registryValue"))),
        "azureResource" or "amazonResource" or "googleCloudResource" =>
            (item.Str("resourceName") ?? item.Str("resourceId") ?? item.Str("amazonResourceId") ?? item.Str("fullResourceName"), item.Str("resourceType")),
        "blob" => (item.Str("name"), item.Str("url")),
        "blobContainer" => (item.Str("name"), item.Str("storageResource", "resourceName") ?? item.Str("url")),
        "sasToken" => (item.Str("storageResource", "resourceName") ?? item.Str("signatureHash"), Join(", ", [.. item.Strings("permissions"), item.Str("signatureHash")])),
        "container" => (item.Str("name") ?? item.Str("containerId"), item.Str("image", "imageId")),
        "containerImage" => (item.Str("imageId"), item.Str("registry", "registry")),
        "containerRegistry" => (item.Str("registry"), null),
        "ioTDevice" => (item.Str("deviceName") ?? item.Str("deviceId"), Join(", ", item.Str("deviceType"), item.Str("ipAddress", "ipAddress"))),
        "nic" => (item.Str("macAddress"), item.Str("ipAddress", "ipAddress")),
        "gitHubRepo" => (Join("/", item.Str("owner"), item.Str("login")) ?? item.Str("baseUrl"), null),
        "gitHubUser" => (item.Str("login") ?? item.Str("name"), item.Str("email")),
        "cloudLogonRequest" => (item.Str("requestId"), null),

        // Pods and secrets of the same name can be in several namespaces, and those in several clusters.
        _ when type.StartsWith("kubernetes", StringComparison.Ordinal) => (item.Str("name"), item.Str("namespace", "name") ?? item.Str("cluster", "name")),
        "aiAgent" => (item.Str("agentName"), null),
        "networkConnection" => (Join(" to ", Address(item, "source"), Address(item, "destination")), item.Str("protocol")),
        "submissionMail" => (item.Str("subject"), Mail(item.Str("sender"), item.Str("recipient"))),
        "activeDirectoryDomain" => (item.Str("activeDirectoryDomainName"), null),
        "mailboxConfiguration" => (item.Str("mailboxPrimaryAddress") ?? item.Str("upn"), item.Str("configurationType") is { } kind ? Words(kind) : null),
        "hostLogonSession" => (Account(item.Obj("account", "userAccount")), item.Str("host", "deviceDnsName") ?? item.Str("host", "hostName")),
        "cloudLogonSession" => (Account(item.Obj("account", "userAccount")), Join(", ", item.Str("browser"), item.Str("operatingSystem"), item.Str("deviceName"))),
        _ => (item.Str("displayName") ?? item.Str("name") ?? item.Str("resourceName") ?? item.Str("login"), null),
    };

    private static string? Address(JsonObject connection, string side) =>
        connection.Str($"{side}Address", "ipAddress") is { } address ? $"{address}{(connection.Int($"{side}Port") is { } port ? $" port {port}" : "")}" : null;

    private static string? Account(JsonObject? account) =>
        account.Str("userPrincipalName") ?? (account.Str("accountName") is { } name ? Join("\\", account.Str("domainName"), name) : account.Str("displayName"));

    private static string? Mail(string? from, string? to) =>
        Join(" ", from is null ? null : $"From {from}", to is null ? null : $"to {to}");

    private static string? Join(string separator, params IEnumerable<string?> parts) =>
        string.Join(separator, parts.Where(p => !string.IsNullOrEmpty(p))) is { Length: > 0 } text ? text : null;

    /// <summary>Turns a type name such as kubernetesPod into "Kubernetes pod".</summary>
    private static string Words(string name)
    {
        if (name.Length == 0)
        {
            return "Other";
        }

        var text = string.Concat(name.Select((c, i) => i > 0 && char.IsAsciiLetterUpper(c) ? " " + char.ToLowerInvariant(c) : c.ToString()));
        return char.ToUpperInvariant(text[0]) + text[1..];
    }
}
