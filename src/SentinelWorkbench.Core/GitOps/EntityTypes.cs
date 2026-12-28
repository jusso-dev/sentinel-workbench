using System.Text.Json.Nodes;
using SentinelWorkbench.Common;

namespace SentinelWorkbench.GitOps;

/// <summary>Entity types from the Sentinel entities reference and the Graph v1.0 entity mapping resources.</summary>
public static class EntityTypes
{
    public static readonly IReadOnlyDictionary<string, string[]> Sentinel = new Dictionary<string, string[]>
    {
        ["Account"] = ["FullName", "Name", "NTDomain", "DnsDomain", "UPNSuffix", "Sid", "AadTenantId", "AadUserId", "PUID", "IsDomainJoined", "DisplayName", "ObjectGuid", "CloudAppAccountId"],
        ["Host"] = ["DnsDomain", "NTDomain", "HostName", "FullName", "NetBiosName", "AzureID", "OMSAgentID", "OSFamily", "OSVersion", "IsDomainJoined"],
        ["IP"] = ["Address", "AddressScope"],
        ["Malware"] = ["Name", "Category"],
        ["File"] = ["Directory", "Name"],
        ["Process"] = ["ProcessId", "CommandLine", "ElevationToken", "CreationTimeUtc"],
        ["CloudApplication"] = ["AppId", "Name", "InstanceName"],
        ["DNS"] = ["DomainName"],
        ["AzureResource"] = ["ResourceId"],
        ["FileHash"] = ["Algorithm", "Value"],
        ["RegistryKey"] = ["Hive", "Key"],
        ["RegistryValue"] = ["Name", "Value", "ValueType"],
        ["SecurityGroup"] = ["DistinguishedName", "SID", "ObjectGuid"],
        ["URL"] = ["Url"],
        ["Mailbox"] = ["MailboxPrimaryAddress", "DisplayName", "Upn", "ExternalDirectoryObjectId", "RiskLevel"],
        ["MailCluster"] =
        [
            "NetworkMessageIds", "CountByDeliveryStatus", "CountByThreatType", "CountByProtectionStatus", "Threats", "Query", "QueryTime", "MailCount", "IsVolumeAnomaly",
            "Source", "ClusterSourceIdentifier", "ClusterSourceType", "ClusterQueryStartTime", "ClusterQueryEndTime", "ClusterGroup",
        ],
        ["MailMessage"] =
        [
            "Recipient", "Urls", "Threats", "Sender", "P1Sender", "P1SenderDisplayName", "P1SenderDomain", "SenderIP", "P2Sender", "P2SenderDisplayName", "P2SenderDomain",
            "ReceivedDate", "NetworkMessageId", "InternetMessageId", "Subject", "BodyFingerprintBin1", "BodyFingerprintBin2", "BodyFingerprintBin3", "BodyFingerprintBin4",
            "BodyFingerprintBin5", "AntispamDirection", "DeliveryAction", "DeliveryLocation", "Language", "ThreatDetectionMethods",
        ],
        ["SubmissionMail"] =
            ["NetworkMessageId", "Timestamp", "Recipient", "Sender", "SenderIp", "Subject", "ReportType", "SubmissionId", "SubmissionDate", "Submitter"],
    };

    /// <summary>
    /// What identifies an entity, for the types that also have identifiers which many share, such as the domain of an account. An
    /// entity needs at least one of these. A hash is the exception, because it needs both of its identifiers. From
    /// https://learn.microsoft.com/azure/sentinel/entities-reference.
    /// </summary>
    private static readonly Dictionary<string, string[]> Identifying = new()
    {
        ["Account"] = ["Name", "FullName", "AadUserId", "Sid", "ObjectGuid", "PUID", "CloudAppAccountId", "DisplayName"],
        ["Host"] = ["HostName", "FullName", "NetBiosName", "AzureID", "OMSAgentID"],
        ["IP"] = ["Address"],
        ["File"] = ["Name"],
        ["Malware"] = ["Name"],
        ["CloudApplication"] = ["Name", "AppId"],
        ["RegistryKey"] = ["Key"],
        ["RegistryValue"] = ["Name"],
    };

    /// <summary>Says what a mapping of a Sentinel rule lacks to identify anything, or null.</summary>
    public static string? Missing(string type, IReadOnlyCollection<string> identifiers) =>
        identifiers.Count == 0 || !identifiers.All(Sentinel[type].Contains) ? null
        : type == "FileHash" && identifiers.Distinct().Count() < 2 ? "A hash needs both Algorithm and Value."
        : Identifying.TryGetValue(type, out var needed) && !identifiers.Any(needed.Contains)
            ? $"{string.Join(" and ", identifiers)} alone cannot tell one {type} from another. Add {(needed.Length == 1 ? needed[0] : $"one of: {string.Join(", ", needed)}")}." : null;

    /// <summary>
    /// Microsoft's own rules and documentation write both Url and URL, and both SingleAlert and singleAlert. So letter case is not
    /// treated as a difference, in any setting where <see cref="RuleValidator"/> accepts it.
    /// </summary>
    public static void NormaliseCase(JsonObject sentinelBody)
    {
        foreach (var mapping in (sentinelBody.Arr("entityMappings") ?? []).OfType<JsonObject>())
        {
            Set(mapping, "entityType", Sentinel.Keys);
        }

        Set(sentinelBody.Obj("eventGroupingSettings"), "aggregationKind", RuleValidator.AggregationKinds);
        foreach (var property in (sentinelBody.Obj("alertDetailsOverride").Arr("alertDynamicProperties") ?? []).OfType<JsonObject>())
        {
            Set(property, "alertProperty", RuleValidator.AlertProperties);
        }

        var grouping = sentinelBody.Obj("incidentConfiguration", "groupingConfiguration");
        Set(grouping, "matchingMethod", RuleValidator.MatchingMethods);
        SetAll(grouping, "groupByEntities", Sentinel.Keys);
        SetAll(grouping, "groupByAlertDetails", RuleValidator.GroupingDetails);

        static void SetAll(JsonObject? settings, string key, IEnumerable<string> names)
        {
            var list = settings.Arr(key);
            for (var i = 0; i < (list?.Count ?? 0); i++)
            {
                if (Known(list![i].Str(), names) is { } name)
                {
                    list[i] = name;
                }
            }
        }
    }

    /// <summary>The same for a custom detection. Graph answers with its own spelling of a value, whatever was sent.</summary>
    public static void NormaliseDetectionCase(JsonObject defenderBody)
    {
        foreach (var tactic in (defenderBody.Arr("detectionAction", "alertTemplate", "tactics") ?? []).OfType<JsonObject>())
        {
            Set(tactic, "tactic", RuleValidator.Tactics);
        }

        foreach (var action in (defenderBody.Obj("detectionAction", "automatedActions") ?? []).SelectMany(a => a.Value as JsonArray ?? []).OfType<JsonObject>())
        {
            Set(action, "isolationType", RuleValidator.IsolationTypes);
        }
    }

    private static string? Known(string? value, IEnumerable<string> names) => names.FirstOrDefault(n => n.Equals(value, StringComparison.OrdinalIgnoreCase));

    private static void Set(JsonObject? settings, string key, IEnumerable<string> names)
    {
        if (settings is not null && Known(settings.Str(key), names) is { } name)
        {
            settings[key] = name;
        }
    }

    /// <summary>From https://learn.microsoft.com/graph/api/resources/security-entitymappingconfiguration.</summary>
    public static readonly IReadOnlyDictionary<string, string[]> Defender = new Dictionary<string, string[]>
    {
        ["accounts"] = ["aadUserIdColumn", "dnsDomainColumn", "nameColumn", "ntDomainColumn", "sidColumn", "upnColumn", "upnSuffixColumn"],
        ["hosts"] = ["deviceIdColumn", "dnsDomainColumn", "nameColumn", "netBiosNameColumn", "ntDomainColumn"],
        ["ips"] = ["addressColumn", "scopeColumn"],
        ["files"] = ["nameColumn", "sha1Column", "sha256Column"],
        ["processes"] = ["sha1Column", "sha256Column"],
        ["urls"] = ["addressColumn"],
        ["mailboxes"] = ["primaryAddressColumn"],
        ["dns"] = ["domainNameColumn", "hostIpAddressColumn", "serverIpColumn"],
        ["azureResources"] = ["resourceIdColumn"],
        ["cloudApplications"] = ["appIdColumn", "nameColumn"],
        ["registryValues"] = ["keyColumn", "valueNameColumn"],
        ["securityGroups"] = ["distinguishedNameColumn", "objectIdColumn", "sidColumn"],
        ["mailMessages"] = ["networkMessageIdColumn", "recipientColumn", "senderColumn", "subjectColumn"],
        ["mailClusters"] = ["queryColumn", "sourceColumn"],
        ["amazonResources"] = ["amazonResourceIdColumn"],
        ["googleCloudResources"] = ["fullResourceNameColumn"],
        ["oAuthApplications"] = ["oAuthAppIdColumn"],
    };

    /// <summary>
    /// Sentinel identifiers with a direct Defender equivalent. FullName is left out on purpose: it often holds a combined
    /// value such as DOMAIN\user, which no single Defender column accepts. See <see cref="Convert"/> for when it does not.
    /// </summary>
    private static readonly IReadOnlyDictionary<(string Type, string Identifier), (string Group, string Column)> Conversions =
        new Dictionary<(string, string), (string, string)>
        {
            [("Account", "Name")] = ("accounts", "nameColumn"),
            [("Account", "NTDomain")] = ("accounts", "ntDomainColumn"),
            [("Account", "DnsDomain")] = ("accounts", "dnsDomainColumn"),
            [("Account", "UPNSuffix")] = ("accounts", "upnSuffixColumn"),
            [("Account", "Sid")] = ("accounts", "sidColumn"),
            [("Account", "AadUserId")] = ("accounts", "aadUserIdColumn"),
            [("Host", "HostName")] = ("hosts", "nameColumn"),
            [("Host", "NetBiosName")] = ("hosts", "netBiosNameColumn"),
            [("Host", "NTDomain")] = ("hosts", "ntDomainColumn"),
            [("Host", "DnsDomain")] = ("hosts", "dnsDomainColumn"),
            [("IP", "Address")] = ("ips", "addressColumn"),
            [("IP", "AddressScope")] = ("ips", "scopeColumn"),
            [("File", "Name")] = ("files", "nameColumn"),
            [("URL", "Url")] = ("urls", "addressColumn"),
            [("DNS", "DomainName")] = ("dns", "domainNameColumn"),
            [("AzureResource", "ResourceId")] = ("azureResources", "resourceIdColumn"),
            [("CloudApplication", "AppId")] = ("cloudApplications", "appIdColumn"),
            [("CloudApplication", "Name")] = ("cloudApplications", "nameColumn"),
            [("RegistryKey", "Key")] = ("registryValues", "keyColumn"),
            [("RegistryValue", "Name")] = ("registryValues", "valueNameColumn"),
            [("SecurityGroup", "DistinguishedName")] = ("securityGroups", "distinguishedNameColumn"),
            [("SecurityGroup", "SID")] = ("securityGroups", "sidColumn"),
            [("SecurityGroup", "ObjectGuid")] = ("securityGroups", "objectIdColumn"),
            [("Mailbox", "MailboxPrimaryAddress")] = ("mailboxes", "primaryAddressColumn"),
            [("MailMessage", "NetworkMessageId")] = ("mailMessages", "networkMessageIdColumn"),
            [("MailMessage", "Recipient")] = ("mailMessages", "recipientColumn"),
            [("MailMessage", "Sender")] = ("mailMessages", "senderColumn"),
            [("MailMessage", "Subject")] = ("mailMessages", "subjectColumn"),
            [("MailCluster", "Query")] = ("mailClusters", "queryColumn"),
            [("MailCluster", "Source")] = ("mailClusters", "sourceColumn"),
        };

    /// <summary>These narrow an entity down, but do not say which one it is.</summary>
    private static readonly string[] NotEnough = ["upnSuffixColumn", "ntDomainColumn", "dnsDomainColumn", "scopeColumn", "sourceColumn"];

    /// <summary>Where Defender keeps a Sentinel identifier, or null when it has no place for it.</summary>
    /// <param name="column">The query column. Some names say what the value is, such as UserPrincipalName or SHA256.</param>
    public static (string Group, string Column)? Convert(string? type, string? identifier, string? column)
    {
        if (Conversions.TryGetValue((type ?? "", identifier ?? ""), out var direct))
        {
            return direct;
        }

        bool Ends(string text) => column?.EndsWith(text, StringComparison.OrdinalIgnoreCase) == true;
        bool Has(string text) => column?.Contains(text, StringComparison.OrdinalIgnoreCase) == true;
        return (type, identifier) switch
        {
            ("Account", "FullName") when Ends("UserPrincipalName") || Ends("Upn") => ("accounts", "upnColumn"),
            ("Host", "FullName") when "DeviceName".Equals(column, StringComparison.OrdinalIgnoreCase) => ("hosts", "nameColumn"),
            ("FileHash", "Value") when Has("SHA256") => ("files", "sha256Column"),
            ("FileHash", "Value") when Has("SHA1") => ("files", "sha1Column"),
            _ => null,
        };
    }

    /// <summary>True when a Defender mapping has something that tells one entity from another.</summary>
    public static bool Identifies(JsonObject mapping) => mapping.Any(p => !NotEnough.Contains(p.Key));
}
