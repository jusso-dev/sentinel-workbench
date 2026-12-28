namespace SentinelWorkbench.Kql;

/// <summary>Table lists from Microsoft's custom detection documentation, used for frequency and migration checks.</summary>
public static class KqlTables
{
    /// <summary>
    /// Tables that hold Defender XDR data. Rules using them are limited to fixed frequencies. All of
    /// https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables, as of December 2026, and AIAgentsInfo,
    /// which was there until July. Microsoft spells GraphAPIAuditEvents in two ways.
    /// </summary>
    public static readonly HashSet<string> Defender =
    [
        "AADSignInEventsBeta", "AADSpnSignInEventsBeta", "AgentsInfo", "AIAgentsInfo", "AlertEvidence", "AlertInfo", "BehaviorEntities", "BehaviorInfo", "CallActivityEvents", "CampaignInfo",
        "CloudAppEvents", "CloudAuditEvents", "CloudDnsEvents", "CloudKeyVaultEvents", "CloudPolicyEnforcementEvents", "CloudProcessEvents", "CloudStorageAggregatedEvents",
        "DataSecurityBehaviors", "DataSecurityEvents", "DeviceBaselineComplianceAssessment", "DeviceBaselineComplianceAssessmentKB", "DeviceBaselineComplianceProfiles",
        "DeviceEvents", "DeviceFileCertificateInfo", "DeviceFileEvents", "DeviceImageLoadEvents", "DeviceInfo", "DeviceLogonEvents", "DeviceNetworkEvents", "DeviceNetworkInfo",
        "DeviceProcessEvents", "DeviceRegistryEvents", "DeviceTvmBrowserExtensions", "DeviceTvmBrowserExtensionsKB", "DeviceTvmCertificateInfo", "DeviceTvmHardwareFirmware",
        "DeviceTvmInfoGathering", "DeviceTvmInfoGatheringKB", "DeviceTvmSecureConfigurationAssessment", "DeviceTvmSecureConfigurationAssessmentKB", "DeviceTvmSoftwareEvidenceBeta",
        "DeviceTvmSoftwareInventory", "DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareVulnerabilitiesKB", "DisruptionAndResponseEvents", "EmailAttachmentInfo", "EmailEvents",
        "EmailPostDeliveryEvents", "EmailUrlInfo", "EntraIdSignInEvents", "EntraIdSpnSignInEvents", "ExposureGraphEdges", "ExposureGraphNodes", "FileMaliciousContentInfo",
        "GraphAPIAuditEvents", "GraphApiAuditEvents", "IdentityAccountInfo", "IdentityDirectoryEvents", "IdentityEvents", "IdentityInfo", "IdentityLogonEvents", "IdentityQueryEvents",
        "MessageContents", "MessageEvents", "MessagePostDeliveryEvents", "MessageUrlInfo", "OAuthAppInfo", "SOCHealth", "UrlClickEvents",
    ];

    /// <summary>
    /// Defender tables with a ReportId, which ties an alert to its event, as of December 2026. IdentityAccountInfo and OAuthAppInfo
    /// have one too, but describe accounts and apps instead of events.
    /// </summary>
    public static readonly HashSet<string> WithReportId =
    [
        "AADSignInEventsBeta", "AADSpnSignInEventsBeta", "CampaignInfo", "CloudAppEvents", "CloudAuditEvents", "CloudDnsEvents", "CloudKeyVaultEvents",
        "CloudPolicyEnforcementEvents", "CloudStorageAggregatedEvents", "DeviceEvents", "DeviceFileCertificateInfo", "DeviceFileEvents", "DeviceImageLoadEvents", "DeviceInfo",
        "DeviceLogonEvents", "DeviceNetworkEvents", "DeviceNetworkInfo", "DeviceProcessEvents", "DeviceRegistryEvents", "EmailAttachmentInfo", "EmailEvents",
        "EmailPostDeliveryEvents", "EmailUrlInfo", "EntraIdSignInEvents", "EntraIdSpnSignInEvents", "FileMaliciousContentInfo", "GraphAPIAuditEvents", "GraphApiAuditEvents",
        "IdentityDirectoryEvents", "IdentityEvents", "IdentityLogonEvents", "IdentityQueryEvents", "MessageEvents", "MessagePostDeliveryEvents", "MessageUrlInfo",
        "UrlClickEvents",
    ];

    /// <summary>
    /// Defender tables without a Timestamp. They describe how something is now, so there is no time to return. The three in
    /// <see cref="WithTimeGenerated"/> have one under another name.
    /// </summary>
    public static readonly HashSet<string> WithoutTime =
    [
        "DeviceBaselineComplianceAssessment", "DeviceBaselineComplianceAssessmentKB", "DeviceBaselineComplianceProfiles", "DeviceTvmBrowserExtensions",
        "DeviceTvmBrowserExtensionsKB", "DeviceTvmCertificateInfo", "DeviceTvmHardwareFirmware", "DeviceTvmInfoGatheringKB", "DeviceTvmSecureConfigurationAssessmentKB",
        "DeviceTvmSoftwareEvidenceBeta", "DeviceTvmSoftwareInventory", "DeviceTvmSoftwareVulnerabilities", "DeviceTvmSoftwareVulnerabilitiesKB", "ExposureGraphEdges",
        "ExposureGraphNodes",
    ];

    /// <summary>From the pages of these tables and https://learn.microsoft.com/azure/sentinel/transition-advanced-hunting-tables.</summary>
    public static readonly HashSet<string> WithTimeGenerated = ["CallActivityEvents", "IdentityInfo", "SOCHealth"];

    /// <summary>
    /// Tables that Microsoft has replaced. A query on one can still run, and then nothing else says that it stopped finding things.
    /// From https://learn.microsoft.com/azure/sentinel/understand-threat-intelligence, the pages of the Defender tables and
    /// https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-changes.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, (string By, string Detail)> Replaced = new Dictionary<string, (string, string)>
    {
        ["ThreatIntelligenceIndicator"] = ("ThreatIntelIndicators", "Microsoft set 31 July 2025 as the last day for new data in the old table, so this may find nothing new. The new one has other columns: https://learn.microsoft.com/azure/sentinel/work-with-stix-objects-indicators."),
        ["AIAgentsInfo"] = ("AgentsInfo", "Microsoft kept the old table until 1 July 2026 and changed the queries in the tenant, so a file with the old name would undo that. The new one has other columns: https://learn.microsoft.com/defender-xdr/advanced-hunting-agentsinfo-table."),
        ["AADSignInEventsBeta"] = ("EntraIdSignInEvents", "Microsoft replaced it on 19 October 2026 and changed the queries in the tenant, so a file with the old name would undo that."),
        ["AADSpnSignInEventsBeta"] = ("EntraIdSpnSignInEvents", "Microsoft replaced it on 19 October 2026 and changed the queries in the tenant, so a file with the old name would undo that."),
    };

    /// <summary>
    /// Functions that only Defender's advanced hunting has, such as
    /// https://learn.microsoft.com/defender-xdr/advanced-hunting-fileprofile-function. Log Analytics refuses a query with one.
    /// </summary>
    public static readonly HashSet<string> HuntingFunctions = ["FileProfile", "DeviceFromIP", "SeenBy", "AssignedIPAddresses"];

    /// <summary>Columns of EmailEvents that a continuous detection cannot use.</summary>
    public static readonly string[] NotContinuousColumns = ["LatestDeliveryAction", "LatestDeliveryLocation"];

    /// <summary>Tables a custom detection can watch continuously. It can only read one of them.</summary>
    public static readonly HashSet<string> Continuous =
    [
        "AlertEvidence", "CloudAppEvents", "DeviceEvents", "DeviceFileCertificateInfo", "DeviceFileEvents", "DeviceImageLoadEvents",
        "DeviceLogonEvents", "DeviceNetworkEvents", "DeviceNetworkInfo", "DeviceInfo", "DeviceProcessEvents", "DeviceRegistryEvents",
        "EmailAttachmentInfo", "EmailEvents", "EmailPostDeliveryEvents", "EmailUrlInfo", "IdentityDirectoryEvents", "IdentityLogonEvents",
        "IdentityQueryEvents", "UrlClickEvents", "ABAPAuditLog_C", "ABAPChangeDocsLog_CL", "AuditLogs", "AWSCloudTrail", "AWSGuardDuty",
        "AzureActivity", "CommonSecurityLog", "GCPAuditLogs", "MicrosoftGraphActivityLogs", "OfficeActivity", "Okta_CL", "OktaV2_CL",
        "ProofpointPOD", "ProofPointTAPClicksPermitted_CL", "ProofPointTAPMessagesDelivered_CL", "SecurityAlert", "SecurityEvent", "SigninLogs",
    ];
}
