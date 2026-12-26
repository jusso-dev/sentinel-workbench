namespace SentinelWorkbench.Kql;

/// <summary>Table lists from Microsoft's custom detection documentation, used for frequency and migration checks.</summary>
public static class KqlTables
{
    /// <summary>Tables that hold Defender XDR data. Rules using them are limited to fixed frequencies.</summary>
    public static readonly HashSet<string> Defender =
    [
        "AlertEvidence", "AlertInfo", "BehaviorEntities", "BehaviorInfo", "CloudAppEvents", "CloudAuditEvents", "CloudProcessEvents",
        "DeviceEvents", "DeviceFileCertificateInfo", "DeviceFileEvents", "DeviceImageLoadEvents", "DeviceInfo", "DeviceLogonEvents",
        "DeviceNetworkEvents", "DeviceNetworkInfo", "DeviceProcessEvents", "DeviceRegistryEvents", "EmailAttachmentInfo", "EmailEvents",
        "EmailPostDeliveryEvents", "EmailUrlInfo", "ExposureGraphEdges", "ExposureGraphNodes", "IdentityDirectoryEvents", "IdentityInfo",
        "IdentityLogonEvents", "IdentityQueryEvents", "UrlClickEvents",
    ];

    /// <summary>Defender tables that describe alerts, behaviours or assets instead of single events, so they have no ReportId.</summary>
    public static readonly HashSet<string> WithoutReportId = ["AlertEvidence", "AlertInfo", "BehaviorEntities", "BehaviorInfo", "ExposureGraphEdges", "ExposureGraphNodes"];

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
