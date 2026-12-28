using SentinelWorkbench.Auth;

namespace SentinelWorkbench.Http;

/// <summary>
/// What a call does and exactly which permissions it needs, taken from Microsoft's reference pages. Every API
/// call names its operation, so a 401 or 403 can always be turned into a specific missing role.
/// </summary>
public sealed record ApiOperation(ApiResource Resource, string Description)
{
    /// <summary>Azure RBAC action, checked against the caller's effective permissions.</summary>
    public string? AzureAction { get; init; }

    public string? AzureRole { get; init; }

    /// <summary>Graph permissions, least privileged first. Any one of them is enough.</summary>
    public string[] GraphPermissions { get; init; } = [];

    /// <summary>Defender Unified RBAC permission or Entra role a signed-in user also needs.</summary>
    public string? DefenderPermission { get; init; }

    public string? EntraRoles { get; init; }

    /// <summary>
    /// The Azure role that is needed as well when a query in Defender reads Sentinel's tables. From
    /// https://learn.microsoft.com/defender-xdr/custom-detection-rules#required-permissions-in-microsoft-sentinel and
    /// https://learn.microsoft.com/defender-xdr/advanced-hunting-microsoft-defender#required-roles-and-permissions.
    /// </summary>
    public string? SentinelDataRole { get; init; }

    /// <summary>How long to ask the service to keep working, for one that stops sooner unless it is asked.</summary>
    public TimeSpan? ServerWait { get; init; }

    /// <summary>How long to wait for an answer. A little more than the services' own limits, so that theirs are the ones reported.</summary>
    public TimeSpan Patience { get; init; } = TimeSpan.FromSeconds(200);
}

public static class Operations
{
    private const string DetectionRoles = "Security Administrator (or Security Operator, if Defender for Endpoint RBAC is off)";

    /// <summary>
    /// Only for the ID of the workspace. The Sentinel roles allow "workspaces/*/read", and Microsoft does not say whether that
    /// includes the workspace itself. This one allows everything that ends in "/read":
    /// https://learn.microsoft.com/azure/role-based-access-control/built-in-roles/monitor#log-analytics-reader.
    /// </summary>
    public static readonly ApiOperation ReadWorkspace = new(ApiResource.Arm, "read the Log Analytics workspace")
    {
        AzureAction = "Microsoft.OperationalInsights/workspaces/read",
        AzureRole = "Log Analytics Reader",
    };

    public static readonly ApiOperation ReadPermissions = new(ApiResource.Arm, "read your effective Azure permissions")
    {
        AzureAction = "Microsoft.Authorization/permissions/read",
        AzureRole = "Microsoft Sentinel Reader",
    };

    public static readonly ApiOperation ReadAlertRules = new(ApiResource.Arm, "read Sentinel analytics rules")
    {
        AzureAction = "Microsoft.SecurityInsights/alertRules/read",
        AzureRole = "Microsoft Sentinel Reader",
    };

    public static readonly ApiOperation ReadTemplates = new(ApiResource.Arm, "read the installed Sentinel rule templates")
    {
        AzureAction = "Microsoft.SecurityInsights/contentTemplates/read",
        AzureRole = "Microsoft Sentinel Reader",
    };

    public static readonly ApiOperation ReadAutomationRules = new(ApiResource.Arm, "read Sentinel automation rules")
    {
        AzureAction = "Microsoft.SecurityInsights/automationRules/read",
        AzureRole = "Microsoft Sentinel Reader",
    };

    public static readonly ApiOperation WriteAlertRules = new(ApiResource.Arm, "create or change Sentinel analytics rules")
    {
        AzureAction = "Microsoft.SecurityInsights/alertRules/write",
        AzureRole = "Microsoft Sentinel Contributor",
    };

    public static readonly ApiOperation DeleteAlertRules = new(ApiResource.Arm, "delete Sentinel analytics rules")
    {
        AzureAction = "Microsoft.SecurityInsights/alertRules/delete",
        AzureRole = "Microsoft Sentinel Contributor",
    };

    /// <summary>Three minutes unless asked, and ten at most: https://learn.microsoft.com/azure/azure-monitor/logs/api/timeouts.</summary>
    public static readonly ApiOperation QueryLogs = new(ApiResource.LogAnalytics, "query the Log Analytics workspace")
    {
        ServerWait = TimeSpan.FromMinutes(10),
        Patience = TimeSpan.FromSeconds(620),
        AzureAction = "Microsoft.OperationalInsights/workspaces/query/read",
        AzureRole = "Microsoft Sentinel Reader or Log Analytics Reader",
    };

    public static readonly ApiOperation ReadDetections = new(ApiResource.Graph, "read Defender custom detections")
    {
        GraphPermissions = ["CustomDetection.Read.All", "CustomDetection.ReadWrite.All"],
        DefenderPermission = "Security data basics (Read)",
        EntraRoles = "Security Reader",
    };

    public static readonly ApiOperation WriteDetections = new(ApiResource.Graph, "create or change Defender custom detections")
    {
        GraphPermissions = ["CustomDetection.ReadWrite.All"],
        DefenderPermission = "Detection tuning (Manage)",
        SentinelDataRole = "Microsoft Sentinel Contributor",
        EntraRoles = DetectionRoles,
    };

    public static readonly ApiOperation ReadIncidents = new(ApiResource.Graph, "read unified incidents")
    {
        GraphPermissions = ["SecurityIncident.Read.All", "SecurityIncident.ReadWrite.All"],
        DefenderPermission = "Security data basics (Read)",
        EntraRoles = "Security Reader",
    };

    public static readonly ApiOperation WriteIncidents = new(ApiResource.Graph, "update unified incidents")
    {
        GraphPermissions = ["SecurityIncident.ReadWrite.All"],
        DefenderPermission = "Alerts (Manage)",
        EntraRoles = "Security Operator",
    };

    public static readonly ApiOperation ReadAlerts = new(ApiResource.Graph, "read alerts")
    {
        GraphPermissions = ["SecurityAlert.Read.All", "SecurityAlert.ReadWrite.All"],
        DefenderPermission = "Security data basics (Read)",
        EntraRoles = "Security Reader",
    };

    public static readonly ApiOperation Hunt = new(ApiResource.Graph, "run advanced hunting queries")
    {
        GraphPermissions = ["ThreatHunting.Read.All", "ThreatHunting.ReadWrite.All"],
        SentinelDataRole = "Microsoft Sentinel Reader",
        DefenderPermission = "Security data basics (Read)",
        EntraRoles = "Security Reader",
    };

    public static readonly ApiOperation ReadApps = new(ApiResource.Graph, "read app registrations")
    {
        GraphPermissions = ["Application.Read.All", "Application.ReadWrite.All"],
        EntraRoles = "Application Developer",
    };

    public static readonly ApiOperation WriteApps = new(ApiResource.Graph, "create or change an app registration")
    {
        GraphPermissions = ["Application.ReadWrite.All"],
        EntraRoles = "Application Developer",
    };
}
