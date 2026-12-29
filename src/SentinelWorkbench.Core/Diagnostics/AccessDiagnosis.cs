using System.Net;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Http;

namespace SentinelWorkbench.Diagnostics;

public enum AccessProblem
{
    TokenRejected,
    AzureRbac,
    MissingGraphPermission,
    DefenderRbac,
    EntraRole,
    TenantOrLicence,
}

/// <summary>Explains a 401 or 403 in terms of the permission system that caused it.</summary>
public sealed record AccessDiagnosis(AccessProblem Problem, string Summary, string Fix)
{
    public static AccessDiagnosis? For(ApiException error, string? workspaceScope = null)
    {
        if (!error.IsAccessDenied)
        {
            return null;
        }

        var operation = error.Operation;
        if (operation.Resource != ApiResource.Graph)
        {
            if (error.Status == HttpStatusCode.Unauthorized)
            {
                return new(AccessProblem.TokenRejected,
                    $"{error.Operation.Resource} rejected the access token. This is a sign-in or tenant problem, not a missing role.",
                    "Check that tenantId matches the workspace's tenant, then sign in again.");
            }

            if (operation == Operations.ReadWorkspace)
            {
                // Whoever has a Sentinel role already would be sent in circles by the advice to assign one.
                return new(AccessProblem.AzureRbac,
                    $"Azure RBAC denied {operation.AzureAction}, which is only needed to look up the ID of the workspace.",
                    $"Set workspace.workspaceId in sentinel-workbench.yaml to the Workspace ID, which is on the workspace's Overview page in Azure. Or assign the Azure role '{operation.AzureRole}' on {workspaceScope ?? "the workspace"}.");
            }

            return new(AccessProblem.AzureRbac,
                $"Azure RBAC denied {operation.AzureAction}.",
                $"Assign the Azure role '{operation.AzureRole!.Replace(" or ", "' or '", StringComparison.Ordinal)}' on {workspaceScope ?? "the workspace's resource group"}. " +
                "Defender Unified RBAC and Entra roles do not grant this. New assignments can take up to 10 minutes to apply.");
        }

        var claims = error.Claims;
        var needed = operation.GraphPermissions[0];
        if (claims is not null && !claims.HasAny(operation.GraphPermissions))
        {
            var kind = claims.IsAppOnly ? "application" : "delegated";
            var fix = claims.IsAzureCli && !claims.IsAppOnly
                ? $"The Azure CLI's own app cannot be granted {needed}. Run 'sentinel-workbench auth setup' to create an app registration that asks for it, " +
                  "then 'sentinel-workbench auth login'. Azure roles such as Microsoft Sentinel Contributor do not help here."
                : $"Add the {kind} Graph permission {needed} to app {claims.AppName ?? claims.AppId ?? "(unknown)"} and grant admin consent.";
            return new(AccessProblem.MissingGraphPermission, $"The Graph token does not carry {string.Join(" or ", operation.GraphPermissions)}.", fix);
        }

        if (error.Status == HttpStatusCode.Unauthorized)
        {
            return new(AccessProblem.TokenRejected, "Microsoft Graph rejected the access token.", "Check tenantId, then sign in again.");
        }

        if (operation.DefenderPermission is null)
        {
            return new(AccessProblem.EntraRole,
                $"This tenant does not let {claims?.User ?? "the signed-in user"} {operation.Description}.",
                $"Ask for the Entra role {operation.EntraRoles}, or ask someone who has it to do this step. Azure roles do not grant this.");
        }

        // With the right Defender role and a query over Sentinel's tables, it is the Azure role that is missing.
        var sentinel = operation.SentinelDataRole is { } role ? $" If the query reads Sentinel tables, the Azure role '{role}' on the workspace is needed as well." : "";
        if (claims?.IsAppOnly == true)
        {
            return new(AccessProblem.TenantOrLicence,
                $"The app holds the right Graph permission, but Defender still refused to {operation.Description}.",
                "Check that this tenant has Microsoft Defender XDR provisioned and licensed, and that the workspace is onboarded to the Defender portal." + sentinel);
        }

        return new(AccessProblem.DefenderRbac,
            $"The Graph permission is fine, but {claims?.User ?? "the signed-in user"} lacks a {(sentinel.Length == 0 ? "Defender role" : "role")} to {operation.Description}.",
            $"Assign the Defender Unified RBAC permission '{operation.DefenderPermission}' in the Defender portal, or the Entra role {operation.EntraRoles}. " +
            (sentinel.Length == 0 ? "Azure roles such as Microsoft Sentinel Contributor do not grant this." : "An Azure role alone does not grant this." + sentinel));
    }
}
