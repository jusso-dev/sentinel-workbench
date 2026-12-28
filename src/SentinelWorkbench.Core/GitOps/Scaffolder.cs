using SentinelWorkbench.Common;
using SentinelWorkbench.Config;

namespace SentinelWorkbench.GitOps;

public sealed record ScaffoldFile(string Path, string Content);

public sealed record ScaffoldResult(string Path, bool Written);

/// <summary>
/// Lays out a new detection repository with its pipelines. Existing files are kept unless forced, and the settings are kept even
/// then, because forcing is how the pipelines are brought up to date.
/// </summary>
public static class Scaffolder
{
    public static readonly string[] Providers = ["github", "azdo", "both"];

    public static IReadOnlyList<ScaffoldFile> Files(string provider, string config, Func<string, string> template)
    {
        if (!Providers.Contains(provider))
        {
            throw new WorkbenchException($"Unknown provider '{provider}'. Use one of: {string.Join(", ", Providers)}.");
        }

        var files = new List<ScaffoldFile>
        {
            new(WorkbenchConfig.FileName, config),
            new("detections/sentinel/.gitkeep", ""),
            new("detections/defender/.gitkeep", ""),
        };
        if (provider is "github" or "both")
        {
            files.Add(new(".github/workflows/sentinel-plan.yml", template("github-actions/sentinel-plan.yml")));
            files.Add(new(".github/workflows/sentinel-apply.yml", template("github-actions/sentinel-apply.yml")));
        }

        if (provider is "azdo" or "both")
        {
            files.Add(new(".azure-pipelines/sentinel-plan.yml", template("azure-devops/sentinel-plan.yml")));
            files.Add(new(".azure-pipelines/sentinel-apply.yml", template("azure-devops/sentinel-apply.yml")));
        }

        return files;
    }

    public static string ConfigTemplate(string? tenantId, string? subscriptionId, string? resourceGroup, string? workspace, string? workspaceId, string? clientId = null)
    {
        var none = Guid.Empty.ToString();
        string Value(string? value, string fallback) => value is { Length: > 0 } ? System.Text.Json.Nodes.JsonValue.Create(value).ToText() : fallback;
        return $"""
            # Settings for sentinel-workbench. This file holds no secrets and is safe to commit.
            tenantId: {Value(tenantId, none)}

            workspace:
              subscriptionId: {Value(subscriptionId, none)}
              resourceGroup: {Value(resourceGroup, "my-resource-group")}
              name: {Value(workspace, "my-sentinel-workspace")}
              {(workspaceId is { Length: > 0 } ? $"workspaceId: {Value(workspaceId, "")}" : "# Queries find the Workspace ID by themselves. Set workspaceId only if you may query the workspace but not read it in Azure.")}

            auth:
              # auto, azure-cli, browser, device-code, client-secret or oidc
              mode: auto
              {(clientId is { Length: > 0 } ? $"clientId: {Value(clientId, "")}" : "# Defender data also needs clientId. 'sentinel-workbench auth setup' creates the app and sets it.")}

            gitops:
              sentinelPath: detections/sentinel
              defenderPath: detections/defender
              # Remove a source if you do not manage it in this repository.
              sources:
                - sentinel
                - defender

            """.ReplaceLineEndings("\n");
    }

    public static IReadOnlyList<ScaffoldResult> Write(string directory, IEnumerable<ScaffoldFile> files, bool force)
    {
        var results = new List<ScaffoldResult>();
        foreach (var file in files)
        {
            var path = Path.Combine(directory, file.Path);
            var write = !File.Exists(path) || (force && file.Path != WorkbenchConfig.FileName);
            if (write)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllText(path, file.Content);
            }

            results.Add(new(file.Path, write));
        }

        return results;
    }
}
