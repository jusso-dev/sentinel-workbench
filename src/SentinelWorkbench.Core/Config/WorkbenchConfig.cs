using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SentinelWorkbench.Common;
using SentinelWorkbench.GitOps;

namespace SentinelWorkbench.Config;

public sealed record WorkspaceSettings(string? SubscriptionId, string? ResourceGroup, string? Name, string? WorkspaceId, string ApiVersion, string PreviewApiVersion)
{
    public bool IsComplete => SubscriptionId is not null && ResourceGroup is not null && Name is not null;

    public string ResourcePath => IsComplete
        ? $"/subscriptions/{Uri.EscapeDataString(SubscriptionId!)}/resourceGroups/{Uri.EscapeDataString(ResourceGroup!)}/providers/Microsoft.OperationalInsights/workspaces/{Uri.EscapeDataString(Name!)}"
        : throw new WorkbenchException(
            "No Sentinel workspace is configured. Set workspace.subscriptionId, workspace.resourceGroup and workspace.name in sentinel-workbench.yaml, " +
            "or the SENTINEL_SUBSCRIPTION_ID, SENTINEL_RESOURCE_GROUP and SENTINEL_WORKSPACE_NAME environment variables.",
            fix: "To create that file, run 'sentinel-workbench gitops init'. If you have one, run this in its folder or pass --config.");
}

/// <summary>Settings from sentinel-workbench.yaml, with environment variables taking priority. It never holds secrets.</summary>
public sealed partial record WorkbenchConfig(
    string RootDirectory,
    string? FilePath,
    string? TenantId,
    WorkspaceSettings Workspace,
    string AuthMode,
    string? ClientId,
    string SentinelPath,
    string DefenderPath,
    IReadOnlyList<RuleSource> Sources)
{
    /// <summary>Branch, tag or commit of the detection library to use. Null means its main branch.</summary>
    public string? LibraryReference { get; init; }

    public const string FileName = "sentinel-workbench.yaml";
    public const string StableApiVersion = "2025-09-01";
    public const string DefaultPreviewApiVersion = "2025-07-01-preview";

    private static readonly Dictionary<string, string[]> KnownKeys = new()
    {
        [""] = ["tenantId", "workspace", "auth", "gitops", "library"],
        ["workspace"] = ["subscriptionId", "resourceGroup", "name", "workspaceId", "apiVersion", "previewApiVersion"],
        ["auth"] = ["mode", "clientId"],
        ["gitops"] = ["sentinelPath", "defenderPath", "sources"],
        ["library"] = ["ref"],
    };

    /// <summary>Uses an explicit path, or searches the current directory and its parents.</summary>
    public static WorkbenchConfig Load(string? explicitPath, string workingDirectory, Func<string, string?> env)
    {
        string? path = null;
        if (explicitPath is not null)
        {
            path = Path.GetFullPath(explicitPath, workingDirectory);
            if (!File.Exists(path))
            {
                throw new WorkbenchException($"Config file not found: {path}");
            }
        }
        else
        {
            for (var directory = new DirectoryInfo(workingDirectory); directory is not null && path is null; directory = directory.Parent)
            {
                var candidate = Path.Combine(directory.FullName, FileName);
                path = File.Exists(candidate) ? candidate : null;
            }
        }

        var root = path is null ? workingDirectory : Path.GetDirectoryName(path)!;
        return Parse(path is null ? "" : File.ReadAllText(path), root, path, env);
    }

    public static WorkbenchConfig Parse(string yaml, string root, string? path, Func<string, string?> env)
    {
        var file = YamlDocument.Parse(yaml, path ?? FileName);
        var document = file.Root;
        foreach (var (section, keys) in KnownKeys)
        {
            if (section.Length > 0 && document[section] is { } given and not JsonObject)
            {
                throw Wrong(section, "must hold 'key: value' pairs, each on a line of its own below it.");
            }

            var node = section.Length == 0 ? document : document.Obj(section);
            foreach (var (key, value) in node ?? [])
            {
                if (!keys.Contains(key))
                {
                    throw new WorkbenchException($"Unknown setting '{(section.Length == 0 ? "" : section + ".")}{key}' in {path ?? FileName}. Expected one of: {string.Join(", ", keys)}.");
                }

                // Without this, a value that YAML takes for a number would be passed over like one that is not there.
                var name = section.Length == 0 ? key : $"{section}/{key}";
                if (value is not null && value.Str() is null && name != "gitops/sources" && !KnownKeys.ContainsKey(name))
                {
                    throw Wrong(name, value is JsonValue ? "must be text. Put the value in quotes." : "must be a single text.");
                }
            }
        }

        WorkbenchException Wrong(string name, string message) => new($"{path ?? FileName}:{file.LineOf(name)}: '{name.Replace('/', '.')}' {message}");

        string? Setting(string variable, params ReadOnlySpan<string> keys) =>
            env(variable) is { Length: > 0 } value ? value : document.Str(keys) is { Length: > 0 } text ? text : null;

        var tenant = Setting("AZURE_TENANT_ID", "tenantId");
        if (tenant is not null && !TenantPattern().IsMatch(tenant))
        {
            throw new WorkbenchException($"tenantId '{tenant}' is not a GUID or domain name.");
        }

        RuleSource[] sources = [RuleSource.Sentinel, RuleSource.Defender];
        if (document.Obj("gitops")?.ContainsKey("sources") == true)
        {
            // With no source there are no rules, and then a pipeline would succeed without ever deploying anything.
            var listed = document.Str("gitops", "sources") is { } one ? [one] : document.Strings("gitops", "sources");
            sources = listed.Count > 0 && listed.Count == (document.Arr("gitops", "sources")?.Count ?? 1)
                ? [.. listed.Select(RuleSources.Parse).Distinct()]
                : throw Wrong("gitops/sources", "must be a list of sentinel, defender or both. Leave it out for both.");
        }

        return new WorkbenchConfig(
            root,
            path,
            tenant,
            new WorkspaceSettings(
                Setting("SENTINEL_SUBSCRIPTION_ID", "workspace", "subscriptionId"),
                Setting("SENTINEL_RESOURCE_GROUP", "workspace", "resourceGroup"),
                Setting("SENTINEL_WORKSPACE_NAME", "workspace", "name"),
                // Up to 0.22.0, "gitops init" wrote zeros here. Without a value it is looked up in Azure.
                Setting("SENTINEL_WORKSPACE_ID", "workspace", "workspaceId") is { } id && id != Guid.Empty.ToString() ? id : null,
                document.Str("workspace", "apiVersion") ?? StableApiVersion,
                document.Str("workspace", "previewApiVersion") ?? DefaultPreviewApiVersion),
            Setting("SENTINEL_WORKBENCH_AUTH", "auth", "mode") ?? "auto",
            Setting("AZURE_CLIENT_ID", "auth", "clientId"),
            RelativePath(document.Str("gitops", "sentinelPath") ?? "detections/sentinel"),
            RelativePath(document.Str("gitops", "defenderPath") ?? "detections/defender"),
            sources)
        {
            LibraryReference = document.Str("library", "ref") is { Length: > 0 } reference ? Library.LibrarySource.CheckReference(reference) : null,
        };
    }

    public string PathFor(RuleSource source) => source == RuleSource.Sentinel ? SentinelPath : DefenderPath;

    /// <summary>True while the file still holds the all-zero GUIDs written by "gitops init".</summary>
    public bool HasPlaceholders =>
        new[] { TenantId, Workspace.SubscriptionId }.Any(v => v == Guid.Empty.ToString());

    private static string RelativePath(string path)
    {
        var normalised = path.Replace('\\', '/').Trim('/');
        if (Path.IsPathRooted(path) || normalised.Length == 0 || normalised.Split('/').Any(p => p is "." or ".." or ""))
        {
            throw new WorkbenchException($"'{path}' must be a folder inside the repository, without '.' or '..'.");
        }

        return normalised;
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9.-]{0,253}$")]
    private static partial Regex TenantPattern();
}
