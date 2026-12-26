using SentinelWorkbench.Common;
using SentinelWorkbench.Config;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.GitOps;

public enum PullOutcome
{
    Created,
    Updated,
    Unchanged,
    KeptLocal,
    OnlyInGit,
}

public sealed record PullResult(PullOutcome Outcome, RuleSource Source, string DisplayName, string File, string? Note = null);

/// <summary>Writes live rules to disk. Files keep their location, so rules can be sorted into subfolders.</summary>
public static class Puller
{
    public static IReadOnlyList<PullResult> Run(WorkbenchConfig config, LiveRules live, bool dryRun)
    {
        var local = RuleRepository.Load(config);
        if (local.Findings.FirstOrDefault(f => f.IsError) is { } problem)
        {
            throw new WorkbenchException($"Fix the existing rule files before pulling, so nothing is overwritten by mistake. {problem.File}:{problem.Line}: {problem.Message}");
        }

        var existing = local.Rules.ToDictionary(r => r.Key);
        var taken = local.Rules.SelectMany(r => new[] { r.File!, r.QueryFile ?? r.File! }).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var results = new List<PullResult>();
        foreach (var rule in live.Rules)
        {
            var document = rule.Document;
            existing.Remove(document.Key, out var current);
            if (current is not null && rule.AutoDisabled)
            {
                results.Add(new(PullOutcome.KeptLocal, document.Source, document.DisplayName, current.File!, "AUTO DISABLED in the tenant. The version in Git was kept."));
                continue;
            }

            if (current is not null && RuleCanonical.AreEqual(current, document))
            {
                results.Add(new(PullOutcome.Unchanged, document.Source, document.DisplayName, current.File!));
                continue;
            }

            var file = current?.File ?? NewPath(config.PathFor(document.Source), document, taken);
            if (!dryRun)
            {
                Write(config.RootDirectory, file, current?.QueryFile, document with { Metadata = current?.Metadata });
            }

            results.Add(new(current is null ? PullOutcome.Created : PullOutcome.Updated, document.Source, document.DisplayName, file,
                !rule.AutoDisabled ? null
                    : document.Source == RuleSource.Sentinel ? "AUTO DISABLED in the tenant. Saved as disabled. The description holds the reason."
                    : "AUTO DISABLED in the tenant. Saved as disabled."));
        }

        results.AddRange(existing.Values.Select(r => new PullResult(PullOutcome.OnlyInGit, r.Source, r.DisplayName, r.File!,
            live.MayHaveMissed(r) ? "Could not be read from the tenant. The file was left alone." : "Not in the tenant. The file was left alone.")));
        return results;
    }

    /// <summary>Writes one rule as a YAML file plus a .kql file beside it, and returns the YAML path.</summary>
    public static string Export(string directory, RuleDocument document)
    {
        var file = NewPath("", document, [.. Directory.Exists(directory) ? Directory.EnumerateFiles(directory).Select(f => Path.GetFileName(f)) : []]);
        Write(directory, file, null, document);
        return Path.Combine(directory, file);
    }

    internal static void Write(string root, string file, string? queryFile, RuleDocument document)
    {
        var yamlPath = Path.Combine(root, file);
        Directory.CreateDirectory(Path.GetDirectoryName(yamlPath)!);
        string? queryName = null;
        if (document.Query is { } query)
        {
            var queryPath = queryFile is null ? Path.ChangeExtension(yamlPath, ".kql") : Path.Combine(root, queryFile);
            Directory.CreateDirectory(Path.GetDirectoryName(queryPath)!);
            File.WriteAllText(queryPath, query.ReplaceLineEndings("\n").TrimEnd() + "\n");
            queryName = Path.GetRelativePath(Path.GetDirectoryName(yamlPath)!, queryPath).Replace('\\', '/');
        }

        File.WriteAllText(yamlPath, document.ToYaml(queryName));
    }

    internal static string NewPath(string folder, RuleDocument document, HashSet<string> taken)
    {
        var slug = RuleRepository.Slug(document.DisplayName) is { Length: > 0 } name ? name : document.Id;
        for (var i = 1; ; i++)
        {
            var file = i == 1 ? slug : $"{slug}-{i}";
            var path = folder.Length == 0 ? file : $"{folder}/{file}";
            if (!taken.Contains(path + ".yaml") && !taken.Contains(path + ".kql"))
            {
                taken.Add(path + ".yaml");
                taken.Add(path + ".kql");
                return path + ".yaml";
            }
        }
    }
}
