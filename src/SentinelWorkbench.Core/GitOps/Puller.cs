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
    /// <param name="uncommitted">Files to leave alone, because replacing them would lose work for good. None when left out.</param>
    public static IReadOnlyList<PullResult> Run(WorkbenchConfig config, LiveRules live, bool dryRun, UncommittedFiles? uncommitted = null)
    {
        var local = RuleRepository.Load(config);
        if (local.Findings.FirstOrDefault(f => f.IsError) is { } problem)
        {
            throw new WorkbenchException($"Fix the existing rule files before pulling, so nothing is overwritten by mistake. {problem.File}:{problem.Line}: {problem.Message}");
        }

        var existing = local.Rules.ToDictionary(r => r.Key);
        var files = new RuleFiles(config);
        var results = new List<PullResult>();
        foreach (var rule in live.Rules)
        {
            var document = rule.Document;
            existing.Remove(document.Key, out var current);
            if (current is not null && live.PreviewRulesUnread is not null)
            {
                // They are missing because they could not be read, so what the file has stays.
                document = document.WithSettingsOf(current, document.PreviewSettings);
            }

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

            if (current is not null && uncommitted?.ReasonToKeep(current) is { } reason)
            {
                results.Add(new(PullOutcome.KeptLocal, document.Source, document.DisplayName, current.File!, reason));
                continue;
            }

            var file = current?.File ?? files.ForNewRule(config.PathFor(document.Source), document);
            var queryFile = current is null ? null : files.ForQuery(current, document);
            if (!dryRun)
            {
                Write(config.RootDirectory, file, queryFile, document with { Metadata = current?.Metadata });
            }

            string? note = null;
            if (rule.AutoDisabled)
            {
                note = "AUTO DISABLED in the tenant. Saved as disabled." + (document.Source == RuleSource.Sentinel ? " The description holds the reason." : "");
            }
            else if (current?.QueryFile is { } shared && queryFile is not null && queryFile != shared)
            {
                note = $"Its query file is shared with another rule, so its new query was saved as {queryFile}.";
            }

            results.Add(new(current is null ? PullOutcome.Created : PullOutcome.Updated, document.Source, document.DisplayName, file, note));
        }

        results.AddRange(existing.Values.Select(r => new PullResult(PullOutcome.OnlyInGit, r.Source, r.DisplayName, r.File!,
            live.MayHaveMissed(r) ? "Could not be read from the tenant. The file was left alone." : "Not in the tenant. The file was left alone.")));
        return results;
    }

    /// <summary>Writes one rule as a YAML file plus a .kql file beside it, and returns the YAML path.</summary>
    public static string Export(string directory, RuleDocument document)
    {
        var file = new RuleFiles(directory).ForNewRule("", document);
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
}
