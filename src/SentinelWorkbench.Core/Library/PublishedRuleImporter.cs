using SentinelWorkbench.Common;
using SentinelWorkbench.Config;
using SentinelWorkbench.GitOps;

namespace SentinelWorkbench.Library;

public enum RuleImportOutcome
{
    New,
    Unchanged,

    /// <summary>Already here with differences, so it is left alone unless overwriting is asked for.</summary>
    Kept,
    Overwrite,

    /// <summary>A rule that cannot be used. The note says why.</summary>
    Skipped,

    /// <summary>The file holds something other than a rule.</summary>
    NotARule,
}

/// <param name="Input">The file it was read from.</param>
/// <param name="Notes">What to know before turning the rule on.</param>
public sealed record RuleImport(string Input, RuleImportOutcome Outcome, string? File, IReadOnlyList<string> Notes, IReadOnlyList<FieldChange> Fields)
{
    internal RuleDocument? Document { get; init; }

    internal RuleDocument? Current { get; init; }
}

/// <summary>Saves rules in Microsoft's published format as files this tool can deploy. It only reads and writes local files.</summary>
public sealed class PublishedRuleImporter
{
    private readonly WorkbenchConfig _config;
    private readonly RuleFiles _files;
    private readonly Dictionary<string, RuleDocument> _rules;

    public PublishedRuleImporter(WorkbenchConfig config)
    {
        if (!config.Sources.Contains(RuleSource.Sentinel))
        {
            throw new WorkbenchException("These are Sentinel rules, and gitops.sources in the config leaves out sentinel, so they would never be deployed.");
        }

        var local = RuleRepository.Load(config);
        if (local.Findings.FirstOrDefault(f => f.IsError) is { } problem)
        {
            throw new WorkbenchException($"Fix the existing rule files first, so nothing is duplicated or overwritten by mistake. {problem.File}:{problem.Line}: {problem.Message}");
        }

        _config = config;
        _files = new RuleFiles(config);
        _rules = local.Rules.ToDictionary(r => r.Key);
    }

    /// <param name="inputs">Files, or folders to search for .yaml files.</param>
    public IReadOnlyList<RuleImport> Plan(IEnumerable<string> inputs, string workingDirectory, bool enable, bool overwrite)
    {
        var results = new List<RuleImport>();
        var seen = new Dictionary<string, string>();
        foreach (var input in inputs)
        {
            var full = Path.GetFullPath(input, workingDirectory);
            var isFolder = Directory.Exists(full);
            if (!isFolder && !File.Exists(full))
            {
                throw new WorkbenchException($"Not found: {input}");
            }

            List<FileInfo> files = isFolder
                ? [.. new DirectoryInfo(full).EnumerateFiles("*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 })
                    .Where(f => f.Extension.ToLowerInvariant() is ".yaml" or ".yml").OrderBy(f => f.FullName, StringComparer.Ordinal)]
                : [new FileInfo(full)];
            var read = RuleRepository.ReadAll(files, isFolder ? full : null);
            for (var i = 0; i < files.Count; i++)
            {
                read[i].Error?.Throw();
                var name = isFolder ? Path.GetRelativePath(workingDirectory, files[i].FullName).Replace('\\', '/') : input;
                results.Add(read[i].Text is { } text ? One(name, text, seen, enable, overwrite) : new(name, RuleImportOutcome.Skipped, null, [read[i].Refused!.Value is { Line: 1 } first ? first.Message : $"Line {read[i].Refused!.Value.Line}: {read[i].Refused!.Value.Message}"], []));
            }
        }

        return results;
    }

    public void Write(RuleImport import)
    {
        if (import is { Outcome: RuleImportOutcome.New or RuleImportOutcome.Overwrite, Document: { } document })
        {
            Puller.Write(_config.RootDirectory, import.File!, import.Current is null ? null : _files.ForQuery(import.Current, document), document);
        }
    }

    private RuleImport One(string name, string text, Dictionary<string, string> seen, bool enable, bool overwrite)
    {
        RuleDocument document;
        try
        {
            var file = YamlDocument.Parse(text, name).Root;
            if (file.ContainsKey("apiVersion"))
            {
                return new(name, RuleImportOutcome.NotARule, null, ["It is already in this tool's format."], []);
            }

            if (PublishedRule.NotARule(file) is { } reason)
            {
                return new(name, RuleImportOutcome.NotARule, null, [reason], []);
            }

            document = PublishedRule.Convert(file);
        }
        catch (WorkbenchException ex)
        {
            return Skip(ex.Message.StartsWith(name + ":", StringComparison.Ordinal) ? ex.Message[(name.Length + 1)..].Trim() : ex.Message);
        }

        var findings = RuleValidator.Validate(document);
        if (findings.Where(f => f.IsError).Select(f => f.Message).Distinct().ToList() is { Count: > 0 } errors)
        {
            return Skip([.. errors]);
        }

        if (!seen.TryAdd(document.Key, name))
        {
            return Skip($"It has the same ID as {seen[document.Key]}.");
        }

        List<string> notes = [.. findings.Select(f => f.Message)];
        if (document.Metadata.Strings("needsData") is { Count: > 0 } tables)
        {
            notes.Insert(0, $"Needs data in {string.Join(", ", tables)}.");
        }

        if (!_rules.TryGetValue(document.Key, out var local))
        {
            document.Body["enabled"] = enable;
            return new(name, RuleImportOutcome.New, _files.ForNewRule(_config.PathFor(RuleSource.Sentinel), document), notes, []) { Document = document };
        }

        // Whether a rule is on is this team's decision, so importing it again never changes that.
        document.Body["enabled"] = local.IsEnabled;
        var fields = RuleCanonical.Compare(local, document);
        return fields.Count == 0 ? new(name, RuleImportOutcome.Unchanged, local.File, [], [])
            : overwrite ? new(name, RuleImportOutcome.Overwrite, local.File, notes, fields) { Document = document, Current = local }
            : new(name, RuleImportOutcome.Kept, local.File, ["This rule is already here and is different, so it was left alone. Use --overwrite to replace it."], fields);

        RuleImport Skip(params string[] reasons) => new(name, RuleImportOutcome.Skipped, null, reasons, []);
    }
}
