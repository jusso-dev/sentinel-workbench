using System.Text.RegularExpressions;
using SentinelWorkbench.Common;
using SentinelWorkbench.Config;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Kql;
using SentinelWorkbench.Output;

namespace SentinelWorkbench.Library;

public enum LibraryOutcome
{
    /// <summary>Not in this repository yet.</summary>
    New,

    /// <summary>The library has a newer version, and the local file was not edited.</summary>
    Update,

    Unchanged,

    /// <summary>The local file was edited, so it is left alone unless overwriting is asked for.</summary>
    Edited,

    /// <summary>The local file was edited and will be replaced, because overwriting was asked for.</summary>
    Overwrite,

    /// <summary>Not imported. The note says why.</summary>
    Skipped,
}

/// <param name="Target">Null for a hunting query, which is saved for people to run and is never deployed.</param>
/// <param name="Fields">How the library's version differs from the local file.</param>
public sealed record LibraryChange(LibraryItem Item, RuleSource? Target, LibraryOutcome Outcome, string? File, string? Note, IReadOnlyList<FieldChange> Fields)
{
    internal RuleDocument? Document { get; init; }

    /// <summary>The rule as it is in the repository now, or null when it is new.</summary>
    internal RuleDocument? Current { get; init; }

    internal string? Text { get; init; }

    /// <summary>True when the file would hold a rule that is switched on.</summary>
    public bool Enabled => Document is not null && LibraryImporter.IsEnabled(Document);

    public bool Writes => Outcome is LibraryOutcome.New or LibraryOutcome.Update or LibraryOutcome.Overwrite;
}

/// <param name="Enable">Turn on rules the library calls production. Others always start disabled.</param>
/// <param name="Overwrite">Replace files that were edited locally or did not come from the library.</param>
public sealed record LibraryImportOptions(bool Enable = false, bool Overwrite = false);

/// <summary>
/// Puts library content into the Git repository, and keeps it up to date. It only ever writes local files. Getting a rule
/// into a tenant still takes a commit and "gitops apply".
/// </summary>
public sealed partial class LibraryImporter
{
    private const string RuleFolder = "library";
    private const string HuntingFolder = "hunting";
    private readonly WorkbenchConfig _config;
    private readonly LibrarySnapshot _library;
    private readonly Dictionary<string, RuleDocument> _rules;
    private readonly Dictionary<string, HuntingFile> _hunting;
    private readonly RuleFiles _files;
    private readonly HashSet<string> _taken;

    private sealed record HuntingFile(string Path, string? Fingerprint, string Query);

    public LibraryImporter(WorkbenchConfig config, LibrarySnapshot library)
    {
        var local = RuleRepository.Load(config);
        if (local.Findings.FirstOrDefault(f => f.IsError) is { } problem)
        {
            throw new WorkbenchException($"Fix the existing rule files first, so nothing is duplicated or overwritten by mistake. {problem.File}:{problem.Line}: {problem.Message}");
        }

        _config = config;
        _library = library;
        _rules = local.Rules.ToDictionary(r => r.Key);
        _hunting = ReadHunting(config.RootDirectory);
        _files = new RuleFiles(config);
        _taken = _hunting.Values.Select(h => h.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    /// <param name="targets">Where rules should run. A rule that does not support any of them is skipped with a note.</param>
    public IReadOnlyList<LibraryChange> Plan(IEnumerable<LibraryItem> items, IReadOnlyList<RuleSource> targets, LibraryImportOptions options)
    {
        var changes = new List<LibraryChange>();
        foreach (var item in items)
        {
            if (item.Kind == LibraryKind.Hunting)
            {
                changes.Add(Hunting(item, options));
                continue;
            }

            var supported = targets.Where(item.Targets.Contains).ToList();
            if (supported.Count == 0)
            {
                changes.Add(new(item, targets.FirstOrDefault(), LibraryOutcome.Skipped, null, $"It is only written for {string.Join(" and ", item.Targets.Select(t => t.Key()))}.", []));
            }

            changes.AddRange(supported.Select(target => Rule(item, target, options)));
        }

        return changes;
    }

    /// <summary>Everything that was imported before, compared with the library as it is now.</summary>
    public IReadOnlyList<LibraryChange> PlanUpdates(LibraryImportOptions options)
    {
        var changes = new List<LibraryChange>();
        foreach (var item in _library.Items)
        {
            if (item.Kind == LibraryKind.Hunting)
            {
                if (_hunting.ContainsKey(item.Id))
                {
                    changes.Add(Hunting(item, options));
                }

                continue;
            }

            changes.AddRange(Enum.GetValues<RuleSource>().Where(target => FromLibrary(_rules.GetValueOrDefault(Key(item, target)))).Select(target => Rule(item, target, options)));
        }

        return changes;
    }

    /// <summary>Imported files whose detection is no longer in the library. They are kept.</summary>
    public IReadOnlyList<string> Withdrawn()
    {
        var ids = _library.Items.Select(i => i.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return [.. _rules.Values.Where(r => FromLibrary(r) && !ids.Contains(r.Id)).Select(r => r.File!).Concat(_hunting.Where(h => !ids.Contains(h.Key)).Select(h => h.Value.Path)).Order(StringComparer.Ordinal)];
    }

    /// <summary>State of one item for one target, without planning a write. Null when it is not in the repository.</summary>
    public LibraryChange? Local(LibraryItem item, RuleSource? target) => target is { } source
        ? _rules.ContainsKey(Key(item, source)) ? Rule(item, source, new()) : null
        : _hunting.ContainsKey(item.Id) ? Hunting(item, new()) : null;

    public void Write(LibraryChange change)
    {
        if (!change.Writes)
        {
            return;
        }

        if (change.Document is { } document)
        {
            Puller.Write(_config.RootDirectory, change.File!, change.Current is null ? null : _files.ForQuery(change.Current, document), document);
            return;
        }

        var path = Path.Combine(_config.RootDirectory, change.File!);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, change.Text);
    }

    private static string Key(LibraryItem item, RuleSource target) => new RuleDocument(target, item.Id, null, []).Key;

    private static bool FromLibrary(RuleDocument? rule) => rule?.Metadata.Str("library") == LibrarySource.Name;

    private LibraryChange Rule(LibraryItem item, RuleSource target, LibraryImportOptions options)
    {
        var (document, dropped) = LibraryConverter.Convert(item, target, _library.Commit);
        var note = dropped.Count == 0 ? null : $"Defender has no place for {string.Join(", ", dropped)}, so {(dropped.Count == 1 ? "it is" : "they are")} left out.";
        if (RuleValidator.Validate(document).FirstOrDefault(f => f.IsError) is { } error)
        {
            return new(item, target, LibraryOutcome.Skipped, null, $"It does not pass validation: {error.Message}", []);
        }

        if (_rules.GetValueOrDefault(document.Key) is not { } local)
        {
            if (options.Enable && item.Status == LibraryItem.Production)
            {
                SetEnabled(document, true);
            }

            var file = _files.ForNewRule($"{_config.PathFor(target)}/{RuleFolder}", document);
            return new(item, target, LibraryOutcome.New, file, note, []) { Document = document };
        }

        // Whether the rule is on is this team's decision, so an update never changes it.
        SetEnabled(document, IsEnabled(local));
        var fields = RuleCanonical.Compare(local, document);
        var edited = !FromLibrary(local) || LibraryConverter.Fingerprint(local) != local.Metadata.Str("fingerprint");
        var outcome = fields.Count == 0 ? LibraryOutcome.Unchanged : !edited ? LibraryOutcome.Update : options.Overwrite ? LibraryOutcome.Overwrite : LibraryOutcome.Edited;
        return new(item, target, outcome, local.File, outcome != LibraryOutcome.Edited ? note
            : FromLibrary(local) ? "Edited here, so it was left alone." : "This rule is already here and did not come from the library, so it was left alone.", fields)
        {
            Document = document,
            Current = local,
        };
    }

    internal static bool IsEnabled(RuleDocument rule) => rule.Source == RuleSource.Sentinel ? rule.Body.Bool("enabled") != false : rule.Body.Str("status") == Defender.DetectionRule.Enabled;

    private static void SetEnabled(RuleDocument rule, bool enabled)
    {
        if (rule.Source == RuleSource.Sentinel)
        {
            rule.Body["enabled"] = enabled;
        }
        else
        {
            rule.Body["status"] = enabled ? Defender.DetectionRule.Enabled : Defender.DetectionRule.Disabled;
        }
    }

    private LibraryChange Hunting(LibraryItem item, LibraryImportOptions options)
    {
        if (KqlAnalysis.Run(item.Query).Issues.FirstOrDefault(i => i.IsError) is { } error)
        {
            return new(item, null, LibraryOutcome.Skipped, null, $"Its query is broken. Line {error.Line}: {error.Message}", []);
        }

        var text = HuntingText(item);
        if (!_hunting.TryGetValue(item.Id, out var local))
        {
            var slug = RuleRepository.Slug(item.Name) is { Length: > 0 } name ? name : item.Id;
            var path = $"{HuntingFolder}/{slug}.kql";
            for (var i = 2; !_taken.Add(path) || File.Exists(Path.Combine(_config.RootDirectory, path)); i++)
            {
                path = $"{HuntingFolder}/{slug}-{i}.kql";
            }

            return new(item, null, LibraryOutcome.New, path, null, []) { Text = text };
        }

        var same = RuleCanonical.NormaliseQuery(local.Query) == RuleCanonical.NormaliseQuery(item.Query);
        var edited = LibraryConverter.Fingerprint(RuleCanonical.NormaliseQuery(local.Query)) != local.Fingerprint;
        var outcome = same ? LibraryOutcome.Unchanged : !edited ? LibraryOutcome.Update : options.Overwrite ? LibraryOutcome.Overwrite : LibraryOutcome.Edited;
        return new(item, null, outcome, local.Path, outcome == LibraryOutcome.Edited ? "Edited here, so it was left alone." : null, same ? [] : [new("query", local.Query, item.Query)]) { Text = text };
    }

    /// <summary>A plain .kql file. The comments say what it is for, and let a later update find it again.</summary>
    private string HuntingText(LibraryItem item)
    {
        var header = new List<string> { item.Name, item.Description };
        void Add(string label, IEnumerable<string> values)
        {
            if (string.Join(", ", values) is { Length: > 0 } text)
            {
                header.Add($"{label}: {text}");
            }
        }

        Add("MITRE ATT&CK", item.Tactics.Concat(item.Techniques));
        Add("ISM controls", item.IsmControls);
        Add("Advisories", item.Advisories);
        Add("False positives", item.FalsePositives);
        Add("References", item.References);
        Add("Source", [$"{LibrarySource.Repository} {item.Path}{(_library.Commit is null ? "" : $" at {_library.Commit}")}"]);
        header.Add($"Library ID: {item.Id}");
        header.Add($"Fingerprint: {LibraryConverter.Fingerprint(RuleCanonical.NormaliseQuery(item.Query))}");
        return string.Join('\n', header.Where(h => h.Length > 0).Select(h => "// " + Output.Text.Printable(h))) + "\n\n" + item.Query + "\n";
    }

    private static Dictionary<string, HuntingFile> ReadHunting(string root)
    {
        var files = new Dictionary<string, HuntingFile>(StringComparer.OrdinalIgnoreCase);
        var folder = Path.Combine(root, HuntingFolder);
        if (!Directory.Exists(folder))
        {
            return files;
        }

        foreach (var file in Directory.EnumerateFiles(folder, "*.kql", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint }).Order(StringComparer.Ordinal))
        {
            var text = File.ReadAllText(file).ReplaceLineEndings("\n");
            var header = string.Join('\n', text.Split('\n').TakeWhile(l => l.StartsWith("//", StringComparison.Ordinal)));
            if (IdLine().Match(header) is { Success: true } id)
            {
                files.TryAdd(id.Groups[1].Value, new(
                    Path.GetRelativePath(root, file).Replace('\\', '/'),
                    FingerprintLine().Match(header) is { Success: true } match ? match.Groups[1].Value : null,
                    text[header.Length..].Trim('\n')));
            }
        }

        return files;
    }

    [GeneratedRegex(@"^// Library ID: ([0-9a-f-]{36})$", RegexOptions.Multiline)]
    private static partial Regex IdLine();

    [GeneratedRegex(@"^// Fingerprint: ([0-9a-f]{16})$", RegexOptions.Multiline)]
    private static partial Regex FingerprintLine();
}
