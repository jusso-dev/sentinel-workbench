using System.IO.Enumeration;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SentinelWorkbench.Common;
using SentinelWorkbench.Config;

namespace SentinelWorkbench.GitOps;

public sealed record Finding(bool IsError, string File, int Line, string Message);

public sealed record RuleSet(IReadOnlyList<RuleDocument> Rules, IReadOnlyList<Finding> Findings)
{
    public bool HasErrors => Findings.Any(f => f.IsError);
}

/// <summary>
/// Loads rule files. It works on a set of in-memory files, so the same code reads the working tree and an older
/// Git revision, and a rule can never refer to a file outside the detection folders.
/// </summary>
public static partial class RuleRepository
{
    private const int FilesAtOnce = 16;

    public static Dictionary<string, string> ReadFiles(WorkbenchConfig config, List<Finding> findings)
    {
        var files = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var source in config.Sources)
        {
            var folder = Path.Combine(config.RootDirectory, config.PathFor(source));
            if (LinkIn(config.RootDirectory, config.PathFor(source)) is { } link)
            {
                findings.Add(new(true, link, 1, LinkedFolder));
                continue;
            }

            if (!Directory.Exists(folder))
            {
                continue;
            }

            var (found, links) = Find(folder, IsRuleFile);
            findings.AddRange(links.Select(l => new Finding(true, Path.GetRelativePath(config.RootDirectory, l.FullName).Replace('\\', '/'), 1, LinkedFolder)));
            var read = ReadAll(found, folder);
            for (var i = 0; i < found.Count; i++)
            {
                read[i].Error?.Throw();
                var path = Path.GetRelativePath(config.RootDirectory, found[i].FullName).Replace('\\', '/');
                if (read[i].Text is { } text)
                {
                    files[path] = text;
                }
                else
                {
                    findings.Add(new(true, path, read[i].Refused!.Value.Line, read[i].Refused!.Value.Message));
                }
            }
        }

        return files;
    }

    /// <summary>
    /// The first folder on the way to a detection folder that is a link, or null. Such a link can lead to any folder of the machine,
    /// although the path in the settings stays inside the repository.
    /// </summary>
    private static string? LinkIn(string root, string path)
    {
        var parts = path.Split('/');
        return Enumerable.Range(1, parts.Length).Select(n => string.Join('/', parts.Take(n))).FirstOrDefault(p => new DirectoryInfo(Path.Combine(root, p)).LinkTarget is not null);
    }

    internal const string LinkedFolder = "This is a link to another folder. Symbolic links are not allowed for rules, so nothing in it was read.";

    /// <summary>
    /// Finds files in a folder and below it, hidden ones too. It never goes into a link: two that lead back to their own folder
    /// double the work at each level, so a pull request could keep a pipeline busy until it is stopped.
    /// </summary>
    internal static (List<FileInfo> Files, List<DirectoryInfo> Links) Find(string folder, Func<string, bool> wanted)
    {
        static bool IsLink(ref FileSystemEntry entry) => entry.Attributes.HasFlag(FileAttributes.ReparsePoint) && entry.ToFileSystemInfo().LinkTarget is not null;
        var found = new FileSystemEnumerable<FileSystemInfo>(folder, (ref FileSystemEntry entry) => entry.ToFileSystemInfo(), new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 })
        {
            ShouldRecursePredicate = (ref FileSystemEntry entry) => !IsLink(ref entry),
            ShouldIncludePredicate = (ref FileSystemEntry entry) => entry.IsDirectory ? IsLink(ref entry) : wanted(entry.FileName.ToString()),
        }.ToList();
        return ([.. found.OfType<FileInfo>()], [.. found.OfType<DirectoryInfo>().OrderBy(d => d.FullName, StringComparer.Ordinal)]);
    }

    /// <summary>Reads files side by side. Security software scans each one as it is opened, which can take longer than all the other work together.</summary>
    /// <param name="folder">The folder they were found in, or null for a file that was named directly.</param>
    internal static (string? Text, (int Line, string Message)? Refused, ExceptionDispatchInfo? Error)[] ReadAll(IReadOnlyList<FileInfo> files, string? folder)
    {
        var read = new (string? Text, (int Line, string Message)? Refused, ExceptionDispatchInfo? Error)[files.Count];
        Parallel.For(0, files.Count, new ParallelOptions { MaxDegreeOfParallelism = FilesAtOnce }, i =>
        {
            try
            {
                read[i] = Refusal(files[i], folder) is { } reason ? (null, (1, reason), null) : (TextFile.Read(files[i].FullName), null, null);
            }
            catch (NotUtf8Exception ex)
            {
                read[i].Refused = (ex.Line, NotUtf8Exception.Explanation);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                read[i].Error = ExceptionDispatchInfo.Capture(ex);
            }
        });
        return read;
    }

    /// <summary>
    /// Says when a folder for rules does not exist. A path that is spelt wrong gives no rules, and then a pipeline succeeds
    /// without ever deploying one.
    /// </summary>
    public static IReadOnlyList<string> MissingFolders(WorkbenchConfig config) =>
    [
        .. config.Sources.Where(s => !Directory.Exists(Path.Combine(config.RootDirectory, config.PathFor(s))))
            .Select(s => $"There is no folder '{config.PathFor(s)}', so no {(s == RuleSource.Sentinel ? "Sentinel" : "Defender")} rules are read. Check gitops.{s.Key()}Path in {WorkbenchConfig.FileName}, or leave {s.Key()} out of gitops.sources."),
    ];

    public static bool IsRuleFile(string name) =>
        name.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".yml", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".kql", StringComparison.OrdinalIgnoreCase);

    public static RuleSet Load(WorkbenchConfig config)
    {
        var findings = new List<Finding>();
        var files = ReadFiles(config, findings);
        return Load(files, config, findings);
    }

    public static RuleSet Load(IReadOnlyDictionary<string, string> files, WorkbenchConfig config, List<Finding>? findings = null)
    {
        findings ??= [];
        var rules = new List<RuleDocument>();
        var usedQueries = new HashSet<string>(StringComparer.Ordinal);
        foreach (var source in config.Sources)
        {
            var prefix = config.PathFor(source) + "/";
            foreach (var (path, text) in files.Where(f => f.Key.StartsWith(prefix, StringComparison.Ordinal)).OrderBy(f => f.Key, StringComparer.Ordinal))
            {
                if (path.EndsWith(".kql", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                try
                {
                    var rule = Read(source, path, YamlDocument.Parse(text, path), files.GetValueOrDefault);
                    rules.Add(rule);
                    if (rule.QueryFile is { } query)
                    {
                        usedQueries.Add(query);
                    }
                }
                catch (WorkbenchException ex)
                {
                    findings.Add(ToFinding(ex, path, path));
                }
            }

            foreach (var path in files.Keys.Where(k => k.StartsWith(prefix, StringComparison.Ordinal) && k.EndsWith(".kql", StringComparison.OrdinalIgnoreCase) && !usedQueries.Contains(k)))
            {
                findings.Add(new(false, path, 1, "No rule uses this query file."));
            }
        }

        foreach (var group in rules.GroupBy(r => r.Key).Where(g => g.Count() > 1))
        {
            foreach (var rule in group.Skip(1))
            {
                findings.Add(new(true, rule.File!, rule.Yaml!.LineOf("id"), $"The ID '{rule.Id}' is already used by {group.First().File}."));
            }
        }

        return new RuleSet(rules, findings);
    }

    /// <summary>
    /// Reads one rule file named on the command line. A rule in a detection folder follows the same rules as "gitops",
    /// so its query may be in another detection folder. Elsewhere, the query must be in the rule's own folder or below it.
    /// </summary>
    /// <param name="source">What the command works with, or null to go by the file itself.</param>
    /// <returns>Null when the file cannot be used. The reason is then in <paramref name="findings"/>.</returns>
    public static RuleDocument? ReadSingle(string file, string workingDirectory, WorkbenchConfig config, RuleSource? source, List<Finding> findings)
    {
        var info = new FileInfo(Path.GetFullPath(file, workingDirectory));
        if (!info.Exists)
        {
            findings.Add(new(true, file, 1, "The file was not found."));
            return null;
        }

        var path = Path.GetRelativePath(config.RootDirectory, info.FullName).Replace('\\', '/');
        var home = FolderOf(path);
        var root = home is null ? info.DirectoryName! : config.RootDirectory;
        path = home is null ? info.Name : path;
        try
        {
            if (Refusal(info, FolderPath(home)) is { } reason)
            {
                throw new WorkbenchException(reason);
            }

            var yaml = YamlDocument.Parse(TextFile.Read(info.FullName), path);
            var actual = home ?? Declared(yaml.Root.Str("source"));
            if (source is { } wanted && actual is { } other && wanted != other)
            {
                throw new RuleFileException(yaml.LineOf("source"), $"This is a {other.Key()} rule, but this command is for {wanted.Key()} rules.");
            }

            var rule = Read(source ?? actual ?? RuleSource.Sentinel, path, yaml, ReadQuery);
            return rule with { File = file, QueryFile = rule.QueryFile is null ? null : Shown(Path.GetFullPath(rule.QueryFile, root)) };
        }
        catch (WorkbenchException ex)
        {
            findings.Add(ToFinding(ex, path, file));
            return null;
        }

        RuleSource? FolderOf(string relative) =>
            Enum.GetValues<RuleSource>().Where(s => relative.StartsWith(config.PathFor(s) + "/", StringComparison.Ordinal)).Select(s => (RuleSource?)s).FirstOrDefault();

        // Nothing on the way from the top of the repository may be a link.
        string? FolderPath(RuleSource? folder) => folder is null ? null : config.RootDirectory;

        string? ReadQuery(string queryPath)
        {
            var folder = FolderOf(queryPath);
            var query = new FileInfo(Path.Combine(root, queryPath));
            if (!query.Exists || (home is not null && folder is null))
            {
                return null;
            }

            return Refusal(query, FolderPath(folder)) is { } reason
                ? throw new WorkbenchException($"Query file '{queryPath}' cannot be used. {reason}")
                : TextFile.Read(query.FullName, queryPath);
        }

        // Named the way the rule file was, so an editor or a CI log can link to it.
        string Shown(string full) => (Path.IsPathRooted(file) ? full : Path.GetRelativePath(workingDirectory, full)).Replace('\\', '/');
    }

    private static RuleSource? Declared(string? source) =>
        Enum.GetValues<RuleSource>().Where(s => s.Key() == source).Select(s => (RuleSource?)s).FirstOrDefault();

    /// <param name="readQuery">Returns the text of a query file, or null when there is no such file.</param>
    private static RuleDocument Read(RuleSource source, string path, YamlDocument yaml, Func<string, string?> readQuery)
    {
        var body = yaml.Root.CloneObject();

        string? Take(string key)
        {
            if (!body.Remove(key, out var value) || value is null)
            {
                return null;
            }

            return value.Str() ?? throw new RuleFileException(yaml.LineOf(key), $"'{key}' must be text.");
        }

        if (Take("apiVersion") is not RuleDocument.ApiVersion)
        {
            throw new RuleFileException(yaml.LineOf("apiVersion"), Library.PublishedRule.Matches(yaml.Root)
                ? "This file is in the format of Microsoft's Azure-Sentinel repository. Move it out of this folder and convert it with 'rules import <file>'."
                : $"'apiVersion' must be '{RuleDocument.ApiVersion}'.");
        }

        if (Take("source") is { } declared && declared != source.Key())
        {
            if (Declared(declared) is null)
            {
                throw new RuleFileException(yaml.LineOf("source"), "'source' must be sentinel or defender.");
            }

            throw new RuleFileException(yaml.LineOf("source"), $"This file says 'source: {declared}' but is in the {source.Key()} folder.");
        }

        var id = Take("id");
        if (id is null || !IdPattern().IsMatch(id))
        {
            throw new RuleFileException(yaml.LineOf("id"), "'id' is required and may contain only letters, digits, '-', '_' and '.'.");
        }

        var kind = source == RuleSource.Sentinel
            ? Take("kind") ?? throw new RuleFileException(1, "'kind' is required for Sentinel rules, for example Scheduled.")
            : null;

        body.Remove("metadata", out var metadata);
        if (metadata is not (null or JsonObject))
        {
            throw new RuleFileException(yaml.LineOf("metadata"), "'metadata' must hold 'key: value' pairs.");
        }

        string? queryPath = null;
        if (Take("queryFile") is { } queryFile)
        {
            queryPath = Combine(path, queryFile)
                ?? throw new RuleFileException(yaml.LineOf("queryFile"), "'queryFile' must stay inside the detection folders.");
            if (!queryPath.EndsWith(".kql", StringComparison.OrdinalIgnoreCase) || readQuery(queryPath) is not { } query)
            {
                throw new RuleFileException(yaml.LineOf("queryFile"), $"Query file '{queryFile}' was not found. It must be a .kql file.");
            }

            if (body.ContainsKey("query") || body.ContainsKey("queryCondition"))
            {
                throw new RuleFileException(yaml.LineOf("queryFile"), "Use either 'queryFile' or an inline query, not both.");
            }

            var normalised = query.TrimStart('\uFEFF').ReplaceLineEndings("\n").TrimEnd();
            if (source == RuleSource.Sentinel)
            {
                body["query"] = normalised;
            }
            else
            {
                body["queryCondition"] = new JsonObject { ["queryText"] = normalised };
            }
        }

        if (source == RuleSource.Sentinel)
        {
            EntityTypes.NormaliseCase(body);
        }
        else
        {
            EntityTypes.NormaliseDetectionCase(body);
        }

        return new RuleDocument(source, id, kind, body) { File = path, QueryFile = queryPath, Yaml = yaml, Metadata = metadata as JsonObject };
    }

    private static string? Combine(string yamlPath, string queryFile)
    {
        if (Path.IsPathRooted(queryFile) || queryFile.Contains('\\') || queryFile.Contains(':'))
        {
            return null;
        }

        var parts = yamlPath.Split('/')[..^1].ToList();
        foreach (var part in queryFile.Split('/'))
        {
            if (part == "..")
            {
                if (parts.Count == 0)
                {
                    return null;
                }

                parts.RemoveAt(parts.Count - 1);
            }
            else if (part is not ("." or ""))
            {
                parts.Add(part);
            }
        }

        return string.Join('/', parts);
    }

    /// <param name="folder">The folder below which no folder on the way to the file may be a link either. Null when the file is not in a detection folder.</param>
    private static string? Refusal(FileInfo file, string? folder) =>
        // In CI a pull request could otherwise link to a runner file and have the plan comment print it.
        file.LinkTarget is not null || (folder is not null && IsLinked(file, folder)) ? "Symbolic links are not allowed for rule and query files."
        : TooLarge(file);

    /// <summary>Why a file is not read, or null when it is not too large. One of 100 MB, which GitHub takes, needs more memory than a pipeline has.</summary>
    public static string? TooLarge(FileInfo file) => file.Length > TextFile.MaxBytes ? "The file is larger than 1 MB." : null;

    private static bool IsLinked(FileInfo file, string folder)
    {
        for (var directory = file.Directory; directory is not null; directory = directory.Parent)
        {
            if (directory.LinkTarget is not null)
            {
                return true;
            }

            if (string.Equals(directory.FullName, Path.GetFullPath(folder), StringComparison.Ordinal))
            {
                return false;
            }
        }

        return false;
    }

    /// <param name="path">The name the file was read under, which YAML errors start with.</param>
    /// <param name="shown">The name to show.</param>
    private static Finding ToFinding(WorkbenchException ex, string path, string shown)
    {
        if (ex is RuleFileException { Line: var known })
        {
            return new(true, shown, known, ex.Message);
        }

        if (ex is NotUtf8Exception unread && ex.Message.StartsWith(Path.GetFileName(path) + ":", StringComparison.Ordinal))
        {
            return new(true, shown, unread.Line, NotUtf8Exception.Explanation);
        }

        var message = ex.Message.StartsWith(path + ":", StringComparison.Ordinal) ? ex.Message[(path.Length + 1)..] : ex.Message;
        var parts = message.Split(": ", 2);
        return parts.Length == 2 && int.TryParse(parts[0], out var line) ? new(true, shown, line, parts[1]) : new(true, shown, 1, message.TrimStart());
    }

    /// <summary>A readable file name, with characters that are unsafe on any platform removed. Empty when nothing is left, as for a name in Japanese.</summary>
    public static string Slug(string name)
    {
        var slug = new StringBuilder();
        foreach (var c in name.ToLowerInvariant())
        {
            if (char.IsAsciiLetterOrDigit(c))
            {
                slug.Append(c);
            }
            else if (slug.Length > 0 && slug[^1] != '-')
            {
                slug.Append('-');
            }

            if (slug.Length == 80)
            {
                break;
            }
        }

        return slug.ToString().Trim('-');
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}\z")]
    private static partial Regex IdPattern();

    private sealed class RuleFileException(int line, string message) : WorkbenchException(message)
    {
        public int Line { get; } = line;
    }
}
