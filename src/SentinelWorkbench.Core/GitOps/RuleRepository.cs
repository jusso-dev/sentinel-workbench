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
    private const long MaxFileBytes = 1024 * 1024;

    public static Dictionary<string, string> ReadFiles(WorkbenchConfig config, List<Finding> findings)
    {
        var files = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var source in config.Sources)
        {
            var folder = Path.Combine(config.RootDirectory, config.PathFor(source));
            if (!Directory.Exists(folder))
            {
                continue;
            }

            foreach (var file in new DirectoryInfo(folder).EnumerateFiles("*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 }))
            {
                if (!IsRuleFile(file.Name))
                {
                    continue;
                }

                var path = Path.GetRelativePath(config.RootDirectory, file.FullName).Replace('\\', '/');
                if (IsLink(file, folder))
                {
                    // In CI a pull request could otherwise link to a runner file and have the plan comment print it.
                    findings.Add(new(true, path, 1, "Symbolic links are not allowed in detection folders."));
                }
                else if (file.Length > MaxFileBytes)
                {
                    findings.Add(new(true, path, 1, "The file is larger than 1 MB."));
                }
                else
                {
                    files[path] = File.ReadAllText(file.FullName);
                }
            }
        }

        return files;
    }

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
                    rules.Add(Read(source, path, text, files, usedQueries));
                }
                catch (RuleFileException ex)
                {
                    findings.Add(new(true, path, ex.Line, ex.Message));
                }
                catch (WorkbenchException ex)
                {
                    findings.Add(new(true, path, LineIn(ex.Message, path), ex.Message));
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

    /// <summary>Reads one YAML file from anywhere on disk, for commands such as "rules apply --file".</summary>
    public static RuleDocument ReadSingle(string file, RuleSource source)
    {
        var full = Path.GetFullPath(file);
        if (!File.Exists(full))
        {
            throw new WorkbenchException($"File not found: {full}");
        }

        var folder = Path.GetDirectoryName(full)!;
        var files = Directory.EnumerateFiles(folder, "*.kql").ToDictionary(f => "rules/" + Path.GetFileName(f), File.ReadAllText, StringComparer.Ordinal);
        return Read(source, "rules/" + Path.GetFileName(full), File.ReadAllText(full), files, []) with { File = file };
    }

    private static RuleDocument Read(RuleSource source, string path, string text, IReadOnlyDictionary<string, string> files, HashSet<string> usedQueries)
    {
        var yaml = YamlDocument.Parse(text, path);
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
            throw new RuleFileException(yaml.LineOf("apiVersion"), $"'apiVersion' must be '{RuleDocument.ApiVersion}'.");
        }

        if (Take("source") is { } declared && declared != source.Key())
        {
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
            if (!queryPath.EndsWith(".kql", StringComparison.OrdinalIgnoreCase) || !files.TryGetValue(queryPath, out var query))
            {
                throw new RuleFileException(yaml.LineOf("queryFile"), $"Query file '{queryFile}' was not found. It must be a .kql file.");
            }

            if (body.ContainsKey("query") || body.ContainsKey("queryCondition"))
            {
                throw new RuleFileException(yaml.LineOf("queryFile"), "Use either 'queryFile' or an inline query, not both.");
            }

            usedQueries.Add(queryPath);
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

    private static bool IsLink(FileInfo file, string folder)
    {
        if (file.LinkTarget is not null)
        {
            return true;
        }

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

    private static int LineIn(string message, string path) =>
        message.StartsWith(path + ":", StringComparison.Ordinal) && int.TryParse(message[(path.Length + 1)..].Split(':')[0], out var line) ? line : 1;

    /// <summary>A readable file name, with characters that are unsafe on any platform removed.</summary>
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

        var result = slug.ToString().Trim('-');
        return result.Length == 0 ? "rule" : result;
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}\z")]
    private static partial Regex IdPattern();

    private sealed class RuleFileException(int line, string message) : WorkbenchException(message)
    {
        public int Line { get; } = line;
    }
}
