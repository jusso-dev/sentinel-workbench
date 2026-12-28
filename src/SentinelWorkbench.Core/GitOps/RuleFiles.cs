using SentinelWorkbench.Common;
using SentinelWorkbench.Config;

namespace SentinelWorkbench.GitOps;

/// <summary>
/// Chooses the files a rule is written to. Rules may share one query file, and a folder may hold a draft that no rule
/// uses yet, so writing without a look around could change another rule's query or lose someone's work.
/// </summary>
internal sealed class RuleFiles
{
    private readonly string _root;
    private readonly HashSet<string> _taken = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _numbers = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _queryUses = new(StringComparer.OrdinalIgnoreCase);

    public RuleFiles(string root) => _root = root;

    /// <summary>Looks at both sources whatever the config says, because a rule in one can use a query file in the other.</summary>
    public RuleFiles(WorkbenchConfig config) : this(config.RootDirectory)
    {
        foreach (var rule in RuleRepository.Load(config with { Sources = Enum.GetValues<RuleSource>() }).Rules)
        {
            _taken.Add(rule.File!);
            if (rule.QueryFile is { } query)
            {
                _taken.Add(query);
                _queryUses[query] = _queryUses.GetValueOrDefault(query) + 1;
            }
        }
    }

    /// <summary>A free YAML path for a new rule, with a free .kql path beside it.</summary>
    public string ForNewRule(string folder, RuleDocument rule)
    {
        var stem = FreeStem(folder.Length == 0 ? rule.FileName : $"{folder}/{rule.FileName}", ".yaml", ".kql");
        return stem + ".yaml";
    }

    /// <summary>
    /// Where the new query of a rule that already has a file goes. That is its present query file, unless another rule
    /// uses that one too. A query kept inside the YAML file moves to a file of its own.
    /// </summary>
    public string? ForQuery(RuleDocument current, RuleDocument updated)
    {
        if (updated.Query is not { } query)
        {
            return null;
        }

        if (current.QueryFile is { } file)
        {
            if (_queryUses.GetValueOrDefault(file) < 2 || RuleCanonical.NormaliseQuery(query) == RuleCanonical.NormaliseQuery(current.Query ?? ""))
            {
                return file;
            }

            _queryUses[file]--;
        }

        return FreeStem(Path.ChangeExtension(current.File!, null), ".kql") + ".kql";
    }

    private string FreeStem(string stem, params string[] extensions)
    {
        // Thousands of rules can have the same name.
        for (var i = _numbers.GetValueOrDefault(stem, 1); ; i++)
        {
            var candidate = i == 1 ? stem : $"{stem}-{i}";
            if (extensions.All(e => !_taken.Contains(candidate + e) && !File.Exists(Path.Combine(_root, candidate + e))))
            {
                _numbers[stem] = i;
                _taken.UnionWith(extensions.Select(e => candidate + e));
                return candidate;
            }
        }
    }
}
