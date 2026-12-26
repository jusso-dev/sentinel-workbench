using System.Formats.Tar;
using System.Text.RegularExpressions;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Common;
using SentinelWorkbench.Config;

namespace SentinelWorkbench.GitOps;

/// <summary>Reads the detection folders as they were at a Git revision, without touching the working tree.</summary>
public static partial class GitBase
{
    /// <summary>Returns null when there is no Git history to compare with.</summary>
    public static async Task<RuleSet?> LoadAsync(IProcessRunner processes, WorkbenchConfig config, string? requestedRef, CancellationToken cancellationToken)
    {
        var reference = requestedRef ?? "HEAD";
        if (!RefPattern().IsMatch(reference))
        {
            throw new WorkbenchException($"'{reference}' is not a valid Git revision.");
        }

        var timeout = TimeSpan.FromSeconds(30);
        var commit = await processes.RunAsync("git", ["rev-parse", "--verify", "--quiet", reference + "^{commit}"], config.RootDirectory, timeout, cancellationToken);
        if (commit is not { ExitCode: 0 })
        {
            // An all-zero SHA is what GitHub sends for the first push to a branch.
            return requestedRef is null || reference.All(c => c == '0')
                ? null
                : throw new WorkbenchException($"Git revision '{reference}' was not found. In CI, check out with full history (fetch-depth: 0).");
        }

        var files = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var source in config.Sources)
        {
            // "sha:./" makes the paths relative to the config file, which may sit below the repository root.
            var tree = $"{commit.OutputText.Trim()}:./{config.PathFor(source)}";
            var archive = await processes.RunAsync("git", ["archive", "--format=tar", tree], config.RootDirectory, timeout, cancellationToken);
            if (archive is not { ExitCode: 0 })
            {
                continue;
            }

            using var stream = new MemoryStream(archive.Output);
            using var tar = new TarReader(stream);
            while (await tar.GetNextEntryAsync(copyData: false, cancellationToken) is { } entry)
            {
                if (entry.EntryType is TarEntryType.RegularFile or TarEntryType.V7RegularFile && RuleRepository.IsRuleFile(entry.Name) && entry.DataStream is { } data)
                {
                    using var reader = new StreamReader(data);
                    files[$"{config.PathFor(source)}/{entry.Name}"] = await reader.ReadToEndAsync(cancellationToken);
                }
            }
        }

        return RuleRepository.Load(files, config);
    }

    [GeneratedRegex(@"^[A-Za-z0-9_][A-Za-z0-9_./~^@{}-]{0,199}\z")]
    private static partial Regex RefPattern();
}
