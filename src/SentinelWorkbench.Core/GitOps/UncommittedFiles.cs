using SentinelWorkbench.Auth;
using SentinelWorkbench.Config;

namespace SentinelWorkbench.GitOps;

/// <summary>Detection files with work that no commit has yet. Git cannot bring that back once a file is replaced.</summary>
/// <param name="Files">Paths relative to the config file.</param>
/// <param name="Problem">Why Git could not be asked, or null. Then any file may have such work.</param>
public sealed record UncommittedFiles(IReadOnlySet<string> Files, string? Problem = null)
{
    public static readonly UncommittedFiles None = new(new HashSet<string>());

    /// <summary>Finds changed, staged and new files. There are none to protect when the folder is not in a Git repository.</summary>
    public static async Task<UncommittedFiles> FindAsync(IProcessRunner processes, WorkbenchConfig config, CancellationToken cancellationToken)
    {
        if (RepositoryOf(config.RootDirectory) is null)
        {
            return None;
        }

        // Status names files from the top of the repository, and the config file may sit below that.
        var prefix = await RunAsync("rev-parse", "--show-prefix");
        var status = prefix is not { ExitCode: 0 } ? prefix
            : await RunAsync(["--no-optional-locks", "status", "--porcelain", "-z", "--no-renames", "--untracked-files=all", "--", .. Enum.GetValues<RuleSource>().Select(config.PathFor)]);
        if (prefix is null || status is not { ExitCode: 0 })
        {
            return None with { Problem = status is null ? "Git is not installed" : status.Error.Trim().Split('\n')[0] };
        }

        // Each entry is two letters for the state, a space, and the path.
        var top = prefix.OutputText.TrimEnd('\r', '\n');
        return new(status.OutputText.Split('\0').Where(e => e.Length > 3).Select(e => e[3..]).Where(p => p.StartsWith(top, StringComparison.Ordinal))
            .Select(p => p[top.Length..]).ToHashSet(StringComparer.OrdinalIgnoreCase));

        Task<ProcessResult?> RunAsync(params string[] arguments) => processes.RunAsync("git", arguments, config.RootDirectory, TimeSpan.FromSeconds(30), cancellationToken);
    }

    /// <summary>Why the files of a rule must not be replaced, or null when they can be.</summary>
    public string? ReasonToKeep(RuleDocument rule) =>
        Problem is not null ? $"Git could not say whether it has changes that are not committed: {Problem.TrimEnd('.')}. Use --force to replace it."
        : Files.Contains(rule.File!) || (rule.QueryFile is { } query && Files.Contains(query)) ? "It has changes that are not committed. Commit them first, or use --force to replace them."
        : null;

    /// <summary>The top folder of the Git repository that a folder is in, or null when it is not in one.</summary>
    internal static DirectoryInfo? RepositoryOf(string directory)
    {
        var folder = new DirectoryInfo(directory);

        // In a worktree or submodule it is a file.
        while (folder is not null && !Path.Exists(Path.Combine(folder.FullName, ".git")))
        {
            folder = folder.Parent;
        }

        return folder;
    }
}
