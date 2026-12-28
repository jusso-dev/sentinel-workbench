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
        var commit = await RunAsync(["rev-parse", "--verify", "--quiet", reference + "^{commit}"]);
        if (commit is not { ExitCode: 0 })
        {
            // It answers 1 for a revision that does not exist. Anything else means that it did not look, except outside of a repository.
            if (commit is not null and not { ExitCode: 1 } && UncommittedFiles.RepositoryOf(config.RootDirectory) is not null)
            {
                throw Refused(commit);
            }

            // An all-zero SHA is what GitHub sends for the first push to a branch.
            return requestedRef is null || reference.All(c => c == '0') ? null
                : commit is null ? throw new WorkbenchException($"Git revision '{reference}' could not be read, because Git is not installed.", fix: "Install Git where this runs, such as in the image of the pipeline job.")
                : throw new WorkbenchException($"Git revision '{reference}' was not found. In CI, check out with full history (fetch-depth: 0).");
        }

        var files = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var source in config.Sources)
        {
            // "sha:./" makes the paths relative to the config file, which may sit below the repository root.
            var tree = $"{commit.OutputText.Trim()}:./{config.PathFor(source)}";
            if (await RunAsync(["rev-parse", "--verify", "--quiet", tree]) is { ExitCode: 1 })
            {
                // The folder did not exist then.
                continue;
            }

            var archive = await RunAsync(["archive", "--format=tar", tree]);
            if (archive is not { ExitCode: 0 })
            {
                // Such as a clone without the contents of files, when they cannot be fetched now.
                throw Refused(archive);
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

        async Task<ProcessResult?> RunAsync(string[] arguments)
        {
            // Without an answer, every change in Git would be reported as one that someone made in the portal.
            var result = await processes.RunAsync("git", arguments, config.RootDirectory, timeout, cancellationToken);
            return result is { ExitCode: ProcessResult.TimedOut }
                ? throw new WorkbenchException($"The earlier version of the rules could not be read, because {result.Error.TrimEnd('.')}.", fix: "Try again. If it keeps happening, check whether 'git status' is slow in this folder too.")
                : result;
        }
    }

    /// <summary>
    /// Git did not answer. Going on would leave out which changes come from Git and which from the tenant. The usual reason is that
    /// another user owns the folder, as in many container jobs, and then Git says which command allows it.
    /// </summary>
    private static WorkbenchException Refused(ProcessResult? result)
    {
        var lines = (result?.Error ?? "").Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        var reason = lines.FirstOrDefault() is { } first ? (first.StartsWith("fatal: ", StringComparison.Ordinal) ? first["fatal: ".Length..] : first).TrimEnd('.') : "it gave no reason";
        return new WorkbenchException($"The earlier version of the rules could not be read from Git: {Output.Text.Printable(reason)}.",
            fix: lines.FirstOrDefault(l => l.StartsWith("git config ", StringComparison.Ordinal) && l.Contains("safe.directory", StringComparison.Ordinal)) is { } command
                ? $"Git does not read a folder that belongs to another user, which is common in container jobs. If this is your own checkout, run this first: {Output.Text.Printable(command)}"
                : "Check that 'git status' and 'git log' work in this folder.");
    }

    /// <summary>
    /// Says when the shared branch has changes to detections that this checkout lacks, or null. Once those are deployed, they look
    /// like changes that someone made in the tenant, and applying would undo them. Only what was fetched before is known.
    /// </summary>
    public static async Task<string?> BehindAsync(IProcessRunner processes, WorkbenchConfig config, CancellationToken cancellationToken)
    {
        // The branch that this one follows, and the main one that a branch for a pull request was made from.
        foreach (var shared in new[] { "@{upstream}", "origin/HEAD" })
        {
            var count = await RunAsync(["rev-list", "--count", $"HEAD..{shared}", "--", .. config.Sources.Select(config.PathFor)]);
            if (count is { ExitCode: 0 } && int.TryParse(count.OutputText.Trim(), out var commits) && commits > 0)
            {
                var name = await RunAsync(["rev-parse", "--abbrev-ref", shared]);
                return $"This checkout lacks {commits:N0} {(commits == 1 ? "commit" : "commits")} with changes to detections that {(name is { ExitCode: 0 } ? name.OutputText.Trim() : "the shared branch")} has. " +
                    "If they are deployed, they look like changes made in the tenant here, and apply would undo them. Update your branch first, for example with 'git pull'.";
            }
        }

        return null;

        Task<ProcessResult?> RunAsync(string[] arguments) => processes.RunAsync("git", arguments, config.RootDirectory, TimeSpan.FromSeconds(30), cancellationToken);
    }

    [GeneratedRegex(@"^[A-Za-z0-9_][A-Za-z0-9_./~^@{}-]{0,199}\z")]
    private static partial Regex RefPattern();
}
