using System.Formats.Tar;
using System.Text.RegularExpressions;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Common;
using SentinelWorkbench.Config;

namespace SentinelWorkbench.GitOps;

/// <summary>Reads the detection folders as they were at a Git revision, without touching the working tree.</summary>
public static partial class GitBase
{
    /// <summary>How far back to look for the version of a rule that the tenant has.</summary>
    private const int MaxCommits = 20;

    /// <summary>Returns null when there is no Git history to compare with.</summary>
    /// <param name="only">Files to read. All of them when left out.</param>
    public static async Task<RuleSet?> LoadAsync(IProcessRunner processes, WorkbenchConfig config, string? requestedRef, CancellationToken cancellationToken, Func<string, bool>? only = null)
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
                if (entry.EntryType is TarEntryType.RegularFile or TarEntryType.V7RegularFile && RuleRepository.IsRuleFile(entry.Name)
                    && only?.Invoke($"{config.PathFor(source)}/{entry.Name}") != false && entry.DataStream is { } data)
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

    /// <summary>Makes a plan clearer that compares with the last commit, which has what was only just committed too.</summary>
    public static async Task<Plan> WithHistoryAsync(IProcessRunner processes, WorkbenchConfig config, Plan plan, CancellationToken cancellationToken)
    {
        try
        {
            plan = await WithCommittedAsync(processes, config, plan, cancellationToken);
            return await WithRemovedAsync(processes, config, plan, cancellationToken);
        }
        catch (WorkbenchException)
        {
            // Git did not answer in time. The plan is right without it, only less clear.
            return plan;
        }
    }

    /// <summary>
    /// Finds rules whose file was removed in a commit. Next to that commit, such a rule looks as if Git never had it, and the advice
    /// to pull it would bring it back.
    /// </summary>
    private static async Task<Plan> WithRemovedAsync(IProcessRunner processes, WorkbenchConfig config, Plan plan, CancellationToken cancellationToken)
    {
        var open = plan.Items.Where(i => i is { Change: ChangeKind.Unmanaged, Live: not null }).Select(i => i.Live!.Document.Key).ToHashSet();
        var removed = new Dictionary<string, string?>();
        if (open.Count == 0)
        {
            return plan;
        }

        var log = await processes.RunAsync("git", ["-c", "core.quotePath=false", "log", "-n", $"{MaxCommits}", "--diff-filter=D", "--no-renames", "--name-only", "--relative", "--format=%x00%H", "--", .. config.Sources.Select(config.PathFor)],
            config.RootDirectory, TimeSpan.FromSeconds(30), cancellationToken);
        foreach (var commit in log is { ExitCode: 0 } ? log.OutputText.Split('\0', StringSplitOptions.RemoveEmptyEntries) : [])
        {
            // The query can be in a file that another rule still uses.
            var lines = commit.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var files = lines.Skip(1).ToHashSet(StringComparer.Ordinal);
            foreach (var rule in (await LoadAsync(processes, config, lines[0] + "^", cancellationToken, f => files.Contains(f) || f.EndsWith(".kql", StringComparison.OrdinalIgnoreCase)))?.Rules ?? [])
            {
                if (open.Remove(rule.Key))
                {
                    removed[rule.Key] = rule.File;
                }
            }

            if (open.Count == 0)
            {
                break;
            }
        }

        return removed.Count == 0 ? plan : plan with
        {
            Items = Planner.Sorted(plan.Items.Select(i => i.Change == ChangeKind.Unmanaged && removed.TryGetValue(i.Live!.Document.Key, out var file)
                ? i with { Change = ChangeKind.Deleted, File = file, Changed = null, Note = Planner.RemovedNote } : i)),
        };
    }

    /// <summary>
    /// Finds changes that were committed and not applied. Next to the last commit, such a change looks like one that somebody made
    /// in the tenant. It is not when the tenant still has an earlier version from Git, and got it before the commit that replaced
    /// that one. After that commit, somebody put the old version back.
    /// </summary>
    private static async Task<Plan> WithCommittedAsync(IProcessRunner processes, WorkbenchConfig config, Plan plan, CancellationToken cancellationToken)
    {
        var open = plan.Items.Where(i => i is { Change: ChangeKind.Drifted, Live.LastModified: not null, Desired.File: not null }).ToDictionary(i => i.Desired!.Key);
        var files = open.Values.SelectMany(i => new[] { i.Desired!.File, i.Desired.QueryFile }).OfType<string>().ToHashSet(StringComparer.Ordinal);
        var committed = new Dictionary<string, DateTimeOffset>();
        if (open.Count == 0)
        {
            return plan;
        }

        // Windows limits how long a command line can be.
        var paths = files.Count <= 100 ? files : config.Sources.Select(config.PathFor);
        var log = await processes.RunAsync("git", ["log", "-n", $"{MaxCommits}", "--format=%H %ct", "--", .. paths], config.RootDirectory, TimeSpan.FromSeconds(30), cancellationToken);
        var commits = log is not { ExitCode: 0 } ? [] : log.OutputText.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(l => l.Split(' '))
            .Select(p => (Id: p[0], Time: DateTimeOffset.FromUnixTimeSeconds(long.Parse(p[1], System.Globalization.CultureInfo.InvariantCulture)))).ToList();

        // The newest is what the plan was made with.
        for (var i = 1; i < commits.Count && open.Count > 0; i++)
        {
            foreach (var earlier in (await LoadAsync(processes, config, commits[i].Id, cancellationToken, files.Contains))?.Rules ?? [])
            {
                if (open.TryGetValue(earlier.Key, out var item) && Planner.Build([item.Desired!], new LiveRules([item.Live!], []), [earlier]).Items[0].Change == ChangeKind.Modified)
                {
                    open.Remove(earlier.Key);
                    if (item.Live!.LastModified < commits[i - 1].Time)
                    {
                        committed[earlier.Key] = commits[i - 1].Time;
                    }
                }
            }
        }

        // Whoever pulls a rule and edits it before the first commit leaves no trace of the tenant's version. It can also have changed
        // between the two, so all that is certain is that nobody changed it after that commit.
        var added = open.Count == 0 ? [] : await AddedAsync(processes, config, paths, cancellationToken);
        var unclear = open.Where(p => added.TryGetValue(p.Value.Desired!.File!, out var time) && p.Value.Live!.LastModified < time).Select(p => p.Key).ToHashSet();
        plan = unclear.Count == 0 ? plan : plan with
        {
            Items = [.. plan.Items.Select(i => i.Desired is { } rule && unclear.Contains(rule.Key) ? i with { IsUnclear = true, Note = Planner.UnclearNote } : i)],
        };
        return committed.Count == 0 ? plan : plan with
        {
            Items = Planner.Sorted(plan.Items.Select(i => i.Desired is { } rule && committed.TryGetValue(rule.Key, out var time) ? i with
            {
                Change = ChangeKind.Modified,
                Changed = null,
                Note = $"Committed on {time.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture)} and not applied yet.",
            } : i)),
        };
    }

    /// <summary>When each file came to Git, or last came back. A file that was moved counts as new.</summary>
    private static async Task<Dictionary<string, DateTimeOffset>> AddedAsync(IProcessRunner processes, WorkbenchConfig config, IEnumerable<string> paths, CancellationToken cancellationToken)
    {
        var added = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
        var log = await processes.RunAsync("git", ["-c", "core.quotePath=false", "log", "--diff-filter=A", "--no-renames", "--name-only", "--relative", "--format=%x00%ct", "--", .. paths],
            config.RootDirectory, TimeSpan.FromSeconds(30), cancellationToken);
        foreach (var commit in log is { ExitCode: 0 } ? log.OutputText.Split('\0', StringSplitOptions.RemoveEmptyEntries) : [])
        {
            var lines = commit.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var time = DateTimeOffset.FromUnixTimeSeconds(long.Parse(lines[0], System.Globalization.CultureInfo.InvariantCulture));
            foreach (var file in lines.Skip(1))
            {
                added.TryAdd(file, time);
            }
        }

        return added;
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
