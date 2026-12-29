using System.Text.RegularExpressions;
using SentinelWorkbench.Common;

namespace SentinelWorkbench.GitOps;

/// <summary>
/// Finds pipelines that download an older version of this program than the one that is running. They name a fixed version, so
/// nothing else tells anyone that a fix, such as one for security, is not in use there.
/// </summary>
public static partial class PipelineVersions
{
    private static readonly string[] Folders = [".github/workflows", ".azure-pipelines"];

    /// <param name="directory">Where the config file is. The pipelines are there or at the top of the repository.</param>
    public static IReadOnlyList<(string File, Version Version)> OlderThan(string directory, string current)
    {
        var older = new List<(string, Version)>();
        if (!Version.TryParse(current, out var running))
        {
            return older;
        }

        var top = UncommittedFiles.RepositoryOf(directory)?.FullName ?? directory;
        foreach (var folder in new[] { directory, top }.Distinct())
        {
            foreach (var file in Folders.Select(f => new DirectoryInfo(Path.Combine(folder, f))).Where(d => d.Exists).SelectMany(d => d.EnumerateFiles("*.y*ml")).Where(f => f.Length <= TextFile.MaxBytes).OrderBy(f => f.FullName, StringComparer.Ordinal))
            {
                if (Pinned().Match(File.ReadAllText(file.FullName)) is { Success: true } match && Version.Parse(match.Groups[1].Value) is var version && version < running)
                {
                    older.Add((Path.GetRelativePath(directory, file.FullName).Replace('\\', '/'), version));
                }
            }
        }

        return older;
    }

    /// <summary>GitHub has the value on the same line. Azure DevOps has it on the next one, after "value:".</summary>
    [GeneratedRegex(@"SENTINEL_WORKBENCH_VERSION\s*(?::|value:)\s*[""']?v(\d{1,5}\.\d{1,5}\.\d{1,5})\b")]
    private static partial Regex Pinned();
}
