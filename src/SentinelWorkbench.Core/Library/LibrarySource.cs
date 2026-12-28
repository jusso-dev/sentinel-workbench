using System.Formats.Tar;
using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using SentinelWorkbench.Auth;
using SentinelWorkbench.Common;
using SentinelWorkbench.Http;

namespace SentinelWorkbench.Library;

/// <param name="Reference">The branch, tag or folder it was read from, for people.</param>
/// <param name="Commit">The exact commit, when it is known.</param>
/// <param name="Problems">Files that were left out, and why.</param>
public sealed record LibrarySnapshot(IReadOnlyList<LibraryItem> Items, string Reference, string? Commit, IReadOnlyList<string> Problems)
{
    public LibraryItem Find(string reference) =>
        Items.FirstOrDefault(i => i.Matches(reference))
        ?? throw new WorkbenchException($"The library has nothing called '{reference}'.", fix: "Run 'library list' to see every name.");
}

/// <summary>
/// Reads jusso-dev/sentinel-detections-au, from GitHub or from a local clone. The repository is fixed, so a config file
/// cannot point this at someone else's rules. The content is still treated as untrusted: it is read in memory under size
/// limits, only two folders are looked at, and names in the archive are never used as paths on disk.
/// </summary>
public static partial class LibrarySource
{
    public const string Name = "sentinel-detections-au";
    public const string Repository = "jusso-dev/" + Name;
    public const string DefaultReference = "main";

    private const int MaxDownloadBytes = 20 * 1024 * 1024;
    private const long MaxUnpackedBytes = 200L * 1024 * 1024;
    private const int MaxFileBytes = 1024 * 1024;
    private const int MaxFiles = 5000;

    public static string CheckReference(string reference) =>
        ReferencePattern().IsMatch(reference) && !reference.Contains("..", StringComparison.Ordinal) ? reference
            : throw new WorkbenchException($"'{reference}' is not a valid branch, tag or commit.");

    /// <summary>Downloads one archive over HTTPS. No sign-in is used or sent, because the repository is public.</summary>
    public static async Task<LibrarySnapshot> DownloadAsync(HttpClient http, Endpoints endpoints, string reference, CancellationToken cancellationToken)
    {
        CheckReference(reference);
        var url = new Uri(endpoints.Content, $"/{Repository}/tar.gz/{string.Join('/', reference.Split('/').Select(Uri.EscapeDataString))}");
        using var archive = new MemoryStream();
        try
        {
            using var response = await ConnectionRetry.SendAsync(() => http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken), onlyReads: true, Task.Delay, cancellationToken);
            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                throw new WorkbenchException($"{Repository} has no branch, tag or commit called '{reference}'.");
            }

            if (!response.IsSuccessStatusCode)
            {
                throw new WorkbenchException($"Could not download {Repository}: {url.Host} answered HTTP {(int)response.StatusCode}.",
                    fix: "Try again in a few minutes, or use --path with a local clone.");
            }

            await using var body = await response.Content.ReadAsStreamAsync(cancellationToken);
            await new LimitedStream(body, MaxDownloadBytes, "The download is larger than 20 MB.").CopyToAsync(archive, cancellationToken);
        }
        catch (HttpRequestException ex)
        {
            var (reason, fix) = ConnectionFailure.Explain(ex);
            throw new WorkbenchException($"Could not download {Repository}: could not reach {url.Host}: {reason}.", ex, fix);
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new WorkbenchException($"Could not download {Repository}: {url.Host} did not answer in time.", ex);
        }

        archive.Position = 0;
        try
        {
            return await UnpackAsync(archive, reference, cancellationToken);
        }
        catch (Exception ex) when (ex is InvalidDataException or EndOfStreamException or FormatException)
        {
            throw new WorkbenchException($"The download of {Repository} is damaged or is not an archive.", ex, "Try again.");
        }
    }

    private static async Task<LibrarySnapshot> UnpackAsync(Stream archive, string reference, CancellationToken cancellationToken)
    {
        await using var unpacked = new LimitedStream(new GZipStream(archive, CompressionMode.Decompress), MaxUnpackedBytes, "The archive unpacks to more than 200 MB.");
        await using var tar = new TarReader(unpacked);
        var files = new List<(string Path, string Text)>();
        var problems = new List<string>();
        string? commit = null;
        while (await tar.GetNextEntryAsync(copyData: false, cancellationToken) is { } entry)
        {
            // Git writes the commit ID into the archive header.
            if (entry is PaxGlobalExtendedAttributesTarEntry header)
            {
                commit = header.GlobalExtendedAttributes.TryGetValue("comment", out var id) && CommitPattern().IsMatch(id) ? id : commit;
                continue;
            }

            // Everything sits in one folder named after the repository and version.
            var path = entry.Name[(entry.Name.IndexOf('/') + 1)..];
            if (KindOf(path) is null || entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile) || entry.DataStream is not { } data)
            {
                continue;
            }

            if (entry.Length > MaxFileBytes)
            {
                problems.Add($"{path}: the file is larger than 1 MB.");
                continue;
            }

            if (files.Count == MaxFiles)
            {
                throw new WorkbenchException($"The library has more than {MaxFiles} files, which is not expected.");
            }

            using var reader = TextFile.Piped(data);
            try
            {
                files.Add((path, await reader.ReadToEndAsync(cancellationToken)));
            }
            catch (DecoderFallbackException)
            {
                problems.Add($"{path}: the file is not saved as UTF-8.");
            }
        }

        return Read(files, reference, commit, problems);
    }

    /// <summary>Reads a clone of the repository, for working offline. Its commit is recorded when Git can tell it.</summary>
    public static async Task<LibrarySnapshot> ReadFolderAsync(IProcessRunner processes, string folder, CancellationToken cancellationToken)
    {
        var root = Path.GetFullPath(folder);
        if (!Directory.Exists(Path.Combine(root, "detections", "rules")))
        {
            throw new WorkbenchException($"{root} is not a clone of {Repository}: it has no detections/rules folder.");
        }

        var files = new List<(string Path, string Text)>();
        var problems = new List<string>();
        foreach (var part in new[] { "detections/rules", "hunting" }.Where(p => Directory.Exists(Path.Combine(root, p))))
        {
            // Links are skipped, so nothing outside the folder is read.
            var options = new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
            foreach (var file in new DirectoryInfo(Path.Combine(root, part)).EnumerateFiles("*.yaml", options).OrderBy(f => f.FullName, StringComparer.Ordinal))
            {
                var path = Path.GetRelativePath(root, file.FullName).Replace('\\', '/');
                if (KindOf(path) is null)
                {
                    continue;
                }

                if (file.Length > MaxFileBytes)
                {
                    problems.Add($"{path}: the file is larger than 1 MB.");
                    continue;
                }

                try
                {
                    files.Add((path, TextFile.Read(file.FullName, path)));
                }
                catch (NotUtf8Exception ex)
                {
                    problems.Add(ex.Message);
                }
            }
        }

        var commit = await processes.RunAsync("git", ["rev-parse", "--verify", "--quiet", "HEAD"], root, TimeSpan.FromSeconds(15), cancellationToken);
        return Read(files, root, commit is { ExitCode: 0 } && CommitPattern().IsMatch(commit.OutputText.Trim()) ? commit.OutputText.Trim() : null, problems);
    }

    private static LibrarySnapshot Read(List<(string Path, string Text)> files, string reference, string? commit, List<string> problems)
    {
        var items = new Dictionary<string, LibraryItem>();
        foreach (var (path, text) in files.OrderBy(f => f.Path, StringComparer.Ordinal))
        {
            try
            {
                var item = LibraryItem.Parse(KindOf(path)!.Value, path, text);
                if (!items.TryAdd(item.Id, item))
                {
                    problems.Add($"{path}: its ID is already used by {items[item.Id].Path}.");
                }
            }
            catch (WorkbenchException ex)
            {
                problems.Add(ex.Message);
            }
        }

        return items.Count > 0
            ? new([.. items.Values.OrderBy(i => i.Kind).ThenBy(i => i.Name, StringComparer.OrdinalIgnoreCase)], reference, commit, problems)
            : throw new WorkbenchException($"No detections were found in {Repository} at '{reference}'.");
    }

    private static LibraryKind? KindOf(string path) =>
        RulePath().IsMatch(path) ? LibraryKind.Rule : HuntingPath().IsMatch(path) ? LibraryKind.Hunting : null;

    [GeneratedRegex(@"^detections/rules/[A-Za-z0-9_-]+\.yaml\z")]
    private static partial Regex RulePath();

    [GeneratedRegex(@"^hunting/([A-Za-z0-9_-]+/){0,3}[A-Za-z0-9_-]+\.yaml\z")]
    private static partial Regex HuntingPath();

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}\z")]
    private static partial Regex ReferencePattern();

    [GeneratedRegex(@"^[0-9a-f]{40,64}\z")]
    private static partial Regex CommitPattern();

    /// <summary>Stops reading at a limit, so a small archive cannot fill memory when it is unpacked.</summary>
    private sealed class LimitedStream(Stream inner, long limit, string message) : Stream
    {
        private long _read;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => Count(inner.Read(buffer, offset, count));

        public override int Read(Span<byte> buffer) => Count(inner.Read(buffer));

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => Count(await inner.ReadAsync(buffer, cancellationToken));

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }

        private int Count(int read) => (_read += read) <= limit ? read : throw new WorkbenchException(message);
    }
}
