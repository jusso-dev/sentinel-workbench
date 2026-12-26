using System.Formats.Tar;
using System.IO.Compression;
using System.Text;

namespace SentinelWorkbench.MockTenant;

/// <summary>Builds the archive GitHub serves for a repository. The files are real ones from jusso-dev/sentinel-detections-au.</summary>
public static class LibraryArchive
{
    public const string Commit = "0123456789abcdef0123456789abcdef01234567";
    private const string Prefix = "library/";

    public static Dictionary<string, string> Seed() => typeof(LibraryArchive).Assembly.GetManifestResourceNames()
        .Where(n => n.StartsWith(Prefix, StringComparison.Ordinal))
        .ToDictionary(n => n[Prefix.Length..].Replace('\\', '/'), Read);

    public static byte[] Pack(IEnumerable<KeyValuePair<string, string>> files) =>
        Pack([new PaxGlobalExtendedAttributesTarEntry(new Dictionary<string, string> { ["comment"] = Commit }), .. files.Select(f => File($"sentinel-detections-au-main/{f.Key}", f.Value))]);

    public static byte[] Pack(params IEnumerable<TarEntry> entries)
    {
        using var output = new MemoryStream();
        using (var gzip = new GZipStream(output, CompressionLevel.Fastest))
        using (var tar = new TarWriter(gzip, TarEntryFormat.Pax))
        {
            foreach (var entry in entries)
            {
                tar.WriteEntry(entry);
            }
        }

        return output.ToArray();
    }

    public static TarEntry File(string path, string text) => new PaxTarEntry(TarEntryType.RegularFile, path) { DataStream = new MemoryStream(Encoding.UTF8.GetBytes(text)) };

    private static string Read(string name)
    {
        using var reader = new StreamReader(typeof(LibraryArchive).Assembly.GetManifestResourceStream(name)!);
        return reader.ReadToEnd();
    }
}
