namespace SentinelWorkbench.Cli;

/// <summary>Pipeline templates and web assets compiled into the binary.</summary>
public static class EmbeddedFiles
{
    public static string Template(string name)
    {
        using var stream = Open($"templates/{name}") ?? throw new InvalidOperationException($"Template {name} is missing from the build.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    public static byte[]? Asset(string name)
    {
        using var stream = Open($"wwwroot/{name}");
        if (stream is null)
        {
            return null;
        }

        using var memory = new MemoryStream();
        stream.CopyTo(memory);
        return memory.ToArray();
    }

    /// <summary>Builds on Windows record subfolders with a backslash, so names are compared with one kind of slash.</summary>
    private static Stream? Open(string name)
    {
        var assembly = typeof(EmbeddedFiles).Assembly;
        var match = assembly.GetManifestResourceNames().FirstOrDefault(n => n.Replace('\\', '/') == name);
        return match is null ? null : assembly.GetManifestResourceStream(match);
    }
}
