using System.Buffers;
using System.Text;

namespace SentinelWorkbench.Common;

/// <summary>A file has bytes that are not UTF-8, which mostly means that it was saved in an older encoding of Windows.</summary>
public sealed class NotUtf8Exception(string file, int line) : WorkbenchException($"{file}:{line}: {Explanation}")
{
    public const string Explanation = "This line has a character that is not saved as UTF-8, so it would get lost, and a value with it would never match. Save the file as UTF-8 in your editor, then check the character.";

    public int Line { get; } = line;
}

/// <summary>
/// Reads text that people wrote. .NET puts a "\uFFFD" in place of what it cannot read and goes on, and a user name with an accent
/// would then be deployed without it.
/// </summary>
public static class TextFile
{
    private static readonly UTF8Encoding Strict = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// Far more than any rule, query or settings file needs. A pull request can bring files of 100 MB, and to check one of those takes
    /// more memory than a pipeline has.
    /// </summary>
    public const long MaxBytes = 1024 * 1024;

    /// <summary>Files that say in their first bytes that they are UTF-16, as PowerShell on Windows writes them, are read as that.</summary>
    /// <param name="shown">What to call the file in an error. Its own name when left out.</param>
    /// <param name="max">The size that is still read.</param>
    public static string Read(string path, string? shown = null, long max = MaxBytes)
    {
        if (new FileInfo(path) is { Exists: true } file && file.Length > max)
        {
            throw new WorkbenchException($"{shown ?? Path.GetFileName(path)}: The file is larger than {max / 1024 / 1024} MB.");
        }

        try
        {
            return File.ReadAllText(path, Strict);
        }
        catch (DecoderFallbackException)
        {
            throw new NotUtf8Exception(shown ?? Path.GetFileName(path), LineOfFirst(File.ReadAllBytes(path)));
        }
    }

    /// <summary>
    /// Reads what another program pipes in. Windows would take it for the old encoding of its console, and turn each letter with an
    /// accent into two others.
    /// </summary>
    public static TextReader Piped(Stream input) => new StreamReader(input, Strict, detectEncodingFromByteOrderMarks: true);

    /// <summary>Reads the whole of what <see cref="Piped"/> gives.</summary>
    public static async Task<string> ReadPipedAsync(TextReader input, CancellationToken cancellationToken)
    {
        try
        {
            return await input.ReadToEndAsync(cancellationToken);
        }
        catch (DecoderFallbackException ex)
        {
            throw new WorkbenchException("What was piped in is not UTF-8, so characters in it would get lost.", ex, "Save it as a UTF-8 file, and use --file.");
        }
    }

    private static int LineOfFirst(ReadOnlySpan<byte> bytes)
    {
        var line = 1;
        while (Rune.DecodeFromUtf8(bytes, out var character, out var length) == OperationStatus.Done)
        {
            line += character.Value == '\n' ? 1 : 0;
            bytes = bytes[length..];
        }

        return line;
    }
}
