using System.Text;

namespace SentinelWorkbench.Output;

/// <summary>
/// Keeps text from a tenant or a pull request from giving orders to the pipeline that prints it. The agents read commands from
/// the log of a step: Azure Pipelines carries out ##vso[...] anywhere in a line, and GitHub Actions ##[...] anywhere and ::...::
/// at the start of a line. A rule's name could so set a variable for the next step. A space breaks such a command up.
/// See Command.cs in https://github.com/microsoft/azure-pipelines-agent and ActionCommand.cs in https://github.com/actions/runner.
/// </summary>
public sealed class PipelineLog : TextWriter
{
    private const string Mark = "##vso";
    private readonly TextWriter _log;

    /// <summary>How much of <see cref="Mark"/> was just written. Kept between writes, because one line can take several.</summary>
    private int _marked;

    /// <summary>Colons at the start of this line, or -1 once something else was written.</summary>
    private int _colons;

    private PipelineLog(TextWriter log)
    {
        _log = log;
        NewLine = log.NewLine;
    }

    public override Encoding Encoding => _log.Encoding;

    /// <summary>Returns the writer itself outside a pipeline, where nothing reads commands and text should stay as it is.</summary>
    public static TextWriter For(TextWriter log, Func<string, string?> env) => IsPipeline(env) ? new PipelineLog(log) : log;

    private static bool IsPipeline(Func<string, string?> env) => new[] { "TF_BUILD", "GITHUB_ACTIONS" }.Any(name => env(name) is { Length: > 0 });

    /// <summary>Does the same for JSON, where an escape can stand in for the character, so that it reads back unchanged.</summary>
    public static string Json(string json) => json.Replace("##vso[", "#\\u0023vso[", StringComparison.Ordinal).Replace("##[", "#\\u0023[", StringComparison.Ordinal);

    public override void Write(char value) => Write([value]);

    public override void Write(char[] buffer, int index, int count) => Write(buffer.AsSpan(index, count));

    public override void Write(string? value) => Write(value.AsSpan());

    public override void Write(ReadOnlySpan<char> buffer)
    {
        var output = new StringBuilder(buffer.Length);
        foreach (var c in buffer)
        {
            if ((c == '[' && _marked is 2 or 5) || (_colons == 2 && char.IsAsciiLetter(c)))
            {
                output.Append(' ');
            }

            output.Append(c);
            _marked = _marked < Mark.Length && c == Mark[_marked] ? _marked + 1 : c != '#' ? 0 : _marked == 2 ? 2 : 1;
            _colons = c is '\n' or '\r' ? 0 : _colons < 0 || (_colons == 0 && char.IsWhiteSpace(c)) ? _colons : c == ':' && _colons < 2 ? _colons + 1 : -1;
        }

        _log.Write(output.ToString());
    }

    public override void Flush() => _log.Flush();

    public override Task FlushAsync() => _log.FlushAsync();

    public override Task FlushAsync(CancellationToken cancellationToken) => _log.FlushAsync(cancellationToken);
}
