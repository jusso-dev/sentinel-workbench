using System.Text.RegularExpressions;

namespace SentinelWorkbench.GitOps;

/// <summary>
/// Says in plain words what is wrong with a line that is not valid YAML. The parser speaks of scalars and mappings, which means
/// little to somebody who only wrote a description with a colon in it.
/// </summary>
internal static partial class YamlMistakes
{
    /// <param name="line">Where the parser stopped, counted from 1.</param>
    /// <returns>The line to look at and what to do, or null when the parser's own words are all there is.</returns>
    public static (int Line, string Message)? Explain(string message, string text, int line)
    {
        var lines = text.ReplaceLineEndings("\n").Split('\n');
        if (message.Contains("invalid tab", StringComparison.Ordinal))
        {
            var tab = Array.FindIndex(lines, l => TabIndent().IsMatch(l));
            return tab < 0 ? null : (tab + 1, "This line is indented with a tab, which YAML does not allow. Use spaces.");
        }

        if (line < 1 || line > lines.Length)
        {
            return null;
        }

        var own = lines[line - 1];
        if (own.StartsWith('|'))
        {
            return (line, "This line starts with '|' at the very left, so YAML does not take it for a part of the text above. Indent every line of the query by two spaces.");
        }

        if (NoSpace().IsMatch(own))
        {
            return (line, "Put a space after the ':'.");
        }

        var value = Setting().Match(own) is { Success: true } setting ? setting.Groups[1].Value : "";
        switch (value.Length == 0 ? '\0' : value[0])
        {
            case '"' when message.Contains("escape", StringComparison.Ordinal):
                return (line, "In double quotes, '\\' starts a special character. Write it twice, or put the text in single quotes.");
            case '"' or '\'' when value.Length == 1 || value.IndexOf(value[0], 1) < 0:
                return (line, "This text starts with a quote that is never closed.");
            case '"' or '\'':
                return (line, "The text ends at its second quote, and there is more after it. Put the other kind of quotes around the whole text.");
            case '{' when value.StartsWith("{{", StringComparison.Ordinal):
                return (line, "Text that starts with '{{' needs quotes around all of it, such as \"{{DeviceName}} was isolated\".");
            case '*' or '&':
                return (line, $"Text that starts with '{value[0]}' needs quotes around all of it. Without them it is an anchor or alias. Anchors and aliases are not supported.");
            case '!' or '%' or '@' or '`' or '[' or '{' or '|' or '>' or '-' or '?':
                return (line, $"Text that starts with '{value[0]}' needs quotes around all of it, because YAML gives that a meaning of its own.");
        }

        if (message.Contains("invalid mapping", StringComparison.Ordinal))
        {
            return value.Contains(": ", StringComparison.Ordinal) || value.EndsWith(':')
                ? (line, "This text has a ': ' in it, which YAML takes for the start of another setting. Put quotes around the whole text.")
                : (line, Indented);
        }

        return message.Contains("expected '-'", StringComparison.Ordinal) ? (line, Indented) : null;
    }

    private const string Indented = "This line is not indented like the ones it belongs with. Settings of the same level start in the same column.";

    [GeneratedRegex(@"^ *\t[ \t]*\S")]
    private static partial Regex TabIndent();

    [GeneratedRegex(@"^\s*(?:- )?[A-Za-z]\w*:[^\s:/]")]
    private static partial Regex NoSpace();

    [GeneratedRegex(@"^\s*(?:- )?(?:[A-Za-z]\w*:\s+)?(\S.*?)\s*\z")]
    private static partial Regex Setting();
}
