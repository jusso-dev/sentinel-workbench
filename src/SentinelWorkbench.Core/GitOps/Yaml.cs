using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SentinelWorkbench.Common;
using YamlDotNet.Core;
using YamlDotNet.Core.Events;

namespace SentinelWorkbench.GitOps;

/// <summary>YAML read into JSON nodes, with the line each key came from so findings can point at it.</summary>
public sealed partial class YamlDocument(JsonObject root, IReadOnlyDictionary<string, int> lines)
{
    private const int MaxDepth = 32;

    public JsonObject Root { get; } = root;

    /// <summary>
    /// What was cut off from a value without quotes, by its path, such as "#4821" from "See ticket #4821". YAML takes it for a
    /// comment. One that is written as a comment usually is, with a space after the "#", is not in here.
    /// </summary>
    public IReadOnlyDictionary<string, string> CutOff { get; private init; } = new Dictionary<string, string>();

    /// <summary>
    /// How a value over several lines was written that YAML makes one line of, by its path. That is any without "|" in front. A
    /// comment in a query then goes on to the end.
    /// </summary>
    public IReadOnlyDictionary<string, string> Folded { get; private init; } = new Dictionary<string, string>();

    public int LineOf(string path)
    {
        while (path.Length > 0)
        {
            if (lines.TryGetValue(path, out var line))
            {
                return line;
            }

            var cut = path.LastIndexOf('/');
            path = cut < 0 ? "" : path[..cut];
        }

        return 1;
    }

    /// <summary>Uses only YamlDotNet's event parser, which needs no reflection and so is safe for Native AOT.</summary>
    public static YamlDocument Parse(string text, string name)
    {
        var places = new Places(text);
        var lines = places.Lines;
        try
        {
            var parser = new Parser(new StringReader(text));
            parser.Consume<StreamStart>();
            if (parser.Accept<StreamEnd>(out _))
            {
                return new YamlDocument([], lines);
            }

            parser.Consume<DocumentStart>();
            var node = Read(parser, "", places, 0);
            parser.Consume<DocumentEnd>();
            if (!parser.Accept<StreamEnd>(out _))
            {
                throw new WorkbenchException($"{name}: put one document in each file.");
            }

            if (node is JsonObject rule && rule["description"] is null && lines.TryGetValue("description", out var at) && LostTag().Match(text.ReplaceLineEndings("\n").Split('\n')[at - 1]) is { Success: true } lost)
            {
                throw new WorkbenchException($"{name}:{at}: This description is empty, because YAML takes everything after ' #' as a comment. Put it in quotes, such as \"{lost.Groups[1].Value} Finds ...\".");
            }

            return node switch
            {
                JsonObject obj => new YamlDocument(obj, lines) { CutOff = FindCutOff(places), Folded = places.Folded },
                null => new YamlDocument([], lines),
                _ => throw new WorkbenchException($"{name}: expected 'key: value' pairs at the top level."),
            };
        }
        catch (YamlException ex)
        {
            var reason = ex.InnerException?.Message ?? ex.Message;
            var (line, message) = (ex is OwnException ? null : YamlMistakes.Explain(reason, text, (int)ex.Start.Line)) ?? ((int)ex.Start.Line, reason);
            throw new WorkbenchException($"{name}:{line}: {message}", ex);
        }
        catch (InvalidOperationException ex)
        {
            // The parser gives up this way, without a position, on input such as a list that is opened and never closed.
            var line = lines.Count == 0 ? 1 : lines.Values.Max();
            throw new WorkbenchException($"{name}:{line}: This is not valid YAML. Check that every bracket and quote near here is closed.", ex);
        }
    }

    /// <summary>A correlation tag for Sentinel, which has to be the first thing in a description, written without quotes.</summary>
    [GeneratedRegex(@"^description:\s+(#(?:INC|DONT)_CORR#)", RegexOptions.IgnoreCase)]
    private static partial Regex LostTag();

    /// <summary>What is noted about where things are while the document is read, by the path of each value.</summary>
    private sealed class Places(string text)
    {
        public string Text { get; } = text;

        public Dictionary<string, int> Lines { get; } = [];

        /// <summary>The position after each value that is written without quotes.</summary>
        public Dictionary<string, long> PlainEnds { get; } = [];

        public Dictionary<string, string> Folded { get; } = [];
    }

    /// <summary>A mistake that is explained already, unlike one that the parser reports.</summary>
    private sealed class OwnException(Mark start, Mark end, string message) : YamlException(start, end, message);

    private static Dictionary<string, string> FindCutOff(Places places)
    {
        var found = new Dictionary<string, string>();
        foreach (var (path, end) in places.PlainEnds)
        {
            if (CommentWithoutSpace().Match(places.Text, (int)Math.Min(end, places.Text.Length)) is { Success: true } comment)
            {
                found[path] = comment.Groups[1].Value.TrimEnd();
            }
        }

        return found;
    }

    [GeneratedRegex(@"\G[ \t]*(#[^\s#][^\r\n]*)")]
    private static partial Regex CommentWithoutSpace();

    private static JsonNode? Read(Parser parser, string path, Places places, int depth)
    {
        var start = parser.Current!.Start;
        if (depth > MaxDepth)
        {
            throw new OwnException(start, start, "This is nested too deeply.");
        }

        if (parser.Current is NodeEvent { Anchor.IsEmpty: false } or AnchorAlias)
        {
            throw new YamlException(start, start, "Anchors and aliases are not supported.");
        }

        if (parser.TryConsume<Scalar>(out var scalar))
        {
            // "description: !important ..." would lose its first word without a sign.
            if (!scalar.Tag.IsEmpty && scalar.Tag.Value is ['!', not '!', ..])
            {
                throw new YamlException(start, start, "Tags are not supported.");
            }

            if (scalar.Style == ScalarStyle.Plain)
            {
                places.PlainEnds[path] = scalar.End.Index;
            }

            if (scalar.Style is ScalarStyle.Plain or ScalarStyle.Folded && scalar.End.Line > scalar.Start.Line)
            {
                places.Folded[path] = places.Text[(int)Math.Min(scalar.Start.Index, places.Text.Length)..(int)Math.Min(scalar.End.Index, places.Text.Length)];
            }

            return ReadScalar(scalar);
        }

        if (parser.TryConsume<SequenceStart>(out _))
        {
            var array = new JsonArray();
            while (!parser.TryConsume<SequenceEnd>(out _))
            {
                var itemPath = $"{path}/{array.Count}";
                places.Lines[itemPath] = (int)parser.Current!.Start.Line;
                array.Add(Read(parser, itemPath, places, depth + 1));
            }

            return array;
        }

        parser.Consume<MappingStart>();
        var result = new JsonObject();
        while (!parser.TryConsume<MappingEnd>(out _))
        {
            var key = parser.Consume<Scalar>();
            var keyPath = path.Length == 0 ? key.Value : $"{path}/{key.Value}";
            places.Lines[keyPath] = (int)key.Start.Line;
            if (result.ContainsKey(key.Value))
            {
                throw new OwnException(key.Start, key.End, $"'{key.Value}' appears twice.");
            }

            result[key.Value] = Read(parser, keyPath, places, depth + 1);
        }

        return result;
    }

    private static JsonValue? ReadScalar(Scalar scalar)
    {
        if (scalar.Style != ScalarStyle.Plain)
        {
            return JsonValue.Create(scalar.Value);
        }

        switch (scalar.Value)
        {
            case "" or "~" or "null" or "Null" or "NULL": return null;
            case "true" or "True" or "TRUE": return JsonValue.Create(true);
            case "false" or "False" or "FALSE": return JsonValue.Create(false);
        }

        if (long.TryParse(scalar.Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var integer))
        {
            return JsonValue.Create(integer);
        }

        return YamlWriter.LooksNumeric(scalar.Value) && double.TryParse(scalar.Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var number)
            ? JsonValue.Create(number)
            : JsonValue.Create(scalar.Value);
    }
}

/// <summary>Writes JSON nodes as plain, stable YAML that reads well in a pull request.</summary>
public static partial class YamlWriter
{
    public static string Write(JsonObject root)
    {
        var output = new StringBuilder();
        WriteObject(output, root, 0);
        return output.ToString();
    }

    private static void WriteObject(StringBuilder output, JsonObject obj, int indent)
    {
        foreach (var (key, value) in obj)
        {
            output.Append(' ', indent).Append(Inline(key)).Append(':');
            WriteValue(output, value, indent);
        }
    }

    private static void WriteValue(StringBuilder output, JsonNode? value, int indent)
    {
        switch (value)
        {
            case JsonObject { Count: > 0 } obj:
                output.Append('\n');
                WriteObject(output, obj, indent + 2);
                break;
            case JsonArray { Count: > 0 } array:
                output.Append('\n');
                foreach (var item in array)
                {
                    WriteItem(output, item, indent + 2);
                }

                break;
            default:
                output.Append(' ').Append(ScalarText(value, indent + 2)).Append('\n');
                break;
        }
    }

    private static void WriteItem(StringBuilder output, JsonNode? item, int indent)
    {
        output.Append(' ', indent).Append('-');
        if (item is JsonObject { Count: > 0 } obj)
        {
            // Put the first key on the dash line, which is the usual YAML style for lists of objects.
            var body = new StringBuilder();
            WriteObject(body, obj, indent + 2);
            output.Append(' ').Append(body.ToString().AsSpan(indent + 2));
        }
        else
        {
            WriteValue(output, item, indent);
        }
    }

    private static string ScalarText(JsonNode? value, int indent) => value switch
    {
        null => "null",
        JsonObject => "{}",
        JsonArray => "[]",
        _ when value.GetValueKind() == JsonValueKind.String => Text(value.GetValue<string>(), indent),
        _ => value.ToJsonString(),
    };

    private static string Text(string text, int indent)
    {
        if (!text.Contains('\n') || !CanUseBlock(text))
        {
            return Inline(text);
        }

        var trimmed = text.TrimEnd('\n');
        var style = (text.Length - trimmed.Length) switch { 0 => "|-", 1 => "|", _ => "|+" };
        var output = new StringBuilder(style);
        foreach (var line in (style == "|+" ? text[..^1] : trimmed).Split('\n'))
        {
            output.Append('\n');
            if (line.Length > 0)
            {
                output.Append(' ', indent).Append(line);
            }
        }

        return output.ToString();
    }

    private static bool CanUseBlock(string text) =>
        text[0] is not (' ' or '\n' or '\t') && text.All(c => c is '\n' or '\t' || (!char.IsControl(c) && c is not ('\u0085' or '\u2028' or '\u2029' or '\uFEFF')));

    private static string Inline(string text) =>
        (PlainText().IsMatch(text) || Guid.TryParseExact(text, "D", out _)) && !Reserved().IsMatch(text) && !LooksNumeric(text)
            ? text
            : JsonEscape().Replace(JsonValue.Create(text).ToText(), WholeCharacter).Replace("\u0085", "\\u0085").Replace("\u2028", "\\u2028").Replace("\u2029", "\\u2029").Replace("\uFEFF", "\\uFEFF");

    /// <summary>
    /// JSON writes a character such as an emoji as two escapes, which YAML does not allow. It is written as itself, or with
    /// YAML's own escape when nobody could see it.
    /// </summary>
    private static string WholeCharacter(Match escape)
    {
        if (!escape.Groups["high"].Success)
        {
            return escape.Value;
        }

        var character = string.Concat(Unit("high"), Unit("low"));
        return Output.Text.IsUnseen(character, 0) ? $"\\U{char.ConvertToUtf32(character, 0):X8}" : character;

        char Unit(string name) => (char)int.Parse(escape.Groups[name].ValueSpan, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
    }

    /// <summary>One escape, or the two that stand for one character. A backslash that is part of the text comes as two, and is passed over.</summary>
    [GeneratedRegex(@"\\(?:u(?<high>[Dd][89ABab][0-9A-Fa-f]{2})\\u(?<low>[Dd][C-Fc-f][0-9A-Fa-f]{2})|.)")]
    private static partial Regex JsonEscape();

    internal static bool LooksNumeric(string text) => NumberText().IsMatch(text);

    [GeneratedRegex(@"^[A-Za-z_]([A-Za-z0-9 _./(),+@-]*[A-Za-z0-9_./()@-])?\z")]
    private static partial Regex PlainText();

    [GeneratedRegex(@"^(true|false|null|yes|no|on|off|y|n)\z", RegexOptions.IgnoreCase)]
    private static partial Regex Reserved();

    [GeneratedRegex(@"^[-+]?(\d+(\.\d*)?|\.\d+)([eE][-+]?\d+)?\z")]
    private static partial Regex NumberText();
}
