using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.GitOps;

namespace SentinelWorkbench.Config;

/// <summary>Sets one value in sentinel-workbench.yaml and keeps the comments and layout of everything else.</summary>
public static class ConfigEditor
{
    /// <summary>Returns null if the file is laid out in a way that cannot be edited safely, such as inline maps.</summary>
    public static string? Set(string yaml, string? section, string key, string value)
    {
        var newline = yaml.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
        var lines = yaml.ReplaceLineEndings("\n").Split('\n').ToList();
        var quoted = JsonValue.Create(value).ToText();
        if (section is null)
        {
            Replace(lines, 0, lines.Count, "", key, quoted, insertAt: 0);
        }
        else
        {
            var start = lines.FindIndex(l => IsKey(l, "", section));
            if (start < 0)
            {
                while (lines.Count > 0 && lines[^1].Length == 0)
                {
                    lines.RemoveAt(lines.Count - 1);
                }

                lines.AddRange(["", $"{section}:", $"  {key}: {quoted}", ""]);
            }
            else
            {
                var end = lines.FindIndex(start + 1, l => l.Length > 0 && !char.IsWhiteSpace(l[0]) && l[0] != '#');
                end = end < 0 ? lines.Count : end;
                var child = lines.Skip(start + 1).Take(end - start - 1).FirstOrDefault(l => l.Trim().Length > 0 && !l.TrimStart().StartsWith('#'));
                var indent = child is null ? "  " : child[..^child.TrimStart().Length];
                Replace(lines, start + 1, end, indent, key, quoted, insertAt: start + 1);
            }
        }

        var edited = string.Join(newline, lines);
        return Matches(yaml, edited, section, key, value) ? edited : null;
    }

    private static void Replace(List<string> lines, int start, int end, string indent, string key, string quoted, int insertAt)
    {
        var line = $"{indent}{key}: {quoted}";
        var index = lines.FindIndex(start, end - start, l => IsKey(l, indent, key));
        if (index >= 0)
        {
            lines[index] = line;
        }
        else
        {
            lines.Insert(insertAt, line);
        }
    }

    private static bool IsKey(string line, string indent, string key) => line.StartsWith($"{indent}{key}:", StringComparison.Ordinal);

    /// <summary>Reads the result back and checks that the one value changed and nothing else did.</summary>
    private static bool Matches(string before, string after, string? section, string key, string value)
    {
        try
        {
            var expected = YamlDocument.Parse(before, WorkbenchConfig.FileName).Root.CloneObject();
            if (section is not null && expected[section] is not JsonObject)
            {
                expected[section] = new JsonObject();
            }

            (section is null ? expected : (JsonObject)expected[section]!)[key] = value;
            return JsonNode.DeepEquals(expected, YamlDocument.Parse(after, WorkbenchConfig.FileName).Root);
        }
        catch (WorkbenchException)
        {
            return false;
        }
    }
}
