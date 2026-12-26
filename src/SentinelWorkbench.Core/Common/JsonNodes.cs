using System.Buffers;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace SentinelWorkbench.Common;

/// <summary>
/// Small helpers over <see cref="JsonNode"/>. Rules are kept as JSON nodes rather than typed models so that
/// properties Microsoft adds later survive a read, modify, write cycle instead of being silently dropped.
/// </summary>
public static class JsonNodes
{
    public static string? Str(this JsonNode? node, params ReadOnlySpan<string> path)
    {
        var target = Dig(node, path);
        return target is JsonValue value && value.GetValueKind() == JsonValueKind.String ? value.GetValue<string>() : null;
    }

    public static bool? Bool(this JsonNode? node, params ReadOnlySpan<string> path) => Dig(node, path)?.GetValueKind() switch
    {
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => null,
    };

    public static long? Int(this JsonNode? node, params ReadOnlySpan<string> path)
    {
        var target = Dig(node, path);
        return target?.GetValueKind() == JsonValueKind.Number
            && long.TryParse(target.ToJsonString(), out var number) ? number : null;
    }

    public static JsonObject? Obj(this JsonNode? node, params ReadOnlySpan<string> path) => Dig(node, path) as JsonObject;

    public static JsonArray? Arr(this JsonNode? node, params ReadOnlySpan<string> path) => Dig(node, path) as JsonArray;

    public static IReadOnlyList<string> Strings(this JsonNode? node, params ReadOnlySpan<string> path)
    {
        if (Dig(node, path) is not JsonArray array)
        {
            return [];
        }

        var result = new List<string>(array.Count);
        foreach (var item in array)
        {
            if (item.Str() is { } text)
            {
                result.Add(text);
            }
        }

        return result;
    }

    public static DateTimeOffset? Date(this JsonNode? node, params ReadOnlySpan<string> path) =>
        DateTimeOffset.TryParse(node.Str(path), out var date) ? date : null;

    private static JsonNode? Dig(JsonNode? node, ReadOnlySpan<string> path)
    {
        foreach (var key in path)
        {
            if (node is not JsonObject obj || !obj.TryGetPropertyValue(key, out node))
            {
                return null;
            }
        }

        return node;
    }

    public static JsonObject CloneObject(this JsonObject source) => (JsonObject)source.DeepClone();

    public static JsonArray ToJsonArray(this IEnumerable<string> values)
    {
        var array = new JsonArray();
        foreach (var value in values)
        {
            array.Add((JsonNode?)JsonValue.Create(value));
        }

        return array;
    }

    public static string ToText(this JsonNode? node, bool indented = false)
    {
        if (node is null)
        {
            return "null";
        }

        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Indented = indented,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        }))
        {
            node.WriteTo(writer);
        }

        return Encoding.UTF8.GetString(buffer.WrittenSpan);
    }

    public static JsonObject ParseObject(string json, string what)
    {
        try
        {
            return JsonNode.Parse(json) as JsonObject
                ?? throw new WorkbenchException($"{what} was not a JSON object.");
        }
        catch (JsonException ex)
        {
            throw new WorkbenchException($"{what} was not valid JSON: {ex.Message}", ex);
        }
    }
}
