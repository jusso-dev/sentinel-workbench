using System.Globalization;
using System.Xml;

namespace SentinelWorkbench.Common;

/// <summary>Parses ISO 8601 durations (as used by ARM and Graph) and short forms such as 24h or 7d.</summary>
public static class Durations
{
    public static bool TryParseIso(string? text, out TimeSpan value)
    {
        value = default;
        // Months and years have no fixed length, so neither API accepts them for rule schedules.
        if (string.IsNullOrWhiteSpace(text) || text[0] != 'P' || text.Split('T')[0].AsSpan().ContainsAny('Y', 'M'))
        {
            return false;
        }

        try
        {
            value = XmlConvert.ToTimeSpan(text);
            return true;
        }
        catch (Exception ex) when (ex is FormatException or OverflowException)
        {
            return false;
        }
    }

    public static TimeSpan ParseFlexible(string text)
    {
        if (TryParseIso(text, out var iso))
        {
            return iso;
        }

        if (text.Length > 1
            && double.TryParse(text.AsSpan(0, text.Length - 1), NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out var amount)
            && amount is > 0 and < 100_000)
        {
            switch (char.ToLowerInvariant(text[^1]))
            {
                case 'm': return TimeSpan.FromMinutes(amount);
                case 'h': return TimeSpan.FromHours(amount);
                case 'd': return TimeSpan.FromDays(amount);
                case 'w': return TimeSpan.FromDays(amount * 7);
            }
        }

        throw new WorkbenchException($"'{text}' is not a duration. Use a short form such as 30m, 24h or 7d, or ISO 8601 such as PT24H.");
    }

    /// <summary>The short form that <see cref="ParseFlexible"/> reads, such as 14d, 24h or 90m.</summary>
    public static string ToShort(TimeSpan value) =>
        value.TotalDays >= 2 && value.TotalDays % 1 == 0 ? $"{value.TotalDays:0}d" : value.TotalHours % 1 == 0 ? $"{value.TotalHours:0}h" : $"{Math.Ceiling(value.TotalMinutes):0}m";

    public static string ToIso(TimeSpan value) => XmlConvert.ToString(value);

    /// <summary>Gives equal durations one spelling, so PT60M and PT1H do not show up as drift.</summary>
    public static string Canonical(string text) => TryParseIso(text, out var value) ? ToIso(value) : text;
}
