namespace SentinelWorkbench.Sentinel;

/// <summary>
/// A tag at the start of an analytics rule's description says whether Defender may merge its alerts with others into one
/// incident. Without one, the setting of the tenant decides, which starts as no. The capitals do not matter:
/// https://learn.microsoft.com/defender-xdr/exclude-analytics-rules-correlation.
/// </summary>
public static class CorrelationTag
{
    public const string Include = "#INC_CORR#";
    public const string Exclude = "#DONT_CORR#";

    /// <summary>The tag that takes effect, or null.</summary>
    public static string? In(string? description) =>
        new[] { Include, Exclude }.FirstOrDefault(t => description?.TrimStart().StartsWith(t, StringComparison.OrdinalIgnoreCase) == true);

    /// <summary>A tag that is in the text but does nothing, because it is not at the start. Null when there is none.</summary>
    public static string? Misplaced(string? description) =>
        In(description) is not null ? null : new[] { Include, Exclude }.FirstOrDefault(t => description?.Contains(t, StringComparison.OrdinalIgnoreCase) == true);

    /// <summary>The description for people to read.</summary>
    public static string? Without(string? description) => In(description) is { } tag ? description!.TrimStart()[tag.Length..].TrimStart() : description;
}
