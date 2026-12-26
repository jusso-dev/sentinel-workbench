namespace SentinelWorkbench.Common;

/// <summary>An expected failure with a message that is safe and useful to show to the user.</summary>
public class WorkbenchException(string message, Exception? inner = null, string? fix = null) : Exception(message, inner)
{
    /// <summary>What the user can do about it, when that is known.</summary>
    public string? Fix { get; } = fix;
}
