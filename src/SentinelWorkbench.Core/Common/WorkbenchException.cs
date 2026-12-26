namespace SentinelWorkbench.Common;

/// <summary>An expected failure with a message that is safe and useful to show to the user.</summary>
public class WorkbenchException(string message, Exception? inner = null) : Exception(message, inner);
