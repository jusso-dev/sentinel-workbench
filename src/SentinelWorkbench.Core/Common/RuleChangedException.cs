namespace SentinelWorkbench.Common;

/// <summary>Someone else changed a rule between reading it and writing it, so the write was not made.</summary>
public sealed class RuleChangedException(string name, Exception? inner = null)
    : WorkbenchException($"'{name}' was changed in the tenant after it was read, so nothing was saved over it.", inner, "Read the rule again to see that change, then repeat yours if it is still needed.");
