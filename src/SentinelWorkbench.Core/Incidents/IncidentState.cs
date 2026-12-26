using System.Text.Json.Nodes;
using SentinelWorkbench.Common;

namespace SentinelWorkbench.Incidents;

/// <summary>Someone else worked on an incident between showing it and changing it, so the change was not made.</summary>
public sealed class IncidentChangedException(string id, IReadOnlyList<string> changes)
    : WorkbenchException($"Nothing was saved, because incident {id} was changed after you opened it: {string.Join(", ", changes)}.", fix: "Check the latest version, then repeat your change if it is still needed.");

/// <summary>The parts of an incident that analysts change. New alerts also update an incident, but do not count here.</summary>
public sealed record IncidentState(string? AssignedTo, string? Status, string? Classification, string? Determination)
{
    public static IncidentState Of(JsonObject incident) =>
        new(incident.Str("assignedTo"), incident.Str("status"), incident.Str("classification"), incident.Str("determination"));

    /// <summary>Says what is different in a later version, or nothing when it is the same.</summary>
    public IReadOnlyList<string> ChangesIn(IncidentState later)
    {
        var changes = new List<string>();
        if (!Same(AssignedTo, later.AssignedTo))
        {
            changes.Add(Known(later.AssignedTo) is { } owner ? $"the owner is now {owner}" : "the owner was removed");
        }

        Compare("status", Status, later.Status);
        Compare("classification", Classification, later.Classification);
        Compare("determination", Determination, later.Determination);
        return changes;

        void Compare(string name, string? before, string? now)
        {
            if (!Same(before, now))
            {
                changes.Add(Known(now) is { } value ? $"the {name} is now {Words(value)}" : $"the {name} was removed");
            }
        }
    }

    private static bool Same(string? a, string? b) => string.Equals(Known(a), Known(b), StringComparison.OrdinalIgnoreCase);

    private static string? Known(string? value) => value is null or "" or "unknown" ? null : value;

    /// <summary>Turns "inProgress" into "in progress".</summary>
    private static string Words(string value) => string.Concat(value.Select(c => char.IsAsciiLetterUpper(c) ? $" {char.ToLowerInvariant(c)}" : $"{c}"));
}
