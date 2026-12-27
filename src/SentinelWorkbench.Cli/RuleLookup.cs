using System.Net;
using System.Text.RegularExpressions;
using SentinelWorkbench.Common;
using SentinelWorkbench.Defender;
using SentinelWorkbench.Http;
using SentinelWorkbench.Output;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Cli;

/// <summary>Finds the rule that a command names, by its ID or by its full name. An ID is tried first, because it is exact.</summary>
internal static partial class RuleLookup
{
    public static async Task<AlertRule> SentinelAsync(Workbench workbench, string given, CancellationToken cancellationToken)
    {
        if (await ByIdAsync(given, id => workbench.Sentinel.GetAsync(id, cancellationToken)) is { } rule)
        {
            return rule;
        }

        var list = await workbench.Sentinel.ListAsync(cancellationToken);
        return ByName(list.Rules, given, r => r.Id, r => r.CleanDisplayName, "Sentinel rule", "rules list", list.Warning);
    }

    public static async Task<DetectionRule> DefenderAsync(Workbench workbench, string given, CancellationToken cancellationToken) =>
        await ByIdAsync(given, id => workbench.Defender.GetAsync(id, cancellationToken))
        ?? ByName(await workbench.Defender.ListAsync(cancellationToken), given, r => r.Id, r => r.DisplayName, "custom detection", "detections list", null);

    private static async Task<T?> ByIdAsync<T>(string given, Func<string, Task<T>> get) where T : class
    {
        // Azure may refuse a name with spaces outright, so only ask for what can be an ID.
        if (!IdPattern().IsMatch(given))
        {
            return null;
        }

        try
        {
            return await get(given);
        }
        catch (ApiException ex) when (ex.Status is HttpStatusCode.NotFound or HttpStatusCode.BadRequest)
        {
            // There is no such ID, or the service says that it cannot be one. It may be a name of one word.
            return null;
        }
    }

    /// <summary>The whole name has to match, and only one rule may have it, because the command may turn the rule off or delete it.</summary>
    private static T ByName<T>(IReadOnlyList<T> rules, string given, Func<T, string> id, Func<T, string> name, string what, string command, string? warning)
    {
        var wanted = AlertRule.WithoutPrefix(given.Trim());
        var found = rules.Where(r => name(r).Trim().Equals(wanted, StringComparison.OrdinalIgnoreCase)).ToList();
        if (found.Count == 1)
        {
            return found[0];
        }

        if (found.Count > 1)
        {
            throw new WorkbenchException($"{found.Count} rules are called '{Text.Printable(wanted)}': {string.Join(", ", found.Select(id))}.", fix: "Use the ID of the one you mean.");
        }

        var names = rules.Select(name).ToArray();
        var similar = names.Where(n => n.Contains(wanted, StringComparison.OrdinalIgnoreCase)).Take(4).ToList();
        if (similar.Count == 0 && Spelling.Closest(wanted, names) is { } close)
        {
            similar.Add(close);
        }

        throw new WorkbenchException(
            $"There is no {what} with the ID or name '{Text.Printable(wanted)}'.{(warning is null ? "" : " " + warning)}",
            fix: similar.Count switch
            {
                0 => $"Run '{command}' to see them all.",
                1 => $"Did you mean '{Text.Printable(similar[0])}'?",
                > 3 => $"Many names contain that text. Run '{command}' to see them, and give the whole name.",
                _ => $"Give the whole name. These contain that text: {string.Join(", ", similar.Select(n => $"'{Text.Printable(n)}'"))}.",
            });
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._-]*\z")]
    private static partial Regex IdPattern();
}
