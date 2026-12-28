namespace SentinelWorkbench.Kql;

/// <summary>
/// Finds comparisons with a value that Microsoft has renamed. Such a query runs without an error and matches nothing. Microsoft
/// changed the queries that are saved in Defender, but cannot change those in files. From
/// https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-changes, as of December 2026.
/// </summary>
internal static class KqlRenames
{
    private const string Source = "https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-changes";

    private static readonly (string Column, string[] Tables, Dictionary<string, string> Values)[] Renamed =
    [
        ("ActionType", ["DeviceEvents"], new(StringComparer.OrdinalIgnoreCase)
        {
            ["UsbDriveMount"] = "UsbDriveMounted",
            ["UsbDriveUnmount"] = "UsbDriveUnmounted",
            ["WriteProcessMemoryApiCall"] = "WriteToLsassProcessMemory",
        }),
        ("DetectionSource", ["AlertInfo", "AlertEvidence"], new(StringComparer.OrdinalIgnoreCase)
        {
            ["Defender for Cloud Apps"] = "Microsoft Defender for Cloud Apps",
            ["WindowsDefenderAtp"] = "EDR",
            ["WindowsDefenderAv"] = "Antivirus",
            ["WindowsDefenderSmartScreen"] = "SmartScreen",
            ["CustomerTI"] = "Custom TI",
            ["OfficeATP"] = "Microsoft Defender for Office 365",
            ["MTP"] = "Microsoft Defender XDR",
            ["AzureATP"] = "Microsoft Defender for Identity",
            ["CustomDetection"] = "Custom detection",
            ["AutomatedInvestigation"] = "Automated investigation",
            ["ThreatExperts"] = "Microsoft Threat Experts",
            ["3rd party TI"] = "3rd Party sensors",
        }),
        ("ServiceSource", ["AlertInfo", "AlertEvidence"], new(StringComparer.OrdinalIgnoreCase)
        {
            ["Microsoft Defender ATP"] = "Microsoft Defender for Endpoint",
            ["Microsoft Threat Protection"] = "Microsoft Defender XDR",
            ["Office 365 ATP"] = "Microsoft Defender for Office 365",
            ["Azure ATP"] = "Microsoft Defender for Identity",
        }),
    ];

    /// <summary>One warning for each old value. Nothing is said when the query has the new value too, because then it covers both.</summary>
    public static IReadOnlyList<KqlIssue> Find(List<KqlToken> tokens)
    {
        var found = new List<KqlIssue>();
        var texts = tokens.Where(t => t.Kind == KqlTokenKind.String).Select(Text).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var (column, tables, values) in Renamed)
        {
            if (!tokens.Any(t => t.Kind == KqlTokenKind.Word && tables.Contains(t.Text)))
            {
                continue;
            }

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (var i = 0; i < tokens.Count; i++)
            {
                if (tokens[i].Kind == KqlTokenKind.String && Text(tokens[i]) is var old && values.TryGetValue(old, out var now) && !texts.Contains(now) && !seen.Contains(old)
                    && IsWholeValueOf(column, tokens, i) && seen.Add(old))
                {
                    found.Add(new(false, tokens[i].Line, tokens[i].Column,
                        $"Microsoft renamed the {column} '{old}' to '{now}', so this matches nothing. It changed queries that are saved in Defender, but not those kept elsewhere: {Source}."));
                }
            }
        }

        return found;
    }

    /// <summary>
    /// True for a text that the whole column is compared with: after ==, =~, != or !~, or in the list of "in". Other operators, such
    /// as "contains", can match a part of the new value.
    /// </summary>
    private static bool IsWholeValueOf(string column, List<KqlToken> tokens, int value)
    {
        var at = value - 1;
        if (at > 0 && tokens[at].Text is "=" or "~" && tokens[at - 1].Text is "=" or "!")
        {
            return at > 1 && tokens[at - 2].Is(column);
        }

        while (at >= 0 && value - at < KqlAnalysis.Far && (tokens[at].Kind == KqlTokenKind.String || tokens[at].Is(",")))
        {
            at--;
        }

        if (at < 1 || !tokens[at].Is("("))
        {
            return false;
        }

        at -= tokens[at - 1].Is("~") ? 2 : 1;
        if (at < 1 || !tokens[at].Is("in"))
        {
            return false;
        }

        at -= tokens[at - 1].Is("!") ? 2 : 1;
        return at >= 0 && tokens[at].Is(column);
    }

    private static string Text(KqlToken token) => token.Text.TrimStart('@', 'h', 'H').Trim('"', '\'');
}
