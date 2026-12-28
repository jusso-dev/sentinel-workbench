namespace SentinelWorkbench.Kql;

/// <summary>
/// Defender's tables have the same names in Sentinel, but not quite the same columns. A query that was written for the copies
/// in Sentinel can so fail or find nothing in Defender. All of it is from
/// https://learn.microsoft.com/azure/sentinel/transition-advanced-hunting-tables, as of December 2026. TimeGenerated is not a
/// problem: Defender takes it for the time of the event.
/// </summary>
public static class DefenderSchema
{
    private static readonly string[] IdentityTables = ["IdentityLogonEvents", "IdentityDirectoryEvents", "IdentityQueryEvents"];

    /// <summary>Columns that are objects or lists in Sentinel, and text in Defender.</summary>
    private static readonly (string[] Tables, string[] Columns)[] TextInDefender =
    [
        (["DeviceEvents", "DeviceFileEvents", "DeviceProcessEvents", "DeviceLogonEvents", "DeviceNetworkEvents", "DeviceInfo", "EmailEvents", "AlertEvidence"], ["AdditionalFields"]),
        (["DeviceInfo"], ["LoggedOnUsers"]),
        (["DeviceNetworkInfo"], ["IPAddresses", "DnsAddresses", "ConnectedNetworks", "DefaultGateways"]),
    ];

    /// <summary>
    /// Columns that Defender does not have, and what to use. Null when nothing takes their place. The reference pages of the tables in
    /// <see cref="Disputed"/> do list them. The page above says that it shows what Defender returns, and how to make sure.
    /// </summary>
    private static readonly (string Table, string Column, string? Instead)[] Missing =
    [
        ("AlertEvidence", "AzureResourceId", "ResourceID"),
        ("AlertEvidence", "AzureResourceType", "ResourceType"),
        ("AlertEvidence", "AzureSubscriptionId", "SubscriptionId"),
        ("CallActivityEvents", "OriginatorUserObjectId", "OriginatorObjectId"),
        ("CloudAuditEvents", "CloudResourceId", "AzureResourceId, AwsResourceName or GcpFullResourceName"),
        ("DeviceInfo", "DeviceObjectId", null),
        ("DisruptionAndResponseEvents", "DataSources", "DataSource"),
        ("EmailEvents", "LastEventExecutionTime", null),
        ("MessageEvents", "MessageFormatSubtype", null),
        ("MessageEvents", "MessageFormatType", null),
        ("MessageEvents", "MessageSubject", "Subject"),
        ("MessageUrlInfo", "ThreatTypes", "a join with MessageEvents on TeamsMessageId"),
    ];

    private static readonly string[] Disputed = ["MessageEvents", "MessageUrlInfo"];

    /// <summary>Tables that do have ThreatTypes, so that it is from there when one of them is read too.</summary>
    private static readonly string[] WithThreatTypes = ["MessageEvents", "EmailEvents", "EmailPostDeliveryEvents", "UrlClickEvents"];

    /// <summary>What has to change before a query for Sentinel's copies of these tables works in Defender, one sentence for each.</summary>
    public static IReadOnlyList<string> Differences(string query)
    {
        var tokens = KqlLexer.Tokenise(query, []).Where(t => t.Kind != KqlTokenKind.Comment).ToList();
        var words = tokens.Where(t => t.Kind == KqlTokenKind.Word).Select(t => t.Text).ToHashSet(StringComparer.Ordinal);
        var found = new List<string>();
        foreach (var (tables, columns) in TextInDefender)
        {
            if (tables.FirstOrDefault(words.Contains) is { } table)
            {
                found.AddRange(columns.Where(c => IsTakenApart(tokens, c)).Select(c => $"{c} in {table} is text there. Parse it before you use its parts: todynamic(tostring({c}))."));
            }
        }

        if (IdentityTables.FirstOrDefault(words.Contains) is { } identity)
        {
            found.AddRange(new[] { "Port", "DestinationPort" }.Where(c => IsComparedWithText(tokens, c)).Select(c => $"{c} in {identity} is a number there. Compare it with one: toint({c}) == 445."));
        }

        found.AddRange(Missing.Where(m => words.Contains(m.Table) && words.Contains(m.Column) && !(m.Column == "ThreatTypes" && words.Overlaps(WithThreatTypes)))
            .Select(m => $"{m.Table} has no {m.Column} there. {(m.Instead is null ? "Take it out" : $"Use {m.Instead}")}.{(Disputed.Contains(m.Table) ? $" Microsoft's pages disagree about this column, so check with: {m.Table} | getschema." : "")}"));
        if (words.Contains("EmailPostDeliveryEvents") && words.Contains("ApproverUpn") && !words.Contains("column_ifexists"))
        {
            found.Add("EmailPostDeliveryEvents has no ApproverUpn there in most tenants. Take it out, or use column_ifexists(\"ApproverUpn\", \"\").");
        }

        // A data collection rule adds these to the copy in Sentinel. SentinelScope_CF is the one that Defender knows itself.
        if (words.FirstOrDefault(KqlTables.Defender.Contains) is { } any && words.Where(w => w.EndsWith("_CF", StringComparison.Ordinal) && w != "SentinelScope_CF").Order(StringComparer.Ordinal).ToList() is { Count: > 0 } custom)
        {
            found.Add($"{any} has no custom columns there, so {string.Join(", ", custom)} cannot come from it.");
        }

        return found;
    }

    /// <summary>True for AdditionalFields.Name, AdditionalFields["Name"] and mv-expand AdditionalFields, unless the query parses the column first.</summary>
    private static bool IsTakenApart(List<KqlToken> tokens, string column)
    {
        var expands = false;
        var used = false;
        for (var i = 0; i < tokens.Count; i++)
        {
            expands = !tokens[i].Is("|") && (expands || tokens[i].Is("mv-expand") || tokens[i].Is("mvexpand") || tokens[i].Is("mv-apply"));
            if (!tokens[i].Is(column) || (i > 0 && tokens[i - 1].Is(".")))
            {
                continue;
            }

            KqlToken? next = i + 1 < tokens.Count ? tokens[i + 1] : null;
            if (next?.Is("=") == true && !(i + 2 < tokens.Count && (tokens[i + 2].Is("=") || tokens[i + 2].Is("~"))))
            {
                // Such as "extend AdditionalFields = parse_json(AdditionalFields)".
                return used;
            }

            if (expands && i > 1 && tokens[i - 1].Is("(") && tokens[i - 2].Text is ("todynamic" or "parse_json" or "parsejson" or "toobject"))
            {
                // "mv-expand todynamic(X)" keeps the name X for what it parsed.
                return used;
            }

            used |= next?.Is(".") == true || next?.Is("[") == true || (expands && !(i > 0 && tokens[i - 1].Is("(")));
        }

        return used;
    }

    private static bool IsComparedWithText(List<KqlToken> tokens, string column)
    {
        for (var i = 0; i + 2 < tokens.Count; i++)
        {
            if (!tokens[i].Is(column))
            {
                continue;
            }

            // Past "==", "!=", "=~", "in (" and "in~ (", to the value.
            var value = i + 1;
            while (value < tokens.Count && value <= i + 4 && (tokens[value].Text is "=" or "!" or "~" or "(" || tokens[value].Is("in")))
            {
                value++;
            }

            if (value > i + 1 && value < tokens.Count && tokens[value].Kind == KqlTokenKind.String)
            {
                return true;
            }
        }

        return false;
    }
}
