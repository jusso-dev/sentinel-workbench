using System.Text.Json.Nodes;
using System.Xml;
using SentinelWorkbench.Common;
using SentinelWorkbench.GitOps;
using SentinelWorkbench.Kql;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.Defender;

public enum GapLevel
{
    /// <summary>The rule cannot be converted as it stands.</summary>
    Blocker,

    /// <summary>The converted rule would detect or alert differently until someone changes it.</summary>
    Manual,

    /// <summary>A platform difference to know about.</summary>
    Info,
}

public sealed record MigrationGap(GapLevel Level, string Title, string Detail);

public sealed record MigrationAssessment(string RuleId, string DisplayName, string Kind, IReadOnlyList<MigrationGap> Gaps, string? MatchingDetectionId)
{
    /// <summary>True when the rule and the detection that was made from it are both on, so that both raise alerts.</summary>
    public bool BothOn { get; init; }

    public string Verdict => Gaps.Any(g => g.Level == GapLevel.Blocker) ? "not eligible"
        : Gaps.Any(g => g.Level == GapLevel.Manual) ? "needs changes"
        : "ready";
}

/// <summary>
/// Compares a Sentinel analytics rule with what custom detections support. The gaps come from Microsoft's own pages:
/// https://learn.microsoft.com/azure/sentinel/compare-analytics-rules-custom-detections and
/// https://learn.microsoft.com/azure/sentinel/transition-custom-detections-migration-blockers
/// </summary>
public static class Migration
{
    /// <param name="automation">The automation rules of the workspace, or null when they could not be read.</param>
    public static MigrationAssessment Assess(AlertRule rule, IEnumerable<DetectionRule> detections, IReadOnlyList<AutomationRule>? automation = null)
    {
        // A converted rule keeps its ID, whatever happens to its name and query after.
        var all = detections as IReadOnlyCollection<DetectionRule> ?? [.. detections];
        var match = all.FirstOrDefault(d => d.Id.Equals(rule.Id, StringComparison.OrdinalIgnoreCase))
            ?? all.FirstOrDefault(d => d.DisplayName.Equals(rule.CleanDisplayName, StringComparison.OrdinalIgnoreCase)
                || (rule.Query is { } query && d.Query is { } other && RuleCanonical.NormaliseQuery(query) == RuleCanonical.NormaliseQuery(other)));
        return new(rule.Id, rule.CleanDisplayName, rule.Kind, Gaps(rule, automation), match?.Id) { BothOn = rule.Enabled && match?.IsEnabled == true };
    }

    private static List<MigrationGap> Gaps(AlertRule rule, IReadOnlyList<AutomationRule>? automation)
    {
        var gaps = new List<MigrationGap>();
        void Add(GapLevel level, string title, string detail) => gaps.Add(new(level, title, detail));

        if (!RuleKinds.HasQuery(rule.Kind))
        {
            Add(GapLevel.Blocker, $"{rule.Kind} rules cannot be converted", rule.Kind switch
            {
                RuleKinds.Fusion => "The Defender XDR correlation engine replaces Fusion, and the rule is turned off when the workspace is onboarded.",
                RuleKinds.IncidentCreation => "Not supported in the Defender portal. Defender creates these incidents itself.",
                _ => "Only Scheduled and NRT rules have a query to convert.",
            });
            return gaps;
        }

        if (string.IsNullOrWhiteSpace(rule.Query))
        {
            Add(GapLevel.Blocker, "No query", "The rule has no KQL query.");
            return gaps;
        }

        var properties = rule.Properties;
        var analysis = KqlAnalysis.Run(rule.Query);
        var alertPerResult = "AlertPerResult".Equals(properties.Str("eventGroupingSettings", "aggregationKind"), StringComparison.OrdinalIgnoreCase);
        if (rule.IsAutoDisabled)
        {
            Add(GapLevel.Manual, "The rule is AUTO DISABLED", "Fix the query before converting it. The same failure is likely in Defender.");
        }

        var threshold = properties.Int("triggerThreshold") ?? 0;
        var trigger = properties.Str("triggerOperator") ?? "GreaterThan";
        if (rule.Kind == RuleKinds.Scheduled && !(trigger == "GreaterThan" && threshold == 0))
        {
            Add(GapLevel.Manual, "Alert threshold", $"Custom detections alert on any result. Build the '{trigger} {threshold}' threshold into the query.");
        }

        if (rule.Kind == RuleKinds.Scheduled)
        {
            var (frequency, exact) = Frequency(rule, analysis);
            if (!exact)
            {
                Add(GapLevel.Manual, "Frequency", $"This query reads Defender XDR tables, so it can only run every 1, 3, 12 or 24 hours. {properties.Str("queryFrequency")} becomes {frequency}.");
            }

            var (level, detail) = Lookback(rule.Query, properties, frequency, analysis);
            Add(level, "Lookback", detail);
        }
        else if (RuleValidator.ContinuousBlockers(analysis) is { Count: > 0 } blockers)
        {
            Add(GapLevel.Manual, "Not eligible for continuous detection", $"The converted rule runs hourly because {string.Join(" Also, ", blockers)}");
        }
        else if (!alertPerResult)
        {
            Add(GapLevel.Manual, "One alert for all results", "This rule puts everything a run finds into one alert. A continuous detection cannot, so expect an alert for each different event. If they have to stay together, run it on a schedule and summarize in the query.");
        }

        if (properties.Bool("incidentConfiguration", "createIncident") == false)
        {
            Add(GapLevel.Manual, "Alerts without incidents", "Custom detections always create incidents. This rule is set to create alerts only.");
        }

        if (properties.Bool("suppressionEnabled") == true)
        {
            Add(GapLevel.Manual, "Suppression", $"Custom detections cannot pause after an alert. The {properties.Str("suppressionDuration")} suppression is lost.");
        }

        if (analysis.Words.Contains("workspace"))
        {
            Add(GapLevel.Manual, "Cross-workspace query", "The workspace() operator is not supported in custom detections yet.");
        }

        if (DefenderSchema.Differences(rule.Query) is { Count: > 0 } differences)
        {
            Add(GapLevel.Manual, "Table differences", $"Defender's own tables differ from their copies in Sentinel. {string.Join(' ', differences)}");
        }

        if (analysis.SavedFunctions is { Count: > 0 } functions)
        {
            // From https://learn.microsoft.com/defender-xdr/advanced-hunting-microsoft-defender#known-issues.
            Add(GapLevel.Manual, "Saved functions", $"The query uses {string.Join(", ", functions)}, saved in the Sentinel workspace. Custom detections cannot use functions from there. Save each one again as a shared function in advanced hunting, where a function cannot call another, or put its query in this one. For an ASIM parser, use the one that comes with Sentinel, such as _Im_Authentication.");
        }

        var overrides = properties.Obj("alertDetailsOverride");
        if (overrides.Str("alertSeverityColumnName") is not null || overrides.Str("alertTacticsColumnName") is not null || overrides.Arr("alertDynamicProperties") is { Count: > 0 })
        {
            Add(GapLevel.Manual, "Dynamic alert properties", "Only the alert title and description can come from query results. Dynamic severity, tactics and other properties are dropped.");
        }

        foreach (var mapping in properties.Arr("entityMappings") ?? [])
        {
            EntityGap(mapping, Add);
        }

        if (properties.Arr("sentinelEntitiesMappings") is { Count: > 0 } prebuilt)
        {
            Add(GapLevel.Manual, "Ready-made entities", $"The rule takes entities from the column {string.Join(", ", prebuilt.Select(p => p.Str("columnName")))}, as another alert lists them. Custom detections do not support that, so they are left out. Map each entity to a column of its own.");
        }

        var tactics = properties.Strings("tactics");
        if (tactics.Count != 1 && Techniques(properties) is { Count: > 0 } techniques)
        {
            Add(GapLevel.Manual, "MITRE techniques", $"{string.Join(", ", techniques)} {(techniques.Count == 1 ? "is" : "are")} left out. Custom detections list techniques under a tactic, and Sentinel does not record which belongs to which. " +
                (tactics.Count == 0 ? "Add a tactic, then add them under it." : $"Add each one under {string.Join(" or ", tactics)}."));
        }

        if (analysis.Columns is { IsExact: true } columns && !columns.Names.Overlaps(["Timestamp", "TimeGenerated"]))
        {
            Add(GapLevel.Info, "No event time column", "Return Timestamp or TimeGenerated. Without one, Defender uses the lookback window as the alert's event time.");
        }

        if (tactics.Count > 1)
        {
            Add(GapLevel.Info, "Several tactics", "Microsoft lists more than one tactic for a custom detection as planned. If Defender refuses the draft, keep only the main one.");
        }

        // Analytics rules start outside the correlation and custom detections inside it, so even without a tag this can change.
        switch (CorrelationTag.In(properties.Str("description")))
        {
            case CorrelationTag.Exclude:
                Add(GapLevel.Manual, "Incident correlation", $"The {CorrelationTag.Exclude} tag keeps this rule's alerts out of other incidents. It only works for analytics rules, so it is left out. After you create the detection, choose 'Exclude from correlation' on its page in the Defender portal. Graph v1.0 has no setting for it.");
                break;
            case null:
                Add(GapLevel.Info, "Incident correlation", "Defender may merge the alerts of a custom detection with others into one incident. For analytics rules, that is off unless the tenant or the rule turns it on. To keep them apart, choose 'Exclude from correlation' on the detection's page in the Defender portal.");
                break;
        }

        if (properties.Bool("incidentConfiguration", "groupingConfiguration", "enabled") == true)
        {
            Add(GapLevel.Info, "Alert grouping", "Grouping settings do not carry over. Defender groups alerts itself. Custom detections have their own alert grouping in preview, which can only be set in the Defender portal.");
        }

        if (alertPerResult)
        {
            Add(GapLevel.Info, "Alert per event", "Custom detections group identical events themselves. There is no setting for one alert per result.");
        }

        if (properties.Strings("tactics").Count > 0)
        {
            Add(GapLevel.Info, "MITRE ATT&CK page", "Custom detections do not appear on the MITRE ATT&CK coverage page yet. Microsoft lists this as planned.");
        }

        Add(GapLevel.Info, "First run", "A new custom detection first checks the past 30 days, so it can raise many alerts at once. Try the query in advanced hunting before you turn it on.");
Automation(rule, automation, Add);
        return gaps;
    }

    /// <summary>
    /// Automation rules do not support custom detections yet, which https://learn.microsoft.com/azure/sentinel/compare-analytics-rules-custom-detections
    /// lists as planned. One that names this rule was made for it, so it is lost for certain.
    /// </summary>
    private static void Automation(AlertRule rule, IReadOnlyList<AutomationRule>? automation, Action<GapLevel, string, string> add)
    {
        const string Support = "Sentinel automation rules with incident or alert triggers do not support custom detections yet.";
        var named = (automation ?? []).Where(a => a.Enabled && a.Names(rule.Id)).Select(a => $"'{a.DisplayName}'").ToList();
        if (named.Count > 0)
        {
            add(GapLevel.Manual, "Automation rules", $"{string.Join(", ", named)} {(named.Count == 1 ? "is" : "are")} limited to certain analytics rules, and this is one of them. {Support} What {(named.Count == 1 ? "it does" : "they do")}, such as running a playbook, stops when you turn this rule off.");
            return;
        }

        add(GapLevel.Info, "Automation rules", automation is null ? $"{Support} Check which playbooks depend on this rule."
            : $"No automation rule names this rule. Ones that apply to all rules may still act on it. {Support}");
    }

    /// <summary>
    /// Builds a detection file from a Sentinel rule. It is always disabled, so both rules never alert at once
    /// by accident.
    /// </summary>
    public static RuleDocument Scaffold(AlertRule rule)
    {
        if (!RuleKinds.HasQuery(rule.Kind) || string.IsNullOrWhiteSpace(rule.Query))
        {
            throw new WorkbenchException($"'{rule.CleanDisplayName}' is a {rule.Kind} rule with no query, so it cannot be converted to a custom detection.");
        }

        var properties = rule.Properties;
        var analysis = KqlAnalysis.Run(rule.Query);
        var overrides = properties.Obj("alertDetailsOverride");
        var description = CorrelationTag.Without(properties.Str("description"));
        var template = new JsonObject
        {
            ["title"] = overrides.Str("alertDisplayNameFormat") ?? rule.CleanDisplayName,
            ["description"] = overrides.Str("alertDescriptionFormat") ?? (description is { Length: > 0 } ? description : rule.CleanDisplayName),
            ["severity"] = (rule.Severity ?? "medium").ToLowerInvariant(),
        };
        if (Tactics(properties) is { Count: > 0 } tactics)
        {
            template["tactics"] = tactics;
        }

        if (Entities(properties) is { Count: > 0 } entities)
        {
            template["entityMappings"] = entities;
        }

        if (properties.Obj("customDetails") is { Count: > 0 } details)
        {
            template["customDetails"] = details.DeepClone();
        }

        var frequency = rule.Kind == RuleKinds.Nrt
            ? RuleValidator.ContinuousBlockers(analysis).Count == 0 ? "PT0S" : "PT1H"
            : Frequency(rule, analysis).Iso;
        var body = new JsonObject { ["displayName"] = rule.CleanDisplayName };
        if (description is { Length: > 0 })
        {
            body["description"] = description;
        }

        body["status"] = DetectionRule.Disabled;
        body["queryCondition"] = new JsonObject { ["queryText"] = rule.Query };
        body["schedule"] = new JsonObject { ["frequency"] = frequency };
        body["detectionAction"] = new JsonObject { ["alertTemplate"] = template };

        // An ID made from the name is not unique, and then applying one rule replaces the detection that was made from another.
        return new RuleDocument(RuleSource.Defender, rule.Id, null, body);
    }

    private static (string Iso, bool IsExact) Frequency(AlertRule rule, KqlAnalysis analysis)
    {
        if (!Durations.TryParseIso(rule.Properties.Str("queryFrequency"), out var wanted))
        {
            return ("PT1H", false);
        }

        if (!analysis.Words.Overlaps(KqlTables.Defender))
        {
            return (Durations.ToIso(wanted), true);
        }

        double[] allowed = [1, 3, 12, 24];
        // Round down, so the converted rule never checks less often than the original.
        var hours = allowed.LastOrDefault(h => h <= wanted.TotalHours, 1);
        return (Durations.ToIso(TimeSpan.FromHours(hours)), hours == wanted.TotalHours);
    }

    /// <summary>The time a rule reads does not carry over. When Defender reads less, the converted rule misses what the original found.</summary>
    private static (GapLevel Level, string Detail) Lookback(string query, JsonObject properties, string frequency, KqlAnalysis analysis)
    {
        var runs = XmlConvert.ToTimeSpan(frequency);
        var wanted = Durations.TryParseIso(properties.Str("queryPeriod"), out var period) ? period : runs;
        var now = $"Sentinel gives this query the last {KqlLookback.Describe(wanted)}.";

        // Every schedule reads at least the time since the last run, so a query that looks at each event by itself loses nothing.
        var matters = KqlLookback.CombinesEvents(query);
        if (RuleValidator.DefenderLookback(runs, analysis) is { } covered)
        {
            var reads = $"{now} Running every {KqlLookback.Describe(runs)}, Defender gives it {KqlLookback.Describe(covered)}, which cannot be changed for Defender XDR tables.";
            if (wanted <= covered || !matters)
            {
                return (GapLevel.Info, reads);
            }

            // The most frequent schedule that reads enough. A day reads the most, 30 days.
            var enough = new[] { 3, 12, 24 }.Select(h => TimeSpan.FromHours(h)).First(t => RuleValidator.DefenderLookback(t, analysis) >= wanted);
            return (GapLevel.Manual, $"{reads} This query counts or compares events over time, so its result would change. Every {KqlLookback.Describe(enough)} it gets {KqlLookback.Describe(RuleValidator.DefenderLookback(enough, analysis)!.Value)}.");
        }

        // Without a setting in Graph, all that is certain is that the default covers the time between two runs.
        return wanted <= runs || !matters
            ? (GapLevel.Info, $"{now} Graph v1.0 has no lookback setting, so Defender picks a default from the frequency.")
            : (GapLevel.Manual, $"{now} Graph v1.0 has no lookback setting, so set it to {KqlLookback.Describe(wanted)} in the Defender portal after you create the detection.");
    }

    /// <summary>
    /// Sentinel stores tactics and techniques as two separate lists, so the pairing is only certain when there is one
    /// tactic. With more, the techniques are left out and reported as a gap, because a guess would mislabel alerts.
    /// </summary>
    private static JsonArray Tactics(JsonObject properties) =>
        properties.Strings("tactics") is var tactics && tactics.Count == 1 ? Tactics(tactics, Techniques(properties), tactics[0]) : Tactics(tactics, [], null);

    /// <param name="owner">The tactic that the techniques belong to.</param>
    public static JsonArray Tactics(IReadOnlyList<string> tactics, IReadOnlyList<string> techniques, string? owner)
    {
        var result = new JsonArray();
        foreach (var tactic in tactics)
        {
            var entry = new JsonObject { ["tactic"] = tactic };
            if (tactic == owner && techniques.Count > 0)
            {
                var list = new JsonArray();
                foreach (var group in techniques.GroupBy(t => t.Split('.')[0]))
                {
                    var technique = new JsonObject { ["technique"] = group.Key };
                    if (group.Where(t => t.Contains('.')).ToList() is { Count: > 0 } subTechniques)
                    {
                        technique["subTechniques"] = subTechniques.ToJsonArray();
                    }

                    list.Add((JsonNode)technique);
                }

                entry["techniques"] = list;
            }

            result.Add((JsonNode)entry);
        }

        return result;
    }

    private static List<string> Techniques(JsonObject properties) =>
        [.. properties.Strings("techniques").Concat(properties.Strings("subTechniques")).Distinct()];

    /// <summary>
    /// Says what a mapping loses. Many rules map a full name next to the name and domain it is made of, and then the entity is
    /// still identified and nothing has to change. It only does when the entity itself would be missing from the alert.
    /// </summary>
    private static void EntityGap(JsonNode? mapping, Action<GapLevel, string, string> add)
    {
        var type = mapping.Str("entityType") ?? "";
        var fields = (mapping.Arr("fieldMappings") ?? []).Select(f => (Identifier: f.Str("identifier") ?? "", Column: f.Str("columnName") ?? "")).ToList();
        var dropped = fields.Where(f => EntityTypes.Convert(type, f.Identifier, f.Column) is null).ToList();
        if (dropped.Count == 0)
        {
            return;
        }

        string List(IEnumerable<(string Identifier, string Column)> items) => string.Join(" and ", items.Select(f => $"{f.Identifier} ({f.Column})"));
        if (Entities(mapping).Count > 0)
        {
            // The column a hash goes to already says which algorithm it is.
            if (dropped.Where(f => f.Identifier != "Algorithm").ToList() is { Count: > 0 } extra)
            {
                add(GapLevel.Info, "Entity details", $"Defender has no place for {type} {List(extra)}. The entity is still identified by {List(fields.Except(dropped))}.");
            }

            return;
        }

        add(GapLevel.Manual, "Entity mapping", $"The {type} entity is left out, because Defender has no place for {List(dropped)}. {type switch
        {
            "Account" => "Map the user's name, principal name, SID or object ID instead.",
            "Host" => "Map the host name without its domain, or DeviceId, instead.",
            "FileHash" => "It takes SHA-1 and SHA-256 hashes, from a column with SHA1 or SHA256 in its name.",
            "Process" => "It identifies a process by the hash of its file.",
            _ => "",
        }}".TrimEnd());
    }

    private static JsonObject Entities(JsonObject properties)
    {
        var groups = new JsonObject();
        foreach (var mapping in properties.Arr("entityMappings") ?? [])
        {
            foreach (var (group, entry) in Entities(mapping))
            {
                if (groups[group] is not JsonArray list)
                {
                    groups[group] = list = [];
                }

                list.Add((JsonNode)entry);
            }
        }

        return groups;
    }

    /// <summary>One Sentinel mapping as Defender has it. Empty when what is left would not identify anything.</summary>
    private static Dictionary<string, JsonObject> Entities(JsonNode? mapping)
    {
        var converted = new Dictionary<string, JsonObject>();

        // A full name comes last, so that it never takes the place of the exact one beside it.
        foreach (var field in (mapping.Arr("fieldMappings") ?? []).OrderBy(f => f.Str("identifier") == "FullName"))
        {
            if (field.Str("columnName") is { } column && EntityTypes.Convert(mapping.Str("entityType"), field.Str("identifier"), column) is { } target)
            {
                if (!converted.TryGetValue(target.Group, out var entry))
                {
                    converted[target.Group] = entry = [];
                }

                entry[target.Column] ??= column;
            }
        }

        return converted.Where(p => EntityTypes.Identifies(p.Value)).ToDictionary();
    }
}
