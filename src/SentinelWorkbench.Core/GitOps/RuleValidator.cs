using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SentinelWorkbench.Common;
using SentinelWorkbench.Defender;
using SentinelWorkbench.Kql;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.GitOps;

/// <summary>Checks rules offline against the limits and enums Microsoft documents for each API.</summary>
public static partial class RuleValidator
{
    private const int MaxSentinelQueryLength = 10_000;
    private const int MaxCustomDetails = 20;

    /// <summary>Different columns in the name or description of an alert. Both services document the same limit.</summary>
    private const int MaxTextColumns = 3;

    /// <summary>For Defender, from https://learn.microsoft.com/defender-xdr/custom-detection-rules.</summary>
    private const int MaxIdentifiers = 4;

    /// <summary>From https://learn.microsoft.com/azure/sentinel/sentinel-service-limits.</summary>
    private static readonly (string Kind, int Limit)[] ActiveRuleLimits = [(RuleKinds.Scheduled, 512), (RuleKinds.Nrt, 50)];

    /// <summary>"SubTechniques" is only in the preview API, which NRT rules use.</summary>
    internal static readonly string[] AlertProperties =
        ["AlertLink", "ConfidenceLevel", "ConfidenceScore", "ExtendedLinks", "ProductComponentName", "ProductName", "ProviderName", "RemediationSteps", "SubTechniques", "Techniques"];

    internal static readonly string[] AggregationKinds = ["SingleAlert", "AlertPerResult"];
    internal static readonly string[] MatchingMethods = ["AllEntities", "AnyAlert", "Selected"];
    internal static readonly string[] GroupingDetails = ["DisplayName", "Severity"];
    private static readonly string[] SentinelSeverities = ["High", "Medium", "Low", "Informational"];
    private static readonly string[] DefenderSeverities = ["high", "medium", "low", "informational"];
    private static readonly string[] TriggerOperators = ["GreaterThan", "LessThan", "Equal", "NotEqual"];

    internal static readonly string[] IsolationTypes = ["full", "selective"];

    internal static readonly string[] Tactics =
    [
        "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence", "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess",
        "Discovery", "LateralMovement", "Collection", "Exfiltration", "CommandAndControl", "Impact", "PreAttack", "ImpairProcessControl", "InhibitResponseFunction",
    ];

    /// <summary>Beta names that never came to v1.0, and what Microsoft replaced them with.</summary>
    private static readonly Dictionary<string, string> BetaNames = new()
    {
        ["category"] = "tactics",
        ["mitreTechniques"] = "tactics",
        ["impactedAssets"] = "entityMappings",
        ["responseActions"] = "automatedActions",
    };

    private static readonly string[] SharedQueryKeys =
    [
        "displayName", "description", "enabled", "severity", "query", "tactics", "techniques", "subTechniques", "entityMappings", "sentinelEntitiesMappings", "customDetails",
        "alertDetailsOverride", "eventGroupingSettings", "suppressionEnabled", "suppressionDuration", "incidentConfiguration", "alertRuleTemplateName", "templateVersion",
    ];

    /// <summary>What people read in alerts and lists, where a "#" is often part of the text, such as in the number of a ticket.</summary>
    private static readonly string[] Texts =
    [
        "displayName", "description", "alertDetailsOverride/alertDisplayNameFormat", "alertDetailsOverride/alertDescriptionFormat",
        "detectionAction/alertTemplate/title", "detectionAction/alertTemplate/description", "detectionAction/alertTemplate/recommendedActions",
    ];

    private static readonly string[] ScheduleKeys = ["queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold"];

    private static readonly string[] IncidentCreationKeys =
        ["displayName", "description", "enabled", "productFilter", "severitiesFilter", "displayNamesFilter", "displayNamesExcludeFilter", "alertRuleTemplateName"];

    private static readonly string[] TemplateKeys =
        ["displayName", "description", "enabled", "severity", "tactics", "techniques", "subTechniques", "alertRuleTemplateName", "scenarioExclusionPatterns", "sourceSettings"];

    public static IReadOnlyList<Finding> Validate(RuleSet set)
    {
        var findings = new List<Finding>(set.Findings);
        foreach (var rule in set.Rules)
        {
            findings.AddRange(Validate(rule));
        }

        foreach (var group in set.Rules.GroupBy(r => (r.Source, Name: r.DisplayName.ToLowerInvariant())).Where(g => g.Count() > 1))
        {
            foreach (var rule in group.Skip(1))
            {
                findings.Add(new(false, rule.File!, rule.Yaml!.LineOf("displayName"), $"{group.First().File} has the same display name."));
            }
        }

        foreach (var (kind, limit) in ActiveRuleLimits)
        {
            var active = set.Rules.Where(r => r.Kind == kind && r.IsEnabled).ToList();
            if (active.Count > limit)
            {
                var first = active[limit];
                findings.Add(new(false, first.File!, first.Yaml!.LineOf("enabled"),
                    $"The files turn on {active.Count} {kind} rules, and Sentinel runs {limit} in a workspace unless Microsoft has raised its limit. The rest may be refused."));
            }
        }

        return [.. findings.OrderBy(f => f.File, StringComparer.Ordinal).ThenBy(f => f.Line)];
    }

    public static IReadOnlyList<Finding> Validate(RuleDocument rule) => Validate(rule, a => a.Columns);

    /// <summary>
    /// Only what is wrong with the columns a rule uses: in its entities, details, alert text and response actions. A column that
    /// is missing there means an alert that names nobody, or a response that never happens.
    /// </summary>
    /// <param name="returned">What the service says the query returns, or null to work it out from the query, which is not always possible.</param>
    public static IReadOnlyList<Finding> CheckColumns(RuleDocument rule, KqlColumns? returned = null) =>
        [.. Validate(rule, a => returned ?? a.Columns).Except(Validate(rule, _ => null))];

    private static List<Finding> Validate(RuleDocument rule, Func<KqlAnalysis, KqlColumns?> columns)
    {
        var context = new Context(rule, columns);
        if (string.IsNullOrWhiteSpace(rule.Body.Str("displayName")))
        {
            // Something other than text is reported below.
            if (rule.Body["displayName"] is null || rule.Body.Str("displayName") is not null)
            {
                context.Error("displayName", "'displayName' is required.");
            }
        }
        else if (rule.DisplayName.StartsWith(AlertRule.AutoDisabledPrefix, StringComparison.OrdinalIgnoreCase))
        {
            context.Error("displayName", "Remove 'AUTO DISABLED' from the name. Sentinel adds it to rules it has turned off.");
        }

        foreach (var path in Texts)
        {
            if (rule.Yaml?.CutOff.GetValueOrDefault(path) is { } lost)
            {
                context.Warn(path, $"'{path.Split('/')[^1]}' ends before '{lost}', because YAML takes ' #' for the start of a comment. Put the whole text in quotes if that belongs to it.");
            }

            // Without this, a name such as 4625 counts as missing, and Microsoft refuses a description such as 2026.
            context.Text(path);
        }

        FoldedQuery(context);
        if (rule.Source == RuleSource.Sentinel)
        {
            Sentinel(context);
        }
        else
        {
            Defender(context);
        }

        return context.Findings;
    }

    /// <summary>
    /// A query that is written without "|" becomes one line. After the first comment in it, nothing is left of the query, and what
    /// is in front of the comment mostly still works. So the rule would run, and find something else.
    /// </summary>
    private static void FoldedQuery(Context c)
    {
        var path = c.Rule.Source == RuleSource.Sentinel ? "query" : "queryCondition/queryText";
        if (c.Rule.Yaml?.Folded.GetValueOrDefault(path) is not { } written || c.Rule.Query is not { } query)
        {
            return;
        }

        var lines = written.ReplaceLineEndings("\n").Split('\n');
        if (KqlLexer.Tokenise(query, []).Any(t => t.Kind == KqlTokenKind.Comment && !lines.Any(l => l.Contains(t.Text, StringComparison.Ordinal))))
        {
            c.Error(path, $"YAML makes one line of this query, so its first comment also hides every line below it. Write '{path.Split('/')[^1]}: |' and start the query on the next line.");
        }
    }

    private static void Sentinel(Context c)
    {
        var kind = c.Rule.Kind!;
        if (!RuleKinds.All.Contains(kind))
        {
            c.Error("kind", $"Unknown kind '{kind}'. Use one of: {string.Join(", ", RuleKinds.All)}.");
            return;
        }

        c.Keys("", c.Body, kind switch
        {
            RuleKinds.Scheduled => [.. SharedQueryKeys, .. ScheduleKeys],
            RuleKinds.Nrt => SharedQueryKeys,
            RuleKinds.IncidentCreation => IncidentCreationKeys,
            _ => TemplateKeys,
        });
        if (c.Body.ContainsKey("enabled") && c.Body.Bool("enabled") is null)
        {
            c.Error("enabled", "'enabled' must be true or false.");
        }

        if (RuleKinds.IsTemplateManaged(kind))
        {
            c.Require("alertRuleTemplateName");
            return;
        }

        if (kind == RuleKinds.IncidentCreation)
        {
            c.Require("productFilter");
            return;
        }

        c.Require("severity");
        c.OneOf("severity", c.Body.Str("severity"), SentinelSeverities);
        foreach (var tactic in c.Body.Strings("tactics"))
        {
            c.OneOf("tactics", tactic, Tactics);
        }

        SentinelTechniques(c);

        if (kind == RuleKinds.Scheduled)
        {
            Schedule(c);
        }

        if (c.Body.Bool("suppressionEnabled") == true
            && c.Duration("suppressionDuration", c.Body.Str("suppressionDuration")) is { } suppression && suppression > TimeSpan.FromHours(24))
        {
            c.Error("suppressionDuration", "Suppression can last at most 24 hours.");
        }

        foreach (var list in new[] { "tactics", "techniques", "subTechniques", "entityMappings" })
        {
            c.List(list);
        }

        if (CorrelationTag.Misplaced(c.Body.Str("description")) is { } misplaced)
        {
            c.Warn("description", $"{misplaced} only works at the very start of the description, so it does nothing here.");
        }

        SentinelAlerts(c);
        SentinelIncidents(c);
        var analysis = Query(c);
        if (c.Rule.Query is { } query)
        {
            if (query.Length > MaxSentinelQueryLength)
            {
                c.QueryError($"The query is {query.Length:N0} characters. Sentinel allows {MaxSentinelQueryLength:N0}.");
            }

            if (analysis?.EveryTable is { } every)
            {
                c.QueryIssue(new(true, every.Line, every.Column, "Sentinel rejects rules that use 'search *' or 'union *'."));
            }

            if (analysis?.HuntingFunction is { } hunting)
            {
                c.QueryIssue(new(false, hunting.Line, hunting.Column, $"{hunting.Text}() is a function of Defender's advanced hunting, and Sentinel rules do not have it. Take it out, or make this a custom detection."));
            }

            // One of the reasons for a failed run in https://learn.microsoft.com/azure/sentinel/monitor-analytics-rule-integrity.
            if (analysis is { HasErrors: false, Results: [_, var second, ..] })
            {
                c.QueryIssue(new(true, second.Line, second.Column, "A second result starts here. Sentinel fails every run of a rule whose query has more than one. "
                    + (second.Text is "fork" or "facet" ? $"Leave out '{second.Text}'." : "To use both, combine them with 'union' or 'join'. If the first is only a step on the way, give it a name with 'let'.")));
            }
        }

        SentinelColumns(c, analysis);
        if (kind == RuleKinds.Scheduled && c.Rule.Query is { } text && Durations.TryParseIso(c.Body.Str("queryPeriod"), out var period) && KqlLookback.BeyondRule(text, period) is { } back)
        {
            c.Warn("queryPeriod", $"The query looks back {KqlLookback.Describe(back)}, but the rule only gives it the last {KqlLookback.Describe(period)}. {(period < TimeSpan.FromDays(14) ? "Raise 'queryPeriod', up to 14 days, or shorten the query." : "That is the most a rule can read, so shorten the query.")}");
        }
    }

    /// <summary>
    /// Sentinel keeps T1078 and T1078.004 in separate lists, and refuses the whole rule when a sub-technique is in the first one:
    /// https://github.com/Azure/Azure-Sentinel/issues/8960.
    /// </summary>
    private static void SentinelTechniques(Context c)
    {
        var techniques = c.Body.Strings("techniques");
        for (var i = 0; i < techniques.Count; i++)
        {
            if (!TechniquePattern().IsMatch(techniques[i]))
            {
                c.Error($"techniques/{i}", $"'{techniques[i]}' is not a MITRE ATT&CK technique ID such as T1078.");
            }
            else if (techniques[i].Split('.') is [var parent, _])
            {
                c.Error($"techniques/{i}", $"'{techniques[i]}' is a sub-technique, and Sentinel refuses a rule that has one here. Put {parent} in 'techniques' and {techniques[i]} in 'subTechniques'.");
            }
        }

        var subTechniques = c.Body.Strings("subTechniques");
        for (var i = 0; i < subTechniques.Count; i++)
        {
            if (!TechniquePattern().IsMatch(subTechniques[i]) || !subTechniques[i].Contains('.'))
            {
                c.Error($"subTechniques/{i}", $"'{subTechniques[i]}' is not a MITRE ATT&CK sub-technique ID such as T1078.004.");
            }
        }
    }

    /// <summary>
    /// Settings inside other settings, which the API ignores or refuses when they are misspelt. The names, values and
    /// required ones here and in <see cref="SentinelIncidents"/> are from https://github.com/Azure/azure-rest-api-specs,
    /// where versions 2025-09-01 and 2025-07-01-preview agree.
    /// </summary>
    private static void SentinelAlerts(Context c)
    {
        c.Flag("suppressionEnabled", required: false);
        if (c.Map("eventGroupingSettings", "aggregationKind") is not null)
        {
            c.Choice("eventGroupingSettings/aggregationKind", AggregationKinds);
        }

        if (c.Map("customDetails") is { Count: > MaxCustomDetails } details)
        {
            c.Warn("customDetails", $"There are {details.Count} custom details. Sentinel uses {MaxCustomDetails} at most.");
        }

        c.Map("alertDetailsOverride", "alertDisplayNameFormat", "alertDescriptionFormat", "alertTacticsColumnName", "alertSeverityColumnName", "alertDynamicProperties");
        const string Dynamic = "alertDetailsOverride/alertDynamicProperties";
        for (var i = 0; i < c.List(Dynamic); i++)
        {
            if (c.Map($"{Dynamic}/{i}", "alertProperty", "value") is not null)
            {
                c.Choice($"{Dynamic}/{i}/alertProperty", AlertProperties);
            }
        }
    }

    private static void SentinelIncidents(Context c)
    {
        const string Grouping = "incidentConfiguration/groupingConfiguration";
        if (c.Map("incidentConfiguration", "createIncident", "groupingConfiguration") is null)
        {
            return;
        }

        c.Flag("incidentConfiguration/createIncident", required: true);
        if (c.Map(Grouping, "enabled", "reopenClosedIncident", "lookbackDuration", "matchingMethod", "groupByEntities", "groupByAlertDetails", "groupByCustomDetails") is not { } grouping)
        {
            return;
        }

        c.Flag($"{Grouping}/enabled", required: true);
        // With grouping off the rest has no effect, and RuleDocument.ToPayload fills in what is left out.
        var on = grouping.Bool("enabled") != false;
        c.Flag($"{Grouping}/reopenClosedIncident", required: on);
        if (on || grouping["matchingMethod"] is not null)
        {
            c.Choice($"{Grouping}/matchingMethod", MatchingMethods);
        }

        if ((on || grouping["lookbackDuration"] is not null) && c.Duration($"{Grouping}/lookbackDuration", grouping.Str("lookbackDuration")) is { } lookback && (lookback < TimeSpan.FromMinutes(5) || lookback > TimeSpan.FromDays(7)))
        {
            c.Error($"{Grouping}/lookbackDuration", "Alerts can be grouped over 5 minutes to 7 days.");
        }

        var lists = c.List($"{Grouping}/groupByEntities") + c.List($"{Grouping}/groupByAlertDetails") + c.List($"{Grouping}/groupByCustomDetails");
        if (grouping.Bool("enabled") != true || !Same(grouping.Str("matchingMethod"), "Selected"))
        {
            // Sentinel does not use the lists then, so what is in them does not matter.
            return;
        }

        if (lists == 0)
        {
            c.Error($"{Grouping}/matchingMethod", "'Selected' grouping needs at least one entity, alert detail or custom detail.");
        }

        var mapped = (c.Body.Arr("entityMappings") ?? []).Select(m => m.Str("entityType")).OfType<string>().Distinct().ToArray();
        Members("groupByEntities", mapped, "entity", "'entityMappings'");
        Members("groupByAlertDetails", GroupingDetails, "alert detail", null);
        Members("groupByCustomDetails", [.. (c.Body.Obj("customDetails") ?? []).Select(d => d.Key)], "custom detail", "'customDetails'");

        void Members(string key, string[] known, string what, string? definedIn)
        {
            var values = grouping.Strings(key);
            for (var i = 0; i < values.Count; i++)
            {
                if (!known.Any(k => Same(k, values[i])))
                {
                    c.Error($"{Grouping}/{key}/{i}", $"Incidents cannot be grouped by {what} '{values[i]}'. " +
                        (definedIn is null ? $"Use {string.Join(" or ", known)}." : $"This rule does not have it in {definedIn}."));
                }
            }
        }

        static bool Same(string? a, string? b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    }

    private static void Schedule(Context c)
    {
        foreach (var key in ScheduleKeys)
        {
            c.Require(key);
        }

        c.OneOf("triggerOperator", c.Body.Str("triggerOperator"), TriggerOperators);
        if (c.Body.ContainsKey("triggerThreshold") && c.Body.Int("triggerThreshold") is not >= 0)
        {
            c.Error("triggerThreshold", "'triggerThreshold' must be a whole number, 0 or higher.");
        }

        var frequency = c.Duration("queryFrequency", c.Body.Str("queryFrequency"));
        var period = c.Duration("queryPeriod", c.Body.Str("queryPeriod"));
        foreach (var (key, value) in new[] { ("queryFrequency", frequency), ("queryPeriod", period) })
        {
            if (value is { } span && (span < TimeSpan.FromMinutes(5) || span > TimeSpan.FromDays(14)))
            {
                c.Error(key, $"'{key}' must be between 5 minutes and 14 days.");
            }
        }

        if (frequency > period)
        {
            c.Error("queryFrequency", "'queryFrequency' cannot be longer than 'queryPeriod', because some events would never be checked.");
        }

        if (frequency < TimeSpan.FromHours(1) && period >= TimeSpan.FromDays(2))
        {
            const string Message = "A rule that looks back 2 days or more can run once an hour at most.";
            if (period > TimeSpan.FromDays(2))
            {
                c.Error("queryFrequency", Message);
            }
            else
            {
                // Microsoft's pages disagree about exactly 2 days, so Sentinel may accept this one.
                c.Warn("queryFrequency", Message);
            }
        }
    }

    private static void SentinelColumns(Context c, KqlAnalysis? analysis)
    {
        var mappings = c.Body.Arr("entityMappings") ?? [];
        if (mappings.Count > 10)
        {
            c.Error("entityMappings", "A rule can have at most 10 entity mappings.");
        }

        for (var i = 0; i < mappings.Count; i++)
        {
            var path = $"entityMappings/{i}";
            var type = mappings[i].Str("entityType");
            if (type is null || !EntityTypes.Sentinel.TryGetValue(type, out var identifiers))
            {
                c.Error(path, $"Unknown entity type '{type}'. Use one of: {string.Join(", ", EntityTypes.Sentinel.Keys)}.");
                continue;
            }

            var fields = mappings[i].Arr("fieldMappings") ?? [];
            if (fields.Count is 0 or > 3)
            {
                c.Error(path, $"The {type} mapping needs 1 to 3 identifiers.");
            }

            foreach (var field in fields)
            {
                var identifier = field.Str("identifier");
                if (identifier is null || !identifiers.Contains(identifier))
                {
                    c.Error(path, $"'{identifier}' is not an identifier for {type}. Use one of: {string.Join(", ", identifiers)}.");
                }

                c.Column(path, field.Str("columnName"), $"the {type} entity", analysis);
            }

            if (EntityTypes.Missing(type, [.. fields.Select(f => f.Str("identifier") ?? "")]) is { } missing)
            {
                c.Warn(path, missing);
            }
        }

        foreach (var (name, column) in c.Body.Obj("customDetails") ?? [])
        {
            c.Column($"customDetails/{name}", column.Str(), $"custom detail '{name}'", analysis);
        }

        var details = c.Body.Obj("alertDetailsOverride");
        // From https://learn.microsoft.com/azure/sentinel/customize-alert-details and the guide for partners that publish rules.
        foreach (var (key, length) in new[] { ("alertDisplayNameFormat", 256), ("alertDescriptionFormat", 5000) })
        {
            var text = details.Str(key) ?? "";
            var columns = ColumnsIn(text);
            SingleBrackets(c, $"alertDetailsOverride/{key}", text, analysis);
            if (columns.Count > MaxTextColumns)
            {
                c.Error($"alertDetailsOverride/{key}", $"'{key}' uses {columns.Count} columns. Sentinel allows {MaxTextColumns}.");
            }

            if (text.Length > length)
            {
                c.Warn($"alertDetailsOverride/{key}", $"'{key}' is {text.Length:N0} characters. Microsoft documents {length:N0} at most.");
            }

            foreach (var column in columns)
            {
                c.Column($"alertDetailsOverride/{key}", column, $"'{key}'", analysis);
            }
        }

        foreach (var key in new[] { "alertSeverityColumnName", "alertTacticsColumnName" })
        {
            if (details.Str(key) is { } column)
            {
                // Some published rules write {{Column}} here, so Sentinel does not refuse it.
                c.Column($"alertDetailsOverride/{key}", column, $"'{key}'", analysis, certain: !column.Contains('{'));
            }
        }

        var dynamic = details.Arr("alertDynamicProperties") ?? [];
        for (var i = 0; i < dynamic.Count; i++)
        {
            // Microsoft documents a column name, but some published rules have a fixed text, such as the name of a product.
            c.Column($"alertDetailsOverride/alertDynamicProperties/{i}", dynamic[i].Str("value"), $"alert property '{dynamic[i].Str("alertProperty")}'", analysis, certain: false);
        }
    }

    private static void Defender(Context c)
    {
        if (c.Body.ContainsKey("isEnabled"))
        {
            c.Error("isEnabled", "'isEnabled' is deprecated. Use 'status: enabled' or 'status: disabled'.");
        }

        c.GraphKeys("", c.Body, "displayName", "description", "status", "isEnabled", "queryCondition", "schedule", "detectionAction");
        c.Require("status");
        if (c.Body.Str("status") is { } status and not (DetectionRule.Enabled or DetectionRule.Disabled))
        {
            c.Error("status", status == DetectionRule.AutoDisabled
                ? "'autoDisabled' is set by Defender. Use enabled or disabled."
                : $"'{status}' is not a valid status. Use enabled or disabled.");
        }

        c.GraphMap("schedule", "frequency");
        var frequency = c.Duration("schedule/frequency", c.Body.Str("schedule", "frequency"));

        c.GraphMap("detectionAction", "alertTemplate", "automatedActions", "organizationalScope");
        c.GraphMap("detectionAction/alertTemplate", "title", "description", "severity", "recommendedActions", "entityMappings", "customDetails", "tactics");
        c.Map("detectionAction/alertTemplate/customDetails");
        if (c.GraphMap("detectionAction/organizationalScope", "deviceGroups") is not null)
        {
            c.List("detectionAction/organizationalScope/deviceGroups");
        }

        var template = c.Body.Obj("detectionAction", "alertTemplate");
        foreach (var (path, text) in new[] { ("description", c.Body.Str("description")), ("detectionAction/alertTemplate/description", template.Str("description")) })
        {
            if ((CorrelationTag.In(text) ?? CorrelationTag.Misplaced(text)) is { } tag)
            {
                c.Warn(path, $"{tag} only works for Sentinel analytics rules. For a custom detection, include it in or exclude it from correlation on its page in the Defender portal, and take the tag out.");
            }
        }

        if (string.IsNullOrWhiteSpace(template.Str("title")))
        {
            c.Error("detectionAction/alertTemplate", "'detectionAction.alertTemplate.title' is required.");
        }

        if (template.Str("severity") is { } severity)
        {
            c.OneOf("detectionAction/alertTemplate/severity", severity, DefenderSeverities);
        }
        else
        {
            c.Error("detectionAction/alertTemplate", "'detectionAction.alertTemplate.severity' is required.");
        }

        var analysis = Query(c);
        if (frequency is { } value && analysis is not null)
        {
            DefenderFrequency(c, value, analysis, c.Rule.Query!);
        }

        if (analysis is not null && DefenderSchema.Differences(c.Rule.Query!) is { Count: > 0 } differences)
        {
            c.QueryIssue(new(false, 1, 1, $"This query looks written for the copy of a table in Sentinel. Defender's own table is different. {string.Join(' ', differences)}"));
        }

        const string MappingPath = "detectionAction/alertTemplate/entityMappings";
        foreach (var group in (c.GraphMap(MappingPath, [.. EntityTypes.Defender.Keys]) ?? []).Select(p => p.Key))
        {
            for (var i = 0; i < c.List($"{MappingPath}/{group}"); i++)
            {
                var item = EntityTypes.Defender.TryGetValue(group, out var columns) ? c.GraphMap($"{MappingPath}/{group}/{i}", columns) : c.Map($"{MappingPath}/{group}/{i}");
                foreach (var (key, column) in item ?? [])
                {
                    c.Column($"{MappingPath}/{group}/{i}", column.Str(), $"'{group}.{key}'", analysis);
                }

                if (item?.Count > MaxIdentifiers)
                {
                    c.Warn($"{MappingPath}/{group}/{i}", $"This maps {item.Count} identifiers of one entity. Microsoft documents {MaxIdentifiers} at most.");
                }
            }
        }

        MitreTactics(c);
        AlertText(c, template, analysis);
        EventColumns(c, analysis);
        AutomatedActions(c, analysis);
    }

    /// <summary>The shape from https://learn.microsoft.com/graph/api/resources/security-mitretactic.</summary>
    private static void MitreTactics(Context c)
    {
        const string Path = "detectionAction/alertTemplate/tactics";
        for (var i = 0; i < c.List(Path); i++)
        {
            if (c.GraphMap($"{Path}/{i}", "tactic", "techniques") is null)
            {
                continue;
            }

            c.GraphValue($"{Path}/{i}/tactic", Tactics);
            var techniques = $"{Path}/{i}/techniques";
            for (var j = 0; j < c.List(techniques); j++)
            {
                if (c.GraphMap($"{techniques}/{j}", "technique", "subTechniques") is not { } entry)
                {
                    continue;
                }

                var technique = entry.Str("technique");
                if (technique is null || !TechniquePattern().IsMatch(technique))
                {
                    c.Error($"{techniques}/{j}/technique", $"'{technique ?? entry["technique"].ToText()}' is not a MITRE ATT&CK technique ID such as T1078.");
                }
                else if (technique.Split('.') is [var parent, _])
                {
                    // A warning and not an error, because a rule pulled from the tenant may already be stored this way.
                    c.Warn($"{techniques}/{j}/technique", $"'{technique}' is a sub-technique. List it in 'subTechniques' under 'technique: {parent}'.");
                }

                c.List($"{techniques}/{j}/subTechniques");
                foreach (var sub in entry.Strings("subTechniques").Where(s => technique is not null && !s.StartsWith(technique.Split('.')[0] + ".", StringComparison.Ordinal)))
                {
                    c.Error($"{techniques}/{j}/subTechniques", $"'{sub}' is not a sub-technique of {technique}, such as {technique!.Split('.')[0]}.001.");
                }
            }
        }
    }

    /// <summary>Limits from https://learn.microsoft.com/defender-xdr/custom-detection-rules.</summary>
    private static void AlertText(Context c, JsonObject? template, KqlAnalysis? analysis)
    {
        foreach (var key in new[] { "title", "description" })
        {
            var path = $"detectionAction/alertTemplate/{key}";
            var columns = ColumnsIn(template.Str(key) ?? "");
            SingleBrackets(c, path, template.Str(key) ?? "", analysis);
            if (columns.Count > MaxTextColumns)
            {
                c.Error(path, $"The alert {key} uses {columns.Count} columns. Defender allows {MaxTextColumns}.");
            }

            foreach (var column in columns)
            {
                c.Column(path, column, $"the alert {key}", analysis);
            }
        }

        var details = template.Obj("customDetails") ?? [];
        if (details.Count > 20)
        {
            c.Error("detectionAction/alertTemplate/customDetails", $"There are {details.Count} custom details. Defender allows 20.");
        }

        foreach (var (name, column) in details)
        {
            c.Column($"detectionAction/alertTemplate/customDetails/{name}", column.Str(), $"custom detail '{name}'", analysis);
        }
    }

    /// <summary>The columns that a text names in double curly brackets, each once.</summary>
    private static List<string> ColumnsIn(string text) => [.. Placeholder().Matches(text).Select(m => m.Groups[1].Value.Trim()).Distinct()];

    /// <summary>One bracket on each side is a text like any other, so the alert would show it and not the value.</summary>
    private static void SingleBrackets(Context c, string path, string text, KqlAnalysis? analysis)
    {
        foreach (var name in SingleBracket().Matches(text).Select(m => m.Groups[1].Value).Distinct().Where(n => analysis?.Columns is not { } returned || returned.Names.Contains(n)))
        {
            c.Warn(path, $"The alert will show '{{{name}}}' as it is written. For the value of the column, write {{{{{name}}}}}.");
        }
    }

    /// <summary>Without these an alert still fires, but Defender cannot tie it to the event, so these are warnings.</summary>
    private static void EventColumns(Context c, KqlAnalysis? analysis)
    {
        if (analysis?.Columns is not { } columns)
        {
            return;
        }

        var missing = new List<string>();
        // A column that none of the tables has cannot be returned.
        var tables = analysis.Words.Where(KqlTables.Defender.Contains).ToList();
        if (!columns.Names.Overlaps(["Timestamp", "TimeGenerated"]) && (tables.Count == 0 || !tables.All(KqlTables.WithoutTime.Contains)))
        {
            missing.Add(tables.Count > 0 && tables.All(t => KqlTables.WithTimeGenerated.Contains(t) || KqlTables.WithoutTime.Contains(t)) ? "TimeGenerated" : "Timestamp");
        }

        if (analysis.Words.Overlaps(KqlTables.WithReportId) && !columns.Names.Contains("ReportId"))
        {
            missing.Add("ReportId");
        }

        if (analysis.Words.Any(w => w.StartsWith("Device", StringComparison.Ordinal) && KqlTables.WithReportId.Contains(w)) && !columns.Names.Contains("DeviceId"))
        {
            missing.Add("DeviceId");
        }

        if (missing.Count > 0)
        {
            var names = missing.Count == 1 ? missing[0] : $"{string.Join(", ", missing[..^1])} or {missing[^1]}";
            c.QueryIssue(new(false, 1, 1, $"The query does not return {names}. Microsoft recommends returning {(missing.Count == 1 ? "it" : "them")}, so that alerts link to the original event and the right device group."));
        }
    }

    /// <summary>Property names from https://learn.microsoft.com/graph/api/resources/security-automatedactionset.</summary>
    private static readonly Dictionary<string, string[]> ActionColumns = new()
    {
        ["allowFiles"] = [],
        ["blockFiles"] = [],
        ["collectInvestigationPackages"] = ["deviceIdColumn"],
        ["disableUsers"] = ["accountSidColumn"],
        ["forceUserPasswordResets"] = ["accountSidColumn"],
        ["hardDeleteEmails"] = ["networkMessageIdColumn", "recipientColumn"],
        ["initiateInvestigations"] = ["deviceIdColumn"],
        ["isolateDevices"] = ["deviceIdColumn"],
        ["markUsersAsCompromised"] = ["accountObjectIdColumn"],
        ["moveEmailsToDeletedItems"] = ["networkMessageIdColumn", "recipientColumn"],
        ["moveEmailsToInbox"] = ["networkMessageIdColumn", "recipientColumn"],
        ["moveEmailsToJunk"] = ["networkMessageIdColumn", "recipientColumn"],
        ["restrictAppExecutions"] = ["deviceIdColumn"],
        ["runAntivirusScans"] = ["deviceIdColumn"],
        ["softDeleteEmails"] = ["networkMessageIdColumn", "recipientColumn"],
        ["stopAndQuarantineFiles"] = ["deviceIdColumn", "sha1Column"],
    };

    private static readonly Dictionary<string, string[]> OptionalActionSettings = new()
    {
        ["allowFiles"] = ["sha1Column", "sha256Column", "deviceGroupNames"],
        ["blockFiles"] = ["sha1Column", "sha256Column", "deviceGroupNames"],
        ["isolateDevices"] = ["isolationType"],
    };

    /// <summary>An action finds its target through a query column. If that column is missing, the response never happens.</summary>
    private static void AutomatedActions(Context c, KqlAnalysis? analysis)
    {
        const string Path = "detectionAction/automatedActions";
        if (c.GraphMap(Path, [.. ActionColumns.Keys]) is not { Count: > 0 } map)
        {
            return;
        }

        if (DetectionRule.ActionsIn(c.Body) is { Count: > 0 } acting)
        {
            c.Warn(Path, $"This rule acts without an analyst: {string.Join(", ", acting)}.");
        }

        foreach (var action in map.Select(p => p.Key))
        {
            ActionColumns.TryGetValue(action, out var required);
            for (var i = 0; i < c.List($"{Path}/{action}"); i++)
            {
                if (required is null || c.GraphMap($"{Path}/{action}/{i}", [.. required, .. OptionalActionSettings.GetValueOrDefault(action, [])]) is not { } item)
                {
                    continue;
                }

                if (item.ContainsKey("isolationType"))
                {
                    c.GraphValue($"{Path}/{action}/{i}/isolationType", IsolationTypes);
                }

                foreach (var name in required.Where(n => item.Str(n) is null))
                {
                    c.Error($"{Path}/{action}", $"'{action}' needs '{name}', the query column that says what to act on.");
                }

                if (action is "allowFiles" or "blockFiles" && item.Str("sha1Column") is null && item.Str("sha256Column") is null)
                {
                    c.Error($"{Path}/{action}", $"'{action}' needs 'sha1Column' or 'sha256Column', the query column that says what to act on.");
                }

                foreach (var (name, column) in item.Where(p => p.Key.EndsWith("Column", StringComparison.Ordinal) && p.Value is not null))
                {
                    c.Column($"{Path}/{action}", column.Str(), $"'{action}.{name}'", analysis);
                }
            }
        }
    }

    /// <summary>
    /// What Defender reads of its own tables, which is fixed for each frequency. Null when it is not known: for Sentinel's
    /// tables it can be set, but not through Graph v1.0. From https://learn.microsoft.com/defender-xdr/custom-detection-rules.
    /// </summary>
    public static TimeSpan? DefenderLookback(TimeSpan frequency, KqlAnalysis analysis) =>
        !analysis.Words.Overlaps(KqlTables.Defender) ? null : frequency.TotalHours switch
        {
            1 => TimeSpan.FromHours(4),
            3 => TimeSpan.FromHours(12),
            12 => TimeSpan.FromHours(48),
            24 => TimeSpan.FromDays(30),
            _ => null,
        };

    private static void DefenderFrequency(Context c, TimeSpan frequency, KqlAnalysis analysis, string query)
    {
        const string Path = "schedule/frequency";
        if (frequency == TimeSpan.Zero)
        {
            foreach (var reason in ContinuousBlockers(analysis))
            {
                c.Error(Path, $"PT0S (continuous) cannot be used here: {reason}");
            }

            return;
        }

        if (DefenderLookback(frequency, analysis) is { } covered && KqlLookback.BeyondRule(query, covered) is { } back)
        {
            c.Warn(Path, $"The query looks back {KqlLookback.Describe(back)}, but at this frequency Defender only gives it the last {KqlLookback.Describe(covered)}. Run it less often, or shorten the query.");
        }

        if (frequency < TimeSpan.FromMinutes(5) || frequency > TimeSpan.FromDays(14))
        {
            c.Error(Path, "'frequency' must be PT0S (continuous) or between 5 minutes and 14 days.");
        }
        else if (frequency.TotalHours is not (1 or 3 or 12 or 24) && analysis.Words.Overlaps(KqlTables.Defender))
        {
            c.Error(Path, "Queries over Defender XDR tables can only run continuously (PT0S) or every 1, 3, 12 or 24 hours.");
        }
    }

    /// <summary>Reasons a query cannot run at continuous (NRT) frequency, from Microsoft's published rules.</summary>
    public static IReadOnlyList<string> ContinuousBlockers(KqlAnalysis analysis)
    {
        var reasons = new List<string>();
        if (analysis.Operators.Overlaps(["join", "lookup", "union"]) || analysis.Words.Contains("externaldata"))
        {
            reasons.Add("the query uses join, lookup, union or externaldata.");
        }
        else if (analysis.Words.Where(w => KqlTables.Defender.Contains(w) || KqlTables.Continuous.Contains(w)).Order(StringComparer.Ordinal).ToList() is { Count: > 1 } tables)
        {
            reasons.Add($"the query reads more than one table ({string.Join(", ", tables)}).");
        }

        // https://learn.microsoft.com/azure/sentinel/transition-custom-detections-migration-blockers#nrt-rule-uses-a-watchlist.
        if (analysis.BuiltInFunctions.Concat(analysis.SavedFunctions).ToList() is { Count: > 0 } functions)
        {
            reasons.Add($"the query uses {string.Join(", ", functions)}, and no watchlist or other saved function can be used at this frequency.");
        }

        if (analysis.Words.Contains("EmailEvents") && analysis.Words.Overlaps(KqlTables.NotContinuousColumns))
        {
            reasons.Add($"the query uses {string.Join(" or ", KqlTables.NotContinuousColumns)}, which EmailEvents does not have at this frequency.");
        }

        if (analysis.HasComments)
        {
            reasons.Add("the query contains comments.");
        }

        if (!analysis.Words.Overlaps(KqlTables.Continuous))
        {
            reasons.Add("the query does not read a table that supports continuous detection.");
        }

        return reasons;
    }

    private static KqlAnalysis? Query(Context c)
    {
        if (string.IsNullOrWhiteSpace(c.Rule.Query))
        {
            c.Error("queryFile", "The rule needs a query. Set 'queryFile' to a .kql file.");
            return null;
        }

        var analysis = KqlAnalysis.Run(c.Rule.Query);
        foreach (var issue in analysis.Issues)
        {
            c.QueryIssue(issue);
        }

        if (analysis is { HasErrors: false, Results: [] })
        {
            c.QueryError("The query only declares names with 'let', and returns nothing. End it with the name of the one to return.");
        }

        return analysis with { Columns = c.Columns(analysis) };
    }

    [GeneratedRegex(@"^T\d{4}(\.\d{3})?\z")]
    private static partial Regex TechniquePattern();

    [GeneratedRegex(@"\{\{([^{}]+)\}\}")]
    internal static partial Regex Placeholder();

    [GeneratedRegex(@"(?<!\{)\{([A-Za-z_]\w*)\}(?!\})")]
    private static partial Regex SingleBracket();

    private sealed class Context(RuleDocument rule, Func<KqlAnalysis, KqlColumns?> columns)
    {
        public List<Finding> Findings { get; } = [];

        /// <summary>Which columns the query returns, or null when that is not known.</summary>
        public Func<KqlAnalysis, KqlColumns?> Columns => columns;

        public RuleDocument Rule => rule;

        public JsonObject Body => rule.Body;

        public void Error(string path, string message) => Add(true, path, message);

        public void Warn(string path, string message) => Add(false, path, message);

        public void QueryError(string message) => QueryIssue(new(true, 1, 1, message));

        public void QueryIssue(KqlIssue issue)
        {
            if (rule.QueryFile is { } file)
            {
                Findings.Add(new(issue.IsError, file, issue.Line, issue.Message));
            }
            else
            {
                Add(issue.IsError, rule.Source == RuleSource.Sentinel ? "query" : "queryCondition", $"Query line {issue.Line}: {issue.Message}");
            }
        }

        public void Require(string key)
        {
            if (Body[key] is null)
            {
                Error(key, $"'{key}' is required.");
            }
        }

        /// <summary>Checks that a setting, if it is there, holds other settings with known names. With no names given, any will do.</summary>
        public JsonObject? Map(string path, params string[] known)
        {
            if (Find(path) is not { } node)
            {
                return null;
            }

            if (node is not JsonObject map)
            {
                Error(path, $"'{Name(path)}' must hold 'key: value' pairs.");
                return null;
            }

            if (known.Length > 0)
            {
                Keys(path, map, known, $"Use one of: {string.Join(", ", known)}.");
            }

            return map;
        }

        /// <summary>As <see cref="Map"/>, for a part of a Defender detection.</summary>
        public JsonObject? GraphMap(string path, params string[] known)
        {
            var map = Map(path);
            if (map is not null)
            {
                GraphKeys(path, map, known);
            }

            return map;
        }

        /// <summary>
        /// Graph v1.0 gains settings without a new version number, and a pulled detection holds whatever it returned. So an
        /// unknown name is only an error when it looks like a misspelling, or is an old one from the beta API.
        /// </summary>
        public void GraphKeys(string path, JsonObject map, params string[] known)
        {
            foreach (var key in map.Select(p => p.Key).Where(k => !known.Contains(k)))
            {
                var where = path.Length == 0 ? key : $"{path}/{key}";
                if (BetaNames.TryGetValue(key, out var replacement) && known.Contains(replacement))
                {
                    Error(where, $"'{key}' is a name from the beta API that v1.0 does not have. Use '{replacement}'.");
                }
                else if ((Spelling.Closest(key, known) ?? known.FirstOrDefault(k => k == key + "Column")) is { } close)
                {
                    Error(where, $"'{key}' is not a known setting. Did you mean '{close}'?");
                }
                else
                {
                    Warn(where, $"'{key}' is not a setting this version knows, so Defender may refuse it. Known here: {string.Join(", ", known)}.");
                }
            }
        }

        public void GraphValue(string path, string[] known)
        {
            var node = Find(path);
            if (node is null)
            {
                Error(path, $"'{Name(path)}' is required.");
            }
            else if (node.Str() is not { } value)
            {
                Error(path, $"'{Name(path)}' must be text.");
            }
            else if (!known.Contains(value, StringComparer.OrdinalIgnoreCase))
            {
                if (Spelling.Closest(value, known) is { } close)
                {
                    Error(path, $"'{value}' is not valid for '{Name(path)}'. Did you mean '{close}'?");
                }
                else
                {
                    Warn(path, $"'{value}' is not a value for '{Name(path)}' that this version knows. Known values: {string.Join(", ", known)}.");
                }
            }
        }

        /// <summary>Checks that a setting, if it is there, is a list, and returns how many items it has.</summary>
        public int List(string path)
        {
            var node = Find(path);
            if (node is not (null or JsonArray))
            {
                Error(path, $"'{Name(path)}' must be a list, with a '-' before each item.");
            }

            return (node as JsonArray)?.Count ?? 0;
        }

        public void Flag(string path, bool required)
        {
            if (Find(path) is not { } node)
            {
                if (required)
                {
                    Error(path, $"'{path.Replace('/', '.')}' is required.");
                }
            }
            else if (node.Bool() is null)
            {
                Error(path, $"'{Name(path)}' must be true or false.");
            }
        }

        /// <summary>A required value from a list. Capitals do not matter, because Microsoft's own rules vary.</summary>
        public void Choice(string path, params string[] allowed)
        {
            var node = Find(path);
            if (node is null)
            {
                Error(path, $"'{Name(path)}' is required.");
            }
            else if (!allowed.Contains(node.Str(), StringComparer.OrdinalIgnoreCase))
            {
                Error(path, $"'{node.Str() ?? node.ToText()}' is not valid for '{Name(path)}'. Use one of: {string.Join(", ", allowed)}.");
            }
        }

        private static string Name(string path) => path.Split('/')[^1] is var last && int.TryParse(last, out _) ? path.Split('/')[^2] : last;

        private JsonNode? Find(string path)
        {
            JsonNode? node = Body;
            foreach (var part in path.Split('/'))
            {
                node = node switch
                {
                    JsonObject map => map[part],
                    JsonArray list when int.TryParse(part, out var index) && index < list.Count => list[index],
                    _ => null,
                };
            }

            return node;
        }

        /// <summary>A setting that is there has to be text. YAML reads some texts as something else, such as a name that is only digits.</summary>
        public void Text(string path)
        {
            if (Find(path) is { } node && node.Str() is null)
            {
                Error(path, $"'{Name(path)}' must be text.{(node is JsonValue ? " Put it in quotes." : "")}");
            }
        }

        public void OneOf(string path, string? value, string[] allowed)
        {
            // A number or true would otherwise count as not there.
            if ((value ?? (Find(path) as JsonValue)?.ToText()) is { } given && !allowed.Contains(given))
            {
                Error(path, $"'{given}' is not valid for '{path.Split('/')[^1]}'. Use one of: {string.Join(", ", allowed)}.");
            }
        }

        public void Keys(string path, JsonObject? obj, string[] allowed, string? hint = null)
        {
            foreach (var (key, _) in obj ?? [])
            {
                if (!allowed.Contains(key))
                {
                    Error(path.Length == 0 ? key : $"{path}/{key}", $"'{key}' is not a known setting{(rule.Kind is null ? "" : $" for {rule.Kind} rules")}. {hint}".TrimEnd());
                }
            }
        }

        public TimeSpan? Duration(string path, string? text)
        {
            if (text is null && Find(path) is JsonValue other)
            {
                Error(path, $"'{other.ToText()}' is not an ISO 8601 duration such as PT1H or P1D.");
                return null;
            }

            if (text is null)
            {
                if (path.Contains('/') || path == "suppressionDuration")
                {
                    Error(path, $"'{path.Replace('/', '.')}' is required.");
                }

                return null;
            }

            if (Durations.TryParseIso(text, out var value))
            {
                return value;
            }

            Error(path, $"'{text}' is not an ISO 8601 duration such as PT1H or P1D.");
            return null;
        }

        /// <param name="certain">False when a rule may work without the column, so that a missing one is only a warning.</param>
        public void Column(string path, string? column, string usedBy, KqlAnalysis? analysis, bool certain = true)
        {
            if (string.IsNullOrWhiteSpace(column))
            {
                Error(path, $"No column is set for {usedBy}.");
            }
            else if (analysis?.Columns is { } columns && !columns.Names.Contains(column))
            {
                Add(columns.IsExact && certain, path, $"The query does not return column '{column}', which {usedBy} needs.");
            }
        }

        private void Add(bool isError, string path, string message) =>
            Findings.Add(new(isError, rule.File ?? rule.DisplayName, rule.Yaml?.LineOf(path) ?? 1, message));
    }
}
