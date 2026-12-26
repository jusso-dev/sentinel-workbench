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

    private static readonly string[] SentinelSeverities = ["High", "Medium", "Low", "Informational"];
    private static readonly string[] DefenderSeverities = ["high", "medium", "low", "informational"];
    private static readonly string[] TriggerOperators = ["GreaterThan", "LessThan", "Equal", "NotEqual"];

    private static readonly string[] Tactics =
    [
        "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence", "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess",
        "Discovery", "LateralMovement", "Collection", "Exfiltration", "CommandAndControl", "Impact", "PreAttack", "ImpairProcessControl", "InhibitResponseFunction",
    ];

    private static readonly string[] SharedQueryKeys =
    [
        "displayName", "description", "enabled", "severity", "query", "tactics", "techniques", "subTechniques", "entityMappings", "sentinelEntitiesMappings", "customDetails",
        "alertDetailsOverride", "eventGroupingSettings", "suppressionEnabled", "suppressionDuration", "incidentConfiguration", "alertRuleTemplateName", "templateVersion",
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

        return [.. findings.OrderBy(f => f.File, StringComparer.Ordinal).ThenBy(f => f.Line)];
    }

    public static IReadOnlyList<Finding> Validate(RuleDocument rule)
    {
        var context = new Context(rule);
        if (string.IsNullOrWhiteSpace(rule.Body.Str("displayName")))
        {
            context.Error("displayName", "'displayName' is required.");
        }
        else if (rule.DisplayName.StartsWith(AlertRule.AutoDisabledPrefix, StringComparison.OrdinalIgnoreCase))
        {
            context.Error("displayName", "Remove 'AUTO DISABLED' from the name. Sentinel adds it to rules it has turned off.");
        }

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

        foreach (var technique in c.Body.Strings("techniques").Where(t => !TechniquePattern().IsMatch(t)))
        {
            c.Error("techniques", $"'{technique}' is not a MITRE ATT&CK technique ID such as T1078.");
        }

        if (kind == RuleKinds.Scheduled)
        {
            Schedule(c);
        }

        if (c.Body.Bool("suppressionEnabled") == true
            && c.Duration("suppressionDuration", c.Body.Str("suppressionDuration")) is { } suppression && suppression > TimeSpan.FromHours(24))
        {
            c.Error("suppressionDuration", "Suppression can last at most 24 hours.");
        }

        var grouping = c.Body.Obj("incidentConfiguration", "groupingConfiguration");
        if (grouping.Bool("enabled") == true && grouping.Str("matchingMethod") == "Selected"
            && grouping.Strings("groupByEntities").Count + grouping.Strings("groupByAlertDetails").Count + grouping.Strings("groupByCustomDetails").Count == 0)
        {
            c.Error("incidentConfiguration/groupingConfiguration/matchingMethod", "'Selected' grouping needs at least one entity, alert detail or custom detail.");
        }

        var analysis = Query(c);
        if (c.Rule.Query is { } query)
        {
            if (query.Length > MaxSentinelQueryLength)
            {
                c.QueryError($"The query is {query.Length:N0} characters. Sentinel allows {MaxSentinelQueryLength:N0}.");
            }

            if (WildcardSearch().IsMatch(query))
            {
                c.QueryError("Sentinel rejects rules that use 'search *' or 'union *'.");
            }
        }

        SentinelColumns(c, analysis);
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
        }

        foreach (var (name, column) in c.Body.Obj("customDetails") ?? [])
        {
            c.Column($"customDetails/{name}", column.Str(), $"custom detail '{name}'", analysis);
        }

        var details = c.Body.Obj("alertDetailsOverride");
        foreach (var key in new[] { "alertDisplayNameFormat", "alertDescriptionFormat" })
        {
            foreach (Match match in Placeholder().Matches(details.Str(key) ?? ""))
            {
                c.Column($"alertDetailsOverride/{key}", match.Groups[1].Value.Trim(), $"'{key}'", analysis);
            }
        }

        foreach (var key in new[] { "alertSeverityColumnName", "alertTacticsColumnName" })
        {
            if (details.Str(key) is { } column)
            {
                c.Column($"alertDetailsOverride/{key}", column, $"'{key}'", analysis);
            }
        }
    }

    private static void Defender(Context c)
    {
        if (c.Body.ContainsKey("isEnabled"))
        {
            c.Error("isEnabled", "'isEnabled' is deprecated. Use 'status: enabled' or 'status: disabled'.");
        }

        c.Keys("", c.Body, ["displayName", "description", "status", "isEnabled", "queryCondition", "schedule", "detectionAction"]);
        c.Require("status");
        if (c.Body.Str("status") is { } status and not (DetectionRule.Enabled or DetectionRule.Disabled))
        {
            c.Error("status", status == DetectionRule.AutoDisabled
                ? "'autoDisabled' is set by Defender. Use enabled or disabled."
                : $"'{status}' is not a valid status. Use enabled or disabled.");
        }

        c.Keys("schedule", c.Body.Obj("schedule"), ["frequency"], "Graph v1.0 only supports 'frequency'.");
        var frequency = c.Duration("schedule/frequency", c.Body.Str("schedule", "frequency"));

        c.Keys("detectionAction", c.Body.Obj("detectionAction"), ["alertTemplate", "automatedActions", "organizationalScope"]);
        var template = c.Body.Obj("detectionAction", "alertTemplate");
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
            DefenderFrequency(c, value, analysis);
        }

        const string MappingPath = "detectionAction/alertTemplate/entityMappings";
        foreach (var (group, items) in template.Obj("entityMappings") ?? [])
        {
            if (!EntityTypes.Defender.TryGetValue(group, out var columns))
            {
                c.Error($"{MappingPath}/{group}", $"Unknown entity group '{group}'. Use one of: {string.Join(", ", EntityTypes.Defender.Keys)}.");
                continue;
            }

            foreach (var item in items as JsonArray ?? [])
            {
                foreach (var (key, column) in item as JsonObject ?? [])
                {
                    if (columns.Length > 0 && !columns.Contains(key))
                    {
                        c.Error($"{MappingPath}/{group}", $"'{key}' is not valid for {group}. Use one of: {string.Join(", ", columns)}.");
                    }

                    c.Column($"{MappingPath}/{group}", column.Str(), $"'{group}.{key}'", analysis);
                }
            }
        }

        // A warning and not an error, because a rule pulled from the tenant may already be stored this way.
        foreach (var technique in (template.Arr("tactics") ?? []).SelectMany(t => t.Arr("techniques") ?? []).Select(t => t.Str("technique")))
        {
            if (technique?.Split('.') is [var parent, _])
            {
                c.Warn("detectionAction/alertTemplate/tactics", $"'{technique}' is a sub-technique. List it in 'subTechniques' under 'technique: {parent}'.");
            }
        }

        AlertText(c, template, analysis);
        EventColumns(c, analysis);
        AutomatedActions(c, analysis);
    }

    /// <summary>Limits from https://learn.microsoft.com/defender-xdr/custom-detection-rules.</summary>
    private static void AlertText(Context c, JsonObject? template, KqlAnalysis? analysis)
    {
        foreach (var key in new[] { "title", "description" })
        {
            var path = $"detectionAction/alertTemplate/{key}";
            var columns = Placeholder().Matches(template.Str(key) ?? "").Select(m => m.Groups[1].Value.Trim()).Distinct().ToList();
            if (columns.Count > 3)
            {
                c.Error(path, $"The alert {key} uses {columns.Count} columns. Defender allows 3.");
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

    /// <summary>Without these an alert still fires, but Defender cannot tie it to the event, so these are warnings.</summary>
    private static void EventColumns(Context c, KqlAnalysis? analysis)
    {
        if (analysis?.Columns is not { } columns)
        {
            return;
        }

        var missing = new List<string>();
        if (!columns.Names.Overlaps(["Timestamp", "TimeGenerated"]))
        {
            missing.Add("Timestamp");
        }

        if (analysis.Words.Overlaps(KqlTables.Defender.Except(KqlTables.WithoutReportId)) && !columns.Names.Contains("ReportId"))
        {
            missing.Add("ReportId");
        }

        if (analysis.Words.Any(w => w.StartsWith("Device", StringComparison.Ordinal) && KqlTables.Defender.Contains(w)) && !columns.Names.Contains("DeviceId"))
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

    /// <summary>An action finds its target through a query column. If that column is missing, the response never happens.</summary>
    private static void AutomatedActions(Context c, KqlAnalysis? analysis)
    {
        const string Path = "detectionAction/automatedActions";
        if (DetectionRule.ActionsIn(c.Body) is not { Count: > 0 } actions)
        {
            return;
        }

        c.Warn(Path, $"This rule acts without an analyst: {string.Join(", ", actions)}.");
        foreach (var action in actions)
        {
            if (!ActionColumns.TryGetValue(action, out var required))
            {
                c.Warn($"{Path}/{action}", $"'{action}' is not an action this version knows. Check the spelling. Known actions: {string.Join(", ", ActionColumns.Keys)}.");
            }

            foreach (var item in (c.Body.Arr("detectionAction", "automatedActions", action) ?? []).OfType<JsonObject>())
            {
                foreach (var name in (required ?? []).Where(n => item.Str(n) is null))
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

    private static void DefenderFrequency(Context c, TimeSpan frequency, KqlAnalysis analysis)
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

        return analysis;
    }

    [GeneratedRegex(@"^T\d{4}(\.\d{3})?\z")]
    private static partial Regex TechniquePattern();

    [GeneratedRegex(@"\b(search|union)\s+(\w+\s*=\s*\S+\s+)*\*")]
    private static partial Regex WildcardSearch();

    [GeneratedRegex(@"\{\{([^{}]+)\}\}")]
    private static partial Regex Placeholder();

    private sealed class Context(RuleDocument rule)
    {
        public List<Finding> Findings { get; } = [];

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

        public void OneOf(string path, string? value, string[] allowed)
        {
            if (value is not null && !allowed.Contains(value))
            {
                Error(path, $"'{value}' is not valid for '{path.Split('/')[^1]}'. Use one of: {string.Join(", ", allowed)}.");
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

        public void Column(string path, string? column, string usedBy, KqlAnalysis? analysis)
        {
            if (string.IsNullOrWhiteSpace(column))
            {
                Error(path, $"No column is set for {usedBy}.");
            }
            else if (analysis?.Columns is { } columns && !columns.Names.Contains(column))
            {
                Add(columns.IsExact, path, $"The query does not return column '{column}', which {usedBy} needs.");
            }
        }

        private void Add(bool isError, string path, string message) =>
            Findings.Add(new(isError, rule.File ?? rule.DisplayName, rule.Yaml?.LineOf(path) ?? 1, message));
    }
}
