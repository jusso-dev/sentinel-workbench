using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Defender;
using SentinelWorkbench.Sentinel;

namespace SentinelWorkbench.GitOps;

public enum ChangeKind
{
    /// <summary>In Git but not in the tenant.</summary>
    Added,

    /// <summary>Changed in Git. The tenant still matches the base revision.</summary>
    Modified,

    /// <summary>Changed in the tenant outside Git.</summary>
    Drifted,

    /// <summary>Turned off by Microsoft after repeated failures.</summary>
    AutoDisabled,

    /// <summary>Removed from Git but still in the tenant.</summary>
    Deleted,

    /// <summary>In the tenant and never seen in Git.</summary>
    Unmanaged,

    InSync,
}

public sealed record PlanItem(ChangeKind Change, RuleSource Source, string Id, string DisplayName, string? RuleKind, string? File)
{
    public IReadOnlyList<FieldChange> Fields { get; init; } = [];

    public string? Note { get; init; }

    public RuleDocument? Desired { get; init; }

    public LiveRule? Live { get; init; }

    /// <summary>
    /// The rule in the other product that looks for the same thing and is on as well, when this change turns this one on. That
    /// happens when a rule was converted to a custom detection and nobody turned the original off. Null when there is none.
    /// </summary>
    public RuleDocument? AlsoOn { get; init; }

    /// <summary>The same as a sentence, or null.</summary>
    public string? AlsoOnNote => AlsoOn is null ? null
        : $"The {(AlsoOn.Source == RuleSource.Sentinel ? "Sentinel rule" : "custom detection")} '{AlsoOn.DisplayName}' is on too, so both may raise alerts for the same events. Turn one of them off.";

    /// <summary>When the tenant's version came about, or when the rule was deleted there. Null when that is not known, or Git explains the change.</summary>
    public RuleChange? Changed { get; init; }

    /// <summary>True when the audit log can say more about a change that somebody made in the tenant.</summary>
    internal bool IsAudited => Source == RuleSource.Sentinel && (Change is ChangeKind.Drifted or ChangeKind.Unmanaged || (Change == ChangeKind.Added && WasInBase));

    /// <summary>True when the base revision has the rule too.</summary>
    internal bool WasInBase { get; init; }

    /// <summary>Unattended response actions the desired rule would run.</summary>
    public IReadOnlyList<string> AutomatedActions { get; init; } = [];

    /// <summary>What a reviewer must not miss, because it changes what is detected or what happens next. Whole sentences. Empty for most changes.</summary>
    public IReadOnlyList<string> Consequences
    {
        get
        {
            var found = new List<string>();
            if (Change == ChangeKind.Deleted && Live?.Document.IsEnabled == true)
            {
                // Whoever removes the file mostly thinks that this is the end of the rule.
                found.Add("It stays on in the tenant and keeps raising alerts, unless apply runs with --prune.");
            }

            if (Desired is null || Change == ChangeKind.InSync || (Change == ChangeKind.AutoDisabled && !CanBeRepair))
            {
                return found;
            }

            if (Live is { } live && live.Document.IsEnabled != Desired.IsEnabled)
            {
                found.Add(Desired.IsEnabled ? "Apply turns it on." : "Apply turns it off.");
            }

            if (AlsoOnNote is { } both)
            {
                found.Add(both);
            }

            if (AutomatedActions.Count > 0 && Desired.IsEnabled)
            {
                // A rule that is off does nothing, so turning it on is what lets it act.
                var already = Live?.Document is { IsEnabled: true } now ? DetectionRule.ActionsIn(now.Body) : [];
                var added = AutomatedActions.Except(already).ToList();
                found.Add(added.Count > 0 ? $"Apply lets it act without an analyst ({string.Join(", ", added)})." : $"It already acts without an analyst ({string.Join(", ", AutomatedActions)}).");
            }

            if (Change == ChangeKind.Drifted)
            {
                found.Add("Apply undoes a change made in the tenant.");
            }

            return found;
        }
    }

    public bool QueryChanged => Fields.Any(f => f.Path is "query" or "queryCondition.queryText");

    /// <summary>
    /// True when the change can be the repair of a rule that Microsoft turned off. Apart from a broken query, one that uses too
    /// much is a reason, and then it helps to read less or to run less often:
    /// https://learn.microsoft.com/azure/sentinel/troubleshoot-analytics-rules.
    /// </summary>
    public bool CanBeRepair => QueryChanged || Fields.Any(f => f.Path is "queryPeriod" or "queryFrequency" or "schedule.frequency");
}

public sealed record Plan(IReadOnlyList<PlanItem> Items, IReadOnlyList<string> Warnings)
{
    public IEnumerable<PlanItem> Changes => Items.Where(i => i.Change != ChangeKind.InSync);

    public bool HasChanges => Changes.Any();

    public int Count(ChangeKind kind) => Items.Count(i => i.Change == kind);
}

public static class Planner
{
    /// <summary>
    /// Compares Git with the tenant. The base revision tells apart a change made in Git (modified, deleted) from
    /// one made in the portal (drifted, unmanaged). Without a base, every difference counts as drift.
    /// </summary>
    /// <param name="baseWasDeployed">
    /// True when the base is what was deployed before, as in a pipeline. The default base, HEAD, also holds what was only just
    /// committed.
    /// </param>
    public static Plan Build(IReadOnlyList<RuleDocument> desired, LiveRules live, IReadOnlyList<RuleDocument>? baseRules, bool baseWasDeployed = false)
    {
        // A live rule that was not read would look new, and applying it would overwrite the tenant without any check.
        if (desired.Where(live.CannotCompare).ToList() is { Count: > 0 } unknown)
        {
            throw new WorkbenchException(
                $"No plan was made, because Git has {unknown.Count} rule(s) whose live version could not be read, such as '{unknown[0].DisplayName}' ({unknown[0].Kind}). " +
                "Applying them could overwrite changes in the tenant.", fix: live.PreviewRulesUnread);
        }

        var liveByKey = live.Rules.ToDictionary(r => r.Document.Key);
        var baseByKey = (baseRules ?? []).DistinctBy(r => r.Key).ToDictionary(r => r.Key);
        var items = new List<PlanItem>();
        var kept = new List<string>();
        foreach (var file in desired)
        {
            var rule = file;
            var previous = baseByKey.GetValueOrDefault(rule.Key);
            if (liveByKey.Remove(rule.Key, out var current))
            {
                KeepUnlisted(ref rule, ref previous, current.Document, kept);
            }

            items.Add(current is not null
                ? Compare(rule, current, previous)
                : Item(ChangeKind.Added, rule, null) with { AutomatedActions = DetectionRule.ActionsIn(rule.Body), WasInBase = previous is not null });
        }

        // Only rules that Git does not have. Two files with one query can be on purpose, such as for two thresholds.
        items = [.. items.Select(i => i.Change != ChangeKind.Added ? i : i with
        {
            Note = TwinNote(i.Desired!, liveByKey.Values.Select(l => l.Document))
                ?? (baseWasDeployed && baseByKey.ContainsKey(i.Desired!.Key) ? GoneNote(i.Desired!) : null),
        })];

        // What is on once this is applied: what Git says, and for other rules what the tenant has.
        var on = desired.Concat(liveByKey.Values.Select(l => l.Document)).Where(r => r.IsEnabled).ToLookup(r => r.Source);
        var sentinel = new Lazy<Twins>(() => new(on[RuleSource.Sentinel]));
        var defender = new Lazy<Twins>(() => new(on[RuleSource.Defender]));
        items = [.. items.Select(i => i.Desired is { IsEnabled: true } rule && i.Live?.Document.IsEnabled != true
            ? i with { AlsoOn = (rule.Source == RuleSource.Sentinel ? defender : sentinel).Value.Of(rule) } : i)];

        foreach (var leftover in liveByKey.Values)
        {
            var known = baseByKey.TryGetValue(leftover.Document.Key, out var previous);
            items.Add(Item(known ? ChangeKind.Deleted : ChangeKind.Unmanaged, leftover.Document, leftover) with
            {
                File = previous?.File,
                Note = known ? "Stays in the tenant unless you run 'gitops apply --prune'." : "Not in Git. Run 'gitops pull' to add it.",
            });
        }

        return new Plan(
            [.. items.OrderBy(i => i.Change).ThenBy(i => i.Source).ThenBy(i => i.DisplayName, StringComparer.OrdinalIgnoreCase)],
            kept.Count == 0 ? live.Warnings : [.. live.Warnings,
                $"{kept.Count} rule(s) have settings in the tenant that their files do not hold, such as {kept[0]}. Apply keeps them. Run 'gitops pull' to add them to the files."]);
    }

    /// <summary>
    /// Until 0.10.4 the settings that only the preview API has were not read, so files from then lack them. Leaving them out is
    /// not a wish to remove them, unless the file had them before.
    /// </summary>
    private static void KeepUnlisted(ref RuleDocument rule, ref RuleDocument? previous, RuleDocument live, List<string> kept)
    {
        var (body, before) = (rule.Body, previous?.Body);
        var unlisted = rule.PreviewSettings.Where(n => live.Body.ContainsKey(n) && !body.ContainsKey(n)).ToList();
        var removed = unlisted.Where(n => before?.ContainsKey(n) == true).ToList();
        if (unlisted.Except(removed).ToList() is { Count: > 0 } unknown)
        {
            rule = rule.WithSettingsOf(live, unknown);
            previous = previous?.WithSettingsOf(live, unknown);
            kept.Add($"{string.Join(" and ", unknown)} of '{rule.DisplayName}'");
        }

        if (removed.Count > 0)
        {
            // An empty list says so to the preview API. The stable one would not know what to clear.
            var cleared = rule.Body.CloneObject();
            removed.ForEach(n => cleared[n] = new JsonArray());
            rule = rule with { Body = cleared };
        }
    }

    /// <summary>
    /// Adds who made the changes in the tenant. The record can have gaps, and then its last entry is about an earlier change. So
    /// a name is only used when the time is that of the version in the tenant.
    /// </summary>
    public static async Task<Plan> WithAuditAsync(Plan plan, Func<Task<IReadOnlyDictionary<string, RuleChange>>> readAudit)
    {
        if (!plan.Items.Any(i => i.IsAudited))
        {
            return plan;
        }

        var audit = await readAudit();
        return plan with
        {
            Items = [.. plan.Items.Select(i => i.IsAudited && audit.TryGetValue(i.Id, out var known)
                && (i.Change == ChangeKind.Added ? known.IsDeletion : !known.IsDeletion && i.Changed is { } live && (known.At - live.At).Duration() < TimeSpan.FromMinutes(5))
                    ? i with { Changed = i.Changed is null ? known : i.Changed with { By = known.By } } : i)],
        };
    }

    /// <summary>
    /// Compares one file with the live rule for a command that names it. The file is what the user wants, so a difference is
    /// a change to make and not drift, and a rule that Microsoft turned off is changed like any other.
    /// </summary>
    public static Plan BuildOne(RuleDocument desired, LiveRules live)
    {
        var plan = Build([desired], live, [.. live.Rules.Select(r => r.Document)]);
        return plan with
        {
            Items = [.. plan.Items.Select(i => i.Change != ChangeKind.AutoDisabled ? i : i with
            {
                Note = "Microsoft turned this rule off. " + (desired.IsEnabled ? "This file turns it back on, so fix the cause first." : "It stays off, as in the file."),
            })],
        };
    }

    /// <summary>Without this, a rule that someone deleted in the portal comes back with the next change, and looks like a new one.</summary>
    private static string GoneNote(RuleDocument rule) =>
        $"This rule is not new in Git. It was deleted in the tenant, or never deployed. Apply creates it{(rule.IsEnabled ? ", switched on" : "")}. If it should stay away, delete its file too.";

    /// <summary>
    /// Finds the rule of the other product that one was made from, or the other way around. A converted rule keeps the ID. Those
    /// from before 0.20.2 have another one, and mostly the same name or query.
    /// </summary>
    private sealed class Twins(IEnumerable<RuleDocument> rules)
    {
        private readonly Dictionary<string, RuleDocument> _byId = Index(rules, r => r.Id, StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, RuleDocument> _byName = Index(rules, r => r.DisplayName, StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, RuleDocument> _byQuery = Index(rules, Query, StringComparer.Ordinal);

        public RuleDocument? Of(RuleDocument rule) =>
            _byId.GetValueOrDefault(rule.Id) ?? _byName.GetValueOrDefault(rule.DisplayName) ?? (Query(rule) is { } query ? _byQuery.GetValueOrDefault(query) : null);

        private static string? Query(RuleDocument rule) => string.IsNullOrWhiteSpace(rule.Query) ? null : RuleCanonical.NormaliseQuery(rule.Query);

        private static Dictionary<string, RuleDocument> Index(IEnumerable<RuleDocument> rules, Func<RuleDocument, string?> key, StringComparer comparer)
        {
            var index = new Dictionary<string, RuleDocument>(comparer);
            foreach (var rule in rules)
            {
                if (key(rule) is { } value)
                {
                    index.TryAdd(value, rule);
                }
            }

            return index;
        }
    }

    /// <summary>Says when the tenant already has a rule under another ID, or null. A rule is known by its ID, so the new one would be a second copy.</summary>
    public static string? TwinNote(RuleDocument rule, IEnumerable<RuleDocument> live)
    {
        var others = live.Where(l => l.Source == rule.Source && l.Key != rule.Key).ToList();
        var named = others.FirstOrDefault(l => l.DisplayName.Equals(rule.DisplayName, StringComparison.OrdinalIgnoreCase));
        var twin = named ?? (rule.Query is { } query && RuleCanonical.NormaliseQuery(query) is var wanted
            ? others.FirstOrDefault(l => l.Query is { } other && RuleCanonical.NormaliseQuery(other) == wanted) : null);
        return twin is null ? null
            : $"The tenant already has a rule with {(named is null ? $"the same query, '{twin.DisplayName}'" : "this name")} [{twin.Id}]. This creates a second one{(twin.IsEnabled && rule.IsEnabled ? ", and both raise alerts" : "")}. To manage the existing rule instead, use its ID in the file.";
    }

    private static PlanItem Compare(RuleDocument desired, LiveRule live, RuleDocument? previous)
    {
        var fields = RuleCanonical.Compare(live.Document, desired);
        if (live.AutoDisabled && desired.Source == RuleSource.Sentinel)
        {
            // Sentinel writes the failure reason into the description, so that difference is expected.
            fields = [.. fields.Where(f => f.Path != "description")];
        }

        // This includes a rule Microsoft turned off that Git also has as disabled: there is nothing left to change.
        if (fields.Count == 0)
        {
            return Item(ChangeKind.InSync, desired, live);
        }

        var actions = DetectionRule.ActionsIn(desired.Body);
        if (live.AutoDisabled)
        {
            var item = Item(ChangeKind.AutoDisabled, desired, live) with { Fields = fields, AutomatedActions = actions };
            return item with
            {
                Note = item.CanBeRepair
                    ? $"Microsoft turned this rule off. The {(item.QueryChanged ? "query" : "schedule")} in Git is different, so apply will update it" + (desired.IsEnabled ? " and turn it back on." : ". It stays off, as in Git.")
                    : "Microsoft turned this rule off, and neither its query nor its schedule has changed. Fix the cause first. Apply skips it unless --reenable-auto-disabled is used.",
            };
        }

        var changedInTenant = previous is null || !RuleCanonical.AreEqual(previous, live.Document);
        var changedInGit = previous is not null && !RuleCanonical.AreEqual(previous, desired);
        return Item(changedInTenant ? ChangeKind.Drifted : ChangeKind.Modified, desired, live) with
        {
            Fields = fields,
            AutomatedActions = actions,
            Note = changedInTenant && changedInGit ? "Changed both in Git and in the tenant. Apply overwrites the tenant's version." : null,
        };
    }

    private static PlanItem Item(ChangeKind change, RuleDocument rule, LiveRule? live) =>
        new(change, rule.Source, rule.Id, rule.DisplayName, rule.Kind, rule.File) 
        {
            Desired = change is ChangeKind.Deleted or ChangeKind.Unmanaged ? null : rule,
            Live = live,
            Changed = change is ChangeKind.Drifted or ChangeKind.Unmanaged && live?.LastModified is { } time ? new(time, live.LastModifiedBy) : null,
        };
}
