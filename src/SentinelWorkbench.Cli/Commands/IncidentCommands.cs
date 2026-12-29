using System.CommandLine;
using System.Text.Json.Nodes;
using SentinelWorkbench.Common;
using SentinelWorkbench.Incidents;
using SentinelWorkbench.Output;

namespace SentinelWorkbench.Cli.Commands;

internal static class IncidentCommands
{
    public static Command Build(CommandContext context) => new("incidents", "Triage unified Defender XDR and Sentinel incidents.")
    {
        List(context, alerts: false),
        List(context, alerts: true),
        Show(context),
        Assign(context),
        Start(context),
        Classify(context),
        Comment(context),
        Close(context),
        Reopen(context),
    };

    private static Argument<string> Id() => new("id") { Description = "Incident ID." };

    /// <summary>People write "#4821" in tickets and chats.</summary>
    private static string Number(ParseResult parse, Argument<string> id) => parse.GetValue(id)!.TrimStart('#');

    private static Option<string?> Choice(string name, string description, string[] values, bool required = false) =>
        new(name) { Description = $"{description} One of: {string.Join(", ", values)}.", Required = required };

    private static Command List(CommandContext context, bool alerts)
    {
        var format = CommandContext.Format("table", "json");
        var severity = Choice("--severity", "Only this severity.", IncidentClient.Severities);
        var status = Choice("--status", alerts ? "Only this status." : "Only this status, or 'open' for all that are not finished.", alerts ? IncidentClient.AlertStatuses : IncidentClient.StatusFilters);
        var owner = new Option<string?>("--owner") { Description = "Only items assigned to this person. Use 'me' for your own, or 'none' for unassigned." };
        var since = new Option<string?>("--since") { Description = "Only items created in this period, such as 24h or 7d." };
        var limit = new Option<int>("--limit") { Description = "How many to return, up to 1000.", DefaultValueFactory = _ => 50 };
        var command = new Command(alerts ? "alerts" : "list", alerts ? "List alerts (alerts_v2)." : "List incidents.") { severity, status, owner, since, limit, format };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var workbench = context.Open(parse);
            var filter = new IncidentFilter(
                parse.GetValue(severity), parse.GetValue(status), await workbench.OwnerAsync(parse.GetValue(owner), cancellationToken),
                parse.GetValue(since) is { } period ? Durations.ParseFlexible(period) : null, parse.GetValue(limit));
            var client = workbench.Incidents;
            var noun = alerts ? "alerts" : "incidents";
            var list = await (alerts ? client.ListAlertsAsync(filter, cancellationToken) : client.ListAsync(filter, cancellationToken));
            var items = list.Items;
            if (list.Warning(noun) is { } warning)
            {
                context.Host.Error.WriteLine($"warning: {warning}");
            }

            var cut = items.Count < filter.Limit ? null
                : filter.Limit < IncidentClient.MaxListed ? $"These are the newest {items.Count:N0}. Use --limit for more."
                : $"These are the newest {items.Count:N0}, the most that can be listed. Use --since, --status, --severity or --owner to see others.";
            if (parse.GetValue(format) == "json")
            {
                context.WriteJson(CommandContext.ToArray(items));
                if (cut is not null)
                {
                    context.Host.Error.WriteLine($"note: {cut}");
                }

                return 0;
            }

            context.WriteTable(["ID", "Severity", "Status", "Created", "Owner", alerts ? "Title" : "Name"], items.Select(i => new[]
            {
                i.Str("id"), i.Str("severity"), i.Str("status"), Time(i, "createdDateTime"),
                i.Str("assignedTo") ?? "", i.Str("displayName") ?? i.Str("title"),
            }));
            context.Host.Out.WriteLine($"{items.Count} {(items.Count == 1 ? noun[..^1] : noun)}.{(cut is null ? "" : " " + cut)}");
            return 0;
        });
        return command;
    }

    private static Command Show(CommandContext context)
    {
        var id = Id();
        var format = CommandContext.Format("text", "json");
        var command = new Command("show", "Show an incident with its alerts and comments.") { id, format };
        command.Aliases.Add("get");
        context.Handle(command, async (parse, cancellationToken) =>
        {
            var incident = await context.Open(parse).Incidents.GetAsync(Number(parse, id), cancellationToken);
            if (parse.GetValue(format) == "json")
            {
                context.WriteJson(incident);
                return 0;
            }

            var output = context.Host.Out;
            output.WriteLine($"{incident.Str("id")}  {Text.Printable(incident.Str("displayName"))}");
            if (incident.Str("redirectIncidentId") is { Length: > 0 } into)
            {
                output.WriteLine($"  Defender merged this incident into incident {Text.Printable(into)}, which has the alerts of both. Work on that one.");
            }

            foreach (var key in new[] { "status", "severity", "assignedTo", "classification", "determination", "createdDateTime", "lastUpdateDateTime", "incidentWebUrl", "resolvingComment" })
            {
                if ((key.EndsWith("DateTime", StringComparison.Ordinal) ? Time(incident, key) : incident.Str(key)) is { Length: > 0 } value)
                {
                    output.WriteLine($"  {key + ":",-21}{Text.Printable(value)}");
                }
            }

            if (incident.Int("priorityScore") is { } score)
            {
                output.WriteLine($"  {"priorityScore:",-21}{score} of 100");
            }

            // Microsoft's own come first, such as "Attack disruption".
            if (incident.Strings("systemTags").Concat(incident.Strings("customTags")).Distinct().ToList() is { Count: > 0 } tags)
            {
                output.WriteLine($"  {"tags:",-21}{Text.Printable(string.Join(", ", tags))}");
            }

            if (incident.Str("description") is { Length: > 0 } description)
            {
                output.WriteLine();
                output.WriteLine(Text.Printable(description, keepLines: true));
            }

            if (incident.Str("summary") is { Length: > 0 } summary)
            {
                output.WriteLine($"\nAttack summary\n{Text.Printable(summary, keepLines: true)}");
            }

            var alerts = incident.Arr("alerts") ?? [];
            output.WriteLine($"\nAlerts ({alerts.Count})");
            context.WriteTable(["Severity", "Status", "Created", "Product", "Title", "ID"], alerts.Select(a => new[]
            {
                a.Str("severity"), a.Str("status"), Time(a, "createdDateTime"), a.Str("productName") ?? a.Str("serviceSource"), a.Str("title"), a.Str("id"),
            }));

            foreach (var alert in alerts.Where(a => a.Str("description") is not null || CustomDetails(a).Count > 0))
            {
                output.WriteLine($"\n{Text.Printable(alert.Str("title"))}");
                if (alert.Str("description") is { Length: > 0 } text)
                {
                    output.WriteLine($"  {Text.Printable(text)}");
                }

                foreach (var (key, value) in CustomDetails(alert))
                {
                    output.WriteLine($"  {Text.Printable(key)}: {Text.Printable(value)}");
                }
            }

            if (Evidence.From(incident) is { Count: > 0 } evidence)
            {
                const int Most = 50;
                output.WriteLine($"\nEvidence ({evidence.Count})");
                context.WriteTable(["Type", "Name", "Role", "Verdict", "Remediation", "Detail"], evidence.Take(Most).Select(e => new[]
                {
                    e.Type, e.Name, string.Join(", ", e.Roles), e.Verdict == "unknown" ? "" : e.Verdict, e.Remediation, e.Detail,
                }));
                if (evidence.Count > Most)
                {
                    output.WriteLine($"{evidence.Count - Most} more. Use -o json to see all of it.");
                }
            }

            foreach (var comment in incident.Arr("comments") ?? [])
            {
                output.WriteLine($"\n{Time(comment, "createdDateTime")} {Text.Printable(comment.Str("createdByDisplayName"))}");
                output.WriteLine($"  {Text.Printable(comment.Str("comment"))}");
            }

            return 0;
        });
        return command;
    }

    /// <summary>
    /// The time on this computer, with how far that is from UTC. Queries return UTC, and next to one of those a bare time looks like
    /// another moment. The distance is that of the day itself, because it changes with daylight saving.
    /// </summary>
    private static string? Time(JsonNode? item, string key) =>
        item.Date(key)?.ToLocalTime().ToString("yyyy-MM-dd HH:mm zzz", System.Globalization.CultureInfo.InvariantCulture) ?? item.Str(key);

    /// <summary>What a rule attached to its alert. Graph adds the type of the collection, which says nothing.</summary>
    private static List<(string Key, string Value)> CustomDetails(JsonNode? alert) =>
        [.. (alert.Obj("customDetails") ?? []).Where(p => !p.Key.Contains("@odata.", StringComparison.Ordinal) && p.Value is not null).Select(p => (p.Key, Readable(p.Value)))];

    /// <summary>Sentinel writes each value as a list in a text, such as ["NL","DE"]. The page of an incident shows it like this too.</summary>
    private static string Readable(JsonNode? value)
    {
        var text = value.Str() ?? value.ToText();
        if (!text.StartsWith('[') || !text.EndsWith(']'))
        {
            return text;
        }

        try
        {
            return JsonNode.Parse(text) is JsonArray list ? string.Join(", ", list.Select(v => v.Str() ?? v.ToText())) : text;
        }
        catch (System.Text.Json.JsonException)
        {
            return text;
        }
    }

    private static Command Assign(CommandContext context)
    {
        var id = Id();
        var to = new Option<string?>("--to") { Description = "Who to assign it to: 'me', someone's sign-in name, or 'none' for nobody." };
        var clear = new Option<bool>("--clear") { Description = "Remove the current owner." };
        var yes = Replace();
        var command = new Command("assign", "Set or clear the owner.") { id, to, clear, yes };
        context.Handle(command, (parse, cancellationToken) =>
        {
            if (parse.GetValue(to) is null != parse.GetValue(clear))
            {
                throw new WorkbenchException("Use either --to <person> or --clear.");
            }

            return Update(context, parse, id, yes, IncidentFilter.Unassigned.Equals(parse.GetValue(to), StringComparison.OrdinalIgnoreCase)
                ? new IncidentUpdate(Unassign: true) : new IncidentUpdate(AssignedTo: parse.GetValue(to), Unassign: parse.GetValue(clear)), cancellationToken);
        });
        return command;
    }

    private static Command Start(CommandContext context)
    {
        var id = Id();
        var command = new Command("start", "Mark an incident as in progress.") { id };
        context.Handle(command, (parse, cancellationToken) => SetStatus(context, parse, id, "inProgress", status => status == "resolved"
            ? throw new WorkbenchException($"Incident {Text.Printable(Number(parse, id))} is closed.", fix: "Open it again with 'incidents reopen' first.") : status == "inProgress", cancellationToken));
        return command;
    }

    private static Command Reopen(CommandContext context)
    {
        var id = Id();
        var command = new Command("reopen", "Open a closed incident again. Its classification stays.") { id };
        context.Handle(command, (parse, cancellationToken) => SetStatus(context, parse, id, "active", status => status != "resolved", cancellationToken));
        return command;
    }

    /// <param name="isDone">Given the status now, says whether there is nothing to do.</param>
    private static async Task<int> SetStatus(CommandContext context, ParseResult parse, Argument<string> id, string status, Func<string?, bool> isDone, CancellationToken cancellationToken)
    {
        var client = context.Open(parse).Incidents;
        var number = Number(parse, id);
        var seen = await client.GetStateAsync(number, cancellationToken);
        if (isDone(seen.Status))
        {
            context.Host.Out.WriteLine($"Nothing was changed. Incident {Text.Printable(number)} has the status {Text.Printable(seen.Status ?? "unknown")} already.");
            return 0;
        }

        Report(context, await client.UpdateAsync(number, new IncidentUpdate(Status: status), seen, cancellationToken));
        return 0;
    }

    private static Command Classify(CommandContext context)
    {
        var id = Id();
        var classification = Choice("--as", "Classification.", IncidentClient.Classifications, required: true);
        var determination = Determination();
        var yes = Replace();
        var command = new Command("classify", "Set the classification and determination.") { id, classification, determination, yes };
        context.Handle(command, (parse, cancellationToken) =>
            Update(context, parse, id, yes, new IncidentUpdate(Classification: parse.GetValue(classification), Determination: parse.GetValue(determination)), cancellationToken));
        return command;
    }

    private static Command Comment(CommandContext context)
    {
        var id = Id();
        var text = new Argument<string>("text") { Description = "The comment." };
        var command = new Command("comment", "Add a comment.") { id, text };
        context.Handle(command, async (parse, cancellationToken) =>
        {
            await context.Open(parse).Incidents.CommentAsync(Number(parse, id), parse.GetValue(text)!, cancellationToken);
            context.Host.Out.WriteLine("Comment added.");
            return 0;
        });
        return command;
    }

    private static Command Close(CommandContext context)
    {
        var id = Id();
        var classification = Choice("--as", "Classification.", IncidentClient.Classifications, required: true);
        var determination = Determination();
        var comment = new Option<string?>("--comment") { Description = "Why it was closed." };
        var yes = Replace();
        var command = new Command("close", "Resolve an incident with a classification.") { id, classification, determination, comment, yes };
        context.Handle(command, (parse, cancellationToken) => Update(context, parse, id, yes, new IncidentUpdate(
            Status: "resolved", Classification: parse.GetValue(classification), Determination: parse.GetValue(determination), ResolvingComment: parse.GetValue(comment)), cancellationToken));
        return command;
    }

    private static Option<string?> Determination() => new("--determination")
    {
        Description = "What it turned out to be. " + string.Join(" ", IncidentClient.DeterminationsOf.Select(d => $"For {d.Key}: {string.Join(", ", d.Value)}.")),
    };

    private static Option<bool> Replace() => new("--yes", "-y") { Description = "Do not ask before replacing the owner or classification that someone else has set." };

    private static async Task<int> Update(CommandContext context, ParseResult parse, Argument<string> id, Option<bool> yes, IncidentUpdate update, CancellationToken cancellationToken)
    {
        var workbench = context.Open(parse);
        var client = workbench.Incidents;
        IncidentClient.Check(update);
        update = update with { AssignedTo = await workbench.OwnerAsync(update.AssignedTo, cancellationToken) };
        var number = Number(parse, id);
        var seen = await client.GetStateAsync(number, cancellationToken);
        if (seen.ReplacedBy(update) is { } decided && !context.Host.Confirm($"Incident {Text.Printable(number)} is {Text.Printable(decided)}. Replace that?", parse.GetValue(yes)))
        {
            return 1;
        }

        Report(context, await client.UpdateAsync(number, update, seen, cancellationToken));
        if (update.AssignedTo is { } owner && !owner.Contains('@'))
        {
            context.Host.Error.WriteLine($"warning: '{Text.Printable(owner)}' does not look like a sign-in name, such as sam@example.com. Defender saves any text as the owner, so check that somebody sees this incident as their own.");
        }

        return 0;
    }

    private static void Report(CommandContext context, JsonObject incident) =>
        context.Host.Out.WriteLine(
            $"Incident {incident.Str("id")}: status {incident.Str("status")}, owner {Text.Printable(incident.Str("assignedTo") ?? "none")}, classification {incident.Str("classification") ?? "unknown"}, determination {incident.Str("determination") ?? "unknown"}.");
}
