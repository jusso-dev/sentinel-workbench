# Changelog

Each release on GitHub uses the matching section below as its notes.

## 0.29.17

- An incident with many alerts is read to its end, in the web workbench and with `incidents show`. When Microsoft sends only the first of them with the incident, its answer has a link to the rest. That was passed over, so alerts and evidence would have been missing without a word.

## 0.29.16

- The Incidents page says so when it cannot check for new incidents any more, since when, and why, such as a sign-in that has expired. It looks every minute, and a failure was not shown, so the queue only looked quiet. The Rules page says so too when it could not check how the rules ran.
- `incidents list` and `incidents alerts` say with `-o json` too when the list stops at the limit, which is 50 unless you change it. The note goes to the error output, so the JSON stays as it is. At 1,000, the most that can be listed, they no longer advise a higher limit.
- The query of a rule is tried before a rule that Microsoft turned off comes back on, and before a query is saved in the web workbench. When it cannot be tried, such as without the right to run queries, the change is still made, and now you are told. This covers `rules enable`, `detections enable`, `gitops apply` and the page.
- The Rules page says so when the installed templates could not be read, as `rules health` does. Rules with an older version were just not marked.
- **Assign to me** no longer stays away until the page is loaded again when your name could not be read once.
- `detections migrate` warns when the automation rules could not be read. A rule that one of them is made for was then listed as ready, although its playbook stops working when it is converted.
- `auth doctor` reports that Microsoft limits requests, when that is so. It said that there was no answer, and to check your network, because the time to wait was longer than its own limit.
- `auth doctor` reads all of your permissions before it calls the access read-only, and says so when it does not know whether Sentinel keeps records. It advised to turn them on after an answer that was cut short.

## 0.29.15

- `kql run`, `kql test` and the KQL page say so when Log Analytics returned 500,000 rows, the most that it does, because there are mostly more. For Defender's limit of 100,000 rows they said so already. `kql run` now ends with exit code 1 at either limit, as it does for other results that are not complete.
- `gitops pull`, `rules import --overwrite`, `library update`, `auth setup` and `gitops init --force` write each file whole or leave the one that is there. On a disk that was full, `gitops pull` removed the query file that it was about to replace, and the rule was broken after that.
- When Azure stops letting you read NRT and other rules of the preview API, the warning names the role that is missing. It said to try again in a few minutes. `gitops apply` gives the advice for a missing role once, and not again for each rule. Where either of two roles is enough, they are no longer written as one name.
- The times of an incident say how far they are from UTC, such as `2026-12-25 17:41 +11:00`. `incidents show` had the incident in UTC, and its alerts and comments in the time of your computer without saying so, so they looked hours apart. In the web workbench, a time from the other half of the year names its own zone, because the one in the heading is off by an hour there with daylight saving.
- When Log Analytics stops early and returns only a part of a result, `kql test` says that it is not known whether the rule would raise an alert. It gave a verdict from the rows that were there. It and `kql run` now also end with exit code 1 then, so that a script does not take the rows for all there are. They are still printed.
- `rules health --runs` and the Rules page conclude nothing from records of rule runs that could only be read in part. A rule could be listed with "No runs recorded" because its record was cut off.
- `library update` no longer says that a detection was withdrawn when its file in the library could not be read. When all the detections you imported were gone from the library, it said that nothing was imported yet.
- A rule or query file that repeats one pattern hundreds of thousands of times is checked in seconds. Some kept `gitops validate`, `kql validate`, `rules import` and the plan busy for minutes or hours, so a pull request could block a pipeline. The checks look at most 2,000 words and 50 brackets ahead for the end of what they read, and say nothing about what is longer.
- A detection folder can no longer be reached through a link higher up in its path. With `sentinelPath: x/rules` and a link `x`, a pull request could have rule files read from any folder of the machine that runs the pipeline, and parts of them could show up in its log. A link in or at the detection folder itself was refused already.
- The size limit of 1 MB also holds for `sentinel-workbench.yaml`, for saved hunting queries, and for the pipelines that are checked for an old version.
- `kql validate` refuses files over 1 MB, as the detection folders do already. It read them whole, and one of 20 MB needed almost 2 GB of memory, so a large file in a pull request could end a pipeline job.
- `gitops plan`, `gitops apply` and the Drift page are much faster when Git has many new rules. For 2,000 of them and a tenant with 1,000 rules in each product, a plan took almost a minute, and now takes seconds.
- `gitops validate` and `kql validate` show the first 100 mistakes of a file and count the others. One damaged file could fill a pipeline log with 30 MB. A message that quotes a very long word is shortened.
- `gitops plan`, `gitops apply` and the Drift page no longer report a change that you committed, and did not apply yet, as made in the tenant. Without `--base-ref` they compare with the last commit, which has your change already, so it was `drifted`, "Apply undoes a change made in the tenant". Now it is `modified`, with the day of the commit. When somebody put an old version back in the portal, that still counts as a change in the tenant.
- The same for a rule whose file you removed in a commit. It was `unmanaged`, with the advice to run `gitops pull`, which would bring the file back. Now it is `deleted`, and the plan says that it stays in the tenant unless you use `--prune`.
- When a rule was pulled and edited before its first commit, the plan says that it cannot tell whether it was changed here or in the tenant. It said that apply undoes a change made in the tenant, which was mostly not so. Commit right after `gitops pull`, and it can tell.
- An answer to a query that has no result in it, such as an empty one, is now an error. It was taken for 0 rows, so a hunting query seemed to find nothing, and `kql test` could say that a rule would not raise an alert.
- Commands that read a folder of rules, such as `gitops validate` and `rules import`, no longer go into linked folders. Two links that led back to their own folder kept them busy without end, so a pull request could block a pipeline until it was stopped. Each linked folder is now one error. Before, it was one for each rule file in it.
- A running web workbench notices a permission that was granted, a role that was activated or a new sign-in in a terminal. It kept using the token from before for up to an hour or more, so **Check again** on the Access page still showed the old result. Now that always asks for new ones, and a token that an API refuses is replaced for the next try.
- In the web workbench, a comment, a change to an incident or a saved query is no longer shown as failed when only reading the page again afterwards did not work, such as when Microsoft limits requests. The comment stayed in its box, so adding it again made a second one. The page now says that it was saved, and shows it.
- The same for turning a rule on or off in the web workbench. The page shows the new state and says that it could not be refreshed, instead of only showing an error.
- `auth setup` no longer ends with an error when it made the app registration and only the next step got no answer. It says which app it made and saves its ID, as it does when that step is refused.
- `gitops apply`, `rules apply` and the other commands that deploy a file say how far they got when they are stopped, by Ctrl+C or because a pipeline job was cancelled. The message was only "Cancelled.", although the change that was on its way may have been made too. It is now named, with what to do next.
- An answer from Microsoft without a list in it, such as an empty one, is now an error. It was taken for a tenant without rules, so `gitops plan` would have shown every rule as missing and `gitops apply` would have written them all again.
- A list whose last page has an empty link to the next one is read to its end, instead of failing after 200 pages.
- When Microsoft limits requests, has a fault or does not answer in time, the message says what to do next. After a change, it also says that the change may have been made all the same.
- `gitops validate`, `kql validate`, `kql run` and `rules health` warn about a comparison with a value that Microsoft has renamed, such as the `ActionType` `UsbDriveMount`, which is now `UsbDriveMounted`, or the `DetectionSource` `WindowsDefenderAtp`, which is now `EDR`. Such a query runs without an error and matches nothing. Microsoft changed the queries that are saved in Defender, but cannot change those in Git.
- Rule checks no longer ask for a column that the table does not have. Defender tables that describe how something is now, such as `DeviceTvmSoftwareVulnerabilities` and `ExposureGraphNodes`, have no `Timestamp`. `IdentityInfo` has `TimeGenerated` instead, and neither it nor `CloudProcessEvents` has a `ReportId`.
- Rule checks now do ask for `ReportId` with 14 more tables that have one, such as `MessageEvents`, `CloudDnsEvents`, `GraphApiAuditEvents` and `EntraIdSpnSignInEvents`.
- The advice for a query that moves from Sentinel to Defender says when Microsoft's pages disagree about a column of `MessageEvents` or `MessageUrlInfo`, and how to check it in your tenant. For `ApproverUpn` in `EmailPostDeliveryEvents` it gives the form that works with and without the column.
- When Azure lets you read the rules and not the workspace itself, `auth doctor` and queries say what helps: set `workspace.workspaceId`, or get the role Log Analytics Reader. They asked for Microsoft Sentinel Reader, also when you had it. That role lists what is inside a workspace, and Microsoft does not say whether it includes the workspace.
- `auth doctor` no longer fails over this when `workspace.workspaceId` is set, because nothing else needs that access.
- The evidence of an incident names more kinds of things: IoT devices, network adapters, container images and registries, SAS tokens, sign-in requests and some Google Cloud resources. They all showed as "Name not given", and because equal lines are put together, several devices looked like one.
- Pods, secrets and other parts of Kubernetes show their namespace, and those of the same name in two namespaces stay apart. A GitHub repository shows its owner.
- All 48 kinds of evidence in Microsoft's published schema now have a name.
- A tab of the web workbench that is opened next to another one asks for the session key until it gets it. It asked once, so on a busy computer it could stay on "This page has no valid session key" until it was reloaded.

## 0.29.1

- `gitops validate` warns about a Sentinel rule that calls `FileProfile()`, `DeviceFromIP()`, `SeenBy()` or `AssignedIPAddresses()`. Only Defender's advanced hunting has these, so Sentinel refuses such a rule. This is easily overlooked in a query that was copied from Defender.
- When Log Analytics refuses a query with one of them, `kql run` and the KQL page say to run it against advanced hunting.
- `rules import` reads the JSON files that **Export** saves on the Analytics page of Sentinel. It answered "It has no query" to them. One file can hold many rules, and each becomes a file in your repository that is off until you turn it on. Give the file, or a folder with nothing but such files. Attached playbooks, and rules other than Scheduled and NRT, are left out with a message.
- This also works for rules that others share in this format. It was tried on 11 of them. Where the author publishes the same rule as YAML too, both give the same result, apart from what the author changed.
- A second query in a file is found in more cases, and explained. Community files often hold one version for Sentinel and one for advanced hunting. When the first ended in `sort by ... desc`, the file passed the check, and Microsoft refused it. When it ended in another `sort` or `top`, the message was about a missing comma. Now it says that another query starts there.
- A missing `;` before `let` is reported once, and not twice.
- `kql run -` reads what is piped in as UTF-8 on every system. Windows took it for the old encoding of its console, so each letter with an accent became two others, and a user name with one matched nobody. Text that is not UTF-8 is refused.
- **Export CSV** in the web workbench can be opened in Excel on Windows when the results have accents or other scripts in them. The file now says that it is UTF-8. `kql run -o csv` is unchanged, because other programs read that.
- A detection of the library that is not saved as UTF-8 is left out with a message, instead of losing characters.
- A rule or query file that is not saved as UTF-8 is an error, with the line. Such a file was read without a word, and each character that did not fit was lost. `müller@example.com` was then deployed as `m�ller@example.com`, and the rule never matched that user. Files that PowerShell on Windows writes as UTF-16 still work.
- A text in a query that has already lost a character this way gets a warning.
- `kql run query.kql` says to use `--file`. It sent the name of the file to Microsoft as the query.
- `kql test` shows what an alert would be called when its name has columns in it, such as "Sign-ins from 203.0.113.24" for `Sign-ins from {{IPAddress}}`.
- It also warns when Sentinel would not use the names or descriptions: with more than 50 different ones from one run, it drops them all, and every alert gets the rule's own name. The same goes for a name of more than 256 bytes and a description of more than 5 KB.
- `gitops validate` warns about an entity that is only mapped by what many share, such as an account by its domain, or a hash without its algorithm. Microsoft requires an identifier that can tell one from another.

## 0.27.0

- `incidents start <id>` marks an incident as in progress, and `incidents reopen <id>` opens a closed one again. The page of an incident has a button for each. Until now, only reopening was possible, and only on the page.
- `incidents assign <id> --to none` removes the owner. It gave the incident to somebody called "none", because Defender saves any text as the owner, and then it was in nobody's queue. A name without an `@` is saved with a warning, on the page too.
- Classifications and determinations can be written as in the Defender portal, such as `--as "True positive"`. For a determination that does not exist, the message only lists those that go with the classification.
- An incident ID can have a `#` in front, as in many tickets.

## 0.26.0

- The offline query check finds about 20 more everyday mistakes. Until now they passed `gitops validate` in a pull request, and Microsoft refused the rule after the merge. Among them are a missing pipe after the table, `between (ago(1d) and now())`, `ago(1 d)`, `join kind=iner`, `iff()` with two values, a comparison with `null`, two commas in a row, comments that start with `#`, `--` or `/*`, and SQL.
- `where Name has "x" or "y"` is explained: the second text is not a condition by itself. The message shows how to write it.
- Misspelt words get a better hint. `startwith` was reported as a missing `and` or `or`, and now the message asks whether you mean `startswith`. For `select`, `group` and `rename`, it names the KQL operator.
- `gitops validate`, `kql validate`, `kql run` and the query editor in the web workbench all use this. All 5,387 published queries that this was tried on give the same result as before.
- `gitops validate` explains mistakes in a rule file in plain words. A description with a colon in it was answered with "While scanning a plain scalar value, found invalid mapping". Now the message says to put the text in quotes. The same goes for tabs, quotes that are not closed, a missing space after a colon, lines that are not indented alike, and text that starts with a character such as `*`, `@`, `[` or `{{`.
- A number where text belongs is an error, such as `queryFrequency: 60` or `severity: 2`. It passed validation, and Microsoft refused the rule after the merge.
- A query that is written without `|` and has a comment in it is an error. YAML makes one line of it, so the comment hid every line below it, and the rule ran with what was left.
- `{Column}` in the name or description of an alert gets a warning, because the alert shows it as it is. Sentinel and Defender need `{{Column}}`.
- `description: !important ...` lost its first word without a sign. It is an error now.

## 0.25.0

- Turning on a rule says when its counterpart in the other product is on too, because then both may raise alerts for the same events. This is easily missed after a Sentinel rule was converted to a custom detection. `rules enable`, `detections enable`, `detections create`, `rules apply` and `detections update` print it, and the button in the web workbench shows it. Before, only `gitops plan` and `detections migrate` did.
- On the Rules page, "On, needs attention" also lists the rules that are on in both products, and the page of such a rule names the other one.
- Two rules count as the same when they have the same ID, name or query. This is only advice: without access to the other product, nothing is said and nothing fails.
- A custom detection with a tactic or an `isolationType` in other capitals, such as `Full`, is no longer reported as drift after each apply. `gitops validate` accepts it, and Defender answers with its own spelling.
- The Drift page marks the part of a long setting that changed. It showed both versions of a list of entity mappings or a description in full, and you had to find the one word that was different by yourself. Whole words are marked, in the colours of the query comparison, and nothing is left out.
- Characters that cannot be seen are written out in settings there too, such as `[U+200B]`.

## 0.24.7

- A plan shows what changed in a long setting. Entity mappings, response actions and descriptions were cut off after 120 characters, so when the change came later, a reviewer saw the same text for the tenant and for Git. The part that differs is now shown on both sides, with a little of what is around it. This is so in the comment on a pull request and in the output of `gitops plan`, `rules import` and `library update`.
- Characters that cannot be seen are written out in settings too, such as `[U+200B]`, as they already were in queries.
- When Git refuses to read the checkout because another user owns it, as in many container jobs, `gitops plan` and `gitops apply` say so and give the command that allows it. They said that the revision was not found and to fetch the full history, or went on as if there were no history. Then nothing tells a change in Git from one made in the tenant.
- The same goes for a clone whose older files cannot be fetched, and for a pipeline image without Git.
- A setting that is written in other capitals, such as `aggregationKind: singleAlert`, is no longer reported as drift after each apply. Some of Microsoft's published rules have it like that, and `gitops validate` accepts it.
- An incident that Defender merged into another one is no longer changed by mistake. Defender closes it, moves its alerts to the other one and only shows that. `incidents close`, `assign`, `classify` and `comment` still went to the old number and reported success, so an attack could look finished while it was open under another number. They now save nothing and name the incident to use.
- `incidents show` says so in its first line, and the page of a merged incident has a link to the other one instead of forms. A comment that you had typed stays there to be copied.

## 0.24.5

- A pipeline outlasts a short outage of the services that sign it in. When GitHub's token service or Entra ID is busy, the request is repeated up to three times, as GitHub's own client does. Before, one such answer ended the whole plan or apply.
- When a sign-in service stays unavailable, the message says that. A fault at GitHub was reported as a missing `id-token: write` permission, a dropped connection to it as a fault in this program, and a sign-in without an answer only as "Cancelled".
- `kql run` searches far enough back for a query that writes its time as `now(-5d)`, `now() - 5d` or `ago(period + delay)`. Before, only a plain `ago(5d)` or a name for one counted, so such a query was run over the last 24 hours, and nothing said that older events were left out.
- `gitops validate` and `rules health` read the same forms, and `startofday(ago(14d))`, when they check whether a rule is given all the data that its query looks for.
- A rule that already reads 14 days, the most that Sentinel allows, is no longer told to raise `queryPeriod`.

## 0.24.3

- A query that reads `AIAgentsInfo` gets a warning that names `AgentsInfo`, its replacement. Microsoft kept the old table until 1 July 2026. It changed the queries saved in the tenant, but not those in files, so a detection in Git could still have the old name and put it back. `gitops validate`, `kql run` and `rules health` all say so. The new table has other columns, so check those as well.

## 0.24.2

- `detections migrate` names the Sentinel automation rules that stop working when you convert a rule. An automation rule can be limited to certain analytics rules, and none of them supports custom detections yet. So what it did for this rule, such as running a playbook, ends without a message when you turn the rule off. A rule that has one now "needs changes", and was called ready before.
- This only reads the automation rules, which the role Microsoft Sentinel Reader allows. When they cannot be read, the general advice stays.
- `gitops plan` and `gitops apply` on your own computer say so when your checkout lacks changes to detections that the shared branch has. Once a colleague's change is deployed, it looks like a change made in the tenant from an older checkout, and apply would undo it. This goes by what was last fetched. Pipelines are not affected.
- `detections migrate` shows which rules are on in both products, and how many. Both raise alerts until you turn one off. It also recognises a converted rule by its ID now, so a detection that was renamed and changed afterwards is still found.
- Lists are readable in a terminal of normal width. At 100 columns, names, IDs and explanations were all cut off, so `rules health` ended after a few words and neither the name nor the ID could be copied into the next command. Long texts now go on in the next line. An ID is shown as a whole, or left out when there is no room, because the name in quotes works just as well.
- `kql run` still has one line for each row. An emoji at the end of a text that is cut off is no longer broken.
- When you answer no to a question, the command says that nothing was changed. It ended without a word.
- `incidents show` prints lists in the custom details of an alert as "NL, DE", as the web page does, and not as `["NL","DE"]`.
- The headings that sort the list of rules are easier to hit on a phone. They were only as high as their text.

## 0.22.4

- `gitops validate`, `gitops plan` and the pull request comment say so when a folder for rules does not exist. With a typing mistake in `gitops.sentinelPath`, there were no rules to deploy, and the pipeline reported success. If you only use one of the two products, leave the other out of `gitops.sources`.
- `kql run` checks a query for certain mistakes before it sends it, as the KQL page does.
- `show` and `get` both work for rules, detections and incidents. A command that does not exist is answered with the closest one, and no longer with "Did you mean -h".
- When no workspace is configured, the message says how to create the config file.
- The table in a pull request comment, and the Drift page, say that a rule which is removed from Git stays on in the tenant and keeps raising alerts. Apply only deletes rules with `--prune`, and the pipelines do not use that by themselves. Before, this was only in a note that is folded away.
- `gitops init` no longer writes a Workspace ID of zeros when you do not give one. Queries went to a workspace that does not exist. The ID is now looked up in Azure, also when your file still has the zeros.
- `incidents classify` and `incidents close` refuse a determination that contradicts the classification, such as `falsePositive` with `phishing`, and say which ones fit. Such pairs were saved, and then counted in the statistics of your incidents. The help lists the determinations for each classification. The web page always offered only those that fit.
- A comment that is longer than Defender allows is refused before it is sent.
- `rules health` waits half a minute at most for the versions of the installed rule templates. If Sentinel did not answer that one question, the whole check stood still for minutes.

## 0.22.0

- The plan says so when a change turns on a custom detection while the Sentinel rule it was made from is still on, or the other way around. Both would raise alerts for the same events. It finds the other rule by its ID, its name or its query, in Git and in the tenant. `gitops plan`, the pull request comment and the Drift page have this.
- `detections migrate --scaffold` reminds you to turn the Sentinel rule off when you turn the detection on.

## 0.21.1

- The plan of a pull request on GitHub no longer reports a colleague's change as made in the tenant. When somebody else's change to the same rule was merged and deployed after the pull request was opened, the plan could say `drifted` and "Apply undoes a change made in the tenant". It now compares with the version of the target branch that the pull request is merged with. Azure DevOps already did.
- To get this, update your pipelines with `gitops init --provider github --force`, and check the difference in Git.

## 0.21.0

- `rules health` finds rules that were made from a template which Microsoft has changed since. The portal has an "Update" badge for this, which you do not see when you work from Git. A new major version is a warning, because Microsoft says that it can affect what the rule finds. Any other is a note.
- The Rules page and the page of each rule show the warning too.
- This compares a rule's `templateVersion` with the templates that are installed from the content hub. It needs no more than read access to Sentinel. Rules from scratch, and those made before Sentinel kept the version, are left out. A check with `--fail-on warning` now also fails for a new major version.

## 0.20.8

- `kql test` says how many alerts a run would raise when that is not simply one. Sentinel and Defender stop at 150 for each run. A rule that alerts on each event puts the rest into one last alert, and a custom detection leaves some rows without any. Before, 5,000 rows read the same as 3.
- Deleting a custom detection that is already gone counts as done. When a gateway gave up on the first try although it had worked, `gitops apply --prune` reported a failure.

## 0.20.7

- A command no longer fails with "Access to the path is denied" when it has a valid token and only the saved sign-in could not be brought up to date. That happened with a folder that is read-only, a full disk, and on Windows now and then when two requests renewed their tokens at once. The sign-in that is saved keeps working.
- A sign-in that could not be saved leaves no temporary file with the token behind, and `auth logout` is not undone by a request that was under way.

## 0.20.6

- The plan in a pull request says which commit it is for. The comment stays when a later push fails its checks, and then looked up to date although it was about an older version.
- When a later push takes the changes to detections out of a pull request again, the GitHub plan runs once more and corrects its comment. It was skipped, which counts as passed, and the comment went on listing changes that were gone.
- To get this, update your pipelines with `gitops init --provider github --force` or `--provider azdo --force`, and check the difference in Git. The `validate` job on GitHub now also asks for `pull-requests: read`, to see whether there is a comment. In your own pipelines, `gitops plan` has `--comment-commit`.

## 0.20.5

- A pipeline no longer succeeds without deploying anything when `gitops.sources` is not a list. With `sources: sentinel`, `gitops plan` and `gitops apply` found no rules at all and reported success. One name now works as well as a list, and an empty list is an error.
- Other settings in `sentinel-workbench.yaml` that YAML reads as a number are an error with the line and the fix, instead of being passed over. A detection library pinned to a commit such as `ref: 1234567` was read from `main`, and a resource group with a name such as `2026` was reported as not configured. Put such values in quotes.
- When a page of the web workbench cannot be drawn, because something in Microsoft's answer is not as expected, it says so and why. Before, it stayed on the grey lines of a page that is loading, which looks like a slow connection. A date that cannot be read is shown as it is, and no longer stops the page.

## 0.20.3

- A sub-technique such as `T1078.004` in the `techniques` list of a Sentinel rule is an error, and the message says where it belongs. Sentinel refuses the whole rule, which came out only when it was applied after the merge. What is in `subTechniques` is checked too. `rules import` always put them in the right list.
- A new tab opens by itself when the key from the first tab comes late. On a busy computer it stayed on "This page has no valid session key".

## 0.20.2

- Two converted rules no longer replace each other. `detections migrate --scaffold` made the ID of the custom detection from the letters a to z in the rule's name. Every name in Japanese, Arabic or Cyrillic became the ID `rule`, and names such as "Rare login (EU)" and "Rare login [EU]" became the same one. When the second was applied, it replaced the first. The detection now has the ID of its Sentinel rule.
- If you converted rules before, look for detections that are missing, above all when one has the ID `rule`. Files you have already keep their ID and still work. Converting the same rule again makes a file with the new ID, so delete the old file and its detection first.
- `gitops pull` names the files of such a rule after its ID, and not `rule`, `rule-2` and so on. Files that are already there keep their name.

## 0.20.1

- Rules with an emoji in their name or text are saved with the emoji itself. `gitops pull` wrote it as two codes, such as `\uD83D\uDD25`, which nobody can read in a pull request and which YAML does not allow, so linters and other tools refused the file. Files that already have such codes still work here. To rewrite one, delete it and its `.kql` file and run `gitops pull` again.

## 0.20.0

- `rules health --runs 7d` also checks how the runs of the last days went, and finds rules that are on but detect nothing because every run fails. Sentinel only turns a rule off after many errors of a lasting kind, such as a missing table, and never for a query that times out, so such a rule looked healthy. It also finds rules that missed time windows, because all six tries for them failed, rules that have no record of any run, and entities that are missing from alerts. With `--fail-on critical`, a scheduled check hears about these too.
- The Rules page and the page of each rule show the same for the last 7 days.
- This reads the `SentinelHealth` table. Sentinel only fills it once **Auditing and health monitoring** is turned on in its settings. When it is not, the tool says so, and a check with `--fail-on` fails, because it cannot tell.
- A Sentinel rule whose query has more than one result is an error, such as two queries with a `;` between them, or one that ends in `fork`. Sentinel fails every run of such a rule. So is a query that only declares names with `let` and returns nothing, for Defender rules too.
- `kql run` and the KQL page say so when a query has more results than the one they show.
- The plan says when a rule was changed in the tenant, and who did it, so you know whom to ask before you overwrite it. This covers rules that drifted and rules that are only in the tenant. For a Sentinel rule that is gone from the tenant, it says who deleted it. `gitops plan`, the pull request comment and the Drift page all have this.
- Defender names the person with each detection. For Sentinel rules the name comes from the `SentinelAudit` table, which Sentinel fills once **Auditing and health monitoring** is turned on in its settings. Without it, the plan only has the time. A name is left out when the record does not match the rule's last change.
- `auth doctor` and the Access page say whether Sentinel keeps records of how rules run and who changes them. `rules health --runs` and the names in `gitops plan` need these, and they are off until someone turns on **Auditing and health monitoring**.
- Clicking another page at the moment a list finished loading could send you back to that list.
- A new tab waits longer for the key from the tab it came from, so it also opens on a computer that is busy.

## 0.18.3

- The apply pipelines compare with the last commit that was applied, and not with the one before the merge. When a run had failed, was refused approval, or was replaced by a newer one while it waited, its changes were reported in the next run as `drifted`, "Apply undoes a change made in the tenant", although nobody had touched the tenant. What was applied was right.
- To get this, update your pipelines with `gitops init --provider github --force` or `--provider azdo --force`, and check the difference in Git. The GitHub job now also asks for `actions: read`, to look up its own earlier runs.

## 0.18.2

- When there is no incident with a number, the message explains the most likely reason: Sentinel numbers incidents by itself, and tickets often have that number. It gives a query that shows the number in Defender. Before, it only said "HTTP 404".

## 0.18.1

- The KQL page shows large numbers with all of their digits, and so do its CSV and JSON exports. Whole numbers in Kusto can be larger than a browser can count exactly, so an ID such as `ProcessUniqueId` ended in other digits, and a search for it found nothing. In a JSON export, such a number is text now. `kql run` always had them right.

## 0.18.0

- The evidence of an incident says what Defender did about each item, such as blocked, remediated or pending approval. Before, a file was only shown as malicious, whether it had been blocked or was still waiting for someone. Among items with the same verdict, the ones that are not dealt with come first. When alerts disagree, the item counts as open.
- Network connections, sign-in sessions, reported emails, mailbox settings and Active Directory domains have a name in the evidence. They were listed as "Name not given".
- `incidents show` has the same.

## 0.17.0

- An alert on the incident page opens to show what it says: its description, the custom details that the rule attached to it, when the activity started and ended, and the recommended actions. Before, there was only a title, so the custom details you set in a rule could not be seen here. When an incident has one alert, it is open from the start.
- `incidents show` prints the description and the custom details of each alert.

## 0.16.0

- An incident shows its tags, both Microsoft's own, such as "Attack disruption", and the ones your team has set. It also shows Microsoft's priority score, the attack summary, and the note that someone wrote when they closed it. Before, these were only in the Defender portal.
- The list of incidents shows the tags under each name, and the search box finds them.
- `incidents show` prints the same.

## 0.15.5

- When Defender refuses to save a custom detection or to run a hunting query, the explanation says that a query over Sentinel tables needs an Azure role as well: Microsoft Sentinel Contributor to save, and Microsoft Sentinel Reader to hunt. Before, it said that Azure roles do not help, which was wrong for such a query. The table of roles in the README has it too.

## 0.15.4

- `detections migrate` now covers everything on [Microsoft's list of what stops a migration](https://learn.microsoft.com/azure/sentinel/transition-custom-detections-migration-blockers) that can be told from the rule. New are an NRT rule that uses a watchlist or another function, which cannot run continuously, an NRT rule that puts all results into one alert, and entities taken from a ready-made `Entities` column. Such rules were called ready.
- `gitops validate` refuses the continuous frequency `PT0S` for a query with a watchlist or a saved function.
- For a saved function, the advice is now to save it again in advanced hunting.

## 0.15.3

- `detections migrate` finds rules that depend on Sentinel's copy of a Defender table. Some columns are different in Defender itself: `AdditionalFields` is text and has to be parsed first, ports in the identity tables are numbers, and a few columns have another name or are gone. Such a rule was called ready, and its query would fail or find nothing. The report names each column and what to use, from [Microsoft's list](https://learn.microsoft.com/azure/sentinel/transition-advanced-hunting-tables).
- `gitops validate` says the same for a custom detection, such as a draft from an earlier migration.

## 0.15.2

- `detections migrate` finds rules that use a function saved in the Sentinel workspace, such as the ASIM parser `imAuthentication`. Custom detections do not support those, and such a rule was called ready. Functions that come with Sentinel, such as `_Im_Authentication` and `_GetWatchlist`, are fine.
- For a Defender query over more than 30 days, the note says that Microsoft 365 E5 now keeps 90 days.

## 0.15.1

- `gitops validate` warns when YAML cuts off the end of a name, a description or an alert text. A `#` after a space starts a comment, so `displayName: Blocked range, ticket #4821` without quotes was deployed as "Blocked range, ticket", and nothing said so. A comment with a space after the `#` gets no warning.

## 0.15.0

- Rules and queries that read a table Microsoft has replaced are pointed out: `ThreatIntelligenceIndicator`, `AADSignInEventsBeta` and `AADSpnSignInEventsBeta`. Such a query still runs, so nothing else says that it stopped finding things. `rules health`, `detections health` and the Rules page find live rules, `gitops validate`, `kql validate` and `rules import` find files, and `kql run` and the KQL page say it with the results. Nothing is said about a query that reads the new table as well.
- With `--fail-on warning` or `--fail-on-issues`, the health checks now fail for such a rule.

## 0.14.3

- `detections migrate` knows the `#DONT_CORR#` and `#INC_CORR#` tags, which decide whether Defender merges the alerts of an analytics rule with others into one incident. Before, the tag was copied into the text of every alert, and nothing said that it does not work for a custom detection. Now it is left out, and a rule with `#DONT_CORR#` needs changes, because the exclusion has to be set again in the Defender portal. Rules without a tag get a note, because custom detections are correlated by default and analytics rules are not.
- It also mentions that Microsoft lists more than one tactic for a custom detection as planned.
- A description that starts with such a tag needs quotes in YAML, because a `#` after a space starts a comment. Without them the whole description was lost, and `apply` removed it from the rule in Sentinel. This is now an error.
- `gitops validate` warns about such a tag where it does nothing: anywhere but at the start of the description, or in a custom detection. If you migrated a rule with one before, this finds it.

## 0.14.2

- All of the tables that Defender has today are known, such as `EntraIdSignInEvents`, `MessageEvents`, `IdentityEvents` and the vulnerability tables. Before, a custom detection on one of the newer tables was taken for one on Sentinel data. So `gitops validate` accepted a schedule that Microsoft only offers for Sentinel data, and did not warn when the query looks back further than Defender reads.
- A Sentinel rule whose alert name or description uses more than three columns is an error, because Sentinel allows three in each. A text longer than Microsoft documents is a warning.

## 0.14.1

- `gitops validate --live` and `kql validate --live` no longer lose what they found when one query times out. That query is reported with its file, and the others are still checked. If the service cannot be asked at all, such as without the right role, the findings so far are printed with the number of queries that were not checked.
- Both ask about up to four Sentinel queries at a time instead of one. Log Analytics allows five for each person.
- `gitops validate --live` also asks about the other queries when one file has an error. Before, a single error anywhere meant that none was asked, and nothing said so.
- Without `workspace.workspaceId` in the config, the ID was looked up again for every query. Now it is kept.

## 0.14.0

- The Incidents page has a search box for the name or the ID. It looks through the incidents in the list, because Microsoft Graph cannot search names. An incident that is not in the list can be opened by its number, such as one from a ticket. The Enter key opens it, and the `/` key goes to the box.

## 0.13.1

- The GitHub plan workflow runs on every pull request, and only skips the plan when no detection has changed. Before, the whole workflow was skipped then. The setup guide says to make its checks required, and GitHub waits for ever for the checks of a workflow that never starts, so such a pull request could not be merged. **To fix an existing repository, run `gitops init --provider github --force` with this version** and look at the difference in Git before you commit. Raising `SENTINEL_WORKBENCH_VERSION` alone does not change this.
- When `gitops validate` finds a pipeline from an older version, it suggests that command first, because a new version number does not bring changes to the pipeline itself.

## 0.13.0

- `detections health` finds custom detections that Defender turned off, that are disabled, or whose query looks back further than Defender reads. Before, only Sentinel rules had such a check, and `detections status` never failed a pipeline.
- `rules health` and `detections health` take `--fail-on critical`, for a scheduled check that only fails when a rule has stopped detecting. `--fail-on-issues` also fails for a rule that was turned off on purpose, so such a check stayed red. It still works, and is the same as `--fail-on warning`.
- With either option, `rules health` also fails when some rules could not be read. Before, it passed with a warning.

## 0.12.0

- `gitops validate`, `kql validate`, `kql run` and the KQL page point out a character in a text that cannot be seen, such as the zero-width space that often comes along when a domain name is copied from a web page, or a space that is not a plain one. Such a query is valid, so it ran, or was deployed as a rule, and never matched. If the character is meant, write it as an escape such as `\u200B`.
- The plan and the Drift page show these characters, so that two values that look the same can be told apart.

## 0.11.1

- The Drift page says in the heading of each change whether apply turns the rule on or off, and whether the rule acts without an analyst. Before, this was only inside, and the changes are folded when there are more than five.
- The same notes in a pull request comment, and `consequences` in the JSON, now say that apply does it. "Turns the rule on" beside a rule that was changed in the tenant could be read as what that change had done.
- For a rule that acts without an analyst, the plan now says whether that is new or already the case, and names the actions that are new.

## 0.11.0

- The plan in a pull request comment shows what a reviewer must not miss in its table: a change that turns a rule on or off, a rule that acts without an analyst, such as by isolating a device, and a change that undoes one made in the tenant. Before, this was only in the folded details, and a long comment leaves some of those out. These rules now come first. `gitops plan --format json` has the same as `consequences`.

## 0.10.4

- The sub-techniques of a Scheduled rule are kept. Microsoft's stable API does not have them, and the tool only used that version for these rules. So a file with `subTechniques`, such as one from `rules import`, showed as drift after every apply. Editing a rule or turning it on or off wrote it back without them. The same went for `sentinelEntitiesMappings`, and for the source settings and exclusions of a Fusion rule. These are now read from the preview API, and a rule that has them is written with it.
- **Run `gitops pull` once after you update.** Files from earlier versions do not hold these settings. The plan names a rule where this matters, and apply keeps what the tenant has. To remove a setting on purpose, delete it from a file that had it, or set it to an empty list, such as `subTechniques: []`.
- `detections migrate` now sees the sub-techniques of a rule in the tenant.
- A comment or a text that mentions `search *` or `union *` is no longer an error. When a query does use one, the error names its line.

## 0.10.3

- Eight operators are no longer reported as "not a KQL operator": `graph-to-table`, `graph-shortest-paths`, `graph-mark-components`, `graph-where-nodes`, `graph-where-edges`, `project-by-names`, `macro-expand` and `assert-schema`. The error blocked the plan for a rule that used one of them.

## 0.10.2

- A column name that starts with a digit, such as `5_Min_Count`, is read as one name. Before, a rule that used such a column for an entity or a custom detail was reported as an error, although it works, and that blocked the plan.
- Long units of time are understood, such as `ago(14days)` or `ago(90minutes)`. Before, `kql run` only searched the last 24 hours for such a query, and nothing warned about a rule that reads less than its query looks back.
- `gitops validate`, `kql validate` and the web page find a missing comma between two columns, and a missing `and` or `or` between two conditions. They also say when there is more than one query. Until now, only `--live` found these.

## 0.10.1

- `gitops validate`, `kql validate` and the web page find more mistakes that come from SQL and other languages, and name what KQL has for them: `&&`, `||`, `is null`, `is not null`, `a not in (...)`, and `not` without brackets. They also find `sort`, `order` and `top` without `by`. Such a query used to pass review and then fail to deploy.

## 0.10.0

- The Incidents page says when there are new incidents, and so does the name of its tab. Before, the list stayed as it was until you pressed Refresh. The page looks once a minute while you can see it, and when you come back to it. New incidents are only added to the list when you ask for them, so it does not move while you work in it.
- The Incidents page starts with all open incidents: active, in progress, and awaiting action. Before, it only showed the active ones. An incident that a colleague had marked as in progress was not in the list, nor was one where Microsoft's Defender Experts were waiting for an answer from you. You can still choose a single status.
- `incidents list --status open` does the same on the command line.
- When Git does not answer within 30 seconds, `gitops plan` and `apply` and the Drift page say so. Before, they went on without it, and reported your own changes in Git as changes that someone had made in the portal.
- `kql validate` takes folders as well as files. `kql validate hunting` checks all of your hunting queries, which `gitops validate` does not cover, on your computer or in a pipeline. A query that belongs to a rule in the folder is checked with that rule.
- `gitops init --force` keeps `sentinel-workbench.yaml`, and only changes the settings that you give it. It is the way to bring your pipelines up to date, but it also replaced your tenant and workspace settings with empty ones.
- `gitops validate` says when your pipelines use an older version of this program than you do. They name a fixed version, so a fix such as the one for security in 0.8.7 is not in use there until you change it.
- `gitops init` warns when you give it settings that it does not save, because the file is already there.

## 0.9.1

- The Incidents page can show incidents of any age, and says so when it leaves out older ones, with a button to show them. Before, it started with the last 7 days and could go back 90 at most. An incident that had been open for longer was not in the list, and nothing pointed that out.

## 0.9.0

- Take an incident with one click: its page has a new **Assign to me** button. On the command line, use `incidents assign <id> --to me`. Before, you had to type your sign-in name each time. Defender accepts any text as an owner, so with a mistake in it, the incident was in nobody's queue.
- See only your own incidents by choosing `me` as the owner on the Incidents page, or with `incidents list --owner me`. The page's address keeps that choice, so you can bookmark it.
- Both need you to be signed in yourself. An app, such as in a pipeline, has no incidents of its own, and the tool says so.
- Commands that take a rule now accept its full name as well as its ID, such as `rules disable "Mass download from SharePoint"`. This applies to `rules get`, `enable`, `disable` and `export --id`, and to `detections get`, `enable`, `disable`, `delete` and `migrate --rule`. The whole name has to match, and if more than one rule has it, nothing is done and their IDs are listed.
- When there is no such rule, the message says so and suggests names that are close. Before, it was only "HTTP 404 NotFound".

## 0.8.11

- On the web page, a rule or an incident now opens in a new tab, such as with a middle click. Before, the new tab only said that it had no valid session key, because browsers keep the key for each tab. A new tab now gets it from one that is already open.
- Each tab is named after what it shows, such as the number and name of an incident. Before, all of them were called "Sentinel Workbench".
- The "Skip to content" link, for people who use the keyboard, goes to the content. Before, it left the page and opened the Rules page.

## 0.8.10

- `gitops apply` now accepts a new `queryPeriod` or frequency as the repair of a rule that Microsoft turned off. Using too much is one of the reasons for turning a rule off, and reading less or running less often is how to fix that. Before, only a new query counted. The change was merged, and the rule was skipped with "the query has not changed".
- `gitops apply`, `rules apply` and `detections update` now ask Log Analytics or Defender whether the query works before they turn such a rule back on, as `rules enable` and the web page do. If it does not, the rule is reported as failed and stays as it is. Before, it was turned on, failed again on every run, and was turned off once more. `gitops apply --dry-run` checks this too.

## 0.8.9

- `gitops validate`, `kql validate` and the web page now deal with characters that come along when a query is copied from a web page, a chat or a document:
  - A zero-width space is read as a space, as Kusto does. Before, a query with one after a pipe was reported as an error, although it works, and that blocked the plan.
  - A long dash in place of the one in `project-away`, and a hidden character that Kusto does not accept are errors, with the place they are at. Before, such a query passed review and then failed to deploy.
- A plan now shows characters that change the direction of text, as `[U+202E]`. They can make a query look different from what runs, to whoever reviews a pull request. `gitops validate` warns about them too.

## 0.8.8

- A half-written comment, closing note or classification on an incident is kept when you leave the page, such as to look something up, and is still there when you come back. The browser asks before it closes the tab with one that is not sent.
- A query on the KQL page keeps running when you go to another page. Before, its result was never shown if you came back before it finished, and the page looked as if nothing had been run. The page now picks it up again, and a message says when it has finished.
- `rules export` and `detections migrate` now warn when the NRT, ML and Threat Intelligence rules could not be read. Before, they left them out without saying so.

## 0.8.7

- **Security: update your pipelines.** A rule could give commands to the pipeline that printed it. Azure DevOps agents carry out `##vso[...]` wherever it is in a log, and GitHub runners do the same with `##[...]`. `gitops plan` and `apply` print the names and queries of rules, so someone who could only edit a rule in the portal, or propose one, could for example set a variable for the next step. In a pipeline, the program now puts a space into such text, so that it is no longer a command. In JSON it is escaped instead, and reads back unchanged. The risk was highest in Azure DevOps. Set `SENTINEL_WORKBENCH_VERSION` to `v0.8.7` in your pipeline files to get the fix.
- `auth login` and the sign-in button on the Access page now work when your tenant asks for multi-factor authentication for Azure or Log Analytics, but not for Microsoft Graph. Before, the sign-in seemed fine, every Sentinel command was refused with `AADSTS50076`, and signing in again changed nothing. This affected `browser` and `device-code` mode, and `auto` without the Azure CLI. The browser now opens a second time for the API that asks for it.
- `auth login` says when the sign-in does not cover Azure or Log Analytics and nothing else does, and what to do about it.
- More refusals from Entra ID come with what to do: multi-factor authentication that is missing or has expired, a changed password, a policy that needs a managed device, and an app without the right API. For the Azure CLI, the advice now names the API to sign in to.

## 0.8.6

- On a rule's page, saving a query no longer overwrites a colleague's change without a warning. This could happen when they changed the query while you had the page open and you then turned the rule on or off, which also accepted their version as the one you had seen. The page now says that someone else changed the query, and shows theirs when you discard yours.
- An edited query is kept when you leave a rule's page, such as to try it in KQL, and is still there when you come back. The browser asks before it closes the tab with a query that is not saved.
- A query that was saved with Windows line endings no longer counts as changed when it is not.

## 0.8.5

- `gitops pull` no longer replaces a rule or query file that has changes you have not committed to Git. Before, those changes were lost, and the output only said "updated". The file is now listed as kept. Commit the changes first, or use the new `--force` option to replace them.

## 0.8.4

- `gitops validate --live` and `kql validate --live` now check every column a rule uses against what the query really returns. Before, they only checked entities, and custom details in Sentinel rules. A response action such as isolating a device, or an alert title, could name a column that does not exist, and the action would never happen. The error now names the line in the rule file. `kql test` and saving a query on a rule's page check the same.
- With `--live`, a warning about a column that turns out to exist is no longer shown.
- A fixed text in `alertDynamicProperties`, or a severity column written as `{{Column}}`, is a warning and not an error, because rules that Microsoft publishes have them.

## 0.8.3

- The plan on a pull request now says when an "added" rule is not new, but was deleted in the tenant. Before, a rule that someone had deleted in the portal looked like a new one in the next pull request, and came back when it was merged.

## 0.8.2

- In a busy tenant, a list of incidents or alerts no longer shows some of them twice. This happened when new ones arrived while the list was being read.
- `gitops plan`, `apply` and `pull` no longer stop with an unexpected fault when someone adds a rule while the rules are being read.

## 0.8.1

- `detections migrate` only asks for changes to an entity mapping when the user, device or file would be missing from the alert. Many rules map a full name next to the name and domain it is made of, and Defender still identifies those without it. The report said "needs changes" for all of them.
- Three more mappings are converted: a full name that is a user principal name, a device's `DeviceName`, and SHA-1 and SHA-256 file hashes. When an entity is lost, the report says what to map instead.

## 0.8.0

- New command `rules import <file or folder>`. It converts rules from Microsoft's [Azure-Sentinel](https://github.com/Azure/Azure-Sentinel) repository to files in yours, so that community rules can be reviewed and deployed like your own. It works offline, imported rules are off, and a rule that would not work is skipped with the reason.
- `gitops validate` says how to convert such a file when it finds one in a detection folder.
- A rule file with a bracket that is never closed is reported with its name and line. Before, it stopped the whole command with an unexpected fault.

## 0.7.5

- Commands that read your detection folder, and the Drift and Library pages, are much faster on a computer with security software that scans each file as it is opened. Files are now read 16 at a time instead of one by one.

## 0.7.4

- `gitops validate`, `kql validate` and the web page now find more mistakes in a query without asking Microsoft: `=` where `==` is meant, a condition or list that ends too soon, `count` without brackets, `in` without brackets, and a missing `;` after `let`. Such a query used to pass review and then fail to deploy.

## 0.7.3

- A rule that Sentinel or Defender turned off for failing is no longer turned back on while its query still does not work. The service is asked first, and its answer is shown. Before, the rule was reported as enabled, failed again on every run, and was turned off once more. This applies to `rules enable`, `detections enable` and the web page.

## 0.7.2

- Before saving a query on a rule's page, the tool now asks Log Analytics or Defender to compile it, without fetching any rows. A query on a table or column that does not exist is not saved. Before, it was, and the rule then failed on every run until Sentinel turned it off. If you are not allowed to run queries, the edit is saved without this check.

## 0.7.1

- Saving a query on a rule's page now checks it against the whole rule. A query that no longer returns a column which an entity, a custom detail, the alert's title or a response action needs is not saved, and the page says which. Before, only the query itself was checked, so an edit could leave a live rule with alerts that name no user or device.

## 0.7.0

- New command `kql test <rule file>`. It runs the rule's query over the time the rule reads, and says whether the rule would raise an alert now and why, before you deploy it. Add `--since 7d` to see how much it would find over a longer time. It works for Sentinel rules and Defender detections, and changes nothing.
- **Open in KQL** on a rule's page now searches the time the rule reads, and not always the last 24 hours.

## 0.6.1

- `gitops plan` now says when a new rule already exists in the tenant under another ID, with the same name or the same query. Applying it would create a second copy, and every alert would come twice. `rules diff` and `rules apply` say so too, and `detections create` asks first.

## 0.6.0

- `incidents assign`, `classify` and `close` now ask before they replace an owner or a classification that is already set, and say what it is. **Scripts that do this on purpose need `--yes`.** Nothing changes for an incident that nobody has worked on. A change that someone makes at the same moment is not overwritten either, as on the web page.
- Changing an incident's classification without a new determination now clears the old one. Before, an incident changed from true positive to false positive could still say "phishing". This applies to the web page too.

## 0.5.3

- A web or email address in a rule's name or settings no longer becomes a link in the plan comment on a pull request. GitHub makes such text clickable by itself, so a rule name could put a link to any site in a comment from your own pipeline.

## 0.5.2

- The warning about a lookback that is too short, on the Rules page and in `rules health` and `gitops validate`, is now only given when the query counts or compares events over time. A rule that looks at each event by itself loses nothing, and was reported by mistake.
- For the same reason, `detections migrate` no longer asks for changes when only the lookback of such a rule differs.

## 0.5.1

- `detections migrate` no longer calls a rule ready when the converted detection would read less data than the original. For example, an hourly rule that compares with the last 14 days would only get 4 hours in Defender, and report almost everything as new. The rule now needs changes, and the report says how often it would have to run to read enough.
- The report also mentions that a new custom detection first checks the past 30 days, which can raise many alerts at once.

## 0.5.0

- The Rules page now shows what `rules health` finds. It counts rules that are on but may miss events or hide alerts, and can list only those. Each rule says what is wrong with it, such as a lookback that is too short, a gap between runs, or alerts that nobody sees because the rule creates no incident.

## 0.4.4

- `gitops validate` and `rules health` now warn about a rule whose query looks back further than the rule reads. For example, a query that compares today with the last 14 days, in a rule with `queryPeriod: PT1H`, only ever sees one hour. Such a rule fires on everything or on nothing, and Sentinel does not say why. Defender detections are checked too, using the fixed lookback of each frequency.

## 0.4.3

- A Log Analytics query can now run for 10 minutes, the most that Microsoft allows. It used to end after about 3. A query that takes too long, there or in advanced hunting, is reported as that, with what to try.
- `gitops apply` waits longer when Microsoft limits requests without saying for how long. Defender accepts 10 new custom detections a minute, so deploying more than that at once could fail part of the way.

## 0.4.2

- `kql run` searches as far back as the query itself does. Before, a query with `ago(14d)` only searched the last 24 hours unless you added `--since 14d`, and did not say so.
- Query results, on the page and on the command line, now warn when less was searched than you asked for: when the time range is shorter than the query's own, when a hunting query goes back further than the 30 days Defender normally keeps, and when a hunting result reached the limit of 100,000 rows.

## 0.4.1

- A continuous (`PT0S`) custom detection that reads more than one table, or uses the `LatestDeliveryAction` or `LatestDeliveryLocation` column of `EmailEvents`, is now reported by `gitops validate`. Defender does not allow either. `detections migrate` takes the same two into account when it chooses a frequency for a converted NRT rule.
- An entity identifier this version does not know is now a warning, because Microsoft is adding more. As an error, it would have blocked every plan once a pulled detection had one. A misspelt identifier is still an error, now with a suggestion.

## 0.4.0

- The Incidents page can show more than the newest 100. Use **Show 100 more** at the end of the list, up to 1,000. The length is kept when you open an incident and go back.

## 0.3.6

- `gitops validate` now reports a Sentinel rule that runs more often than once an hour while looking back more than 2 days. Sentinel does not allow that, so the rule passed review and then failed to deploy. For exactly 2 days it is a warning, because Microsoft's pages disagree.
- `gitops validate` warns when the files turn on more rules than Sentinel runs in a workspace: 512 scheduled or 50 near real time (NRT).

## 0.3.5

- `gitops validate` and `kql validate` now check the settings inside `detectionAction` of Defender custom detections: names, tactics and techniques, entity mappings and response actions. A misspelt response action, or one written in the wrong shape, is an error with the line it is on. Names from the beta API, such as `category` and `mitreTechniques`, are reported with what replaced them.
- A setting this version does not know, such as `lookback`, is now a warning. It used to be an error, which would have blocked every plan once Microsoft added one to Defender.

## 0.3.4

- `gitops validate` and `kql validate` now check the settings inside `incidentConfiguration`, `eventGroupingSettings`, `alertDetailsOverride` and `customDetails` of Sentinel rules. A misspelt name or value there used to pass review, and then fail or be ignored when the rule was deployed. Grouping incidents by an entity or custom detail that the rule does not have is also reported.

## 0.3.3

- `serve` no longer crashes when the system does not allow a port. On Windows this could happen with the default port, because Hyper-V, WSL and Docker reserve ranges of ports. It now says so, and `--port 0` picks a free one.
- An unexpected fault in any command now ends with a short message and what to report, instead of a crash.
- The Library page says why a file could not be saved, such as a folder you cannot write to.
- `rules list --kind` rejects a kind that does not exist. Before, it listed 0 rules.

## 0.3.2

- `kql validate --live` and `gitops validate --live` no longer report a good query as rejected when it ends in `render`, or has a comment after its last semicolon. Hunting queries that draw a chart were the most likely to be affected.

## 0.3.1

- The incident page no longer overwrites a colleague's work. If someone else assigned, classified or closed the incident after you opened it, nothing is saved. The page shows their change and says what it was.

## 0.3.0

- `detections update` now shows what will change and asks before it writes, as `rules apply` does. **Scripts need `--yes`.** Use `--dry-run` to only see the change. It also refuses to overwrite a change made by someone else in the meantime, and says when it turns an AUTO DISABLED detection back on.
- `detections update` now clears a description that was removed from the file. Before, the old one stayed in Defender.
- After any update to a custom detection, including by `gitops apply`, the answer from Defender is compared with the file. If a response action you removed, such as isolating a device, is still there, the update is reported as failed.
- `rules diff` and `rules apply` call a difference `modified` instead of `drifted`, because the file is what you asked for.

## 0.2.5

Commands that take one rule file (`kql validate`, `rules diff`, `rules apply`, `detections create` and `detections update`) now treat it the same way as `gitops validate`:

- A query file in another detection folder is found.
- Errors name the real query file. Before, they could name one that does not exist.
- `kql validate` checks every file it is given. Before, it stopped at the first one it could not read, without saying which.
- A Defender rule in the Defender folder no longer needs a `source` line.

## 0.2.4

- `gitops pull` and `library update` no longer change a query file that another rule uses too. Before this, a change to one rule in the portal could alter the other rule's query in Git, and the next `gitops apply` would have deployed it. The changed rule now gets a query file of its own.
- `gitops pull` and `library import` no longer replace a `.kql` file that no rule uses yet, such as a draft.

## 0.2.3

- New logo and banner: a sulphur-crested cockatoo on lookout. The web page and its browser tab use the new icon.

## 0.2.2

- Listing incidents or alerts with no owner is much faster, and no longer fails in a busy tenant. It checks the newest 2,000 and says so if there are more.

## 0.2.1

- A dropped connection, a short DNS failure or a proxy that limits requests no longer fails a command or a deployment. The request is tried up to three times, but only when it is certain that repeating it is safe.
- Saving a Sentinel rule no longer reports that someone else changed it when the only change was your own save, whose answer was lost.

## 0.2.0

**Detection library**

- Browse and import detections from [jusso-dev/sentinel-detections-au](https://github.com/jusso-dev/sentinel-detections-au), with `library list`, `show`, `import` and `update`, or the new Library page. It has rules for Sentinel and Defender, and hunting queries, linked to MITRE ATT&CK techniques, ISM controls and ACSC advisories.
- Imported rules are off until you turn them on, and only files are written. Your own edits are never replaced unless you ask.
- Rule files can hold a `metadata` block for notes. It is never sent to a tenant.

## 0.1.0

The first release. It is tested against a mock tenant built from Microsoft's published API reference, and has not yet been proven against live tenants. Start with a non-production workspace and `--dry-run`.

**Rules and detections**

- List, search, edit, enable and disable Sentinel analytics rules and Defender custom detections together, with rules Microsoft has turned off shown first.
- Check which Sentinel rules can become custom detections, see every gap, and write a disabled draft.
- A save is refused if someone else changed the rule first.

**Incidents**

- Assign, classify, comment on and close unified incidents, and see the users, devices, addresses and files involved.

**GitOps**

- Pull live rules into YAML and KQL files, validate them, plan changes and apply them.
- Pipelines for GitHub Actions and Azure DevOps that comment the plan on each pull request and deploy after a merge.
- Safe by default: deleting rules is off, and a plan is refused when live rules could not be read.

**Sign-in**

- Reuse the Azure CLI, sign in through the browser with single sign-on, or use OIDC in pipelines, with no stored secrets.
- `auth setup` creates the app registration that Defender data needs, and `auth doctor` names any missing role or permission.
