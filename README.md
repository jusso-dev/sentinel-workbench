<p align="center">
  <img src="docs/images/banner.webp" alt="Sentinel Workbench. Keep watch. Skip the portal. A fierce sulphur-crested cockatoo on lookout, crest raised, watching an alert on a radar." width="100%">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> &nbsp;|&nbsp;
  <a href="#command-reference">Commands</a> &nbsp;|&nbsp;
  <a href="#detections-in-git">Detections in Git</a> &nbsp;|&nbsp;
  <a href="CONTRIBUTING.md">Contributing</a> &nbsp;|&nbsp;
  <a href="SECURITY.md">Security</a>
</p>

<p align="center">
  <a href="https://github.com/jusso-dev/sentinel-workbench/actions/workflows/ci.yml"><img src="https://github.com/jusso-dev/sentinel-workbench/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
</p>

<p align="center"><em>An independent open source project. Not affiliated with, endorsed by or sponsored by Microsoft.</em></p>

Microsoft Sentinel leaves the Azure portal on **31 March 2027**. After that date you can only use it in the Microsoft Defender portal ([Microsoft's notice](https://learn.microsoft.com/azure/sentinel/move-to-defender)).

For many SOC teams that is a step back in daily work. Analytics rule pages stall or fail to load, incidents open in a narrow side panel, and a missing role often shows up as an empty page rather than an error.

`sentinel-workbench` avoids the portal. It is one self-contained program that talks straight to Microsoft's own APIs from your machine or your pipeline:

- **See every rule in one place.** Sentinel analytics rules and Defender custom detections side by side, with rules Microsoft has turned off (`AUTO DISABLED`) at the top.
- **Triage incidents at full width.** Assign, classify, comment on and close them from a web page on your own machine or from the command line.
- **Find out why access fails.** `auth doctor` tells you which role or permission is missing, and in which of the two permission systems.
- **Start from published detections.** Browse [sentinel-detections-au](https://github.com/jusso-dev/sentinel-detections-au), a library mapped to Australian ISM controls and ACSC advisories, and save the ones you want.
- **Run detections from Git.** Pull live rules into readable YAML and KQL files, see drift on each pull request, and deploy from GitHub Actions or Azure DevOps.

There is no service to sign up for. Your tokens and data only travel between your machine and Microsoft.

> **Status:** early release. It is tested against a mock tenant built from Microsoft's published API reference. Try it on a non-production workspace first, and use `--dry-run`.

## What this solves, and what stays a Microsoft limit

| This tool fixes | This tool cannot change |
| --- | --- |
| Slow or stuck rule and incident pages | API throttling. The tool waits and retries when Microsoft asks it to. |
| Access failures with no explanation | The need for both Azure roles and Defender roles. They are separate systems. |
| `AUTO DISABLED` rules that nobody notices | Microsoft turning off rules that keep failing. You still need to fix the query. |
| No review or history for rule changes | How quickly Defender syncs incidents back to Sentinel. |
| Not knowing what blocks a move to custom detections | Features custom detections lack. See the list below. |

Known gaps in Defender custom detections, from [Microsoft's comparison page](https://learn.microsoft.com/azure/sentinel/compare-analytics-rules-custom-detections) (December 2026):

- They do not appear on the MITRE ATT&CK coverage page.
- Sentinel automation rules with incident or alert triggers do not run for them.
- They have no suppression and no way to create an alert without an incident.
- Alert grouping is [in preview](https://learn.microsoft.com/defender-xdr/custom-detection-rules#alert-grouping-preview) and can only be set in the Defender portal, because Graph v1.0 has no setting for it.
- Defender may merge their alerts with others into one incident. For analytics rules that is off by default, and a `#DONT_CORR#` or `#INC_CORR#` tag in the description decides it. For a custom detection, it can only be [excluded in the Defender portal](https://learn.microsoft.com/defender-xdr/exclude-analytics-rules-correlation), which is in preview.
- Graph v1.0 has no lookback setting. Queries over Defender XDR tables get a fixed lookback based on their frequency.

Two more limits to know about:

- **NRT, ML and Threat Intelligence rules need a preview API.** Microsoft's stable `2025-09-01` version only documents Scheduled, Fusion and Microsoft incident creation rules. The tool uses `2025-07-01-preview` for the other three, and for a Scheduled or Fusion rule with settings that only that version has: sub-techniques, Sentinel entity mappings, and the source settings and exclusions of Fusion. You can change it with `workspace.previewApiVersion`.
- **The custom detections API is only in the global cloud.** Microsoft does not offer it for US Government or China.

## Quick start

1. Download the file for your system from [Releases](https://github.com/jusso-dev/sentinel-workbench/releases), unpack it and put it on your `PATH`. Or [build it yourself](#build-from-source).

2. Sign in to Azure and create a config file:

   ```bash
   az login
   sentinel-workbench gitops init --provider github \
     --tenant-id <tenant-id> --subscription-id <subscription-id> \
     --resource-group <resource-group> --workspace <workspace-name>
   ```

3. Check your access, then look around:

   ```bash
   sentinel-workbench auth doctor
   sentinel-workbench rules health
   sentinel-workbench serve --open
   ```

Sentinel rules and Log Analytics queries work straight away with `az login`. Defender data (custom detections, incidents, alerts and advanced hunting) needs one more step: run `auth setup`, then `auth login`, as described next.

## Sign-in and permissions

### Why the Azure CLI is not enough for Defender data

`az login` gives the tool a token for Azure and for Log Analytics. It can also get a Microsoft Graph token, but that token belongs to Microsoft's Azure CLI app, which you cannot grant the Defender permissions to. No role you hold changes that. You need an app registration of your own.

### Create an app registration once per tenant

```bash
sentinel-workbench auth setup
```

This uses your Azure CLI session to create an app called "Sentinel Workbench" and saves its ID under `auth.clientId` in `sentinel-workbench.yaml`. It shows what it will create and asks first. Use `--dry-run` to only look, or `--read-only` for an app that cannot change anything.

The app is for your tenant only and has no secret. Its permissions are delegated, so it can only do what the person signed in can do. Running the command again reuses the same app and adds anything missing.

| Step | Who can do it |
| --- | --- |
| Create the app | Anyone, unless your tenant restricts app registration. Then you need the Application Developer role |
| Approve its permissions, once | Cloud Application Administrator, Application Administrator or Privileged Role Administrator |

`auth setup` never approves permissions itself. It prints a link you can send to an administrator. An administrator can also approve them during their first `auth login`.

<details>
<summary>Create it with the Azure CLI instead</summary>

```bash
APP_ID=$(az ad app create --display-name "Sentinel Workbench" --sign-in-audience AzureADMyOrg \
  --public-client-redirect-uris http://localhost --query appId -o tsv)
az ad sp create --id "$APP_ID"

GRAPH=00000003-0000-0000-c000-000000000000
for NAME in CustomDetection.ReadWrite.All SecurityIncident.ReadWrite.All SecurityAlert.Read.All ThreatHunting.Read.All; do
  ID=$(az ad sp show --id $GRAPH --query "oauth2PermissionScopes[?value=='$NAME'].id" -o tsv)
  az ad app permission add --id "$APP_ID" --api $GRAPH --api-permissions "$ID=Scope"
done
az ad app permission admin-consent --id "$APP_ID"
echo "$APP_ID"
```

Put the ID in `sentinel-workbench.yaml` under `auth.clientId`, or pass it to `gitops init --client-id`. It is not a secret.

</details>

### Sign in with desktop single sign-on

```bash
sentinel-workbench auth login
```

This opens your default browser. If you already have an Entra ID session there, you are signed in without typing a password. That includes Microsoft Edge on a joined Windows device and Platform SSO on a managed Mac. Because the sign-in happens in your normal browser, multi-factor authentication and device-based Conditional Access rules apply as usual. Your tenant can have stricter rules for Azure than for Microsoft Graph. When the Azure CLI does not cover Azure and Log Analytics, the sign-in is checked for those too, and your browser opens again if one of them needs another step.

The web workbench has the same button on its **Access** page.

On a machine without a browser, or over SSH, use a code instead:

```bash
sentinel-workbench auth login --device-code
```

Device codes need "Allow public client flows" turned on for the app. Many tenants block them with Conditional Access, so use the browser when you can.

The refresh token is saved in `~/.config/sentinel-workbench/session.json` (`%LOCALAPPDATA%\sentinel-workbench` on Windows). On macOS and Linux only your user can read the file. It is not encrypted. `auth logout` deletes it.

### All sign-in modes

Set `auth.mode`, or the `SENTINEL_WORKBENCH_AUTH` environment variable.

| Mode | What it uses |
| --- | --- |
| `auto` (default) | A service principal or OIDC if the environment has one. Otherwise your Entra sign-in for Graph, and the Azure CLI for the rest. If the CLI is missing or signed out, the Entra sign-in covers everything. |
| `azure-cli` | The current `az login` session, including a service connection in Azure DevOps |
| `browser` | The sign-in saved by `auth login` |
| `device-code` | The same, but `auth login` shows a code |
| `client-secret` | `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET` |
| `oidc` | A GitHub Actions OIDC token, `AZURE_FEDERATED_TOKEN_FILE` or `AZURE_FEDERATED_TOKEN` |

To use `browser` or `device-code` without the Azure CLI, also give the app the delegated permissions Azure Service Management `user_impersonation` and Log Analytics API `Data.Read`.

### Roles you need

| Task | Azure role | Graph permission | Defender Unified RBAC, or Entra role |
| --- | --- | --- | --- |
| Read Sentinel rules, query logs | Microsoft Sentinel Reader | | |
| Change Sentinel rules | Microsoft Sentinel Contributor | | |
| Read custom detections | | `CustomDetection.Read.All` | Security data basics (Read), or Security Reader |
| Change custom detections | Microsoft Sentinel Contributor, if the query reads Sentinel tables | `CustomDetection.ReadWrite.All` | Detection tuning (Manage), or Security Administrator |
| Read incidents | | `SecurityIncident.Read.All` | Security data basics (Read), or Security Reader |
| Update incidents | | `SecurityIncident.ReadWrite.All` | Alerts (Manage), or Security Operator |
| Read alerts | | `SecurityAlert.Read.All` | Security data basics (Read), or Security Reader |
| Advanced hunting | Microsoft Sentinel Reader, if the query reads Sentinel tables | `ThreatHunting.Read.All` | Security data basics (Read), or Security Reader. For email tables, also Email & collaboration metadata (Read) |

Queries need the ID of the workspace, and the tool looks it up in Azure. If your role does not allow that, set `workspace.workspaceId` in `sentinel-workbench.yaml`.

A signed-in person needs both the Graph permission on the app and the Defender or Entra role on their account. A pipeline identity needs no Defender or Entra role, only the Graph application permission and the Azure roles in the table.

`auth doctor` tests all of this with read-only calls. For example:

```text
Defender (Graph)
  PASS  Sign-in: alex@example.com via Entra ID sign-in
  FAIL  Read custom detections: HTTP 403. The Graph permission is fine, but alex@example.com lacks a Defender role to read Defender custom detections.
        Fix: Assign the Defender Unified RBAC permission 'Security data basics (Read)' in the Defender portal, or the Entra role Security Reader. Azure roles such as Microsoft Sentinel Contributor do not grant this.
```

### Proxies that inspect HTTPS

Some company networks decrypt HTTPS and sign it again with their own certificate. If this computer does not trust that certificate, the tool stops and names the issuer:

```text
error: Could not read Sentinel analytics rules: could not reach management.azure.com: its certificate was issued by 'Example Inspection CA', which this computer does not trust.
```

If you recognise the issuer, add its root certificate to the macOS System keychain or the Windows Trusted Root store. On Linux, add it to the system certificates or set `SSL_CERT_FILE`. The Azure CLI can work without this because it reads `REQUESTS_CA_BUNDLE`, which this tool does not. There is no option to skip certificate checks.

The tool uses `HTTPS_PROXY` and `NO_PROXY`. It removes proxy user names and passwords from its error messages.

## Web workbench

```bash
sentinel-workbench serve --open
```

![The rules page, with Sentinel and Defender rules in one table and notices at the top for rules that are auto disabled or need attention](docs/images/rules.png)

| Page | What it does |
| --- | --- |
| **Rules** | Search and filter all rules, turn them on or off, and view or edit the query. Rules that are on but may miss events or hide alerts are counted at the top, and each one says why |
| **Incidents** | A full-width queue, which says when there are new incidents, and when it cannot look for them. Search the list by name or tag, or type a number and press Enter to open any incident. The numbers are the ones in Defender. Sentinel has its own, and the message for an unknown number says how to find the other. Each incident opens as a full page with its tags, priority, attack summary and alerts, including the custom details and recommended actions from your rules, and the users, devices and files involved, where you can take it, assign it, classify, comment and close. If a colleague changed the incident after you opened it, nothing is overwritten and you see what they did |
| **KQL** | Run queries against Log Analytics or advanced hunting, with history and CSV or JSON export |
| **Library** | Published detections and hunting queries to try, or save to your Git folder |
| **Drift** | The differences between your Git folder and the tenant |
| **Access** | The `auth doctor` checks, and the Entra ID sign-in button |

The server listens on `127.0.0.1` only, and there is no option to change that. The link it prints contains a random key for that session, and every request needs the key. To use it on a remote machine, forward the port over SSH: `ssh -L 5177:127.0.0.1:5177 host`.

Query history stays in your browser's local storage. Use **Clear history** on a shared computer.

## Command reference

Add `--help` to any command for all of its options. Most list commands accept `-o json`. Where a command takes a rule, give its ID or its full name in quotes, such as `rules get "Break glass account used"`.

| Command | What it does |
| --- | --- |
| `auth doctor` | Test every API and name missing roles. Also says whether Sentinel keeps records of rule runs and changes |
| `auth setup` | Create the app registration for desktop sign-in |
| `auth login`, `auth logout` | Sign in through the browser or with a device code, or remove the saved sign-in |
| `rules list`, `rules get <rule>` | Show Sentinel analytics rules |
| `rules health` | Find `AUTO DISABLED`, disabled and misconfigured rules, rules that read a table Microsoft has replaced, such as `ThreatIntelligenceIndicator`, or look for a value it has renamed, such as `UsbDriveMount`, and rules whose template has a newer version. Add `--fail-on critical` for a scheduled check that only fails when a rule has stopped detecting, or `--fail-on warning` to include rules that someone turned off. Add `--runs 7d` to also find rules that are on but whose runs fail, which needs **Auditing and health monitoring** in Sentinel's settings |
| `rules enable <rule>`, `rules disable <rule>` | Turn a rule on or off. Says when a custom detection for the same is on too, because then both may raise alerts |
| `rules diff --file`, `rules apply --file` | Compare or deploy one rule file |
| `rules export` | Save rules to YAML and KQL files |
| `rules import <file or folder>` | Convert community rules from Microsoft's Azure-Sentinel repository, or rules that were exported from the portal, described below |
| `detections list`, `get`, `status` | Show Defender custom detections |
| `detections health` | The same as `rules health`, for custom detections |
| `detections create --file`, `update --file` | Deploy one custom detection. `update` shows the change and asks first |
| `detections enable`, `disable`, `delete` | Change or remove one. `enable` says when the Sentinel rule it was made from is still on |
| `detections migrate` | Check which Sentinel rules can become custom detections, what each one needs first, and which are on in both products |
| `detections migrate --rule <rule> --scaffold <dir>` | List every gap for one rule and write a disabled draft |
| `incidents list`, `alerts` | Read the queue. Filter with `--severity`, `--status`, `--owner` and `--since`. `--owner me` shows your own, and `--status open` those that are not finished |
| `incidents show <id>` | Show one incident with its tags, priority, alerts, evidence and comments |
| `incidents assign`, `start`, `classify`, `comment`, `close`, `reopen` | Triage an incident. `assign <id> --to me` takes it yourself, and `start` marks it as in progress. Asks before it replaces an owner or classification that someone else has set |
| `kql run "<query>"` | Run a query over the last 24 hours, or longer if the query itself looks back further. Change it with `--since`. `--engine hunting` uses advanced hunting. `-o csv` or `-o json` for files |
| `kql validate <files or folders>` | Check rule and query files, such as everything in `hunting`. `--live` also asks Microsoft to compile them, and checks that they return every column the rule uses |
| `kql test <rule file>` | Run a rule's query over the time the rule reads, say whether it would raise an alert now, and how many when one run cannot raise one for each row. Shows what the alert would be called when its name has columns in it. `--since 7d` shows how much it would find |
| `library list`, `library show <name>` | Browse published detections and hunting queries |
| `library import`, `library update` | Save them to your repository, and keep them up to date |
| `gitops init`, `pull`, `validate`, `plan`, `apply` | Manage detections from Git, described below |
| `serve` | Start the web workbench |

Exit codes: `0` for success, `1` for a failure or a query whose result is not complete, and `2` when `gitops plan` or `library update` finds changes with `--detailed-exitcode`.

CSV exports put an apostrophe in front of text that starts with `=`, `+`, `-` or `@`. Log data can be written by an attacker, and spreadsheets would run it as a formula.

## Detection library

`library` reads [jusso-dev/sentinel-detections-au](https://github.com/jusso-dev/sentinel-detections-au): detection rules for Sentinel and Defender, and hunting queries, each linked to MITRE ATT&CK techniques, Australian Information Security Manual (ISM) controls and ACSC advisories.

```bash
sentinel-workbench library list --ism ISM-1621
sentinel-workbench library show lotl_certutil_remote_download
sentinel-workbench library import lotl_certutil_remote_download
sentinel-workbench library import --advisory living-off-the-land --target defender
sentinel-workbench library update --dry-run
```

It only ever writes files in your repository. A rule reaches a tenant when you commit it and run `gitops apply`, like any other.

- **Imported rules are off.** Review each one, then set `enabled: true` (Sentinel) or `status: enabled` (Defender) in its file. `--enable` turns on the rules that the library marks as production.
- **Rules go to Sentinel unless you choose.** Use `--target defender` or `--target both`. A rule deployed to both alerts twice.
- **Your edits are kept.** `library update` shows what changed in the library and updates files you have not touched. It reports edited files and leaves them alone, unless you add `--overwrite`. It never turns a rule on or off.
- **Hunting queries are for people to run.** They are saved in `hunting/` and are never deployed. Run one with `kql run --engine hunting --file <file>`, or open it from the Library page. `kql validate hunting` checks them all, also in a pipeline.
- **Details stay with the rule.** ISM controls, advisories, references, the version and the exact commit go in a `metadata` block, which is never sent to a tenant and never shown as drift.

Defender has no place for some entities, such as a process command line. The import lists anything it leaves out.

To use a fixed version, add this to `sentinel-workbench.yaml`, or pass `--ref`:

```yaml
library:
  ref: v1.0.0
```

To work offline, clone the library and pass `--path <folder>`, or set `SENTINEL_WORKBENCH_LIBRARY_PATH`.

The library is downloaded from GitHub without signing in, and nothing about your tenant is sent. Its repository cannot be changed in the config, so a pull request cannot point you at someone else's rules. The content is still checked before it is saved: every rule must pass the same validation as `gitops validate`.

## Community rules from Microsoft

[Azure/Azure-Sentinel](https://github.com/Azure/Azure-Sentinel) holds thousands of rules by Microsoft and the community. They use a different file format, so convert the ones you want:

```bash
git clone --depth 1 https://github.com/Azure/Azure-Sentinel
sentinel-workbench rules import Azure-Sentinel/Detections/SigninLogs --dry-run
sentinel-workbench rules import "Azure-Sentinel/Solutions/Microsoft Entra ID/Analytic Rules"
```

This works offline and only writes files in your repository. A rule reaches a tenant when you run `gitops apply`, like any other.

- **Imported rules are off.** Each result names the tables the rule needs. Review it, then set `enabled: true` in its file.
- **Rules that would not work are skipped, with the reason.** Some published files have mistakes, such as a misspelt setting. Correct your copy and import it again.
- **Your edits are kept.** Importing a rule again shows the differences and leaves your file alone, unless you add `--overwrite`. That never turns a rule on or off.
- **Hunting queries are not imported.** Run one with `kql run`.
- **Rules exported from the portal work too.** Give the `.json` file that **Export** on the Analytics page saves, such as `rules import Azure_Sentinel_analytic_rules.json`, or a folder with nothing but such files. It can hold many rules. Attached playbooks and rules other than Scheduled and NRT are left out.

## Detections in Git

```text
sentinel-workbench.yaml
detections/
  sentinel/
    password-spray.yaml     settings
    password-spray.kql      query
  defender/
    office-encoded-powershell.yaml
    office-encoded-powershell.kql
```

You can sort files into subfolders. `gitops pull` keeps each file where you put it. Rules can share one query file through `queryFile`. When the query of one of them changes in the tenant, pull saves it in a new file and leaves the shared one alone. Pull also keeps a file with changes that you have not committed to Git, and says so. Add `--force` to replace it. See [`examples/`](examples) for complete rules.

```bash
sentinel-workbench gitops pull       # save live rules to files, then commit them
sentinel-workbench gitops validate   # check them, offline
sentinel-workbench gitops plan       # compare with the tenant
sentinel-workbench gitops apply      # deploy, after asking you to confirm
```

`gitops validate --live` also asks Microsoft to compile each query. It is the only way to check a query that ends without a `project` or `summarize`, because only the service knows which columns a table has. It asks about up to four Sentinel queries at a time, and one Defender query. A query that fails or takes too long is reported with its file, and the others are still checked.

`gitops validate` also warns about characters that cannot be seen, such as a zero-width space at the end of a copied domain name. Such a query runs and never matches. The plan shows them as `[U+200B]`, and `kql run` and the KQL page mention them with the results.

`plan` puts each rule in one of these groups:

| Group | Meaning | What `apply` does |
| --- | --- | --- |
| added | In Git, not in the tenant | Creates it |
| modified | Changed in Git | Updates it |
| drifted | Changed in the tenant, outside Git. For a rule that was edited between the pull and its first commit, the plan says that it cannot tell which side changed | Overwrites it with the Git version |
| AUTO DISABLED | Turned off by Microsoft after repeated failures | Updates it if the query or the schedule in Git has changed, and the query works. Otherwise skips it |
| deleted | Removed from Git | Keeps it, unless you add `--prune` |
| unmanaged | In the tenant, never in Git | Keeps it, unless you add `--prune` |

In a pull request comment, the table also says when a change turns a rule on or off, when a rule acts without an analyst, such as by isolating a device, when it undoes a change made in the tenant, when a rule that is removed from Git stays on in the tenant, and when it turns on a converted rule while the original in the other product is on too. Those rules come first.

For a change made in the tenant, the plan says when that was and who made it. Defender names the person with each detection. For Sentinel rules this needs **Auditing and health monitoring** in Sentinel's settings, and access to query the workspace. Without them, the plan only has the time.

To tell a Git change from portal drift, `plan` compares with an earlier commit. The default is `HEAD`. A change that you committed and did not apply yet still counts as yours, because the plan finds the tenant's version in the last 20 commits of the file. The same goes for a rule whose file you removed. Use `--base-ref` to choose another, as the pipeline templates do: a pull request is compared with its target branch, and an apply run with the last commit that was applied. With it, the plan also points out a rule that is in Git and was deployed before but is gone from the tenant, because someone may have deleted it there on purpose.

Safety checks in `apply`:

- `--dry-run` shows each step and changes nothing.
- On your own computer, the plan warns when your checkout is behind the shared branch, because apply would then undo what others have deployed.
- `--prune` is off by default. It stops if more than 10 rules would be deleted (`--max-prune`), or if Git has no rules for that source. It never deletes Fusion, ML or Threat Intelligence rules.
- If someone changes a rule while `apply` is running, that rule is reported as failed and their change is kept. Azure checks this for Sentinel. For Defender, which has no such check, the tool reads the detection again just before writing it.
- If either API cannot be read, the plan fails. It never treats a permission error as an empty tenant. NRT, ML and Threat Intelligence rules are read separately, and so are the sub-techniques of other rules. If only those cannot be read, the plan fails when Git has any of them and shows a warning when it does not.
- A rule that Microsoft turned off is only turned back on when its query works. Log Analytics or Defender is asked first. For an identity that may not run queries, this check is left out.
- `--reenable-auto-disabled` turns such rules back on even if nothing in Git has changed. Fix the cause first.

### GitHub Actions

```bash
sentinel-workbench gitops init --provider github
```

This adds two workflows:

- **`sentinel-plan.yml`** validates each pull request. If it changes detections, the plan is posted as a comment, which is updated on later pushes.
- **`sentinel-apply.yml`** deploys after a merge to `main`, using an environment where you can require approval.

Both sign in with GitHub's OIDC token, so there are no secrets to store. Use two app registrations: one that can only read, for pull requests, and one that can write, for `main`. [Full setup steps](docs/github-actions.md).

### Azure DevOps Pipelines

```bash
sentinel-workbench gitops init --provider azdo
```

This adds the same two pipelines under `.azure-pipelines/`. They sign in through service connections that use workload identity federation. The plan is posted as a pull request thread with the pipeline's own `System.AccessToken`. [Full setup steps](docs/azure-devops.md).

## Build from source

You need the [.NET 11 SDK](https://dotnet.microsoft.com/download/dotnet/11.0) (11.0.100 or later). Native AOT also needs a C toolchain: Xcode command line tools on macOS, `clang` and `zlib1g-dev` on Ubuntu, or the Visual Studio C++ workload on Windows.

```bash
dotnet build SentinelWorkbench.slnx
dotnet run --project tests/SentinelWorkbench.Tests
dotnet publish src/SentinelWorkbench.Cli -c Release -r osx-arm64 -o out
scripts/smoke-test.sh out/sentinel-workbench
```

Use `linux-x64`, `linux-arm64`, `osx-x64` or `win-x64` for other systems. The result is a single file of about 13 MB that does not need .NET installed. Linux builds need glibc at least as new as the build machine's.

To release, set the version in `Directory.Build.props` and the four pipeline templates, add a section to [CHANGELOG.md](CHANGELOG.md), then push a matching tag such as `v0.1.0`. The [release workflow](.github/workflows/release.yml) builds each platform and publishes the files with their SHA-256 checksums. The pipeline templates download from there, so they need at least one release to exist.

### Try it without a tenant

The tests include a mock tenant with invented data:

```bash
dotnet run --project tests/SentinelWorkbench.MockTenant -- 5999

# In another terminal, in a folder with a sentinel-workbench.yaml
export SENTINEL_WORKBENCH_TEST_ENDPOINT=http://127.0.0.1:5999 AZURE_CLIENT_ID=demo AZURE_CLIENT_SECRET=demo
sentinel-workbench serve --open
```

The test endpoint must be a loopback address, so this setting cannot send your tokens anywhere else.

### Code layout

| Folder | Contents |
| --- | --- |
| `src/SentinelWorkbench.Core` | API clients, sign-in, diagnostics, KQL checks and the GitOps engine |
| `src/SentinelWorkbench.Cli` | Commands, the local web server and its page (plain HTML, CSS and JavaScript) |
| `tests/` | xUnit tests, browser tests for the web page, and the mock tenant |
| `templates/` | Pipeline templates, also built into the program |

There are two dependencies outside .NET itself: `System.CommandLine` from Microsoft, and `YamlDotNet` for reading YAML. No Azure or Graph SDKs are used. Every API call names the permission it needs in [`ApiOperation.cs`](src/SentinelWorkbench.Core/Http/ApiOperation.cs), which is a good place to start an audit.

## Contributing and security

See the [contributing guide](CONTRIBUTING.md) to report a bug or send a change. Report security problems privately, as described in the [security policy](SECURITY.md).

## Why a cockatoo

A flock of sulphur-crested cockatoos posts a lookout while the rest feed, and it raises its crest when something is wrong. "Cockatoo" is also old Australian slang for someone who keeps watch.

## Licence

[MIT](LICENSE).

## Not a Microsoft product

Sentinel Workbench is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Microsoft. It uses Microsoft's public APIs, and Microsoft product names appear here only to say what it works with.

Microsoft, Azure, Microsoft Defender, Microsoft Entra and Microsoft Sentinel are trademarks of the Microsoft group of companies.
