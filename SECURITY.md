# Security policy

Sentinel Workbench handles tokens that can read security data and change detection rules, so please report problems privately.

## Report a vulnerability

1. Open the repository's [Security tab](https://github.com/jusso-dev/sentinel-workbench/security) and choose **Report a vulnerability**. Only the maintainers can see the report.
2. If that button is not there, [open an issue](https://github.com/jusso-dev/sentinel-workbench/issues/new) that says you have a security problem to report, and nothing else. A maintainer will arrange a private way to send the details.

Do not put details of the problem in a public issue, pull request or discussion.

Please include:

- the version (`sentinel-workbench --version`) and your operating system
- what an attacker could do, and what access they need first
- the steps or a small example that shows it, using invented data or the [mock tenant](README.md#try-it-without-a-tenant)

**Never send access tokens, client secrets, `session.json`, or data from a real tenant.** If you have already posted a token or secret somewhere, revoke it first.

This project is maintained by volunteers, so there is no guaranteed response time. Please allow time for a fix before you publish.

## Supported versions

Fixes go to `main` and into the next release. Older releases are not patched.

## What counts

Reports about these are especially useful:

- a token, secret or proxy password shown in output, logs, error messages or files
- a token sent to any host other than Microsoft's sign-in, Azure, Log Analytics and Graph addresses
- a web page or another user on the network reaching the local web workbench
- a pull request that can run code, read files outside the repository, or change where tokens go, through rule files or `sentinel-workbench.yaml`
- `gitops apply` changing or deleting a rule that the plan did not show
- text in a rule, from a pull request or from the tenant, controlling the pipeline that prints it
- tenant data, such as an incident title, running as script in the web workbench or changing what the terminal shows

Problems in Microsoft's own services belong with the [Microsoft Security Response Center](https://msrc.microsoft.com/report/vulnerability/new). This project is not affiliated with Microsoft and cannot fix or pass on those reports.

## How it protects you

| Area | What it does |
| --- | --- |
| Tokens | Kept in memory and sent only to fixed Microsoft addresses. The config file cannot change those addresses, and redirects are not followed |
| Saved sign-in | `auth login` saves a refresh token in `session.json`. On macOS and Linux only your user can read it |
| Certificates | Checked against the system's trusted roots. There is no option to turn this off |
| Web workbench | Listens on `127.0.0.1` only. Every API request needs a random key made for that session, and unexpected `Host` headers are refused. A new tab gets the key from one that is already open, over a channel that only pages from the same address and port can use |
| Detection library | Downloaded over HTTPS from one fixed GitHub repository, without sending credentials. It is read under size limits, only plain files in two folders are used, and file names on disk never come from the download. Imported rules are off and carry no response actions |
| Pipelines | The templates sign in with OIDC or workload identity federation, so no secrets are stored. They check the program's SHA-256 checksum before running it. Agents carry out commands that they find in a log, such as `##vso[...]`, so the program breaks up any that are in the text it prints there |
| Deleting rules | Off unless you add `--prune`, and it stops at 10 rules unless you raise the limit |

## Known limits

- `session.json` is not encrypted. Anyone who can read your files can use it until you run `auth logout` or the token expires. `auth logout` deletes the file but does not revoke the token in Entra ID.
- The tool cannot protect you from other software already running as your user.
- Release files are not code signed. Compare them with the published SHA-256 checksums.
