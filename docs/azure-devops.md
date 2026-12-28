# Azure DevOps Pipelines setup

The templates use two service connections, so a pull request can never change your tenant:

| Service connection | Used by | Azure role on the resource group | Graph application permission |
| --- | --- | --- | --- |
| `sentinel-plan` | Pull requests | Microsoft Sentinel Reader | `CustomDetection.Read.All` |
| `sentinel-apply` | `main` only | Microsoft Sentinel Contributor | `CustomDetection.ReadWrite.All` |

## 1. Create the service connections

Do this once for each row in the table:

1. Go to **Project settings > Service connections > New service connection > Azure Resource Manager**.
2. Choose **App registration (automatic)** with **Workload identity federation**, then select the resource group of your Sentinel workspace.
3. Leave **Grant access permission to all pipelines** off.
4. In the Azure portal, give the new app its role from the table on the resource group. Azure DevOps assigns Contributor by default, so remove that.
5. Under the app registration's **API permissions**, add the Microsoft Graph application permission from the table and grant admin consent.

On `sentinel-apply`, add a **Branch control** check under **Approvals and checks** that allows only `refs/heads/main`.

## 2. Create the variable group

Under **Pipelines > Library**, create a variable group called `sentinel-workbench`:

| Variable | Value |
| --- | --- |
| `planServiceConnection` | `sentinel-plan` |
| `applyServiceConnection` | `sentinel-apply` |

Neither value is a secret. If your organisation does not allow variables for service connection names, write the names into the YAML files instead.

## 3. Add the pipelines

```bash
sentinel-workbench gitops init --provider azdo
sentinel-workbench gitops pull
```

Commit the result, then:

1. Create a pipeline from `.azure-pipelines/sentinel-plan.yml` and another from `.azure-pipelines/sentinel-apply.yml`.
2. Under **Project settings > Repositories > Policies > main > Build validation**, add the plan pipeline. Azure Repos ignores `pr:` triggers in YAML, so without this the plan never runs on pull requests.
3. Under **Repositories > Security**, allow **Contribute to pull requests** for `<project> Build Service`. This lets the pipeline post the plan with `System.AccessToken`.
4. Under **Pipelines > Environments**, open `sentinel-production` and add an approval if you want one.

## How sign-in works

`AzureCLI@2` signs the Azure CLI in with the service connection. The tool runs in the same step with `SENTINEL_WORKBENCH_AUTH=azure-cli` and asks that session for its Azure, Log Analytics and Microsoft Graph tokens. For a service connection, the Graph token carries the application permissions you granted, so nothing else is needed.

## Good to know

- **Code hosted on GitHub:** the plan still runs, but the pull request thread step is skipped because it only supports Azure Repos.
- **Pinned version:** set `SENTINEL_WORKBENCH_VERSION` in both files. Each download is checked against the release's SHA-256 list. When you run `gitops validate` on your own computer, it says if the pipelines use an older version than you do.
- **Updating the pipelines themselves:** `gitops init --provider azdo --force` replaces both files with the current ones. It keeps `sentinel-workbench.yaml`. If you have changed the pipelines, look at the difference in Git before you commit.
- **Which version a plan is for:** the thread names the commit. The plan may not run again when a push changes no detections, so compare that commit with the latest one before you rely on it.
- **After a failed run:** the next one compares with the last commit that was applied, so the changes that are still waiting are not mistaken for ones made in the tenant. The build service account needs **View builds** to look that up, which it has by default. Without it, the commit before the merge is used.
- **Self-hosted agents** need `bash`, `curl`, `jq`, `git` and the Azure CLI.
- **Deleting rules:** the templates never delete. Add `--prune` to the apply step when you are ready.
