# GitHub Actions setup

The templates use two identities, so a pull request can never change your tenant:

| Identity | Used by | Azure role on the resource group | Graph application permission |
| --- | --- | --- | --- |
| Plan | Pull requests | Microsoft Sentinel Reader | `CustomDetection.Read.All` |
| Apply | `main` only | Microsoft Sentinel Contributor | `CustomDetection.ReadWrite.All` |

You need rights to create app registrations, assign Azure roles and grant admin consent.

## 1. Create both identities

Set these first:

```bash
REPO=my-org/my-detections
SUBSCRIPTION=<subscription-id>
RESOURCE_GROUP=<resource-group>
GRAPH=00000003-0000-0000-c000-000000000000

create_identity() { # name, federated subject, Azure role, Graph permission
  local app role_id
  app=$(az ad app create --display-name "$1" --query appId -o tsv)
  az ad sp create --id "$app" > /dev/null
  az ad app federated-credential create --id "$app" --parameters "{
    \"name\": \"github\", \"issuer\": \"https://token.actions.githubusercontent.com\",
    \"subject\": \"$2\", \"audiences\": [\"api://AzureADTokenExchange\"]}" > /dev/null
  az role assignment create --assignee "$app" --role "$3" \
    --scope "/subscriptions/$SUBSCRIPTION/resourceGroups/$RESOURCE_GROUP" > /dev/null
  role_id=$(az ad sp show --id $GRAPH --query "appRoles[?value=='$4'].id" -o tsv)
  az ad app permission add --id "$app" --api $GRAPH --api-permissions "$role_id=Role"
  az ad app permission admin-consent --id "$app"
  echo "$1: $app"
}

create_identity sentinel-plan  "repo:$REPO:pull_request" \
  "Microsoft Sentinel Reader" CustomDetection.Read.All
create_identity sentinel-apply "repo:$REPO:environment:sentinel-production" \
  "Microsoft Sentinel Contributor" CustomDetection.ReadWrite.All
```

New service principals can take a minute to appear. If a step fails with "does not exist", wait and run that step again.

## 2. Configure the repository

1. Under **Settings > Secrets and variables > Actions > Variables**, add:
   - `AZURE_TENANT_ID`
   - `AZURE_PLAN_CLIENT_ID`, the ID printed for `sentinel-plan`
   - `AZURE_APPLY_CLIENT_ID`, the ID printed for `sentinel-apply`
2. Under **Settings > Environments**, create `sentinel-production`. Limit it to the `main` branch, and add required reviewers if you want approval before each deployment.
3. Protect `main` and make the `validate` and `plan` checks required. A pull request that changes no detections skips `plan`, which GitHub counts as passed. When it did change some and a later push takes them out again, the plan runs once more to correct its comment.

The apply identity only trusts the `sentinel-production` environment, so step 2 is what keeps other branches from using it.

## 3. Add the workflows

```bash
sentinel-workbench gitops init --provider github
sentinel-workbench gitops pull
```

Commit the result and open a pull request. The plan appears as a comment.

## Good to know

- **Forks:** GitHub gives fork pull requests no OIDC token, so the plan job is skipped for them. Validation still runs.
- **Pinned version:** set `SENTINEL_WORKBENCH_VERSION` in both files. Each download is checked against the release's SHA-256 list. When you run `gitops validate` on your own computer, it says if the pipelines use an older version than you do.
- **Updating the pipelines themselves:** `gitops init --provider github --force` replaces both files with the current ones. It keeps `sentinel-workbench.yaml`. If you have changed the pipelines, look at the difference in Git before you commit.
- **Defender only or Sentinel only:** remove the other source from `gitops.sources` in `sentinel-workbench.yaml`. You can then skip its permissions. Keep the Azure role if a custom detection reads Sentinel tables.
- **Pipelines from before 0.13.1** only ran when a detection changed. If their checks are required, GitHub blocks every other pull request, because it waits for checks that never start. Update the pipelines as described above.
- **After a failed run:** the next one compares with the last commit that was applied, so the changes that are still waiting are not mistaken for ones made in the tenant. The job needs `actions: read` to look that up. Without it, the commit before the push is used.
- **Detections in other folders:** if you changed `gitops.sentinelPath` or `gitops.defenderPath`, change `detections` in both files too.
- **Scheduled health check:** run `rules health --fail-on critical` and `detections health --fail-on critical` on a schedule. They fail when Microsoft has turned a rule off. Add `--runs 2d` to the first one to also hear about rules that are on but whose runs fail, because Sentinel never turns a rule off for a timeout. For this, turn on **Auditing and health monitoring** in Sentinel's settings.
- **Scheduled drift check:** run `gitops plan --detailed-exitcode` on a schedule. It exits with 2 when something has changed.
- **Deleting rules:** the templates never delete. Add `--prune` to the apply step when you are ready.
