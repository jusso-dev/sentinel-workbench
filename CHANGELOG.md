# Changelog

Each release on GitHub uses the matching section below as its notes.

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
