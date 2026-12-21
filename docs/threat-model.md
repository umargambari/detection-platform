# Threat model

Scope: the detection pipeline in this repo (rules, CI gate, OIDC deploy), the response playbooks, and the Azure lab they deploy to. Not a model of the monitored tenant.

## Assets
- The Sentinel workspace and the analytics rules in it
- The Azure subscription and the lab resource group
- The `main` branch, which is the only source of deployed rules
- The Entra audit logs the detections read
- The playbook managed identities, above all the containment identity, which can disable accounts through Microsoft Graph

## Threats and controls

| # | Threat | Control | Evidence |
|---|---|---|---|
| 1 | A broken or noisy rule reaches production | Required CI check: lint, fixture tests, unit tests, KQL conversion and template rendering. Fixture folders with no matching rule fail the run | [CI gate blocking a bad rule](images/ci-gate-blocked.png) |
| 2 | Someone deploys to Azure without review | The deploy workflow runs only on pushes to `main`, which need the required check. Never on pull requests | `.github/workflows/deploy.yml` |
| 3 | The Azure credential leaks | No Azure secret is stored in the repo or in GitHub. Deploys use OIDC with a short-lived token ([ADR 1](adr/0001-oidc-instead-of-a-stored-secret.md)) | [OIDC deploy run](images/06-deploy-oidc-green.png) |
| 4 | The deploy identity is abused | Federated credential trusts one repository (immutable IDs) and one branch. The service principal has Contributor on a single resource group | Entra app registration |
| 5 | An attacker evades a rule by changing a value's format | Rules match prefixes, and fixtures are built from real log values. A real trailing-space bug was found and fixed this way | README, "A bug that only real data found" |
| 6 | Alert suppression hides a second attack | Known trade-off, documented in [ADR 2](adr/0002-alert-suppression-enabled.md) | |
| 7 | Runaway cost in the lab | Daily ingestion cap on the workspace, a budget alert, and a teardown script | `infra/main.bicep`, `scripts/teardown.sh` |
| 8 | The containment identity is abused, or becomes a privilege escalation path | Two narrow Graph permissions (`User.EnableDisableAccount.All`, `User.RevokeSessions.All`) and no role-management permission, so it cannot grant directory roles. Granted by hand by an owner, not by the pipeline ([ADR 5](adr/0005-containment-playbook-with-guardrails.md)) | [Audit event: the actor is the playbook](images/14-entra-disable-actor-playbook.png) |
| 9 | Containment hits the wrong account | Manual trigger only, an allow-list of account names (anything else is skipped and reported), and `dryRun` true by default, changed only by a reviewed pull request | `playbooks/contain-account.json`, `tests/test_containment.py` |
| 10 | A response action leaves no trace | Every run writes its outcome to the incident as a comment, and Entra's audit log records the playbook identity as the actor | [Playbook comments](images/15-sentinel-containment-comments.png) |
| 11 | The pipeline hands out playbook permissions | It cannot. The CI identity is Contributor on one resource group, so role assignments and Graph grants are one-time owner steps ([ADR 4](adr/0004-enrichment-playbook-with-manual-bootstrap.md)) | ADR 4, ADR 5 |

## Residual risks
- **Actions are pinned to major version tags**, not commit SHAs. A compromised upstream tag could run in the deploy job. Pinning to SHAs would remove this.
- **Detection latency is about 7 to 9.5 minutes** from event to incident in my measurements. Most of it is Entra's export delay plus the 5 minute schedule.
- **Coverage is limited.** The free Entra tier gives audit logs but not sign-in logs, so sign-in based detections are out of reach. The Windows rules have no live log source ([ADR 3](adr/0003-deploy-only-azure-rules.md)).
- **Lab-only shortcuts.** The test admin user holds Owner on the subscription, and a client secret exists for local Azure CLI use. Neither would be acceptable in production.
- **One person, one branch.** There is no second reviewer on pull requests. The required check is the only gate.
- **Containment is manual and was tested once**, on one disposable account. Anyone allowed to run playbooks on incidents can trigger it for allow-listed accounts. Production would need a named owner and an approval step.
- **Redeploying the analytics rules can create duplicate incidents** for the same event. Grouping alerts by the Account entity would fix it; that is not built.
