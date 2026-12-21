# detection-platform

Detection-as-code for Microsoft Sentinel. Detections are written as Sigma rules, tested against sample events, gated by CI, rendered into Sentinel analytics rules, and deployed by a pipeline that logs in to Azure with OIDC, so no secret is stored anywhere. Two Logic App playbooks add a response layer: automatic enrichment of every incident, and a manual, guarded containment step that disables an allow-listed test account.

> **Status:** the Azure lab was taken down on 21 December 2026, when the free credit period ended, so the pipeline can no longer deploy. Everything described here was run live first. The evidence is in the screenshots, the ADRs and the demo.

![Alert fired in Sentinel](docs/images/03-sentinel-alert-fired.png)

## Demo

**[Watch the 2-minute demo](https://github.com/umargambari/detection-platform/raw/main/docs/demo.mp4)** (no audio; recorded before the response playbooks were added, whose evidence is in the Response section below). A role is assigned in Entra, the rule fires, Sentinel raises an alert and an incident, and the video then shows the pipeline that deployed the rule and the CI gate blocking a bad change.

https://github.com/user-attachments/assets/9023a47a-58d5-4677-b415-2d4ce3d6c0d5

## What it does

```mermaid
flowchart LR
    A[Sigma rule<br/>YAML] --> B[detectctl lint + test<br/>fixtures]
    B --> C[CI gate<br/>required check]
    C -->|merge to main| D[detectctl render<br/>ARM template]
    D -->|OIDC login| E[Sentinel<br/>analytics rule]
    F[Entra audit logs] --> G[Log Analytics]
    G --> E
    E --> H[Alert] --> I[Incident]
    I --> J[Enrichment playbook<br/>comments on the incident]
    I -.->|analyst runs| K[Containment playbook<br/>allow-list, dry-run default]
```

- **Rules as code:** each detection is one Sigma file with ATT&CK tags, a severity and a sample-event fixture set.
- **`detectctl`:** a small Python CLI with four commands: `lint`, `test`, `convert` (Sigma to KQL) and `render` (Sigma to a Sentinel analytics-rule ARM template).
- **CI gate:** every PR must pass lint, fixture tests, unit tests, KQL conversion and template rendering. The check is required, so a broken rule cannot merge.
- **Keyless deploy:** on merge to `main`, GitHub Actions requests an OIDC token, logs in to Azure through a federated credential, and deploys the rendered rules and the playbooks. No client secret exists in the repo or in GitHub.
- **Infrastructure as code:** the Log Analytics workspace and Sentinel onboarding are defined in Bicep (`infra/main.bicep`), with a daily ingestion cap to protect the free credit.
- **Response playbooks:** an automation rule runs an enrichment playbook on every new incident, and the incident title and entities name the affected role and account. A separate containment playbook disables an allow-listed account when an analyst runs it, with a dry-run default and narrow Graph permissions.

## Results

Tested end to end on a real Azure lab tenant.

| Step | Time (UTC) | Evidence |
|---|---|---|
| Client secret added to an app registration (the attack) | 10:58:01 | [Entra audit log](docs/images/01-entra-audit-event.png) |
| Sentinel alert raised | 11:06:29 | [Alert](docs/images/03-sentinel-alert-fired.png) |
| Sentinel incident created | 11:06:39 | [Incident](docs/images/05-sentinel-incident-created.png) |

Event to alert took about 8.5 minutes. Most of that is Entra's export delay into Log Analytics plus the rule's 5-minute schedule, not the rule logic.

A second rule, a member added to an Entra directory role (T1098.003), went through the same pipeline and was triggered for real by assigning a low-risk role to a test user:

| Step | Time (UTC) | Evidence |
|---|---|---|
| Role assigned (the attack) | 12:07:01 | [Entra audit log](docs/images/08-entra-role-add-event.png) |
| Sentinel alert raised | 12:16:30 | [Alert](docs/images/07-sentinel-role-alert.png) |

Event to alert: 9 minutes 29 seconds.

| Control | Evidence |
|---|---|
| Rule deployed from code | [Rule enabled in Sentinel](docs/images/02-sentinel-rule-enabled.png) |
| CI blocks a deliberately broken rule | [PR #4, merge blocked](docs/images/ci-gate-blocked.png) |
| Rendering shipped through a PR | [PR #12, merged](docs/images/04-pr-render-merged.png) |
| Pipeline deploys with OIDC, no stored secret | [Deploy run](docs/images/06-deploy-oidc-green.png) |

## Evidence

**1. The attack shows up in Entra's audit log** (a client secret added to an app registration)

![Entra audit log](docs/images/01-entra-audit-event.png)

**2. The detection is deployed from code and enabled in Sentinel**

![Rule enabled in Sentinel](docs/images/02-sentinel-rule-enabled.png)

**3. The alert fires**

![Alert fired](docs/images/03-sentinel-alert-fired.png)

**4. Sentinel opens an incident for it**

![Incident created](docs/images/05-sentinel-incident-created.png)

**5. The CI gate blocks a deliberately broken rule**

![CI gate blocking a merge](docs/images/ci-gate-blocked.png)

**6. The renderer shipped through a pull request**

![PR #12 merged](docs/images/04-pr-render-merged.png)

**7. The pipeline deploys with OIDC, no stored secret**

![Deploy run](docs/images/06-deploy-oidc-green.png)

**8. A second rule: the role assignment shows up in Entra's audit log**

![Entra role assignment](docs/images/08-entra-role-add-event.png)

**9. ...and raises an alert in Sentinel**

![Role assignment alert](docs/images/07-sentinel-role-alert.png)

## Response: playbooks

When Sentinel creates an incident, an automation rule runs a Logic App ([`playbooks/enrich-incident.json`](playbooks/enrich-incident.json)). The Logic App adds a triage comment to the incident: its number, title, severity, tactics and a suggested next step. It signs in to Sentinel with a managed identity, so there is no stored secret.

This playbook only enriches incidents. It changes nothing in the tenant. Containment is a separate, manual playbook, described below.

One live run, 2 December 2026:

| Time (local) | What happened |
| --- | --- |
| 18:49:14 | A role was added in Entra (the trigger) |
| 18:57:27 | Sentinel created incident #4 (8 min 13 s later) |
| 18:57:37 | The playbook commented on the incident (10 s later) |

![Entra audit log: role added at 18:49:14](docs/images/11-entra-role-add-trigger.png)

![Sentinel case timeline: first activity 18:49, incident created 18:57](docs/images/10-sentinel-case-timeline.png)

![The playbook's triage comment on incident 4](docs/images/09-sentinel-playbook-comment.png)

The deploy workflow ships the playbook and the automation rule with the analytics rules. Three one-time setup steps need owner rights and are done by hand; the reasoning is in [ADR 4](docs/adr/0004-enrichment-playbook-with-manual-bootstrap.md).

### Entity mapping: naming the account and the role

The first live incident (case 4) had no entities and a generic title, so an analyst had to open the raw event to learn who was affected. The role rule now carries an optional `sentinel:` block in its Sigma file. `detectctl render` turns it into three things on the analytics rule: an Account entity mapping, custom details (role name and target user ID) and a dynamic alert name.

The result on the next live test (case 5, a Reports Reader grant to the lab test account): the incident title names both the role and the account, and the account appears as an entity on the attack graph. The enrichment playbook still comments on the incident as before.

![Case 5 attack graph showing the account entity and a title naming the role](docs/images/12-sentinel-entities-attack-graph.png)

![Case 5 details, with a description generated from the alert description template](docs/images/13-sentinel-incident-details.png)

The extraction is a guarded positional lookup that falls back to `unknown` if the audit event shape changes, so a schema change degrades the title rather than dropping the alert. This is covered by tests in `tests/test_render_entities.py`.

### Containment: a manual playbook with guardrails

A second Logic App, `pb-contain-account`, can disable an account and revoke its sign-in sessions. An analyst runs it from an incident; no automation rule starts it. It is deliberately constrained:

- An allow-list of account names. Anything else is skipped and reported.
- `dryRun` is true by default in the template. The value actually deployed comes from `playbooks/contain-account.parameters.json`, so going live is a reviewed pull request with CI behind it.
- Two narrow Graph permissions (`User.EnableDisableAccount.All` and `User.RevokeSessions.All`) and no role-management permission, so the playbook identity cannot grant itself or anyone else a directory role.
- Every run writes its outcome back to the incident as a comment.

The permission grants are one-time owner steps done by hand, for the same reason as in ADR 4. The reasoning is in [ADR 5](docs/adr/0005-containment-playbook-with-guardrails.md).

Tested against the lab test account. A dry run on 8 December commented what it would do and changed nothing. On 10 December I switched `dryRun` to false in a pull request, ran the playbook from the incident, and switched it back in a second pull request. The live run reported `disable returned 204; revoke sessions returned 200`, and the Entra audit log shows the disable with the playbook's own identity as the actor. The account was re-enabled afterwards.

![Incident comments: the dry run, then the live run](docs/images/15-sentinel-containment-comments.png)

![Entra audit log: Disable account, initiated by the pb-contain-account application](docs/images/14-entra-disable-actor-playbook.png)

## A bug that only real data found

The first version of the rule matched Entra's operation name exactly, and every test passed. Against live logs it never fired. Narrowing the query step by step and dumping the characters of the real value showed that Entra writes `Update application – Certificates and secrets management` with a **trailing space**. I reproduced it first as a failing fixture copied from the real log value, then switched the rule to `OperationName|startswith`. Lesson: fixtures drawn from real events catch what hand-written ones can't.

## Design decisions

- **Only `rules/azure` is deployed.** Sentinel validates the KQL against the workspace schema, and the Windows rules reference tables (such as `SecurityEvent`) that this lab doesn't ingest. They are still linted, tested and converted.
- **Alert suppression is on (1 hour).** It keeps the lab quiet, but it can hide a second attack inside the window. A production rule would be tuned per detection.
- **OIDC over a stored secret.** The federated credential only trusts this repository's `main` branch, and the deploy workflow doesn't run on pull requests.
- **Explicit incident setting.** `createIncident` is declared in the template instead of relying on Azure's default.
- **Cost guardrails:** a daily ingestion cap on the workspace and a teardown script (`scripts/teardown.sh`) that removes the resource group.

See the [architecture decisions](docs/adr) and the [threat model](docs/threat-model.md) for the reasoning behind these choices.

## Use it

```bash
pip install -e ".[dev]"
detectctl lint rules          # quality bar for every rule
detectctl test rules          # run rules against their sample events
detectctl convert rules --target azuremonitor --out build/kql
detectctl render rules/azure --out build/sentinel/analytics.json
pytest -q
```

## Layout

| Path | Purpose |
|---|---|
| `rules/` | Sigma rules (`azure/`, `windows/`) |
| `tests/` | Unit tests and per-rule sample events |
| `detectctl/` | The CLI: lint, test, convert, render |
| `infra/` | Bicep for the workspace and Sentinel |
| `playbooks/` | Logic App templates (enrichment, containment), the automation rule and the containment parameters file |
| `scripts/` | Teardown script |
| `docs/` | Architecture decisions (ADRs 1 to 5), threat model and evidence screenshots |
| `.github/workflows/` | `ci.yml` (gate) and `deploy.yml` (OIDC deploy) |

## Limitations and next steps

- Two rules are deployed to Sentinel; the three Windows rules need a Windows log source first.
- More Entra detections (new user created, conditional access changes).
- Containment is manual and lab-scoped. One playbook disables an allow-listed test account when an analyst runs it. There is no automatic containment, approval workflow or production-grade control over who can run it.
- Redeploying the analytics rules re-ran the role rule over its lookback window and created a duplicate incident for the same audit event. Grouping alerts that share the Account entity into one incident would fix it; that is not built.
- Drift detection between the repo and what is live in Sentinel.

## How this was built

I built this with Claude as a pairing partner for scaffolding, review and debugging. The design decisions, the Azure setup, every deployment and the real-data debugging were mine.
