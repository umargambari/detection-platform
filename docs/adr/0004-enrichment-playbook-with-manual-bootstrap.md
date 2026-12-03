# 4. An enrichment playbook with a managed identity, and owner-only setup done by hand

Status: accepted (2026-12-03)

## Context
When Sentinel creates an incident, an analyst still has to open it and work out what it is. A playbook (Logic App) can add that context automatically. It needs to comment on incidents, and Sentinel needs permission to run it. The CI identity that deploys everything has Contributor on one resource group only, so it cannot create role assignments or register resource providers.

## Decision
- The Logic App signs in to Sentinel with a system-assigned managed identity. No password, key or token is stored anywhere.
- An automation rule runs the playbook on every new incident. The playbook and the rule are defined as code in `playbooks/` and deployed by the same pipeline as the rules.
- The playbook only enriches: it adds a triage comment. It does not change accounts, roles or incident state.
- Three one-time setup steps need owner rights and are done by a person in the Azure portal: registering `Microsoft.Web`, giving the playbook identity the Microsoft Sentinel Responder role, and giving Azure Security Insights the Microsoft Sentinel Automation Contributor role on the resource group.

## Consequences
- CI keeps least privilege. A compromised pipeline cannot hand out roles.
- A fresh environment needs the three manual steps before the first deploy. They are written down here instead of being automated.
- The playbook cannot make things worse, because it only writes a comment. Automatic containment is a separate decision with its own risks (wrong account, outage) and needs guardrails first, such as an allow-list and a dry-run switch.
- `tests/test_playbooks.py` checks that the template uses a managed identity, triggers on incident creation, and comments on the incident.
