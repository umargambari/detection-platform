# ADR 5: Containment playbook with guardrails

Status: accepted (2026-12-11). Built, and run live once against a lab test account; evidence in the README.

## Context

The enrichment playbook (ADR 4) only comments on incidents. It cannot change anything in the tenant. A response step that does act, such as disabling an account, is different in kind: the identity that performs it becomes a high-value target, and a wrong run can lock out a real user. The design below limits what it can do and who it can do it to.

## Decision

A second Logic App, `pb-contain-account`, with its own managed identity.

1. Manual trigger only. An analyst runs it from an incident. No automation rule starts it, so no alert can cause containment on its own.
2. Action: disable the account and revoke its sign-in sessions. It does not remove the directory role. Removing a role needs `RoleManagement.ReadWrite.Directory`, which could also grant Global Administrator, so that permission would turn the playbook identity into a privilege escalation path. Disabling and revoking needs only `User.EnableDisableAccount.All` and `User.RevokeSessions.All` (exact names to be confirmed when granted), and it can be undone by re-enabling the account.
3. Allow-list. The template has an `allowedAccounts` parameter holding account names (for example the lab test account). Any account not on the list is skipped and the skip is reported. The tenant owner account is never on the list. Names are used instead of full UPNs so the tenant domain is not published in the repository.
4. Dry-run switch. A `dryRun` parameter defaults to true. In dry-run the playbook only comments what it would have done. The template default stays true; the value actually deployed comes from `playbooks/contain-account.parameters.json`, so turning it off is a reviewed one-line change to that file, so there is a commit and a CI run behind every live-capable version.
5. Result written back. Every run adds an incident comment: account, whether it was skipped, dry-run or acted, and the outcome of each call.
6. The user is resolved from the incident's Account entity by UPN, because the entity carries the UPN but not the object ID.

## Consequences

- Same manual bootstrap as ADR 4 for role assignments (Sentinel Responder on the resource group), plus a one-time Graph permission grant to the managed identity, done by hand in Cloud Shell and documented.
- The deploy pipeline ships the template but cannot grant Graph permissions, which is intentional.
- Residual risk: anyone with permission to run playbooks on incidents can trigger it for allow-listed accounts. In production this would sit behind a role with a named owner and approval. In the lab the only allow-listed account is a disposable test user.
- Entra may refuse to modify some privileged accounts with these permissions. That is to be checked in the live test and recorded either way.
- Teardown removes the Logic App, connection and role assignments with the resource group. The Graph permission goes with the managed identity.
