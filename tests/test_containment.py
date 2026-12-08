import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PATH = ROOT / "playbooks" / "contain-account.json"


def load():
    return json.loads(PATH.read_text())


def workflow(template):
    return [r for r in template["resources"] if r["type"] == "Microsoft.Logic/workflows"][0]


def walk(actions, parents=()):
    for name, action in actions.items():
        yield name, action, parents
        chain = parents + (action,)
        yield from walk(action.get("actions", {}), chain)
        yield from walk(action.get("else", {}).get("actions", {}), chain)


def all_actions():
    return list(walk(workflow(load())["properties"]["definition"]["actions"]))


def test_managed_identity_and_no_secrets():
    assert workflow(load())["identity"]["type"] == "SystemAssigned"
    text = PATH.read_text().lower()
    for word in ("password", "clientsecret", "apikey", "sharedaccesskey"):
        assert word not in text


def test_dry_run_is_on_by_default():
    assert load()["parameters"]["dryRun"]["defaultValue"] is True


def test_allow_list_holds_names_not_emails():
    allowed = load()["parameters"]["allowedAccounts"]["defaultValue"]
    assert allowed
    assert all("@" not in a for a in allowed)


def test_only_disable_and_revoke_calls_to_graph():
    text = PATH.read_text()
    assert "roleManagement" not in text
    assert "directoryRoles" not in text
    graph = [a for _, a, _ in all_actions() if "graph.microsoft.com" in str(a.get("inputs", {}).get("uri"))]
    assert len(graph) == 2
    assert {a["inputs"]["method"] for a in graph} == {"PATCH", "POST"}
    patch = [a for a in graph if a["inputs"]["method"] == "PATCH"][0]
    assert patch["inputs"]["body"] == {"accountEnabled": False}


def test_disable_is_behind_allow_list_and_dry_run_checks():
    found = [(a, parents) for name, a, parents in all_actions() if name == "Disable_account"]
    assert len(found) == 1
    expressions = " ".join(json.dumps(p.get("expression")) for p in found[0][1])
    assert "allowedAccounts" in expressions
    assert "dryRun" in expressions


def test_every_outcome_is_written_back_as_a_comment():
    comments = [a for _, a, _ in all_actions() if a.get("inputs", {}).get("path") == "/Incidents/Comment"]
    assert len(comments) >= 3


def test_not_started_by_any_automation_rule():
    rule = (ROOT / "playbooks" / "automation-rule.bicep").read_text().lower()
    assert "contain" not in rule


def test_parameters_file_only_sets_known_parameters():
    params = json.loads((ROOT / "playbooks" / "contain-account.parameters.json").read_text())["parameters"]
    assert "dryRun" in params
    assert set(params) <= set(load()["parameters"])
    assert "allowedAccounts" not in params
