import json
from pathlib import Path

PLAYBOOKS = Path(__file__).resolve().parent.parent / "playbooks"


def _template():
    return json.loads((PLAYBOOKS / "enrich-incident.json").read_text())


def _resources(kind):
    return [r for r in _template()["resources"] if r["type"] == kind]


def _logic_app():
    return _resources("Microsoft.Logic/workflows")[0]


def test_template_has_one_logic_app_and_one_connection():
    assert len(_resources("Microsoft.Logic/workflows")) == 1
    assert len(_resources("Microsoft.Web/connections")) == 1


def test_logic_app_uses_managed_identity_not_a_stored_secret():
    app = _logic_app()
    assert app["identity"]["type"] == "SystemAssigned"
    conn = app["properties"]["parameters"]["$connections"]["value"]["azuresentinel"]
    assert conn["connectionProperties"]["authentication"]["type"] == "ManagedServiceIdentity"
    text = (PLAYBOOKS / "enrich-incident.json").read_text().lower()
    for word in ("password", "clientsecret", "apikey", "sharedaccesskey"):
        assert word not in text


def test_playbook_triggers_on_incident_creation():
    trigger = _logic_app()["properties"]["definition"]["triggers"]["Microsoft_Sentinel_incident"]
    assert trigger["inputs"]["path"] == "/incident-creation"


def test_playbook_comments_on_the_incident():
    actions = _logic_app()["properties"]["definition"]["actions"]
    action = actions["Add_comment_to_incident_(V2)"]
    assert action["inputs"]["path"] == "/Incidents/Comment"
    assert "incidentArmId" in action["inputs"]["body"]


def test_automation_rule_runs_the_playbook_on_new_incidents():
    text = (PLAYBOOKS / "automation-rule.bicep").read_text()
    assert "triggersOn: 'Incidents'" in text
    assert "triggersWhen: 'Created'" in text
    assert "actionType: 'RunPlaybook'" in text
