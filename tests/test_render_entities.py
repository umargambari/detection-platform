from pathlib import Path

from detectctl.render import render_rule

ROOT = Path(__file__).resolve().parent.parent
ROLE = ROOT / "rules/azure/azure_auditlogs_role_member_added.yml"
CRED = ROOT / "rules/azure/azure_auditlogs_credential_added_to_app.yml"


def _props(path):
    return render_rule(path)["properties"]


def test_role_rule_query_extracts_the_account_and_role_after_filtering():
    query = _props(ROLE)["query"]
    assert "TargetUser" in query
    assert "RoleName" in query
    assert query.index("OperationName") < query.index("TargetUser")


def test_role_rule_maps_the_affected_account_entity():
    assert _props(ROLE)["entityMappings"] == [
        {
            "entityType": "Account",
            "fieldMappings": [{"identifier": "FullName", "columnName": "TargetUser"}],
        }
    ]


def test_role_rule_exposes_custom_details():
    assert _props(ROLE)["customDetails"] == {
        "RoleName": "RoleName",
        "TargetUserId": "TargetUserId",
    }


def test_role_rule_alert_name_names_the_account_and_role():
    override = _props(ROLE)["alertDetailsOverride"]
    assert "{{TargetUser}}" in override["alertDisplayNameFormat"]
    assert "{{RoleName}}" in override["alertDisplayNameFormat"]


def test_role_name_falls_back_instead_of_dropping_the_alert():
    query = _props(ROLE)["query"]
    assert "'unknown'" in query
    assert "mv-apply" not in query


def test_rules_without_a_sentinel_block_render_as_before():
    props = _props(CRED)
    for key in ("entityMappings", "customDetails", "alertDetailsOverride"):
        assert key not in props
