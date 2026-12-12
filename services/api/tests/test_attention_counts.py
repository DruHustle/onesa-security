"""The overview carries the counts behind in-app notifications, per member and per tenant."""
from conftest import event


def test_attention_counts_follow_the_work(harness):
    client, auth, org_a, org_b = harness
    empty = client.get("/v1/overview", headers=auth()).json()["attention"]
    assert empty == {"alerts_active": 0, "findings_to_review": 0, "plans_for_your_decision": 0}

    credential = client.post("/v1/collectors", headers=auth(), json={"name": "Attention probe"}).json()["credential"]
    collector = {"Authorization": "Collector " + credential}
    for i in range(5):
        assert client.post("/v1/collector/events", headers=collector, json=event(f"attention-event-{i:04d}")).status_code in (200, 201)
    asset = {"external_ref": "device-001", "category": "endpoint", "label": "device-001", "os_family": "linux"}
    assert client.post("/v1/collector/assets", headers=collector, json=asset).status_code == 200
    finding = {"external_id": "att-finding-1", "title": "Exposed service", "category": "exposure", "severity": "high",
               "asset_ref": "device-001", "evidence_ref": "scan-0001"}
    created = client.post("/v1/collector/findings", headers=collector, json=finding)
    assert created.status_code in (200, 201), created.text
    finding_id = client.get("/v1/findings", headers=auth()).json()[0]["id"]
    plan = {"finding_id": finding_id, "action_type": "configuration_hardening", "action_summary": "Close the exposed port on device-001.",
            "impact_summary": "Short outage in the maintenance window.", "rollback_plan": "Reopen the port from the saved rule set.", "dry_run": True}
    assert client.post("/v1/remediation-proposals", headers=auth("analyst-A"), json=plan).status_code in (200, 201)

    owner = client.get("/v1/overview", headers=auth()).json()["attention"]
    assert owner["alerts_active"] >= 1 and owner["findings_to_review"] == 1 and owner["plans_for_your_decision"] == 1
    # Analysts are not asked to decide, and other tenants see nothing.
    assert client.get("/v1/overview", headers=auth("analyst-A")).json()["attention"]["plans_for_your_decision"] == 0
    assert client.get("/v1/overview", headers=auth("owner-B", org_b)).json()["attention"] == {
        "alerts_active": 0, "findings_to_review": 0, "plans_for_your_decision": 0}
