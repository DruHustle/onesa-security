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


def test_work_queues_keep_older_open_items_visible_without_changing_exports(harness):
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from app.models import Alert, Collector, Finding, RemediationProposal

    client, auth, tenant, other = harness
    now = datetime.now(timezone.utc)
    engine = create_engine(client.app.state.settings.database_url)
    try:
        with Session(engine) as db, db.begin():
            collector = Collector(tenant_id=tenant, name="Fixture", token_digest="a" * 64,
                                  expires_at=now + timedelta(days=1))
            db.add(collector)
            db.flush()
            for i in range(101):
                stamp = now + timedelta(seconds=i)
                db.add(Alert(tenant_id=tenant, title=f"Alert {i}", subject_ref="system-1",
                             rule_id="rule", severity="high", explanation="Fixture",
                             status="open" if i in (0, 100) else "closed", created_at=stamp))
                finding = Finding(tenant_id=tenant, collector_id=collector.id, external_id=f"finding-{i}",
                                  asset_ref="system-1", title=f"Finding {i}", category="exposure",
                                  severity="high", evidence_ref="ref", last_seen=stamp,
                                  status="reported" if i in (0, 100) else "verified_resolved")
                db.add(finding)
                db.flush()
                db.add(RemediationProposal(tenant_id=tenant, finding_id=finding.id, action_type="patch",
                                           action_summary=f"Plan {i}", impact_summary="Impact",
                                           rollback_plan="Rollback", requested_by="analyst-A",
                                           status="pending" if i in (0, 100) else "approved", created_at=stamp))
    finally:
        engine.dispose()

    assert client.get("/v1/overview", headers=auth()).json()["attention"] == {
        "alerts_active": 2, "findings_to_review": 2, "plans_for_your_decision": 2,
    }
    for resource, status in (("alerts", "open"), ("findings", "reported"), ("remediation-proposals", "pending")):
        path = f"/v1/{resource}"
        recent = client.get(path, headers=auth()).json()
        assert len(recent) == 100
        assert sum(row["status"] == status for row in recent) == 1
        queue = client.get(path + "?include_open=true", headers=auth()).json()
        assert len(queue) == 101
        assert queue[:100] == recent
        assert queue[-1]["status"] == status
        assert len({row["id"] for row in queue}) == 101
        assert client.get(path + "?include_open=true", headers=auth("owner-B", other)).json() == []
