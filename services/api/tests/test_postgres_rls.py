"""Real PostgreSQL boundary qualification. Intentionally skipped without isolated test DSNs.

Requires migration-owner test DB and separate NOBYPASSRLS role. Never run against
production or staging. CI uses its own disposable postgres container.
"""
import os
from pathlib import Path
from uuid import uuid4
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session, sessionmaker
from fastapi.testclient import TestClient
from app.config import Settings
from app.main import create_app
from app.database import tenant_context
from app.detection import evaluate_event
from app.models import Alert, Asset, Event, Organization, Membership, Collector, Finding, now
from app.systems import collectors_to_act_on, ending_collectors, reporting_summary, systems_behind, systems_with_state


@pytest.mark.skipif(not os.environ.get("ONESA_RLS_TEST_APP_URL"), reason="isolated PostgreSQL RLS DSN not provided")
def test_postgres_real_force_rls():
    url = os.environ["ONESA_RLS_TEST_APP_URL"]
    assert url.startswith("postgresql+") and "_test" in url, "Refuse non-test databases"
    engine = create_engine(url)
    tenant_a = "11111111-1111-4111-8111-111111111111"
    tenant_b = "22222222-2222-4222-8222-222222222222"
    try:
        with Session(engine) as db:
            role = db.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname=current_user")).one()
            assert role == (False, False), "Application role may not bypass RLS"
            tables = ["organizations", "memberships", "collectors", "assets", "security_events",
                      "alerts", "guardrail_policies", "audit_entries", "findings", "remediation_proposals", "member_profiles"]
            for table in tables:
                enabled = db.execute(text("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname=:table"), {"table": table}).one()
                assert enabled == (True, True), f"RLS missing for {table}"
            # The migration-owner CI fixture seeded two tenants. Without
            # context, even real rows must be completely invisible.
            assert db.execute(text("SELECT id FROM organizations")).scalars().all() == []
            assert db.execute(text("SELECT subject FROM memberships")).scalars().all() == []

            tenant_context(db, tenant_a)
            assert db.execute(text("SELECT id FROM organizations")).scalars().all() == [tenant_a]
            assert db.execute(text("SELECT subject FROM memberships")).scalars().all() == ["synthetic-a"]
            assert db.execute(text("SELECT id FROM organizations WHERE id=:id"), {"id": tenant_b}).first() is None
            assert db.execute(text("SELECT subject FROM memberships WHERE tenant_id=:id"), {"id": tenant_b}).first() is None

            # RLS must block creating a THIRD tenant, not merely trigger a
            # duplicate-key error from inserting an existing fixture ID.
            from sqlalchemy.exc import DBAPIError
            forbidden = str(uuid4())
            with pytest.raises(DBAPIError):
                db.execute(
                    text("INSERT INTO organizations (id,name,created_at) VALUES (:id,'cross-tenant', now())"),
                    {"id": forbidden},
                )
            db.rollback()

            tenant_context(db, tenant_b)
            assert db.execute(text("SELECT id FROM organizations")).scalars().all() == [tenant_b]
            assert db.execute(text("SELECT subject FROM memberships")).scalars().all() == ["synthetic-b"]
            assert db.execute(text("SELECT id FROM organizations WHERE id=:id"), {"id": tenant_a}).first() is None
            db.rollback()
    finally:
        engine.dispose()

@pytest.mark.skipif(not os.environ.get("ONESA_RLS_TEST_APP_URL"), reason="isolated PostgreSQL RLS DSN not provided")
def test_postgres_api_readiness_uses_non_bypass_runtime_role():
    """End-to-end readiness probes real migrated PostgreSQL under the app role."""
    url = os.environ["ONESA_RLS_TEST_APP_URL"]
    assert url.startswith("postgresql+") and "_test" in url
    engine = create_engine(url)
    settings = Settings(
        database_url=url,
        oidc_issuer="https://auth.onesa.eu/",
        oidc_audience="https://security-api.onesa.eu",
    )
    try:
        app = create_app(settings, sessionmaker(engine))
        with TestClient(app) as client:
            result = client.get("/readyz")
            assert result.status_code == 200, result.text
            assert result.json() == {"status": "ready"}
    finally:
        engine.dispose()


@pytest.mark.skipif(not os.environ.get("ONESA_RLS_TEST_APP_URL"), reason="isolated PostgreSQL RLS DSN not provided")
def test_postgres_reporting_queries_run_as_the_runtime_role_and_stay_in_one_tenant():
    """The quiet-system, ending-collector and alert-name queries on real PostgreSQL. Nothing is committed."""
    from datetime import timedelta
    url = os.environ["ONESA_RLS_TEST_APP_URL"]
    assert url.startswith("postgresql+") and "_test" in url, "Refuse non-test databases"
    engine = create_engine(url)
    tenant_a = "11111111-1111-4111-8111-111111111111"
    tenant_b = "22222222-2222-4222-8222-222222222222"
    at = now()
    try:
        with Session(engine) as db:
            tenant_context(db, tenant_a)
            ended = Collector(tenant_id=tenant_a, name="Ended", token_digest=uuid4().hex * 2, expires_at=at - timedelta(hours=1))
            soon = Collector(tenant_id=tenant_a, name="Ends soon", token_digest=uuid4().hex * 2, expires_at=at + timedelta(hours=30))
            db.add_all([ended, soon])
            db.flush()
            db.add_all([
                Asset(tenant_id=tenant_a, collector_id=ended.id, external_ref="linux-web1", category="server",
                      label="web-1", last_seen=at - timedelta(days=3)),
                Asset(tenant_id=tenant_a, collector_id=soon.id, external_ref="linux-web2", category="server",
                      label="web-2", last_seen=at - timedelta(minutes=5)),
            ])
            event = Event(tenant_id=tenant_a, collector_id=ended.id, external_id="event-0001", event_type="auth.failure",
                          subject_ref="ssh-user:root", asset_ref="linux-web1", occurred_at=at)
            db.add(event)
            db.flush()
            alert = Alert(tenant_id=tenant_a, rule_id="ONESA-AUTH-003", title="Repeated authentication failures",
                          severity="medium", subject_ref="ssh-user:root", explanation="Fixture", event_ids=[event.id])

            seen = reporting_summary(db, tenant_a, at)
            assert seen["systems_reporting"] == 1 and seen["quiet_systems"]["count"] == 1
            assert seen["quiet_systems"]["latest"][0]["asset_label"] == "web-1"
            assert seen["systems"] == 2
            assert [system.state for system in db.execute(systems_with_state(db, tenant_a, at))] == ["reporting", "quiet"]
            collectors = ending_collectors(db, tenant_a, at)
            assert [c["name"] for c in collectors["ended"]["latest"]] == ["Ended"]
            assert [c["name"] for c in collectors["ending"]["latest"]] == ["Ends soon"]
            assert set(db.scalars(collectors_to_act_on(db, tenant_a, at))) == {ended.id, soon.id}
            assert systems_behind(db, tenant_a, [alert])[alert.id]["systems"] == [{"asset_ref": "linux-web1", "asset_label": "web-1"}]

            # Even a query that asks for tenant A by name finds nothing in tenant B's context.
            tenant_context(db, tenant_b)
            hidden = reporting_summary(db, tenant_a, at)
            assert hidden == {"systems": 0, "systems_reporting": 0, "quiet_systems": {"count": 0, "latest": []}}
            assert ending_collectors(db, tenant_a, at)["ended"]["count"] == 0
            assert db.scalars(collectors_to_act_on(db, tenant_a, at)).all() == []
            assert systems_behind(db, tenant_a, [alert])[alert.id]["systems"] == []
            db.rollback()
    finally:
        engine.dispose()


@pytest.mark.skipif(not os.environ.get("ONESA_RLS_TEST_APP_URL"), reason="isolated PostgreSQL RLS DSN not provided")
def test_postgres_computers_that_report_at_the_same_moment_share_one_alert():
    """The second of two overlapping reports waits for the first, and then sees it. Commits to tenant B only."""
    from concurrent.futures import ThreadPoolExecutor
    from time import sleep
    url = os.environ["ONESA_RLS_TEST_APP_URL"]
    assert url.startswith("postgresql+") and "_test" in url, "Refuse non-test databases"
    engine = create_engine(url)
    tenant_b = "22222222-2222-4222-8222-222222222222"
    subject, at = f"ssh-user:{uuid4().hex}", now()

    def report(db, computer):
        tenant_context(db, tenant_b)
        collector = Collector(tenant_id=tenant_b, name=computer, token_digest=uuid4().hex * 2, expires_at=at)
        db.add(collector)
        db.flush()
        event = Event(tenant_id=tenant_b, collector_id=collector.id, external_id="event-0001",
                      event_type="auth.failure", subject_ref=subject, asset_ref=computer, occurred_at=at)
        db.add(event)
        db.flush()
        return evaluate_event(db, event)

    def report_and_commit(computer):
        with Session(engine) as db:
            raised = report(db, computer)
            db.commit()
            return raised is not None

    try:
        assert report_and_commit("linux-1") is False
        with ThreadPoolExecutor(1) as other, Session(engine) as first, engine.connect() as watch:
            assert report(first, "linux-2") is None
            second = other.submit(report_and_commit, "linux-3")
            waiting = text("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted")
            while not second.done() and not watch.scalar(waiting):
                sleep(0.01)
            overtook = second.done()
            first.commit()
            assert second.result(timeout=30) is True and not overtook, "3 failures in 5 minutes raise an alert"
        with Session(engine) as db:
            tenant_context(db, tenant_b)
            alerts = db.query(Alert).filter(Alert.tenant_id == tenant_b, Alert.subject_ref == subject).all()
            assert len(alerts) == 1
            assert [s["asset_ref"] for s in systems_behind(db, tenant_b, alerts)[alerts[0].id]["systems"]] == [
                "linux-1", "linux-2", "linux-3"]
    finally:
        engine.dispose()
