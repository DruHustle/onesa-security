"""The offline membership grant adds exactly one member, audits it and never
changes an existing member's role."""
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker

from app.add_member import add_member
from app.bootstrap import bootstrap_organization
from app.database import create_local_schema
from app.models import AuditEntry, Membership

OWNER = "auth0|owner"
ADMIN = "auth0|second-admin"


@pytest.fixture()
def tenant():
    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def _enforce(dbapi_connection, _):
        dbapi_connection.execute("PRAGMA foreign_keys=ON")

    create_local_schema(engine)
    make_session = sessionmaker(engine, expire_on_commit=False)
    org = str(uuid4())
    bootstrap_organization(make_session, org, "Membership test", OWNER)
    yield make_session, org
    engine.dispose()


def test_adds_one_member_and_audits_it(tenant):
    make_session, org = tenant
    add_member(make_session, org, ADMIN, "admin")
    with make_session() as db:
        assert sorted(db.execute(select(Membership.subject, Membership.role)).all()) == [(OWNER, "owner"), (ADMIN, "admin")]
        assert db.execute(select(AuditEntry.actor_ref, AuditEntry.action, AuditEntry.target_ref)).all() == [
            ("operator:offline-membership", "membership.created", ADMIN)]


def test_never_changes_an_existing_role(tenant):
    make_session, org = tenant
    add_member(make_session, org, ADMIN, "viewer")
    for subject, role in ((ADMIN, "owner"), (OWNER, "viewer")):
        with pytest.raises(RuntimeError, match="roles are not changed"):
            add_member(make_session, org, subject, role)
    with make_session() as db:
        assert dict(db.execute(select(Membership.subject, Membership.role)).all()) == {ADMIN: "viewer", OWNER: "owner"}


def test_rejects_bad_input_and_unknown_organizations(tenant):
    make_session, org = tenant
    for bad in (("not-a-uuid", ADMIN, "admin"), (org, "", "admin"), (org, "auth0|x y", "admin"),
                (org, "x" * 256, "admin"), (org, ADMIN, "superuser")):
        with pytest.raises(ValueError):
            add_member(make_session, *bad)
    with pytest.raises(RuntimeError, match="Organization not found"):
        add_member(make_session, str(uuid4()), ADMIN, "admin")
    with make_session() as db:
        assert db.execute(select(Membership.subject)).scalars().all() == [OWNER]
        assert db.execute(select(AuditEntry.id)).first() is None


def test_long_subjects_are_audited_by_digest(tenant):
    make_session, org = tenant
    subject = "oidc|" + "a" * 200
    add_member(make_session, org, subject, "analyst")
    with make_session() as db:
        target = db.execute(select(AuditEntry.target_ref)).scalar_one()
    assert target.startswith("sha256:") and len(target) == 71


@pytest.mark.skipif(not __import__("os").environ.get("ONESA_RLS_TEST_ADMIN_URL"), reason="isolated PostgreSQL migration-owner DSN not provided")
def test_add_member_on_real_postgres_as_migration_owner():
    import os
    from urllib.parse import urlsplit
    from sqlalchemy import text
    dsn = os.environ["ONESA_RLS_TEST_ADMIN_URL"]
    parts = urlsplit(dsn)
    assert parts.hostname in {"localhost", "127.0.0.1"} and parts.path.endswith("_test"), "Refuse non-test databases"
    engine = create_engine(dsn.replace("postgresql://", "postgresql+psycopg://", 1))
    make_session = sessionmaker(engine, expire_on_commit=False)
    org = str(uuid4())
    try:
        bootstrap_organization(make_session, org, "Membership test", OWNER)
        add_member(make_session, org, ADMIN, "admin")
        with make_session() as db:
            assert db.execute(text("SELECT subject, role FROM memberships WHERE tenant_id=:id ORDER BY subject"),
                              {"id": org}).all() == [(OWNER, "owner"), (ADMIN, "admin")]
            assert db.execute(text("SELECT action FROM audit_entries WHERE tenant_id=:id"), {"id": org}).scalars().all() == ["membership.created"]
    finally:
        with make_session.begin() as db:
            for table in ("audit_entries", "memberships"):
                db.execute(text(f"DELETE FROM {table} WHERE tenant_id=:id"), {"id": org})
            db.execute(text("DELETE FROM organizations WHERE id=:id"), {"id": org})
        engine.dispose()
