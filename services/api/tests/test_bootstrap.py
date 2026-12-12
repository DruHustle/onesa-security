"""The offline first-tenant bootstrap must work against a schema that enforces
the memberships -> organizations foreign key (as PostgreSQL always does)."""
import os
from urllib.parse import urlsplit
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.orm import sessionmaker

from app.bootstrap import bootstrap_organization
from app.database import create_local_schema
from app.models import Membership, Organization

OWNER = "auth0|bootstrap-owner"


def _sqlite_with_foreign_keys():
    engine = create_engine("sqlite://")

    @event.listens_for(engine, "connect")
    def _enforce(dbapi_connection, _):
        dbapi_connection.execute("PRAGMA foreign_keys=ON")

    create_local_schema(engine)
    return engine, sessionmaker(engine, expire_on_commit=False)


def test_bootstrap_creates_organization_then_owner_with_foreign_keys_enforced():
    engine, make_session = _sqlite_with_foreign_keys()
    org = str(uuid4())
    bootstrap_organization(make_session, org, "Bootstrap test", OWNER)
    with make_session() as db:
        assert db.execute(select(Organization.id, Organization.name)).all() == [(org, "Bootstrap test")]
        assert db.execute(select(Membership.tenant_id, Membership.subject, Membership.role)).all() == [(org, OWNER, "owner")]
    engine.dispose()


def test_bootstrap_never_overwrites_and_rejects_bad_input():
    engine, make_session = _sqlite_with_foreign_keys()
    org = str(uuid4())
    bootstrap_organization(make_session, org, "First", OWNER)
    with pytest.raises(RuntimeError, match="already exists"):
        bootstrap_organization(make_session, org, "Second", "auth0|someone-else")
    for bad in (("not-a-uuid", "Name", OWNER), (str(uuid4()), "", OWNER), (str(uuid4()), "Name", ""),
                (str(uuid4()), "Name", "x" * 256), (str(uuid4()), "x" * 151, OWNER)):
        with pytest.raises(ValueError):
            bootstrap_organization(make_session, *bad)
    with make_session() as db:
        assert db.execute(select(Organization.name)).scalars().all() == ["First"]
        assert db.execute(select(Membership.subject)).scalars().all() == [OWNER]
    engine.dispose()


@pytest.mark.skipif(not os.environ.get("ONESA_RLS_TEST_ADMIN_URL"), reason="isolated PostgreSQL migration-owner DSN not provided")
def test_bootstrap_on_real_postgres_as_migration_owner():
    dsn = os.environ["ONESA_RLS_TEST_ADMIN_URL"]
    parts = urlsplit(dsn)
    assert parts.hostname in {"localhost", "127.0.0.1"} and parts.path.endswith("_test"), "Refuse non-test databases"
    engine = create_engine(dsn.replace("postgresql://", "postgresql+psycopg://", 1))
    make_session = sessionmaker(engine, expire_on_commit=False)
    org = str(uuid4())
    try:
        bootstrap_organization(make_session, org, "Bootstrap test", OWNER)
        with make_session() as db:
            assert db.execute(text("SELECT name FROM organizations WHERE id=:id"), {"id": org}).scalar_one() == "Bootstrap test"
            assert db.execute(text("SELECT subject, role FROM memberships WHERE tenant_id=:id"), {"id": org}).all() == [(OWNER, "owner")]
        with pytest.raises(RuntimeError, match="already exists"):
            bootstrap_organization(make_session, org, "Again", OWNER)
    finally:
        with make_session.begin() as db:
            db.execute(text("DELETE FROM memberships WHERE tenant_id=:id"), {"id": org})
            db.execute(text("DELETE FROM organizations WHERE id=:id"), {"id": org})
        engine.dispose()
