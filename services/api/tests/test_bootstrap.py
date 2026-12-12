"""The offline owner bootstrap must work against a database that enforces foreign keys."""
import sys
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import sessionmaker

from app import bootstrap
from app.database import create_local_schema
from app.models import Membership, Organization

ORG = "33333333-3333-4333-8333-333333333333"


def strict_engine():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    event.listen(engine, "connect", lambda conn, _: conn.execute("PRAGMA foreign_keys=ON"))
    create_local_schema(engine)
    return engine


def run(monkeypatch, engine, *args):
    monkeypatch.setattr(bootstrap.Settings, "from_env", staticmethod(lambda: SimpleNamespace(database_url="sqlite://")))
    monkeypatch.setattr(bootstrap, "db_factory", lambda _url: (engine, sessionmaker(engine, expire_on_commit=False)))
    monkeypatch.setattr(sys, "argv", ["bootstrap", *args])
    bootstrap.main()


def test_bootstrap_creates_the_organization_before_its_owner(monkeypatch):
    engine = strict_engine()
    run(monkeypatch, engine, "--org-id", ORG, "--org-name", "Synthetic org", "--owner-sub", "auth0|synthetic-owner")
    with sessionmaker(engine)() as db:
        assert db.scalars(select(Organization.id)).all() == [ORG]
        assert db.execute(select(Membership.subject, Membership.role)).all() == [("auth0|synthetic-owner", "owner")]


def test_bootstrap_never_overwrites_an_existing_organization(monkeypatch):
    engine = strict_engine()
    run(monkeypatch, engine, "--org-id", ORG, "--org-name", "Synthetic org", "--owner-sub", "auth0|synthetic-owner")
    with pytest.raises(RuntimeError, match="already exists"):
        run(monkeypatch, engine, "--org-id", ORG, "--org-name", "Other", "--owner-sub", "auth0|someone-else")
    with sessionmaker(engine)() as db:
        assert db.execute(select(Membership.subject)).scalars().all() == ["auth0|synthetic-owner"]
