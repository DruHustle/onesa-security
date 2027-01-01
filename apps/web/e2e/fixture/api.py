"""E2E FIXTURE ONLY: the real Onesa Security API on a temporary SQLite database.

Run from services/api. Memberships for the fixture people are created directly, and so is a
system that went quiet with the three collectors it had, one a week, because a test cannot wait.
Every other record is reported through the API's own collector endpoints by start.mjs.
Never deployed; isolated development mode keeps collector mTLS off on loopback only.
"""
import os
import sys
from datetime import timedelta

import uvicorn

os.environ["ONESA_SECURITY_ENV"] = "development"
os.environ["ONESA_DEV_ISOLATED"] = "1"
os.environ["COLLECTOR_REQUIRE_MTLS"] = "false"

from app import auth  # noqa: E402
from app.config import Settings  # noqa: E402
from app.database import create_local_schema, db_factory  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Asset, Collector, Membership, Organization, now  # noqa: E402

ISSUER = os.environ["OIDC_ISSUER"]
_jwks_client = auth._jwks_client
# The fixture issuer name is never resolved: fetch its signing keys from the loopback provider.
auth._jwks_client = lambda uri: _jwks_client(uri.replace(ISSUER, os.environ["E2E_IDP_ORIGIN"]))

settings = Settings.from_env()
engine, factory = db_factory(settings.database_url)
create_local_schema(engine)
with factory.begin() as session:
    org, other = os.environ["E2E_ORG"], os.environ["E2E_OTHER_ORG"]
    session.add(Organization(id=org, name="Northwind Manufacturing"))
    session.add(Organization(id=other, name="Another Organization"))
    for line in os.environ["E2E_MEMBERS"].split(","):
        subject, role = line.rsplit("=", 1)
        session.add(Membership(tenant_id=org, subject=subject, role=role))
    session.add(Membership(tenant_id=other, subject=os.environ["E2E_OUTSIDER"], role="owner"))
    for weeks, name in enumerate(["Warehouse collector", "Warehouse, a week before", "Warehouse, two weeks before"]):
        ended = Collector(tenant_id=org, name=name, token_digest=str(weeks) * 64,
                          created_at=now() - timedelta(days=10 + 7 * weeks), expires_at=now() - timedelta(days=3 + 7 * weeks))
        session.add(ended)
        session.flush()
        session.add(Asset(tenant_id=org, collector_id=ended.id, external_ref="host:warehouse-02", category="server",
                          label="warehouse-02", os_family="linux", last_seen=now() - timedelta(days=3 + 7 * weeks, hours=1)))

uvicorn.run(create_app(settings, factory), host="127.0.0.1", port=int(sys.argv[1]),
            ssl_keyfile=sys.argv[2], ssl_certfile=sys.argv[3], log_level="warning")
