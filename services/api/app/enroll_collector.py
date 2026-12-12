"""Explicit offline collector enrollment for operators. Never expose as an HTTP endpoint.

The collector host creates its own credential (``<tenant-id>.<random secret>``)
and passes only its SHA-256 digest here, so the secret never leaves that host.
Runs as the runtime database role: RLS scopes every statement to the tenant.

The admin path through the API (``POST /v1/collectors``, admin with recent MFA)
remains the normal way to enroll. This exists for commissioning and for hosts
where the credential must not pass through a browser.
"""
import argparse
import re
from datetime import timedelta
from uuid import uuid4

from .auth import TENANT_RE, collector_certificate_subject
from .config import Settings
from .database import db_factory, tenant_context
from .models import AuditEntry, Collector, Organization, now

DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_VALID_DAYS = 7  # the same lifetime the API gives an enrolled collector


def enroll_collector(make_session, org_id: str, name: str, credential_sha256: str,
                     valid_days: int = MAX_VALID_DAYS, operator: str = "operator:offline-enrollment") -> str:
    if not TENANT_RE.fullmatch(org_id):
        raise ValueError("Invalid tenant UUID")
    if not 3 <= len(name) <= 150:
        raise ValueError("Collector name must be 3 to 150 characters")
    if not DIGEST_RE.fullmatch(credential_sha256):
        raise ValueError("Credential digest must be 64 lowercase hex characters (SHA-256)")
    if not 1 <= valid_days <= MAX_VALID_DAYS:
        raise ValueError(f"Validity must be 1 to {MAX_VALID_DAYS} days")
    collector_id = str(uuid4())
    with make_session.begin() as session:
        tenant_context(session, org_id)
        if session.get(Organization, org_id) is None:
            raise RuntimeError("Organization not found")
        session.add(Collector(id=collector_id, tenant_id=org_id, name=name, token_digest=credential_sha256,
                              expires_at=now() + timedelta(days=valid_days)))
        session.flush()  # the audit entry names it
        session.add(AuditEntry(tenant_id=org_id, actor_ref=operator, action="collector.created",
                               target_ref=collector_id))
    return collector_id


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--org-id", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--credential-sha256", required=True,
                        help="SHA-256 hex digest of the credential the collector host generated")
    parser.add_argument("--valid-days", type=int, default=MAX_VALID_DAYS)
    args = parser.parse_args()
    cfg = Settings.from_env()
    _, make_session = db_factory(cfg.database_url)
    try:
        collector_id = enroll_collector(make_session, args.org_id, args.name, args.credential_sha256,
                                        args.valid_days)
    except ValueError as exc:
        parser.error(str(exc))
    print(f"collector_id={collector_id}")
    print(f"certificate_subject={collector_certificate_subject(collector_id)}")


if __name__ == "__main__":
    main()
