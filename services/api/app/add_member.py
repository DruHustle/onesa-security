"""Explicit offline membership grant for operators. Never expose as an HTTP endpoint.

Adds one Onesa Identity subject to an existing organization with a role. The
Identity `security` product grant is separate and must exist too; this only
creates the tenant membership. Runs as the migration owner, because the
runtime role has no INSERT on memberships (deploy/host schema grants).

It never changes an existing member's role: that refusal keeps an operator
typo from silently promoting or demoting someone.
"""
import argparse
import hashlib
import re

from sqlalchemy import select

from .auth import ROLE_RANK, TENANT_RE
from .config import Settings
from .database import db_factory, tenant_context
from .models import AuditEntry, Membership, Organization

# Auth0 subjects look like "auth0|6afe…" or "google-oauth2|1234…".
SUBJECT_RE = re.compile(r"^[A-Za-z0-9_.:@|-]{3,255}$")


def add_member(make_session, org_id: str, subject: str, role: str,
               operator: str = "operator:offline-membership") -> None:
    if not TENANT_RE.fullmatch(org_id):
        raise ValueError("Invalid tenant UUID")
    if not SUBJECT_RE.fullmatch(subject):
        raise ValueError("Invalid Onesa Identity subject")
    if role not in ROLE_RANK:
        raise ValueError("Role must be one of: " + ", ".join(ROLE_RANK))
    target = subject if len(subject) <= 150 else "sha256:" + hashlib.sha256(subject.encode()).hexdigest()
    with make_session.begin() as session:
        tenant_context(session, org_id)
        if session.get(Organization, org_id) is None:
            raise RuntimeError("Organization not found")
        existing = session.scalar(select(Membership).where(Membership.tenant_id == org_id,
                                                           Membership.subject == subject))
        if existing is not None:
            raise RuntimeError(f"Already a member as {existing.role}; roles are not changed by this command")
        session.add(Membership(tenant_id=org_id, subject=subject, role=role))
        session.flush()
        session.add(AuditEntry(tenant_id=org_id, actor_ref=operator, action="membership.created", target_ref=target))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--org-id", required=True)
    parser.add_argument("--subject", required=True, help="Onesa Identity subject (token `sub`)")
    parser.add_argument("--role", required=True, choices=list(ROLE_RANK))
    args = parser.parse_args()
    cfg = Settings.from_env()
    _, make_session = db_factory(cfg.database_url)
    try:
        add_member(make_session, args.org_id, args.subject, args.role)
    except ValueError as exc:
        parser.error(str(exc))
    print(f"Added member as {args.role} (no credentials emitted)")


if __name__ == "__main__":
    main()
