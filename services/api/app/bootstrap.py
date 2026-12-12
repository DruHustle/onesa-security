"""Explicit offline owner bootstrap. Never expose as an HTTP endpoint."""
import argparse
from .config import Settings
from .database import db_factory, tenant_context
from .models import Membership, Organization
from .auth import TENANT_RE


def bootstrap_organization(make_session, org_id: str, org_name: str, owner_sub: str):
    """Create one organization and its first owner in a single transaction."""
    if not TENANT_RE.fullmatch(org_id) or not owner_sub or len(owner_sub) > 255 or not org_name or len(org_name) > 150:
        raise ValueError("Invalid tenant UUID, organization name or owner subject")
    with make_session.begin() as session:
        tenant_context(session, org_id)
        if session.get(Organization, org_id):
            raise RuntimeError("Organization already exists. No destructive bootstrap overwrite")
        session.add(Organization(id=org_id, name=org_name))
        # The models declare no relationship, so the unit of work does not order
        # these inserts. Write the organization first: memberships reference it.
        session.flush()
        session.add(Membership(tenant_id=org_id, subject=owner_sub, role="owner"))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--org-id", required=True)
    parser.add_argument("--org-name", required=True)
    parser.add_argument("--owner-sub", required=True)
    args = parser.parse_args()
    if not TENANT_RE.fullmatch(args.org_id) or not args.owner_sub or len(args.owner_sub) > 255:
        parser.error("Invalid tenant UUID or owner subject")
    cfg = Settings.from_env()
    _, make_session = db_factory(cfg.database_url)
    bootstrap_organization(make_session, args.org_id, args.org_name, args.owner_sub)
    print("Created organization and owner membership (no credentials emitted)")


if __name__ == "__main__":
    main()
