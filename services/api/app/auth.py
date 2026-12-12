import hashlib
from functools import lru_cache
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from time import time
import jwt
from jwt import PyJWKClient
from fastapi import HTTPException
from sqlalchemy import select
from .models import Collector, Membership
from .database import tenant_context

TENANT_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2, "owner": 3}
ONESA_CLAIMS = "https://onesa.eu/claims/"
PRIVILEGED_MFA_MAX_AGE = 300


@dataclass(frozen=True)
class VerifiedAccess:
    subject: str
    mfa_at: int | None


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    subject: str
    role: str
    mfa_at: int | None = None


@lru_cache(maxsize=8)
def _jwks_client(uri: str):
    return PyJWKClient(uri, cache_jwk_set=True, lifespan=300, timeout=4)


def verify_access_token(token: str, settings) -> VerifiedAccess:
    if len(token) > 8192:
        raise HTTPException(401, "Invalid access token")
    try:
        jwks_uri = settings.oidc_issuer.rstrip("/") + "/.well-known/jwks.json"
        signing_key = _jwks_client(jwks_uri).get_signing_key_from_jwt(token)
        claims = jwt.decode(token, signing_key.key, algorithms=["RS256"],
                            audience=settings.oidc_audience, issuer=settings.oidc_issuer,
                            options={"require": ["sub", "aud", "exp", "iat", "iss"]}, leeway=30)
        subject = claims["sub"]
        if not isinstance(subject, str) or len(subject) > 255 or not subject:
            raise ValueError("bad subject")
    except Exception:
        raise HTTPException(401, "Invalid access token") from None
    # Onesa Identity stamps this product only after the live grant check.
    # Tenant membership below remains the authority for tenant permissions.
    if claims.get(ONESA_CLAIMS + "products") != ["security"]:
        raise HTTPException(403, "An active Onesa Security product grant is required")
    mfa_at = claims.get(ONESA_CLAIMS + "mfa_time")
    return VerifiedAccess(subject, mfa_at if type(mfa_at) is int and 0 < mfa_at <= int(time()) else None)


def authorize_member(session, access: VerifiedAccess, tenant_id: str) -> Principal:
    if not TENANT_RE.fullmatch(tenant_id):
        raise HTTPException(400, "Invalid organization identifier")
    tenant_context(session, tenant_id)
    membership = session.get(Membership, (tenant_id, access.subject))
    if membership is None or membership.role not in ROLE_RANK:
        raise HTTPException(403, "Organization access denied")
    if membership.role != "viewer" and access.mfa_at is None:
        raise HTTPException(403, "Onesa MFA is required", headers={"X-Onesa-Auth-Requirement": "mfa"})
    return Principal(tenant_id, access.subject, membership.role, access.mfa_at)


def require_role(principal: Principal, minimum: str):
    if ROLE_RANK[principal.role] < ROLE_RANK[minimum]:
        raise HTTPException(403, "Insufficient organization role")
    if minimum in {"admin", "owner"} and (
        principal.mfa_at is None or int(time()) - principal.mfa_at > PRIVILEGED_MFA_MAX_AGE
    ):
        raise HTTPException(403, "Recent Onesa MFA is required", headers={"X-Onesa-Auth-Requirement": "mfa"})


COLLECTOR_CERT_CN_PREFIX = "onesa-security-collector:"


def collector_certificate_subject(collector_id: str) -> str:
    """The only client-certificate subject accepted for this collector (RFC 2253)."""
    return "CN=" + COLLECTOR_CERT_CN_PREFIX + collector_id


def authorize_collector(session, token: str, require_mtls: bool, mtls_verified: bool,
                        mtls_subject: str | None = None) -> Collector:
    if require_mtls and not mtls_verified:
        raise HTTPException(403, "Collector mutual TLS verification required")
    # Self-identifying high-entropy scoped credential; never use an unauthenticated
    # global tenant-wide credential scan to avoid RLS bypass.
    if len(token) < 75 or len(token) > 300 or "." not in token:
        raise HTTPException(401, "Invalid collector credential")
    tenant_id, _ = token.split(".", 1)
    if not TENANT_RE.fullmatch(tenant_id):
        raise HTTPException(401, "Invalid collector credential")
    tenant_context(session, tenant_id)
    digest = hashlib.sha256(token.encode()).hexdigest()
    collector = session.scalar(select(Collector).where(Collector.tenant_id == tenant_id,
        Collector.token_digest == digest, Collector.revoked.is_(False)))
    exp = collector.expires_at if collector else None
    # SQLite fixtures may return naive UTC; PostgreSQL can return aware
    # timestamps in the connection's configured time zone. Replacing tzinfo
    # on an aware timestamp shifts the instant and can extend a revoked-by-
    # expiry collector credential. Convert aware values instead.
    expiry_utc = (exp.replace(tzinfo=timezone.utc) if exp and exp.tzinfo is None
                  else exp.astimezone(timezone.utc) if exp else None)
    if expiry_utc is None or expiry_utc <= datetime.now(timezone.utc):
        raise HTTPException(401, "Invalid collector credential")
    # The CA is shared across the Cloudflare account, so a valid certificate is
    # not enough: it must have been issued to this collector.
    if require_mtls and mtls_subject != collector_certificate_subject(collector.id):
        raise HTTPException(403, "Client certificate was not issued to this collector")
    return collector
