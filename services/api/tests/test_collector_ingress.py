"""Collector mTLS ingress: only the edge's signed assertion counts as verification."""
import asyncio
import base64
import hashlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app import main as api
from app.auth import VerifiedAccess, collector_certificate_subject
from app.config import Settings
from app.database import create_local_schema
from app.enroll_collector import enroll_collector
from app.ingress import ASSERTION_HEADER, CollectorIngressAssertion, verify_assertion, load_public_key
from app.models import AuditEntry, Collector, Membership, Organization

HOST = "security-collector.example.test"
ROOT = Path(__file__).resolve().parents[3]


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def raw_public(key: Ed25519PrivateKey) -> str:
    return base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,
                                                          serialization.PublicFormat.Raw)).decode()


def sign(key, **overrides):
    claims = {"v": 1, "iat": int(time.time()), "host": HOST, "method": "POST",
              "path": "/v1/collector/assets", "subject": "CN=unset", "fp": "ab" * 32, "serial": "01"}
    claims.update(overrides)
    payload = b64url(json.dumps(claims).encode())
    return "v1." + payload + "." + b64url(key.sign(("v1." + payload).encode()))


@pytest.fixture()
def ingress(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'ingress.db'}", connect_args={"check_same_thread": False})
    create_local_schema(engine)
    make_session = sessionmaker(engine, expire_on_commit=False)
    org = str(uuid4())
    with make_session.begin() as db:
        db.add_all([Organization(id=org, name="Onesa UG"), Membership(tenant_id=org, subject="owner-A", role="owner")])
    edge = Ed25519PrivateKey.generate()
    monkeypatch.setattr(api, "verify_access_token", lambda token, _cfg: VerifiedAccess(token, int(time.time())))
    cfg = Settings(database_url="sqlite:///unused", oidc_issuer="https://auth.onesa.eu/",
                   oidc_audience="https://security-api.onesa.eu",
                   collector_ingress_public_key=raw_public(edge), collector_ingress_host=HOST)
    assert cfg.collector_mtls_required is True
    client = TestClient(api.create_app(cfg, make_session))
    owner = {"Authorization": "Bearer owner-A", "X-Onesa-Organization": org}
    enrolled = client.post("/v1/collectors", headers=owner, json={"name": "edge-test"}).json()
    return client, edge, enrolled["collector_id"], {"Authorization": "Collector " + enrolled["credential"]}, make_session, org


ASSET = {"external_ref": "host-0001", "category": "endpoint", "label": "Host"}


def post(client, credential, assertion=None, path="/v1/collector/assets", body=ASSET):
    headers = dict(credential)
    if assertion is not None:
        headers[ASSERTION_HEADER.decode()] = assertion
    return client.post(path, headers=headers, json=body)


def test_signed_assertion_for_this_collector_is_accepted(ingress):
    client, edge, cid, credential, *_ = ingress
    r = post(client, credential, sign(edge, subject=collector_certificate_subject(cid)))
    assert r.status_code == 200, r.text


def test_missing_or_forged_assertion_is_refused(ingress):
    client, edge, cid, credential, *_ = ingress
    subject = collector_certificate_subject(cid)
    assert post(client, credential).status_code == 403
    assert post(client, credential, "true").status_code == 403
    assert post(client, credential, sign(Ed25519PrivateKey.generate(), subject=subject)).status_code == 403
    good = sign(edge, subject=subject)
    version, payload, signature = good.split(".")
    tampered = json.loads(base64.urlsafe_b64decode(payload + "=="))
    tampered["fp"] = "cd" * 32
    assert post(client, credential, ".".join([version, b64url(json.dumps(tampered).encode()), signature])).status_code == 403


@pytest.mark.parametrize("claims", [
    {"host": "security-api.example.test"},
    {"method": "PUT"},
    {"path": "/v1/collector/events"},
    {"iat": int(time.time()) - 120},
    {"iat": int(time.time()) + 120},
    {"iat": "now"},
    {"v": 2},
    {"fp": "not-a-fingerprint"},
    {"subject": ""},
])
def test_assertion_bound_to_request_and_fresh(ingress, claims):
    client, edge, cid, credential, *_ = ingress
    claims.setdefault("subject", collector_certificate_subject(cid))
    assert post(client, credential, sign(edge, **claims)).status_code == 403


def test_certificate_issued_to_another_collector_is_refused(ingress):
    client, edge, _cid, credential, *_ = ingress
    for subject in (collector_certificate_subject(str(uuid4())), "CN=some-other-product-device"):
        r = post(client, credential, sign(edge, subject=subject))
        assert r.status_code == 403
        assert r.json()["detail"] == "Client certificate was not issued to this collector"


def test_revoked_collector_credential_is_refused_even_with_valid_certificate(ingress):
    client, edge, cid, credential, make_session, org = ingress
    with make_session.begin() as db:
        db.execute(Collector.__table__.update().where(Collector.id == cid).values(revoked=True))
    assert post(client, credential, sign(edge, subject=collector_certificate_subject(cid))).status_code == 401


def run_asgi(middleware, scope):
    seen = {}

    async def downstream(inner_scope, receive, send):
        seen.update(inner_scope)

    async def call():
        await middleware.__class__(downstream, middleware.public_key, middleware.host)(scope, None, None)
    asyncio.run(call())
    return seen


def test_middleware_strips_header_and_never_trusts_preset_scope():
    edge = Ed25519PrivateKey.generate()
    mw = CollectorIngressAssertion(None, load_public_key(raw_public(edge)), HOST)
    base = {"type": "http", "method": "POST", "path": "/v1/collector/assets", "raw_path": b"/v1/collector/assets",
            "query_string": b""}
    preset = run_asgi(mw, {**base, "headers": [(b"x-other", b"1")], "onesa.mtls_verified": True,
                           "onesa.mtls_subject": "CN=forged"})
    assert "onesa.mtls_verified" not in preset and "onesa.mtls_subject" not in preset
    good = sign(edge, subject="CN=x").encode()
    seen = run_asgi(mw, {**base, "headers": [(b"onesa-collector-assertion", good)]})
    assert seen["onesa.mtls_verified"] is True and seen["onesa.mtls_subject"] == "CN=x"
    assert all(k != ASSERTION_HEADER for k, _ in seen["headers"])
    doubled = run_asgi(mw, {**base, "headers": [(b"onesa-collector-assertion", good)] * 2})
    assert "onesa.mtls_verified" not in doubled
    unconfigured = run_asgi(CollectorIngressAssertion(None, None, None),
                            {**base, "headers": [(b"onesa-collector-assertion", good)]})
    assert "onesa.mtls_verified" not in unconfigured


def test_ingress_settings_must_be_complete_and_valid(monkeypatch):
    for k in ("COLLECTOR_REQUIRE_MTLS", "ONESA_SECURITY_ENV", "ONESA_DEV_ISOLATED"):
        monkeypatch.delenv(k, raising=False)
    key = raw_public(Ed25519PrivateKey.generate())
    monkeypatch.setenv("COLLECTOR_INGRESS_PUBLIC_KEY", key)
    monkeypatch.delenv("COLLECTOR_INGRESS_HOST", raising=False)
    with pytest.raises(RuntimeError):
        Settings.from_env()
    monkeypatch.setenv("COLLECTOR_INGRESS_HOST", "not a host")
    with pytest.raises(RuntimeError):
        Settings.from_env()
    monkeypatch.setenv("COLLECTOR_INGRESS_HOST", HOST)
    monkeypatch.setenv("COLLECTOR_INGRESS_PUBLIC_KEY", base64.b64encode(b"short").decode())
    with pytest.raises(RuntimeError):
        Settings.from_env()
    monkeypatch.setenv("COLLECTOR_INGRESS_PUBLIC_KEY", key)
    cfg = Settings.from_env()
    assert (cfg.collector_ingress_host, cfg.collector_ingress_public_key) == (HOST, key)


def test_offline_enrollment_stores_only_the_digest_and_audits(ingress):
    client, edge, _cid, _credential, make_session, org = ingress
    credential = org + "." + "s" * 54
    digest = hashlib.sha256(credential.encode()).hexdigest()
    cid = enroll_collector(make_session, org, "qualification host", digest, 1)
    with make_session() as db:
        stored = db.get(Collector, cid)
        assert stored.token_digest == digest and credential not in str(stored.__dict__)
        audit = db.scalars(select(AuditEntry).where(AuditEntry.target_ref == cid)).all()
        assert [(a.action, a.actor_ref) for a in audit] == [("collector.created", "operator:offline-enrollment")]
    r = post(client, {"Authorization": "Collector " + credential}, sign(edge, subject=collector_certificate_subject(cid)))
    assert r.status_code == 200, r.text
    for bad in [(str(uuid4()), "name ok", digest, 1), (org, "x", digest, 1), (org, "name ok", "ABC", 1),
                (org, "name ok", digest, 8), ("not-a-uuid", "name ok", digest, 1)]:
        with pytest.raises((ValueError, RuntimeError)):
            enroll_collector(make_session, *bad)


@pytest.mark.skipif(shutil.which("node") is None and not os.environ.get("CI"),
                    reason="node not installed (required in CI)")
def test_worker_assertion_verifies_in_the_api():
    """Sign with the real Worker code and verify with the real middleware."""
    edge = Ed25519PrivateKey.generate()
    pkcs8 = base64.b64encode(edge.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption())).decode()
    harness = ROOT / "deploy/cloudflare/collector-ingress.harness.mjs"
    out = subprocess.run(["node", str(harness)], input=json.dumps({"key": pkcs8, "host": HOST}),
                         capture_output=True, text=True, timeout=30, check=True)
    result = json.loads(out.stdout)
    assert result["refused"] == {"no-cert": 403, "revoked": 403, "invalid": 403, "wrong-path": 404,
                                 "get": 404, "query": 404, "other-host": 404}
    scope = {"method": "POST", "raw_path": b"/v1/collector/events", "query_string": b""}
    claims = verify_assertion(result["assertion"].encode(), scope, load_public_key(raw_public(edge)), HOST, time.time())
    assert claims and claims["subject"] == "CN=onesa-security-collector:test" and claims["fp"] == "ab" * 32
    assert result["forwarded_header_count"] == 1, "client-supplied assertion must be replaced, not appended"
