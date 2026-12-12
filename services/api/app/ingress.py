"""Trusted collector ingress: accept only the edge's signed mTLS assertion.

Collectors connect to the collector hostname at Cloudflare's edge. The edge
verifies the client certificate against the account's Cloudflare-managed CA,
and the Worker in ``deploy/cloudflare/collector-ingress.js`` refuses anything
that is missing, invalid or revoked. For the rest it signs what it verified
(certificate subject and fingerprint, plus the request it belongs to) with an
Ed25519 key that exists only at the edge.

This middleware checks that signature with the public key. A header typed by
a caller, or by any other process that can reach the API port, has no valid
signature, so it is never treated as certificate verification. The header is
removed before the request reaches the application either way.

Assertion: ``v1.<base64url(JSON claims)>.<base64url(Ed25519 signature)>``,
signed over the bytes ``v1.<base64url(JSON claims)>``. Claims: ``v`` (1),
``iat`` (Unix seconds), ``host``, ``method``, ``path`` (path and query as
received), ``subject`` (RFC 2253 subject DN), ``fp`` (SHA-256 fingerprint,
lowercase hex) and ``serial``.
"""
import base64
import binascii
import json
import re
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ASSERTION_HEADER = b"onesa-collector-assertion"
VERIFIED_KEY = "onesa.mtls_verified"
SUBJECT_KEY = "onesa.mtls_subject"
FINGERPRINT_KEY = "onesa.mtls_fingerprint"
MAX_AGE_SECONDS = 60
MAX_FUTURE_SECONDS = 10
MAX_ASSERTION_BYTES = 4096
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")


def _b64url_decode(value: str) -> bytes:
    if not _B64URL.fullmatch(value):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def load_public_key(value: str) -> Ed25519PublicKey:
    """Decode a raw 32-byte Ed25519 public key given as base64 or base64url."""
    text = value.strip()
    try:
        raw = base64.b64decode(text.replace("-", "+").replace("_", "/") + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("Collector ingress public key must be base64") from None
    if len(raw) != 32:
        raise ValueError("Collector ingress public key must be a raw 32-byte Ed25519 key")
    return Ed25519PublicKey.from_public_bytes(raw)


def request_target(scope) -> str:
    raw = scope.get("raw_path") or scope.get("path", "").encode("utf-8")
    target = raw.decode("latin-1")
    query = scope.get("query_string") or b""
    return target + ("?" + query.decode("latin-1") if query else "")


def verify_assertion(value: bytes, scope, public_key: Ed25519PublicKey, host: str, now: float) -> dict | None:
    """Return the verified claims, or None. Never raises on hostile input."""
    if len(value) > MAX_ASSERTION_BYTES:
        return None
    try:
        version, payload, signature = value.decode("ascii").split(".")
        if version != "v1":
            return None
        public_key.verify(_b64url_decode(signature), ("v1." + payload).encode("ascii"))
        claims = json.loads(_b64url_decode(payload))
    except (ValueError, UnicodeDecodeError, InvalidSignature):
        return None
    if not isinstance(claims, dict) or claims.get("v") != 1:
        return None
    iat = claims.get("iat")
    if type(iat) is not int or not now - MAX_AGE_SECONDS <= iat <= now + MAX_FUTURE_SECONDS:
        return None
    if (claims.get("host") != host or claims.get("method") != scope.get("method")
            or claims.get("path") != request_target(scope)):
        return None
    subject, fingerprint = claims.get("subject"), claims.get("fp")
    if not isinstance(subject, str) or not subject or len(subject) > 512:
        return None
    if not isinstance(fingerprint, str) or not _FINGERPRINT.fullmatch(fingerprint):
        return None
    return claims


class CollectorIngressAssertion:
    """Pure ASGI middleware. Sets the verified scope keys only on a valid assertion."""

    def __init__(self, app, public_key: Ed25519PublicKey | None, host: str | None, clock=time.time):
        self.app, self.public_key, self.host, self.clock = app, public_key, host, clock

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            headers = scope.get("headers") or []
            values = [v for k, v in headers if k.lower() == ASSERTION_HEADER]
            scope = {k: v for k, v in scope.items() if k not in (VERIFIED_KEY, SUBJECT_KEY, FINGERPRINT_KEY)}
            scope["headers"] = [(k, v) for k, v in headers if k.lower() != ASSERTION_HEADER]
            if len(values) == 1 and self.public_key is not None and self.host:
                claims = verify_assertion(values[0], scope, self.public_key, self.host, self.clock())
                if claims is not None:
                    scope[VERIFIED_KEY] = True
                    scope[SUBJECT_KEY] = claims["subject"]
                    scope[FINGERPRINT_KEY] = claims["fp"]
        await self.app(scope, receive, send)
