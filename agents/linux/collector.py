#!/usr/bin/env python3
"""Read-only Linux inventory proof of concept. Uses only Python stdlib.

Presents a client certificate when given one (production collector ingress
requires it). NOT a hardened endpoint agent: no signed update protocol,
encrypted offline queue, privileged telemetry or tamper protection. Do not
deploy on production endpoints.
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import socket
import ssl
import sys
from urllib.request import Request, urlopen
from urllib.parse import urlsplit

# rsyslog's RFC 3339 file format (the default on Ubuntu 23.10 and later). Lines in
# the traditional "Dec 12 15:30:01" format carry no year or offset and are skipped.
SSH_FAILURE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2}))\s+\S+\s+"
    r"sshd(?:-session)?\[\d+\]:\s+Failed (?:password|publickey|keyboard-interactive/pam) for "
    r"(?:invalid user )?(?P<user>\S+) from \S+ port \d+(?: ssh2)?\s*$")
LINUX_USER = re.compile(r"[a-z_][a-z0-9_.-]{0,31}")
MAX_AUTH_LOG_TAIL = 5 * 1024 * 1024
MAX_EVENTS_PER_RUN = 200
# Name the agent. Cloudflare's browser integrity check refuses the generic
# "Python-urllib" user agent (error 1010) before the request reaches the ingress.
USER_AGENT = "onesa-security-collector/0.2 (linux-preview)"


def collector_headers(token):
    return {"Authorization": "Collector " + token, "Content-Type": "application/json", "User-Agent": USER_AGENT}


def private_file(path, label):
    if (Path(path).stat().st_mode & 0o077) != 0:
        raise ValueError(f"{label} must be chmod 600")
    return path


def ssh_failures(log_path, asset_ref, since_minutes=15, now=None):
    """Failed SSH sign-ins from an auth log, as normalized events. Read-only.

    Sends no source address, port or raw log text. A user name that is not a
    plausible Linux account name (often attacker-chosen) is sent only as a hash.
    Returns (events, skipped_line_count).
    """
    now = now or datetime.now(timezone.utc)
    start = now - timedelta(minutes=since_minutes)
    with open(log_path, "rb") as handle:
        handle.seek(0, os.SEEK_END)
        handle.seek(max(0, handle.tell() - MAX_AUTH_LOG_TAIL))
        lines = handle.read().decode("utf-8", errors="replace").splitlines()
    events, skipped = [], 0
    for line in lines:
        if "sshd" not in line or "Failed " not in line:
            continue
        match = SSH_FAILURE.match(line)
        if not match:
            skipped += 1
            continue
        try:
            occurred = datetime.fromisoformat(match["ts"].replace("Z", "+00:00"))
        except ValueError:
            skipped += 1
            continue
        if not start <= occurred <= now + timedelta(minutes=1):
            continue
        user = match["user"]
        subject = ("ssh-user:" + user if LINUX_USER.fullmatch(user)
                   else "ssh-user-hash:" + hashlib.sha256(user.encode()).hexdigest()[:16])
        events.append({
            "external_id": "ssh-" + hashlib.sha256((asset_ref + "\n" + line).encode()).hexdigest()[:40],
            "event_type": "auth.failure", "subject_ref": subject, "asset_ref": asset_ref,
            "occurred_at": occurred.isoformat(),
        })
    return events[-MAX_EVENTS_PER_RUN:], skipped


def snapshot():
    if sys.platform != "linux":
        raise RuntimeError("Linux only")
    machine_id = Path("/etc/machine-id")
    if not machine_id.is_file():
        raise RuntimeError("No stable /etc/machine-id; collector will not invent one")
    # Send an opaque stable reference, never machine-id itself.
    ref = hashlib.sha256((machine_id.read_text().strip() + ":onesa-security-v1").encode()).hexdigest()[:32]
    host = socket.gethostname()
    return {"external_ref": "linux-" + ref, "category": "endpoint", "label": host[:150], "os_family": "linux"}


def post_json(api_base, path, token, body, context):
    request = Request(api_base + path, data=json.dumps(body).encode(), headers=collector_headers(token), method="POST")
    with urlopen(request, timeout=7, context=context) as resp:
        if resp.status != 200:
            raise RuntimeError("Collector request refused")
        return json.loads(resp.read() or b"{}")


def send(api_base, credential_file, ca_file, ssh_posture=False, client_cert=None, client_key=None,
         auth_log=None, since_minutes=15):
    parsed = urlsplit(api_base)
    if (parsed.scheme != "https" or not parsed.hostname or
            parsed.username or parsed.password or parsed.query or parsed.fragment or
            parsed.path not in ("", "/")):
        raise ValueError("An HTTPS origin without credentials, query or fragment is required")
    secret_path = Path(private_file(credential_file, "Collector credential file"))
    token = secret_path.read_text(encoding="utf-8").strip()
    context = ssl.create_default_context(cafile=ca_file)
    if client_cert or client_key:
        if not (client_cert and client_key):
            raise ValueError("--client-cert and --client-key must be given together")
        context.load_cert_chain(client_cert, private_file(client_key, "Client key file"))
    asset = snapshot()
    post_json(api_base, "/v1/collector/assets", token, asset, context)
    if auth_log:
        events, skipped = ssh_failures(auth_log, asset["external_ref"], since_minutes)
        alerts = set()
        for event in events:
            result = post_json(api_base, "/v1/collector/events", token, event, context)
            if result.get("alert_id"):
                alerts.add(result["alert_id"])
        print(f"Failed SSH sign-ins reported: {len(events)}; alerts raised or updated: {len(alerts)}; "
              f"lines skipped (no RFC 3339 timestamp): {skipped}")
    if ssh_posture:
        for finding in inspect_sshd_baseline():
            finding.pop("limitations")
            finding["asset_ref"] = snapshot()["external_ref"]
            request = Request(api_base + "/v1/collector/findings", data=json.dumps(finding).encode(),
                              headers=collector_headers(token), method="POST")
            with urlopen(request, timeout=7, context=context) as resp:
                if resp.status != 200:
                    raise RuntimeError("Posture finding rejected")
    print("Host inventory snapshot accepted (no credential output)")


def inspect_sshd_baseline(sshd_config_path="/etc/ssh/sshd_config"):
    """Read-only configuration-file hint, NOT a claim of effective SSH daemon posture.

    Does not follow include/drop-in overrides; operators must verify with `sshd -T`.
    No private configuration contents are uploaded.
    """
    path = Path(sshd_config_path)
    if not path.is_file():
        return []
    data = path.read_text(encoding="utf-8", errors="replace")
    if len(data) > 1_000_000:
        raise ValueError("SSH configuration file unexpectedly large")
    seen = {}
    for raw in data.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) == 2 and parts[0].lower() in ("permitrootlogin", "passwordauthentication"):
            # OpenSSH's first-wins directive semantics are affected by Include and Match blocks.
            seen.setdefault(parts[0].lower(), parts[1].split("#",1)[0].strip().lower())
    reported = []
    for key, val, title, severity in [
        ("permitrootlogin", "yes", "SSH config file explicitly permits root login", "high"),
        ("passwordauthentication", "yes", "SSH config file explicitly enables password authentication", "medium"),
    ]:
        if seen.get(key) != val:
            continue
        digest = hashlib.sha256((str(path)+key+val).encode()).hexdigest()[:16]
        reported.append({"external_id": "ssh-posture-" + key, "category": "configuration", "severity": severity,
                         "title": title, "evidence_ref": "read-only-file-" + digest,
                         "limitations": "Declared configuration may be overridden; inspect effective sshd -T before remediation"})
    return reported


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--api", required=True, help="HTTPS API origin")
    parser.add_argument("--credential-file", required=True)
    parser.add_argument("--ca-file", default=None)
    parser.add_argument("--read-only-ssh-posture", action="store_true", help="Report literal SSH config hints; verify effective sshd -T independently")
    parser.add_argument("--client-cert", default=None, help="PEM client certificate issued to this collector")
    parser.add_argument("--client-key", default=None, help="PEM private key for --client-cert (chmod 600)")
    parser.add_argument("--auth-log", default=None, help="Report failed SSH sign-ins from this auth log (read-only)")
    parser.add_argument("--since-minutes", type=int, default=15, choices=range(1, 1441), metavar="1-1440")
    args = parser.parse_args()
    send(args.api.rstrip("/"), args.credential_file, args.ca_file, args.read_only_ssh_posture,
         args.client_cert, args.client_key, args.auth_log, args.since_minutes)
