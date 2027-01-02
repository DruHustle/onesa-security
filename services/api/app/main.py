import hashlib
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from uuid import UUID

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy import and_, func, inspect as sqlalchemy_inspect, or_, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .auth import ROLE_RANK, Principal, authorize_collector, authorize_member, require_role, verify_access_token
from .config import Settings
from .database import db_factory, tenant_context
from .detection import evaluate_event
from .ingress import SUBJECT_KEY, VERIFIED_KEY, CollectorIngressAssertion, load_public_key
from .guardrails import inspect_text, sanitize_model_output, inspect_with_budget
from .models import Alert, Asset, AuditEntry, Collector, Event, GuardrailPolicy, Finding, MemberProfile, Membership, Organization, RemediationProposal, AgentTraceSpan, now
from .schemas import AlertChange, AssetInput, ChatRequest, CollectorRegistration, EventInput, InspectRequest, PolicyUpdate, FindingInput, FindingResolution, RemediationRequest, RemediationDecision, AgentSpanInput
from .systems import collectors_to_act_on, ending_collectors, reporting_summary, system_names, systems_behind, systems_with_state


def clean_display_name(encoded: str | None) -> str | None:
    """Percent-encoded UTF-8 name from the web server: printable, single-spaced, 1-120 characters, no email."""
    if not encoded or len(encoded) > 1200:
        return None
    from urllib.parse import unquote
    try:
        name = unquote(encoded, errors="strict")
    except UnicodeDecodeError:
        return None
    name = " ".join("".join(ch for ch in name if ch.isprintable()).split())
    return name if 1 <= len(name) <= 120 and "@" not in name else None


def create_app(settings: Settings | None = None, session_factory=None) -> FastAPI:
    cfg = settings or Settings.from_env()
    if session_factory is None:
        _, session_factory = db_factory(cfg.database_url)
    app = FastAPI(title="Onesa Security API", version="0.1.0", docs_url=None, redoc_url=None)
    app.state.settings = cfg
    app.add_middleware(
        CollectorIngressAssertion,
        public_key=load_public_key(cfg.collector_ingress_public_key) if cfg.collector_ingress_public_key else None,
        host=cfg.collector_ingress_host,
    )

    @app.middleware("http")
    async def private_api_headers(request: Request, call_next):
        # This application exchanges tenant-scoped alerts, identity, evidence
        # references and collector state. Intermediaries and browsers must not
        # store even failed authenticated responses as shared cache entries.
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store, private"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def get_db():
        with session_factory() as db:
            try:
                yield db
            finally:
                db.rollback()

    def remember_display_name(principal: Principal, encoded: str | None, db: Session):
        # The Security web server sends the member's own name from their verified Onesa sign-in.
        # It only ever labels the caller's own subject, so nobody can rename someone else.
        name = clean_display_name(encoded)
        if not name:
            return
        known = db.get(MemberProfile, (principal.tenant_id, principal.subject))
        if known and known.display_name == name:
            return
        # A separate short transaction: the request's own transaction keeps its tenant context.
        with session_factory() as side:
            with side.begin():
                tenant_context(side, principal.tenant_id)
                row = side.get(MemberProfile, (principal.tenant_id, principal.subject))
                if row:
                    row.display_name, row.updated_at = name, now()
                else:
                    side.add(MemberProfile(tenant_id=principal.tenant_id, subject=principal.subject,
                                           display_name=name, updated_at=now()))

    def current_principal(authorization: str | None = Header(None),
                          x_onesa_organization: str | None = Header(None),
                          x_onesa_display_name: str | None = Header(None), db: Session = Depends(get_db)):
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "Bearer access token required")
        if not x_onesa_organization:
            raise HTTPException(400, "Organization header required")
        access = verify_access_token(authorization[7:], cfg)
        principal = authorize_member(db, access, x_onesa_organization)
        try:
            remember_display_name(principal, x_onesa_display_name, db)
        except IntegrityError:
            pass  # A parallel request stored it first.
        return principal

    def collector_principal(request: Request, authorization: str | None = Header(None), db: Session = Depends(get_db)):
        if not authorization or not authorization.startswith("Collector "):
            raise HTTPException(401, "Collector credential required")
        # Only CollectorIngressAssertion sets these scope keys, after checking the
        # edge's Ed25519 signature. Never use caller-supplied headers.
        verified = request.scope.get(VERIFIED_KEY) is True
        return authorize_collector(db, authorization[10:], cfg.collector_mtls_required, verified,
                                   request.scope.get(SUBJECT_KEY) if verified else None)

    def audit(db, p: Principal, action: str, target: str):
        db.add(AuditEntry(tenant_id=p.tenant_id, actor_ref=p.subject, action=action, target_ref=target))

    def policy(db, tenant_id: str):
        existing = db.get(GuardrailPolicy, tenant_id)
        if existing:
            return existing.block_injection, existing.redact_pii, existing.version
        return True, True, 0

    @app.get("/healthz")
    def health():
        return {"status": "alive", "product": "Onesa Security", "scope": "functional-foundation"}

    @app.get("/readyz")
    def ready(db: Session = Depends(get_db)):
        # A successful SELECT 1 is only connectivity. Never advertise readiness
        # before *all* migrations and the PostgreSQL tenant isolation gates exist.
        required = {
            "organizations", "memberships", "collectors", "assets",
            "security_events", "alerts", "guardrail_policies", "audit_entries",
            "findings", "remediation_proposals", "ai_agent_spans", "member_profiles",
        }
        try:
            db.execute(text("SELECT 1"))
            if not required.issubset(set(sqlalchemy_inspect(db.get_bind()).get_table_names())):
                raise RuntimeError("Security schema migrations are incomplete")
            if db.get_bind().dialect.name == "postgresql":
                role = db.execute(text(
                    "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
                )).one()
                if role[0] or role[1]:
                    raise RuntimeError("Runtime database role can bypass tenant isolation")
                rows = db.execute(text(
                    "SELECT relname, relrowsecurity, relforcerowsecurity "
                    "FROM pg_catalog.pg_class "
                    "WHERE relnamespace = current_schema()::regnamespace "
                    "AND relname = ANY(:required)"
                ), {"required": sorted(required)}).all()
                if {row[0] for row in rows} != required or any(
                    not row[1] or not row[2] for row in rows
                ):
                    raise RuntimeError("PostgreSQL FORCE RLS is missing")
            return {"status": "ready"}
        except Exception:
            raise HTTPException(503, "Database or tenant-isolated schema unavailable") from None

    @app.get("/v1/overview")
    def overview(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        def count(model):
            return db.scalar(select(func.count()).select_from(model).where(model.tenant_id == p.tenant_id))
        # Membership was already verified for this tenant; RLS scopes the read too.
        organization = db.get(Organization, p.tenant_id)
        def where_count(model, *conditions):
            return db.scalar(select(func.count()).select_from(model).where(model.tenant_id == p.tenant_id, *conditions))
        # In-app notifications: work waiting for this member, counted over the whole tenant.
        attention = {
            "alerts_active": where_count(Alert, Alert.status != "closed"),
            "findings_to_review": where_count(Finding, Finding.status == "reported"),
            "plans_for_your_decision": where_count(RemediationProposal, RemediationProposal.status == "pending",
                                                   RemediationProposal.requested_by != p.subject) if p.role == "owner" else 0,
        }
        return {"organization_id": p.tenant_id, "organization_name": organization.name if organization else None,
                "role": p.role, "real_data": True, "attention": attention,
                "assets": count(Asset), "events": count(Event), "alerts": count(Alert),
                "collectors": count(Collector), "findings": count(Finding), "remediation_proposals": count(RemediationProposal), "source": "Authorized Onesa Security collectors only"}

    @app.get("/v1/reporting-status")
    def reporting_status(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        # Silence must never look like "all fine". Every member may see which systems went quiet;
        # only administrators may see collectors, as in the collector list.
        at = now()
        return {"checked_at": at, **reporting_summary(db, p.tenant_id, at),
                "collectors": ending_collectors(db, p.tenant_id, at)
                if ROLE_RANK[p.role] >= ROLE_RANK["admin"] else None}

    @app.get("/v1/assets")
    def assets(include_quiet: bool = False, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        query = systems_with_state(db, p.tenant_id, now())
        data = db.execute(query.limit(100)).all()
        if include_quiet and len(data) == 100:
            # The newest 100 are exactly the ones that still report, so add the quiet ones they hide.
            visible = {row.id for row in data}
            quiet = query.where(query.selected_columns.state == "quiet").limit(100)
            data += [row for row in db.execute(quiet) if row.id not in visible]
        return [dict(row._mapping) for row in data]

    @app.get("/v1/events")
    def events(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        data = db.scalars(select(Event).where(Event.tenant_id == p.tenant_id)
                          .order_by(Event.received_at.desc()).limit(100)).all()
        names = system_names(db, p.tenant_id, data)
        return [{"id": e.id, "event_type": e.event_type, "subject_ref": e.subject_ref,
                 "asset_ref": e.asset_ref, "asset_label": names.get((e.collector_id, e.asset_ref)),
                 "occurred_at": e.occurred_at, "received_at": e.received_at} for e in data]

    def queue_rows(db, query, active, include_open):
        # The default stays newest 100 for exports and existing API consumers.
        # Work views also need unresolved records that newer decisions pushed out.
        recent = db.scalars(query.limit(100)).all()
        if not include_open or len(recent) < 100:
            return recent
        visible = {row.id for row in recent}
        pending = db.scalars(query.where(active).limit(100)).all()
        return recent + [row for row in pending if row.id not in visible]

    @app.get("/v1/alerts")
    def alerts(include_open: bool = False, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        query = (select(Alert).where(Alert.tenant_id == p.tenant_id)
                 .order_by(Alert.created_at.desc(), Alert.id.desc()))
        data = queue_rows(db, query, Alert.status != "closed", include_open)
        systems = systems_behind(db, p.tenant_id, data)
        return [{"id": a.id, "rule_id": a.rule_id, "title": a.title, "severity": a.severity,
                 "subject_ref": a.subject_ref, "explanation": a.explanation, "event_ids": a.event_ids,
                 "status": a.status, "assigned_to": a.assigned_to, "disposition": a.disposition,
                 "created_at": a.created_at, **systems[a.id]} for a in data]

    @app.patch("/v1/alerts/{alert_id}")
    def change_alert(alert_id: UUID, payload: AlertChange, p: Principal = Depends(current_principal),
                     db: Session = Depends(get_db)):
        require_role(p, "analyst")
        a = db.scalar(select(Alert).where(Alert.tenant_id == p.tenant_id, Alert.id == str(alert_id)))
        if not a:
            raise HTTPException(404, "Alert not found")
        if payload.status == "closed" and not payload.disposition:
            raise HTTPException(422, "Closing an alert requires a disposition")
        a.status, a.assigned_to, a.disposition = payload.status, payload.assigned_to, payload.disposition
        audit(db, p, "alert.status_changed", a.id)
        db.commit()
        return {"id": a.id, "status": a.status}

    @app.get("/v1/people")
    def people(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        # Names of current members only, so decisions and audit entries read as people, not IDs.
        rows = db.execute(select(MemberProfile.subject, MemberProfile.display_name)
                          .join(Membership, (Membership.tenant_id == MemberProfile.tenant_id)
                                & (Membership.subject == MemberProfile.subject))
                          .where(MemberProfile.tenant_id == p.tenant_id)).all()
        return {"people": {subject: name for subject, name in rows}}

    @app.post("/v1/collectors")
    def add_collector(payload: CollectorRegistration, p: Principal = Depends(current_principal),
                      db: Session = Depends(get_db)):
        require_role(p, "admin")
        from uuid import uuid4
        random_secret = secrets.token_urlsafe(40)
        credential = p.tenant_id + "." + random_secret
        collector = Collector(id=str(uuid4()), tenant_id=p.tenant_id, name=payload.name,
                              token_digest=hashlib.sha256(credential.encode()).hexdigest(),
                              expires_at=now() + timedelta(days=7))
        db.add(collector)
        audit(db, p, "collector.created", collector.id)
        db.commit()
        return {"collector_id": collector.id, "credential": credential,
                "expires_at": collector.expires_at, "warning": "Secret is returned only once; install in a protected file. Production mTLS required."}

    @app.get("/v1/collectors")
    def list_collectors(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        # Reading the list needs the admin role but not a fresh factor; every change still does.
        # Credentials and their digests are never returned after enrollment.
        if ROLE_RANK[p.role] < ROLE_RANK["admin"]:
            raise HTTPException(403, "Insufficient organization role")
        current = now()
        query = select(Collector).where(Collector.tenant_id == p.tenant_id).order_by(Collector.created_at.desc())
        items = db.scalars(query.limit(200)).all()
        listed = {c.id for c in items}
        # Older ones that may have to be revoked are added: every valid one, and those that ended and that
        # the overview still counts. Of these, 200 at a time, the last to end first.
        to_act_on = collectors_to_act_on(db, p.tenant_id, current)
        due = db.execute(to_act_on.order_by(to_act_on.selected_columns.expires_at.desc())).all()
        needs_action = {c.collector_id for c in due}
        ended = [c.collector_id for c in due if c.ended and c.collector_id not in listed][:200]
        valid = and_(Collector.revoked.is_(False), Collector.expires_at > current)
        items += [c for c in db.scalars(query.where(or_(valid, Collector.id.in_(ended)))) if c.id not in listed]
        reported = {row[0]: (row[1], row[2]) for row in db.execute(
            select(Asset.collector_id, func.count(Asset.id), func.max(Asset.last_seen))
            .where(Asset.tenant_id == p.tenant_id, Asset.collector_id.in_([c.id for c in items]))
            .group_by(Asset.collector_id))}
        def state(c):
            if c.revoked:
                return "revoked"
            expires = c.expires_at if c.expires_at.tzinfo else c.expires_at.replace(tzinfo=timezone.utc)
            return "expired" if expires <= current else "active"
        return {"uploads": "mtls_required" if cfg.collector_mtls_required else "isolated_development",
                "collectors": [{"id": c.id, "name": c.name, "status": state(c), "needs_action": c.id in needs_action,
                                "created_at": c.created_at, "expires_at": c.expires_at,
                                "systems": reported.get(c.id, (0, None))[0],
                                "last_report": reported.get(c.id, (0, None))[1]} for c in items]}

    @app.post("/v1/collectors/{collector_id}/revoke")
    def revoke_collector(collector_id: UUID, p: Principal = Depends(current_principal),
                         db: Session = Depends(get_db)):
        require_role(p, "admin")
        c = db.scalar(select(Collector).where(Collector.tenant_id == p.tenant_id, Collector.id == str(collector_id)))
        if not c:
            raise HTTPException(404, "Collector not found")
        c.revoked = True
        audit(db, p, "collector.revoked", c.id)
        db.commit()
        return {"revoked": True}

    @app.post("/v1/collector/assets")
    def ingest_asset(payload: AssetInput, c: Collector = Depends(collector_principal), db: Session = Depends(get_db)):
        # Savepoints preserve the tenant-scoped transaction after a competing
        # collector request wins the unique (tenant, collector, external_ref) insert.
        key = (Asset.tenant_id == c.tenant_id, Asset.collector_id == c.id,
               Asset.external_ref == payload.external_ref)
        item = db.scalar(select(Asset).where(*key))
        if item is None:
            try:
                with db.begin_nested():
                    item = Asset(tenant_id=c.tenant_id, collector_id=c.id, external_ref=payload.external_ref,
                                 category=payload.category, label=payload.label, os_family=payload.os_family)
                    db.add(item)
                    db.flush()
            except IntegrityError:
                item = db.scalar(select(Asset).where(*key))
                if item is None:
                    raise HTTPException(409, "Asset registration conflict") from None
                item.label, item.os_family, item.category, item.last_seen = (
                    payload.label, payload.os_family, payload.category, now()
                )
        else:
            item.label, item.os_family, item.category, item.last_seen = (
                payload.label, payload.os_family, payload.category, now()
            )
        db.commit()
        return {"asset_id": item.id, "recorded": True}

    @app.post("/v1/collector/events")
    def ingest_event(payload: EventInput, c: Collector = Depends(collector_principal), db: Session = Depends(get_db)):
        occurred = payload.occurred_at
        if occurred.utcoffset() is None:
            raise HTTPException(422, "occurred_at must include an offset")
        occurred = occurred.astimezone(timezone.utc)
        if occurred > now() + timedelta(minutes=5):
            raise HTTPException(422, "Event timestamp is in the future")
        key = (Event.tenant_id == c.tenant_id, Event.collector_id == c.id,
               Event.external_id == payload.external_id)
        existing = db.scalar(select(Event).where(*key))
        if existing:
            return {"event_id": existing.id, "created": False, "alert_id": None}
        event = Event(tenant_id=c.tenant_id, collector_id=c.id, external_id=payload.external_id,
                      event_type=payload.event_type, subject_ref=payload.subject_ref,
                      asset_ref=payload.asset_ref, occurred_at=occurred)
        try:
            with db.begin_nested():
                db.add(event)
                db.flush()
        except IntegrityError:
            # A simultaneous retry can insert the exact same external event
            # between SELECT and INSERT. Never emit a 500 or duplicate alert.
            existing = db.scalar(select(Event).where(*key))
            if existing is None:
                raise HTTPException(409, "Event registration conflict") from None
            return {"event_id": existing.id, "created": False, "alert_id": None}
        if payload.asset_ref:
            # An event proves that its system still reports, also between two inventory reports.
            db.execute(update(Asset).where(Asset.tenant_id == c.tenant_id, Asset.collector_id == c.id,
                                           Asset.external_ref == payload.asset_ref).values(last_seen=now()))
        a = evaluate_event(db, event)
        db.commit()
        return {"event_id": event.id, "created": True, "alert_id": a.id if a else None}


    @app.get("/v1/findings")
    def list_findings(include_open: bool = False, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        query = (select(Finding).where(Finding.tenant_id == p.tenant_id)
                 .order_by(Finding.last_seen.desc(), Finding.id.desc()))
        rows = queue_rows(db, query, Finding.status == "reported", include_open)
        names = system_names(db, p.tenant_id, rows)
        return [{"id": f.id, "title": f.title, "category": f.category, "severity": f.severity,
                 "asset_ref": f.asset_ref, "asset_label": names.get((f.collector_id, f.asset_ref)),
                 "cve_id": f.cve_id, "status": f.status,
                 "evidence_ref": f.evidence_ref, "source": "collector-reported; not verified exploitation",
                 "first_seen": f.first_seen, "last_seen": f.last_seen, "verified_by": f.verified_by}
                for f in rows]

    @app.post("/v1/collector/findings")
    def ingest_finding(payload: FindingInput, c: Collector = Depends(collector_principal), db: Session = Depends(get_db)):
        asset = db.scalar(select(Asset).where(Asset.tenant_id == c.tenant_id,
                            Asset.collector_id == c.id, Asset.external_ref == payload.asset_ref))
        if asset is None:
            raise HTTPException(422, "Finding must reference a reported asset for this collector")
        asset.last_seen = now()
        key = (Finding.tenant_id == c.tenant_id, Finding.collector_id == c.id,
               Finding.external_id == payload.external_id)
        existing = db.scalar(select(Finding).where(*key))
        created = existing is None
        if created:
            try:
                with db.begin_nested():
                    existing = Finding(tenant_id=c.tenant_id, collector_id=c.id, external_id=payload.external_id,
                                       asset_ref=payload.asset_ref, title=payload.title, category=payload.category,
                                       severity=payload.severity, cve_id=payload.cve_id, evidence_ref=payload.evidence_ref)
                    db.add(existing)
                    db.flush()
            except IntegrityError:
                existing = db.scalar(select(Finding).where(*key))
                if existing is None:
                    raise HTTPException(409, "Finding registration conflict") from None
                created = False
        if not created:
            # A concurrent report or later recurrence must keep the latest
            # evidence and reopen findings previously marked reviewed.
            existing.asset_ref, existing.title, existing.category = payload.asset_ref, payload.title, payload.category
            existing.severity, existing.cve_id, existing.evidence_ref = payload.severity, payload.cve_id, payload.evidence_ref
            existing.status, existing.verified_by, existing.resolution_note = "reported", None, None
            existing.last_seen = now()
        db.flush()
        result_id = existing.id
        db.commit()
        return {"id": result_id, "created": created, "status": "reported",
                "warning": "Collector observation is not confirmed exploitation or verified remediation"}

    @app.post("/v1/findings/{finding_id}/resolve")
    def resolve_finding(finding_id: UUID, payload: FindingResolution,
                        p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        require_role(p, "analyst")
        finding = db.scalar(select(Finding).where(Finding.tenant_id == p.tenant_id,
                                                 Finding.id == str(finding_id)))
        if finding is None:
            raise HTTPException(404, "Finding not found")
        finding.status = payload.verification
        finding.evidence_ref = payload.evidence_ref
        finding.resolution_note = payload.note
        finding.verified_by = p.subject
        audit(db, p, "finding.verified_" + payload.verification, finding.id)
        db.commit()
        return {"id": finding.id, "status": finding.status, "verified_by": p.subject}

    @app.get("/v1/remediation-proposals")
    def list_proposals(include_open: bool = False, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        query = (select(RemediationProposal).where(RemediationProposal.tenant_id == p.tenant_id)
                 .order_by(RemediationProposal.created_at.desc(), RemediationProposal.id.desc()))
        rows = queue_rows(db, query, RemediationProposal.status == "pending", include_open)
        return [{"id": r.id, "finding_id": r.finding_id, "action_type": r.action_type,
                 "action_summary": r.action_summary, "impact_summary": r.impact_summary,
                 "rollback_plan": r.rollback_plan, "requested_by": r.requested_by,
                 "approved_by": r.approved_by, "decision_note": r.decision_note,
                 "status": r.status, "execution_supported": False, "created_at": r.created_at}
                for r in rows]

    @app.post("/v1/remediation-proposals")
    def create_proposal(payload: RemediationRequest, p: Principal = Depends(current_principal),
                        db: Session = Depends(get_db)):
        require_role(p, "analyst")
        try:
            finding_id = str(UUID(payload.finding_id))
        except ValueError:
            raise HTTPException(422, "Invalid finding identifier") from None
        finding = db.scalar(select(Finding).where(Finding.id == finding_id, Finding.tenant_id == p.tenant_id))
        if finding is None:
            raise HTTPException(404, "Finding not found")
        item = RemediationProposal(tenant_id=p.tenant_id, finding_id=finding_id,
                                   action_type=payload.action_type, action_summary=payload.action_summary,
                                   impact_summary=payload.impact_summary, rollback_plan=payload.rollback_plan,
                                   requested_by=p.subject)
        db.add(item)
        db.flush()
        item_id = item.id
        audit(db, p, "remediation.proposed", item_id)
        db.commit()
        return {"id": item_id, "status": "pending", "execution_supported": False}

    @app.post("/v1/remediation-proposals/{proposal_id}/decision")
    def decide_proposal(proposal_id: UUID, payload: RemediationDecision,
                        p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        require_role(p, "owner")
        item = db.scalar(select(RemediationProposal).where(RemediationProposal.id == str(proposal_id),
                                                           RemediationProposal.tenant_id == p.tenant_id))
        if item is None:
            raise HTTPException(404, "Proposal not found")
        if item.status != "pending":
            raise HTTPException(409, "Proposal has already been decided")
        if item.requested_by == p.subject:
            raise HTTPException(403, "A separate owner must review this proposal")
        status = "approved" if payload.decision == "approve" else "rejected"
        changed = db.execute(update(RemediationProposal).where(
            RemediationProposal.id == item.id, RemediationProposal.tenant_id == p.tenant_id,
            RemediationProposal.status == "pending"
        ).values(status=status, approved_by=p.subject, decision_note=payload.note, decided_at=now()))
        if changed.rowcount != 1:
            db.rollback()
            raise HTTPException(409, "Concurrent proposal decision")
        audit(db, p, "remediation." + status, item.id)
        db.commit()
        return {"id": item.id, "status": status,
                "execution_supported": False, "detail": "No execution or deployment is triggered"}

    @app.get("/v1/compliance/readiness")
    def compliance_readiness(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        # Evidence-based engineering posture, not a legal or independent certification verdict.
        assets = db.scalar(select(func.count()).select_from(Asset).where(Asset.tenant_id == p.tenant_id))
        events = db.scalar(select(func.count()).select_from(Event).where(Event.tenant_id == p.tenant_id))
        findings = db.scalar(select(func.count()).select_from(Finding).where(Finding.tenant_id == p.tenant_id))
        proposals = db.scalar(select(func.count()).select_from(RemediationProposal).where(RemediationProposal.tenant_id == p.tenant_id))
        return {"classification": "partial technical evidence; NOT compliance/certification",
                "frameworks": ["NIST CSF 2.0", "ISO/IEC 27001", "CIS Controls"],
                "evidence": {"assets_reported": assets, "events_recorded": events,
                             "findings_reported": findings, "human_review_plans": proposals},
                "verified_control_count": 0,
                "limitations": "Counts alone do not prove implementation, effectiveness, compliance or certification"}

    @app.post("/v1/ai/agent-traces", status_code=201)
    def record_agent_span(payload: AgentSpanInput, p: Principal = Depends(current_principal),
                          db: Session = Depends(get_db)):
        # This authenticated instrumentation API accepts metadata only. It never
        # grants agent/tool execution privileges and records no tool arguments.
        require_role(p, "analyst")
        if payload.parent_span_id == payload.span_id:
            raise HTTPException(422, "A span cannot parent itself")
        item = AgentTraceSpan(tenant_id=p.tenant_id, trace_id=payload.trace_id,
                              span_id=payload.span_id, parent_span_id=payload.parent_span_id,
                              agent_ref=payload.agent_ref, phase=payload.phase,
                              outcome=payload.outcome, elapsed_us=payload.elapsed_us,
                              occurred_at=payload.occurred_at)
        try:
            with db.begin_nested():
                db.add(item)
                db.flush()
        except IntegrityError:
            raise HTTPException(409, "Agent span already recorded") from None
        audit(db, p, "ai.agent_span_recorded", payload.span_id)
        db.commit()
        return {"span_id": item.span_id, "trace_id": item.trace_id, "recorded": True}

    @app.post("/v1/collector/ai/agent-traces", status_code=201)
    def record_collector_agent_span(payload: AgentSpanInput,
                                    c: Collector = Depends(collector_principal),
                                    db: Session = Depends(get_db)):
        # Machine instrumentation reuses collector enrollment, revocation and
        # production mTLS checks. Never accept a caller-provided tenant ID.
        if payload.parent_span_id == payload.span_id:
            raise HTTPException(422, "A span cannot parent itself")
        item = AgentTraceSpan(tenant_id=c.tenant_id, trace_id=payload.trace_id,
                              span_id=payload.span_id, parent_span_id=payload.parent_span_id,
                              agent_ref=payload.agent_ref, phase=payload.phase,
                              outcome=payload.outcome, elapsed_us=payload.elapsed_us,
                              occurred_at=payload.occurred_at)
        try:
            with db.begin_nested():
                db.add(item)
                db.flush()
        except IntegrityError:
            raise HTTPException(409, "Agent span already recorded") from None
        audit(db, Principal(c.tenant_id, "collector:" + c.id, "viewer"),
              "ai.collector_span_recorded", payload.span_id)
        db.commit()
        return {"span_id": item.span_id, "trace_id": item.trace_id, "recorded": True}

    @app.get("/v1/ai/agent-traces")
    def list_agent_spans(trace_id: UUID | None = None, p: Principal = Depends(current_principal),
                         db: Session = Depends(get_db)):
        require_role(p, "analyst")
        query = select(AgentTraceSpan).where(AgentTraceSpan.tenant_id == p.tenant_id)
        if trace_id is not None:
            query = query.where(AgentTraceSpan.trace_id == str(trace_id))
        spans = db.scalars(query.order_by(AgentTraceSpan.received_at.desc()).limit(100)).all()
        return [{"trace_id": x.trace_id, "span_id": x.span_id, "parent_span_id": x.parent_span_id,
                 "agent_ref": x.agent_ref, "phase": x.phase, "outcome": x.outcome,
                 "elapsed_us": x.elapsed_us, "occurred_at": x.occurred_at,
                 "received_at": x.received_at} for x in spans]

    @app.get("/v1/ai/policy")
    def get_policy(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        block, redact, version = policy(db, p.tenant_id)
        return {"version": version, "block_injection": block, "redact_pii": redact,
                "description": "Baseline heuristic detection, not complete prompt-injection prevention"}

    @app.put("/v1/ai/policy")
    def set_policy(payload: PolicyUpdate, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        require_role(p, "admin")
        _, _, version = policy(db, p.tenant_id)
        if version != payload.expected_version:
            raise HTTPException(409, "Policy changed; reload and retry")
        if version == 0:
            db.add(GuardrailPolicy(tenant_id=p.tenant_id, version=1,
                                   block_injection=payload.block_injection, redact_pii=payload.redact_pii))
        else:
            result = db.execute(update(GuardrailPolicy).where(GuardrailPolicy.tenant_id == p.tenant_id,
                  GuardrailPolicy.version == version).values(version=version + 1,
                  block_injection=payload.block_injection, redact_pii=payload.redact_pii, updated_at=now()))
            if result.rowcount != 1:
                raise HTTPException(409, "Concurrent policy update")
        audit(db, p, "ai.policy_updated", str(version + 1))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(409, "Concurrent policy update") from None
        return {"version": version + 1}

    @app.post("/v1/ai/inspect")
    def inspect(payload: InspectRequest, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        block, redact, version = policy(db, p.tenant_id)
        result, elapsed_us = inspect_with_budget(payload.text, block_injection=block, redact_pii=redact,
                              action_type=payload.action_type)
        audit(db, p, "ai.inspected." + result.action.lower(), result.reason_code)
        db.commit()
        return {"decision": result.action, "reason_code": result.reason_code,
                "effective_text": result.effective_text, "policy_version": version,
                "guardrail_elapsed_us": elapsed_us, "guardrail_budget_us": 20_000}

    @app.post("/v1/ai/chat/completions")
    async def gateway(payload: ChatRequest, p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        if payload.stream:
            raise HTTPException(422, "Streaming gateway not implemented")
        if not cfg.upstream_url or not cfg.upstream_key or not cfg.upstream_model:
            raise HTTPException(503, "Approved AI upstream not configured")
        block, redact, version = policy(db, p.tenant_id)
        messages = []
        for m in payload.messages:
            inspected, _ = inspect_with_budget(m.content, block_injection=block, redact_pii=redact)
            if inspected.action == "Block":
                audit(db, p, "ai.gateway_blocked", inspected.reason_code)
                db.commit()
                raise HTTPException(403, "AI request blocked by " + inspected.reason_code)
            messages.append({"role": m.role, "content": inspected.effective_text})
        try:
            async with httpx.AsyncClient(timeout=20, follow_redirects=False, trust_env=False) as client:
                res = await client.post(cfg.upstream_url, headers={"Authorization": "Bearer " + cfg.upstream_key},
                                        json={"model": cfg.upstream_model, "messages": messages, "stream": False})
            res.raise_for_status()
            if len(res.content) > 1_000_000:
                raise ValueError("provider response too large")
            data = res.json()
            choices = data.get("choices")
            if not isinstance(choices, list) or not choices or not isinstance(choices[0].get("message", {}).get("content"), str):
                raise ValueError("unsupported provider response")
            if choices[0]["message"].get("tool_calls"):
                raise ValueError("tool calls disabled")
            output = sanitize_model_output(choices[0]["message"]["content"])
            if output.action == "Block":
                audit(db, p, "ai.output_blocked", output.reason_code)
                db.commit()
                raise HTTPException(403, "AI output blocked by policy")
            # Only return reviewed text. Do not return uninspected provider metadata/tool data.
            audit(db, p, "ai.gateway_completed", output.reason_code)
            db.commit()
            return {"model": cfg.upstream_model, "choices": [{"index": 0, "message": {"role": "assistant", "content": output.effective_text}}],
                    "guardrail": {"decision": output.action, "policy_version": version}}
        except HTTPException:
            raise
        except (httpx.HTTPError, ValueError, KeyError, TypeError):
            # Never echo provider error bodies (may contain prompts or credentials).
            raise HTTPException(502, "AI provider unavailable or response rejected") from None

    @app.get("/v1/audit")
    def audit_log(p: Principal = Depends(current_principal), db: Session = Depends(get_db)):
        require_role(p, "analyst")
        data = db.scalars(select(AuditEntry).where(AuditEntry.tenant_id == p.tenant_id)
                          .order_by(AuditEntry.occurred_at.desc()).limit(100)).all()
        return [{"action": e.action, "target_ref": e.target_ref, "actor_ref": e.actor_ref,
                 "occurred_at": e.occurred_at} for e in data]

    return app


# ASGI deployment entry point. No schema creation or demo seeding at startup.
# In tests create_app(settings, session_factory) uses isolated storage.
try:
    app = create_app()
except RuntimeError:
    # Import remains usable for tests. Production ASGI fails readiness if not configured.
    app = FastAPI(docs_url=None)
    @app.get("/healthz")
    def setup_required():
        return JSONResponse({"status": "not_configured"}, status_code=503)
