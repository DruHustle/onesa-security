"""What collectors tell us about systems: their names, and whether they still report.

Read-only. Every query names the tenant; PostgreSQL RLS enforces the same boundary separately.
Times are compared with the API's own clock, which also stamped them on arrival.
"""
from datetime import datetime, timedelta

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import aliased

from .models import Asset, Collector, Event

QUIET_AFTER = timedelta(hours=24)
ENDING_WITHIN = timedelta(days=2)
NAMED = 3  # A summary names this many; its count always covers all of them.


def systems_with_state(tenant_id: str, at: datetime):
    """Select (Asset, state), state being "reporting", "quiet", "replaced" or "unwatched".

    A computer that is enrolled again gets a second row with the same code and name. Only the
    newest of them speaks for it; the others are "replaced". A system is "unwatched" once every
    collector that reported it was revoked: revoking is how an administrator retires it. A
    collector that merely ended does not excuse silence.
    """
    system = (select(Asset.external_ref, Asset.label, func.max(Asset.last_seen).label("last_report"),
                     func.min(case((Collector.revoked.is_(True), 1), else_=0)).label("unwatched"))
              .join(Collector, and_(Collector.tenant_id == Asset.tenant_id, Collector.id == Asset.collector_id))
              .where(Asset.tenant_id == tenant_id)
              .group_by(Asset.external_ref, Asset.label).subquery())
    state = case((Asset.last_seen < system.c.last_report, "replaced"),
                 (system.c.unwatched == 1, "unwatched"),
                 (Asset.last_seen < at - QUIET_AFTER, "quiet"),
                 else_="reporting").label("state")
    query = (select(Asset, state)
             .join(system, and_(system.c.external_ref == Asset.external_ref, system.c.label == Asset.label))
             .where(Asset.tenant_id == tenant_id)
             .order_by(Asset.last_seen.desc(), Asset.id.desc()))
    return query, state


def named_summary(count: int, latest: list):
    # A report can arrive between counting and naming; never count what can no longer be named.
    return {"count": max(count, len(latest)) if latest else 0, "latest": latest}


def reporting_summary(session, tenant_id: str, at: datetime):
    """How many systems reported lately, and which ones have gone quiet."""
    query, state = systems_with_state(tenant_id, at)
    rows = query.with_only_columns(Asset.id, state).order_by(None).subquery()
    counts = dict(session.execute(select(rows.c.state, func.count()).group_by(rows.c.state)).all())
    quiet = session.scalars(query.where(state == "quiet").limit(NAMED)).all()
    return {"systems_reporting": counts.get("reporting", 0),
            "quiet_systems": named_summary(counts.get("quiet", 0), [
                {"asset_ref": a.external_ref, "asset_label": a.label, "last_seen": a.last_seen} for a in quiet])}


def ending_collectors(session, tenant_id: str, at: datetime):
    """Collectors that ended, or end within two days, and still need a person.

    Revoked ones are retired. One is replaced, and left out, when a collector that ends later and
    is not revoked has reported every one of its systems.
    """
    other, other_asset = aliased(Collector), aliased(Asset)
    own = and_(Asset.tenant_id == tenant_id, Asset.collector_id == Collector.id)
    taken_over = (select(other_asset.id)
                  .join(other, and_(other.tenant_id == other_asset.tenant_id, other.id == other_asset.collector_id))
                  .where(other_asset.tenant_id == tenant_id, other_asset.external_ref == Asset.external_ref,
                         other_asset.label == Asset.label, other.revoked.is_(False),
                         other.expires_at > Collector.expires_at)
                  .correlate(Asset, Collector).exists())
    any_system = select(Asset.id).where(own).correlate(Collector).exists()
    still_needed = select(Asset.id).where(own, ~taken_over).correlate(Collector).exists()
    last_report = select(func.max(Asset.last_seen)).where(own).correlate(Collector).scalar_subquery()
    due = (select(Collector, last_report.label("last_report"))
           .where(Collector.tenant_id == tenant_id, Collector.revoked.is_(False), or_(~any_system, still_needed)))

    def summary(condition, order):
        query = due.where(condition)
        count = session.scalar(select(func.count()).select_from(query.with_only_columns(Collector.id).subquery()))
        latest = session.execute(query.order_by(order, Collector.id).limit(NAMED)).all()
        return named_summary(count, [{"id": c.id, "name": c.name, "expires_at": c.expires_at,
                                      "last_report": reported} for c, reported in latest])

    return {"ended": summary(Collector.expires_at <= at, Collector.expires_at.desc()),
            "ending": summary(and_(Collector.expires_at > at, Collector.expires_at <= at + ENDING_WITHIN),
                              Collector.expires_at)}


def system_names(session, tenant_id: str, rows):
    """{(collector_id, asset_ref): name} for events or findings, as their own collector reported it."""
    refs = {row.asset_ref for row in rows if row.asset_ref}
    if not refs:
        return {}
    return {(collector_id, ref): label for collector_id, ref, label in session.execute(
        select(Asset.collector_id, Asset.external_ref, Asset.label)
        .where(Asset.tenant_id == tenant_id, Asset.external_ref.in_(refs)))}


def systems_behind(session, tenant_id: str, alerts):
    """For each alert ID: every system its evidence events came from, and whether some events name none."""
    wanted = {event_id for alert in alerts for event_id in alert.event_ids}
    events = {event.id: event for event in session.execute(
        select(Event.id, Event.collector_id, Event.asset_ref)
        .where(Event.tenant_id == tenant_id, Event.id.in_(wanted)))} if wanted else {}
    names = system_names(session, tenant_id, events.values())
    result = {}
    for alert in alerts:
        evidence = [events.get(event_id) for event_id in alert.event_ids]
        systems = {(e.asset_ref, names.get((e.collector_id, e.asset_ref))) for e in evidence if e and e.asset_ref}
        result[alert.id] = {
            "systems": [{"asset_ref": ref, "asset_label": label}
                        for ref, label in sorted(systems, key=lambda s: ((s[1] or s[0]).lower(), s[0]))],
            "unnamed_events": not evidence or any(not e or not e.asset_ref for e in evidence)}
    return result
