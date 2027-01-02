"""What collectors tell us about systems: their names, and whether they still report.

Read-only. Every query names the tenant; PostgreSQL RLS enforces the same boundary separately.
Times are compared with the API's own clock, which also stamped them on arrival.
"""
from datetime import datetime, timedelta

from sqlalchemy import and_, case, func, or_, select, text

from .detection import MAX_EVIDENCE
from .models import Asset, Collector, Event

QUIET_AFTER = timedelta(hours=24)
ENDING_WITHIN = timedelta(days=2)
DROPPED_AFTER = timedelta(days=7)  # Counted from the end of a collector that never reported a system.
NAMED = 3  # A summary names this many; its count always covers all of them.


def _entries(session, tenant_id: str, at: datetime):
    """Every system entry with its collector, and every collector that never reported a system.

    Collectors live for days, so a computer that is enrolled again and again leaves many entries
    with the same code and name. Only the newest speaks for the computer; older ones are "replaced".

    Revoking is how an administrator retires a computer, and its collector that ends last decides.
    A computer stays watched while a collector that is not revoked is still valid, ends last or sent
    the newest report; otherwise it is "unwatched". A collector that merely ended excuses no silence.

    Window functions read the tenant's entries once, however often its computers were enrolled.
    """
    if session.get_bind().dialect.name == "postgresql":
        # Until the end of this transaction. Where statistics are missing, PostgreSQL expects a few
        # rows and compares every entry with every collector: seconds instead of milliseconds.
        session.execute(text("SET LOCAL enable_nestloop = off"))
    computer = (Asset.external_ref, Asset.label)
    kept = Collector.revoked.is_(False)
    kept_end = func.max(case((kept, Collector.expires_at))).over(partition_by=computer)
    watched = or_(kept_end > at,
                  kept_end == func.max(Collector.expires_at).over(partition_by=computer),
                  func.max(case((kept, Asset.last_seen))).over(partition_by=computer)
                  == func.max(Asset.last_seen).over(partition_by=computer))
    place = func.row_number().over(partition_by=computer, order_by=(Asset.last_seen.desc(), Asset.id.desc()))
    return (select(Asset.id, Asset.label, Asset.category, Asset.os_family, Asset.external_ref, Asset.last_seen,
                   case((place > 1, "replaced"),
                        (watched, case((Asset.last_seen < at - QUIET_AFTER, "quiet"), else_="reporting")),
                        else_="unwatched").label("state"),
                   Collector.id.label("collector_id"), Collector.name, Collector.expires_at,
                   # Only the last of a computer's collectors needs a person; the others were replaced.
                   # One that never reported a system, such as an AI agent's, leaves none unwatched: it drops out.
                   case((and_(kept, or_(and_(Asset.id.is_(None), Collector.expires_at > at - DROPPED_AFTER),
                                        and_(Asset.id.is_not(None), watched, Collector.expires_at == kept_end))), 1),
                        else_=0).label("needed"))
            .select_from(Collector)
            .outerjoin(Asset, and_(Asset.tenant_id == Collector.tenant_id, Asset.collector_id == Collector.id))
            .where(Collector.tenant_id == tenant_id).subquery())


def _first_of_each(session, rows, group, *order):
    """The first few rows of each group, and the size of each group, from one result."""
    ranked = select(rows, func.count().over(partition_by=group).label("total"),
                    func.row_number().over(partition_by=group, order_by=order).label("place")).subquery()
    return session.execute(select(ranked).where(ranked.c.place <= NAMED).order_by(ranked.c.place)).all()


def _summary(rows, describe):
    return {"count": rows[0].total if rows else 0, "latest": [describe(row) for row in rows]}


def systems_with_state(session, tenant_id: str, at: datetime):
    """Select every system entry, newest first; "state" is reporting, quiet, replaced or unwatched."""
    entry = _entries(session, tenant_id, at).c
    return (select(entry.id, entry.label, entry.category, entry.os_family, entry.external_ref, entry.last_seen,
                   entry.state)
            .where(entry.id.is_not(None)).order_by(entry.last_seen.desc(), entry.id.desc()))


def reporting_summary(session, tenant_id: str, at: datetime):
    """How many systems are known and how many reported lately, and which ones have gone quiet."""
    query = systems_with_state(session, tenant_id, at).order_by(None)
    systems = query.where(query.selected_columns.state != "replaced").subquery()
    rows = _first_of_each(session, systems, systems.c.state, systems.c.last_seen.desc(), systems.c.id.desc())
    counts = {row.state: row.total for row in rows}
    return {"systems": sum(counts.values()), "systems_reporting": counts.get("reporting", 0),
            "quiet_systems": _summary([row for row in rows if row.state == "quiet"], lambda row: {
                "asset_ref": row.external_ref, "asset_label": row.label, "last_seen": row.last_seen})}


def collectors_to_act_on(session, tenant_id: str, at: datetime):
    """Select the collectors that ended, or end within two days, and still need a person.

    Left out are revoked collectors, those whose systems were all retired or taken over by a collector
    that ends later and is not revoked, and those that ended a week ago without ever reporting a system.
    """
    entry = _entries(session, tenant_id, at).c
    return (select(entry.collector_id, entry.name, entry.expires_at, func.max(entry.last_seen).label("last_report"),
                   (entry.expires_at <= at).label("ended"))
            .where(entry.expires_at <= at + ENDING_WITHIN)
            .group_by(entry.collector_id, entry.name, entry.expires_at)
            .having(func.max(entry.needed) == 1))


def ending_collectors(session, tenant_id: str, at: datetime):
    """How many collectors need a person, and which ones, for those that ended and those that end soon."""
    due = collectors_to_act_on(session, tenant_id, at).subquery()
    # The latest to have ended first, but the next to end first.
    rows = _first_of_each(session, due, due.c.ended, case((due.c.ended, due.c.expires_at)).desc(),
                          due.c.expires_at, due.c.collector_id)

    def summary(ended):
        return _summary([row for row in rows if bool(row.ended) is ended], lambda row: {
            "id": row.collector_id, "name": row.name, "expires_at": row.expires_at, "last_report": row.last_report})

    return {"ended": summary(True), "ending": summary(False)}


def system_names(session, tenant_id: str, rows):
    """{(collector_id, asset_ref): name} for events or findings, as their own collector reported it."""
    refs = {row.asset_ref for row in rows if row.asset_ref}
    if not refs:
        return {}
    return {(collector_id, ref): label for collector_id, ref, label in session.execute(
        select(Asset.collector_id, Asset.external_ref, Asset.label)
        .where(Asset.tenant_id == tenant_id, Asset.external_ref.in_(refs)))}


def systems_behind(session, tenant_id: str, alerts):
    """For each alert ID: the systems its evidence came from, and whether some events name none.

    Evidence is limited. Once each event comes from a different computer, there may be more
    computers than the alert can name.
    """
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
            "systems_limited": len({(e.collector_id, e.asset_ref) for e in evidence if e}) >= MAX_EVIDENCE,
            "unnamed_events": not evidence or any(not e or not e.asset_ref for e in evidence)}
    return result
