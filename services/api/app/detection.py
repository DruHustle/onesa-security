from datetime import timedelta
from sqlalchemy import func, select, text
from .models import Alert, Event

WINDOW = timedelta(minutes=5)
MAX_EVIDENCE = 30


def keep_evidence(session, tenant_id: str, event_ids: list[str]) -> list[str]:
    """The newest evidence, but always the newest event from every computer.

    The sign-in rule counts one user name across all computers of the tenant. Without this, a
    long burst on one computer would push the others out of the alert.
    """
    if len(event_ids) <= MAX_EVIDENCE:
        return event_ids
    source = {row.id: (row.collector_id, row.asset_ref) for row in session.execute(
        select(Event.id, Event.collector_id, Event.asset_ref)
        .where(Event.tenant_id == tenant_id, Event.id.in_(event_ids)))}
    newest_per_computer = {}
    for event_id in reversed(event_ids):
        newest_per_computer.setdefault(source.get(event_id), event_id)
    keep = set(list(newest_per_computer.values())[:MAX_EVIDENCE])
    for event_id in reversed(event_ids):
        if len(keep) == MAX_EVIDENCE:
            break
        keep.add(event_id)
    return [event_id for event_id in event_ids if event_id in keep]


def one_at_a_time(session, tenant_id: str, rule: str, subject: str):
    """Reports that belong to the same alert wait for each other until they are stored.

    Computers that report at the same moment cannot see each other's unfinished events. Without
    this, several of them could raise the same alert, or none of them any. SQLite serves tests only.
    """
    if session.get_bind().dialect.name == "postgresql":
        session.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                        {"key": f"{tenant_id}|{rule}|{subject}"})


def failures_near(event: Event, *columns):
    return select(*columns).where(
        Event.tenant_id == event.tenant_id, Event.subject_ref == event.subject_ref,
        Event.event_type == "auth.failure",
        Event.occurred_at.between(event.occurred_at - WINDOW, event.occurred_at + WINDOW))


def counted_failures(session, event: Event) -> tuple[bool, list[str]]:
    """Whether this failure raises an alert, and the evidence if it is one of 3 within the window.

    Only failures up to this one can raise an alert. But computers upload at different times, so
    this one can also have happened before others that are stored already: then an open alert that
    names their computers must name this one's too.
    """
    other = failures_near(event, Event.id, Event.occurred_at).where(Event.id != event.id)
    before = session.execute(other.where(Event.occurred_at <= event.occurred_at)
                             .order_by(Event.occurred_at.desc()).limit(2)).all()
    after = session.execute(other.where(Event.occurred_at > event.occurred_at)
                            .order_by(Event.occurred_at).limit(2)).all()
    runs = [before, after, [*before[:1], *after[:1]]]
    runs = [run for run in runs if len(run) == 2 and abs(run[1].occurred_at - run[0].occurred_at) <= WINDOW]
    counted = sorted({row for run in runs for row in run}, key=lambda row: row.occurred_at)
    return len(before) == 2, [*(row.id for row in counted), event.id] if counted else []


def computers_near(session, event: Event) -> list[str]:
    """The newest failure from every computer within the window, oldest first.

    A new alert takes them in, because some can have been stored without raising it.
    """
    place = func.row_number().over(partition_by=(Event.collector_id, Event.asset_ref),
                                   order_by=Event.occurred_at.desc())
    near = failures_near(event, Event.id, Event.occurred_at, place.label("place")).subquery()
    return session.scalars(select(near.c.id).where(near.c.place == 1)
                           .order_by(near.c.occurred_at.desc()).limit(MAX_EVIDENCE)).all()[::-1]


def evaluate_event(session, event: Event) -> Alert | None:
    if event.event_type in ("iam.privilege_change", "endpoint.persistence"):
        rule = "ONESA-PRIV-001" if event.event_type == "iam.privilege_change" else "ONESA-PERSIST-001"
        severity = "high"
        reason = "A monitored privilege change was reported" if rule == "ONESA-PRIV-001" else "An endpoint persistence event was reported"
    elif event.event_type == "auth.failure":
        rule = "ONESA-AUTH-003"
        severity = "medium"
        reason = "At least 3 failed sign-in events for the same subject within 5 minutes"
    else:
        return None
    one_at_a_time(session, event.tenant_id, rule, event.subject_ref)
    raises, events = True, [event.id]
    if rule == "ONESA-AUTH-003":
        # No event-type inference from raw untrusted logs; only normalized collector records.
        raises, events = counted_failures(session, event)
        if not events:
            return None
    existing = session.scalar(select(Alert).where(
        Alert.tenant_id == event.tenant_id, Alert.rule_id == rule,
        Alert.subject_ref == event.subject_ref, Alert.status != "closed",
    ))
    if existing:
        existing.event_ids = keep_evidence(session, event.tenant_id,
                                           list(dict.fromkeys([*existing.event_ids, *events])))
        return existing
    if not raises:
        return None
    if rule == "ONESA-AUTH-003":
        events = keep_evidence(session, event.tenant_id,
                               list(dict.fromkeys([*computers_near(session, event), *events])))
    alert = Alert(tenant_id=event.tenant_id, rule_id=rule,
                  title={"ONESA-PRIV-001": "Privilege change reported", "ONESA-PERSIST-001": "Persistence activity reported",
                         "ONESA-AUTH-003": "Repeated authentication failures"}[rule],
                  severity=severity, subject_ref=event.subject_ref,
                  explanation=reason + "; investigate source telemetry before confirming compromise.", event_ids=events)
    session.add(alert)
    session.flush()
    return alert
