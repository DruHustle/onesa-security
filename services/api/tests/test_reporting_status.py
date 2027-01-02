"""Silence is reported as silence: quiet systems for everyone, ending collectors for administrators."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from conftest import event
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.models import Asset, Collector

WEB = {"external_ref": "linux-web1", "category": "server", "label": "web-1", "os_family": "linux"}


@contextmanager
def database(client):
    engine = create_engine(client.app.state.settings.database_url)
    try:
        with Session(engine) as db, db.begin():
            yield db
    finally:
        engine.dispose()


def enroll(client, headers, name, *assets):
    made = client.post("/v1/collectors", headers=headers, json={"name": name}).json()
    as_collector = {"Authorization": "Collector " + made["credential"]}
    for asset in assets:
        assert client.post("/v1/collector/assets", headers=as_collector, json=asset).status_code == 200
    return made["collector_id"], as_collector


def age(client, collector_id, *, silent=None, ends_in=None):
    """Move a collector's last reports into the past, or its end, since a test cannot wait a day."""
    at = datetime.now(timezone.utc)
    with database(client) as db:
        if silent is not None:
            for asset in db.scalars(select(Asset).where(Asset.collector_id == collector_id)):
                asset.last_seen = at - silent
        if ends_in is not None:
            db.get(Collector, collector_id).expires_at = at + ends_in


def status(client, headers):
    response = client.get("/v1/reporting-status", headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def states(client, headers):
    return [(a["label"], a["state"]) for a in client.get("/v1/assets", headers=headers).json()]


def revoke(client, headers, collector_id):
    assert client.post(f"/v1/collectors/{collector_id}/revoke", headers=headers).status_code == 200


def names(summary):
    return [collector["name"] for collector in summary["latest"]]


def test_a_system_is_quiet_after_more_than_a_day(harness):
    client, auth, _, org_b = harness
    assert status(client, auth())["quiet_systems"] == {"count": 0, "latest": []}
    assert status(client, auth())["systems_reporting"] == 0

    collector, as_collector = enroll(client, auth(), "Web servers", WEB)
    age(client, collector, silent=timedelta(hours=23))
    assert status(client, auth())["systems_reporting"] == 1
    assert states(client, auth()) == [("web-1", "reporting")]

    age(client, collector, silent=timedelta(hours=25))
    for member in ("viewer-A", "analyst-A", "owner-A"):
        seen = status(client, auth(member))
        assert seen["systems_reporting"] == 0 and seen["quiet_systems"]["count"] == 1
        assert [(s["asset_label"], s["asset_ref"]) for s in seen["quiet_systems"]["latest"]] == [("web-1", "linux-web1")]
    assert states(client, auth("viewer-A")) == [("web-1", "quiet")]
    # Another organization learns nothing about it.
    other = status(client, auth("owner-B", org_b))
    assert other["quiet_systems"]["count"] == other["systems_reporting"] == 0
    assert client.get("/v1/reporting-status", headers=auth("owner-B")).status_code == 403
    assert client.get("/v1/reporting-status").status_code == 401

    assert client.post("/v1/collector/assets", headers=as_collector, json=WEB).status_code == 200
    assert status(client, auth())["quiet_systems"]["count"] == 0


def test_events_and_weaknesses_also_prove_that_a_system_reports(harness):
    client, auth, _, _ = harness
    collector, as_collector = enroll(client, auth(), "Web servers", WEB)
    finding = {"external_id": "ssh-root-0001", "asset_ref": "linux-web1", "title": "SSH permits root login",
               "category": "configuration", "severity": "high", "evidence_ref": "audit-check-0001"}
    for path, body in (("events", {**event("event-0001"), "asset_ref": "linux-web1"}), ("findings", finding)):
        age(client, collector, silent=timedelta(days=3))
        assert client.post("/v1/collector/" + path, headers=as_collector, json=body).status_code == 200
        assert states(client, auth()) == [("web-1", "reporting")]
    # An event about another system says nothing about this one.
    age(client, collector, silent=timedelta(days=3))
    client.post("/v1/collector/events", headers=as_collector, json={**event("event-0002"), "asset_ref": "linux-web2"})
    client.post("/v1/collector/events", headers=as_collector, json=event("event-0003"))
    assert states(client, auth()) == [("web-1", "quiet")]


def test_many_quiet_systems_are_counted_but_only_three_are_named(harness):
    client, auth, _, _ = harness
    collector, _ = enroll(client, auth(), "Web servers",
                          *({**WEB, "external_ref": f"linux-web{i}", "label": f"web-{i}"} for i in range(5)))
    age(client, collector, silent=timedelta(days=2))
    seen = status(client, auth())
    assert seen["quiet_systems"]["count"] == seen["systems"] == 5 and len(seen["quiet_systems"]["latest"]) == 3


def test_revoking_retires_a_system_but_an_ended_collector_does_not(harness):
    client, auth, _, _ = harness
    collector, _ = enroll(client, auth(), "Web servers", WEB)
    age(client, collector, silent=timedelta(days=30), ends_in=timedelta(days=-25))
    seen = status(client, auth())
    assert seen["quiet_systems"]["count"] == 1 and seen["collectors"]["ended"]["count"] == 1

    revoke(client, auth(), collector)
    seen = status(client, auth())
    assert seen["quiet_systems"]["count"] == seen["systems_reporting"] == 0
    assert seen["collectors"]["ended"]["count"] == 0
    assert seen["systems"] == 1, "a retired system is still one that reported"
    assert states(client, auth()) == [("web-1", "unwatched")]


def test_a_computer_enrolled_again_is_one_system(harness):
    client, auth, _, _ = harness
    old, _ = enroll(client, auth(), "Web servers 2026", WEB)
    age(client, old, silent=timedelta(days=3), ends_in=timedelta(days=-3))
    new, _ = enroll(client, auth(), "Web servers 2027", WEB)
    seen = status(client, auth())
    assert seen["systems_reporting"] == 1 and seen["quiet_systems"]["count"] == 0
    assert seen["collectors"]["ended"]["count"] == 0, "the newer collector took over"
    assert states(client, auth()) == [("web-1", "reporting"), ("web-1", "replaced")]

    # If the newer collector falls silent too, that is one quiet system, not two.
    age(client, new, silent=timedelta(days=2))
    seen = status(client, auth())
    assert seen["quiet_systems"]["count"] == seen["systems"] == 1


def weekly(client, headers, weeks):
    """One computer whose collector was renewed every week; the last one ended a day ago. Oldest first."""
    collectors = []
    for ago in reversed(range(weeks)):
        collector, as_collector = enroll(client, headers, f"Week {weeks - ago}", WEB)
        age(client, collector, silent=timedelta(days=1 + 7 * ago, hours=1), ends_in=-timedelta(days=1 + 7 * ago))
        collectors.append(collector)
    return collectors


def test_one_revoke_retires_a_computer_that_was_renewed_every_week(harness):
    client, auth, _, _ = harness
    collectors = weekly(client, auth(), 5)
    seen = status(client, auth())
    assert seen["systems"] == seen["quiet_systems"]["count"] == 1
    assert seen["collectors"]["ended"]["count"] == 1 and names(seen["collectors"]["ended"]) == ["Week 5"]

    # An older collector was replaced, so revoking it retires nothing.
    revoke(client, auth(), collectors[1])
    seen = status(client, auth())
    assert seen["quiet_systems"]["count"] == 1 and names(seen["collectors"]["ended"]) == ["Week 5"]

    revoke(client, auth(), collectors[4])
    seen = status(client, auth())
    assert seen["quiet_systems"]["count"] == 0
    assert seen["collectors"]["ended"] == {"count": 0, "latest": []}, "no older collector comes back"
    assert states(client, auth()) == [("web-1", "unwatched")] + [("web-1", "replaced")] * 4

    # Enrolled again, it is watched again.
    again, _ = enroll(client, auth(), "Back in use", WEB)
    assert states(client, auth())[0] == ("web-1", "reporting")
    age(client, again, silent=timedelta(days=2), ends_in=timedelta(hours=-1))
    seen = status(client, auth())
    assert seen["quiet_systems"]["count"] == 1 and names(seen["collectors"]["ended"]) == ["Back in use"]


def test_revoking_hides_no_silence_while_another_collector_still_watches(harness):
    client, auth, _, _ = harness
    old, _ = enroll(client, auth(), "Older", WEB)
    new, _ = enroll(client, auth(), "Newer", WEB)
    age(client, old, silent=timedelta(days=3), ends_in=timedelta(hours=30))
    age(client, new, silent=timedelta(days=2), ends_in=timedelta(days=5))
    revoke(client, auth(), new)
    seen = status(client, auth())
    assert seen["quiet_systems"]["count"] == 1 and names(seen["collectors"]["ending"]) == ["Older"]
    # When the older one has ended as well, the collector that ends last decides, and it is revoked.
    age(client, old, ends_in=timedelta(hours=-1))
    seen = status(client, auth())
    assert seen["quiet_systems"]["count"] == seen["collectors"]["ended"]["count"] == 0


def test_revoking_a_leaked_credential_does_not_excuse_the_collector_that_took_over(harness):
    client, auth, _, _ = harness
    leaked, _ = enroll(client, auth(), "Leaked", WEB)
    revoke(client, auth(), leaked)
    # Its replacement was valid for a shorter time, but it sent the newest reports before it ended.
    after, _ = enroll(client, auth(), "Replacement", WEB)
    age(client, leaked, silent=timedelta(days=4), ends_in=timedelta(days=3))
    age(client, after, silent=timedelta(days=2), ends_in=timedelta(days=-2))
    seen = status(client, auth())
    assert seen["quiet_systems"]["count"] == 1 and names(seen["collectors"]["ended"]) == ["Replacement"]
    # Nor does the revoked one excuse a collector that ends last, even if that one reported less.
    age(client, after, silent=timedelta(days=5), ends_in=timedelta(days=-2))
    age(client, leaked, ends_in=timedelta(days=-3))
    assert status(client, auth())["quiet_systems"]["count"] == 1
    revoke(client, auth(), after)
    seen = status(client, auth())
    assert seen["quiet_systems"]["count"] == seen["collectors"]["ended"]["count"] == 0


def test_a_copied_computer_cannot_hide_a_silent_one(harness):
    client, auth, _, _ = harness
    # Cloned virtual machines can share the same code; the name still tells them apart.
    silent, _ = enroll(client, auth(), "First copy", WEB)
    enroll(client, auth(), "Second copy", {**WEB, "label": "web-2"})
    age(client, silent, silent=timedelta(days=2))
    seen = status(client, auth())
    assert [s["asset_label"] for s in seen["quiet_systems"]["latest"]] == ["web-1"] and seen["systems_reporting"] == 1
    assert seen["systems"] == 2


def test_only_administrators_are_told_about_ending_collectors(harness):
    client, auth, _, org_b = harness
    ended, _ = enroll(client, auth(), "Ended", WEB)
    soon, _ = enroll(client, auth(), "Ends soon", {**WEB, "external_ref": "linux-web2", "label": "web-2"})
    unused, _ = enroll(client, auth(), "Never used")
    last_week, _ = enroll(client, auth(), "Ended last week")
    enroll(client, auth(), "Fresh", {**WEB, "external_ref": "linux-web3", "label": "web-3"})
    revoked, _ = enroll(client, auth(), "Revoked")
    client.post(f"/v1/collectors/{revoked}/revoke", headers=auth())
    enroll(client, auth("owner-B", org_b), "Other organization")
    age(client, last_week, ends_in=timedelta(days=-6))
    age(client, ended, ends_in=timedelta(minutes=-1))
    age(client, soon, ends_in=timedelta(hours=47))
    age(client, unused, ends_in=timedelta(hours=1))
    age(client, revoked, ends_in=timedelta(days=-1))

    # Reading needs the role, not a fresh factor, as in the collector list.
    seen = status(client, auth(mfa_age=3600))["collectors"]
    assert [(c["name"], c["last_report"] is None) for c in seen["ended"]["latest"]] == [("Ended", False), ("Ended last week", True)]
    assert [(c["name"], c["last_report"] is None) for c in seen["ending"]["latest"]] == [("Never used", True), ("Ends soon", False)]
    assert seen["ended"]["count"] == seen["ending"]["count"] == 2
    for member in ("viewer-A", "analyst-A"):
        response = client.get("/v1/reporting-status", headers=auth(member))
        assert response.json()["collectors"] is None and "Ends soon" not in response.text


def test_a_collector_that_never_reported_a_system_is_mentioned_for_a_week(harness):
    client, auth, _, _ = harness

    def marked():
        listed = client.get("/v1/collectors", headers=auth()).json()["collectors"]
        return [c["name"] for c in listed if c["needs_action"]]

    # The collector of an AI agent sends only the agent's steps. It was renewed every week.
    agent = {}
    for week in range(1, 7):
        agent[week], as_collector = enroll(client, auth(), f"Agent, week {week}")
        step = {"trace_id": str(uuid4()), "span_id": str(uuid4()), "agent_ref": "support-agent", "phase": "planning",
                "outcome": "success", "elapsed_us": 1530, "occurred_at": datetime.now(timezone.utc).isoformat()}
        assert client.post("/v1/collector/ai/agent-traces", headers=as_collector, json=step).status_code == 201
        age(client, agent[week], ends_in=timedelta(days=5 - 7 * (6 - week)))
    seen = status(client, auth())["collectors"]
    assert seen["ended"]["count"] == 1 and names(seen["ended"]) == marked() == ["Agent, week 5"]
    assert seen["ending"]["count"] == 0

    age(client, agent[5], ends_in=timedelta(minutes=1) - timedelta(days=7))
    assert names(status(client, auth())["collectors"]["ended"]) == marked() == ["Agent, week 5"]
    age(client, agent[5], ends_in=-timedelta(days=7, minutes=1))
    assert status(client, auth())["collectors"]["ended"]["count"] == 0 and marked() == []
    # Nor does the last one stay, when the agent is no longer used.
    age(client, agent[6], ends_in=timedelta(days=-8))
    assert status(client, auth())["collectors"]["ended"]["count"] == 0 and marked() == []

    # A system that fell silent stays mentioned, however long ago its collector ended.
    web, _ = enroll(client, auth(), "Web servers", WEB)
    age(client, web, silent=timedelta(days=90), ends_in=timedelta(days=-85))
    seen = status(client, auth())
    assert seen["quiet_systems"]["count"] == 1 and names(seen["collectors"]["ended"]) == marked() == ["Web servers"]


def test_collectors_that_can_need_a_revoke_are_listed_however_many_newer_ones_exist(harness):
    client, auth, org_a, org_b = harness
    at = datetime.now(timezone.utc)

    def add(db, name, system=None, org=org_a, *, made, **more):
        """A collector, and the system it reported until it ended."""
        ends = at - made + timedelta(days=7)
        collector = Collector(tenant_id=org, name=name, token_digest=uuid4().hex * 2, created_at=at - made,
                              expires_at=ends, **more)
        db.add(collector)
        db.flush()
        if system:
            db.add(Asset(tenant_id=org, collector_id=collector.id, external_ref="linux-" + system, category="server",
                         label=system, last_seen=min(at, ends)))

    def listed(org=org_a, member="owner-A"):
        response = client.get("/v1/collectors", headers=auth(member, org))
        assert response.status_code == 200
        return response.json()["collectors"]

    def due():
        return [c["name"] for c in listed() if c["needs_action"]]

    with database(client) as db:
        # printer-1 was scrapped four weeks ago, after its collector had been renewed once.
        add(db, "Printer", "printer-1", made=timedelta(weeks=6))
        add(db, "Printer, renewed", "printer-1", made=timedelta(weeks=5))
        add(db, "Never used", made=timedelta(days=13))
        add(db, "Revoked", made=timedelta(days=4), revoked=True)
        add(db, "Ends soon", made=timedelta(days=6))
        add(db, "Still valid", "scanner-1", made=timedelta(days=3))
        add(db, "Other organization", org=org_b, made=timedelta(days=3))
        for i in range(210):
            add(db, f"Newer {i}", made=timedelta(minutes=i), revoked=i >= 205)
    # The newest 200 stay first. Then come all older ones that are valid, and those the overview counts.
    assert [c["name"] for c in listed()] == [f"Newer {i}" for i in range(205)] + [
        "Still valid", "Ends soon", "Never used", "Printer, renewed"]
    assert sum(c["status"] == "active" for c in listed()) == 207
    assert due() == ["Ends soon", "Never used", "Printer, renewed"]
    printer = next(c for c in listed() if c["name"] == "Printer, renewed")
    assert printer["status"] == "expired" and printer["systems"] == 1 and printer["last_report"] is not None
    overview = status(client, auth())["collectors"]
    assert names(overview["ended"]) + names(overview["ending"]) == ["Never used", "Printer, renewed", "Ends soon"]
    assert [c["name"] for c in listed(org_b, "owner-B")] == ["Other organization"]

    revoke(client, auth(), printer["id"])
    assert due() == ["Ends soon", "Never used"]
    assert status(client, auth())["quiet_systems"]["count"] == 0
    revoke(client, auth(), next(c["id"] for c in listed() if c["name"] == "Still valid"))
    assert "Still valid" not in [c["name"] for c in listed()]

    # Very many that ended are listed in turns, the last to end first, so that revoking some brings up the rest.
    with database(client) as db:
        for i in range(200):
            add(db, f"Scrapped {i}", f"scrapped-{i}", made=timedelta(weeks=9, hours=i))
    assert len(listed()) == 206 + 200 and due()[-1] == "Scrapped 198"
    revoke(client, auth(), next(c["id"] for c in listed() if c["name"] == "Never used"))
    assert len(listed()) == 206 + 200 and due()[-1] == "Scrapped 199"


def test_a_collector_is_replaced_only_when_all_its_systems_moved(harness):
    client, auth, _, _ = harness
    second = {**WEB, "external_ref": "linux-web2", "label": "web-2"}
    old, _ = enroll(client, auth(), "Both servers", WEB, second)
    age(client, old, ends_in=timedelta(hours=5))
    enroll(client, auth(), "First server", WEB)
    assert [c["name"] for c in status(client, auth())["collectors"]["ending"]["latest"]] == ["Both servers"]
    enroll(client, auth(), "Second server", second)
    assert status(client, auth())["collectors"]["ending"]["count"] == 0


def test_the_same_computer_in_two_organizations_stays_separate(harness):
    client, auth, _, org_b = harness
    # SQLite has no row level security, so this proves the tenant filter of every query on its own.
    ours, _ = enroll(client, auth(), "Ours", WEB)
    theirs, _ = enroll(client, auth("owner-B", org_b), "Theirs", WEB)
    age(client, ours, silent=timedelta(days=3), ends_in=timedelta(days=-1))
    age(client, theirs, silent=timedelta(hours=1), ends_in=timedelta(days=5))
    seen = status(client, auth())
    assert seen["quiet_systems"]["count"] == 1 and seen["systems_reporting"] == 0, "their report does not count for us"
    assert [c["name"] for c in seen["collectors"]["ended"]["latest"]] == ["Ours"], "their collector does not replace ours"
    assert states(client, auth()) == [("web-1", "quiet")]

    other = status(client, auth("owner-B", org_b))
    assert other["quiet_systems"]["count"] == 0 and other["systems_reporting"] == 1
    assert other["collectors"]["ended"]["count"] == other["collectors"]["ending"]["count"] == 0
    assert states(client, auth("owner-B", org_b)) == [("web-1", "reporting")]
    assert seen["systems"] == other["systems"] == 1

    # Their revoke, of a collector that ends later than ours, does not retire our system.
    revoke(client, auth("owner-B", org_b), theirs)
    assert states(client, auth()) == [("web-1", "quiet")]
    assert names(status(client, auth())["collectors"]["ended"]) == ["Ours"]


def test_the_systems_list_can_add_quiet_systems_that_newer_reports_hide(harness):
    client, auth, org_a, org_b = harness
    at = datetime.now(timezone.utc)
    collector, _ = enroll(client, auth(), "Fleet")
    with database(client) as db:
        for i in range(103):
            silent = timedelta(days=2) if i >= 101 else timedelta(seconds=i)
            db.add(Asset(tenant_id=org_a, collector_id=collector, external_ref=f"linux-{i:03d}", category="server",
                         label=f"host-{i:03d}", last_seen=at - silent))
    recent = client.get("/v1/assets", headers=auth()).json()
    assert len(recent) == 100 and {a["state"] for a in recent} == {"reporting"}
    full = client.get("/v1/assets?include_quiet=true", headers=auth()).json()
    assert full[:100] == recent
    assert sorted((a["label"], a["state"]) for a in full[100:]) == [("host-101", "quiet"), ("host-102", "quiet")]
    assert client.get("/v1/assets?include_quiet=true", headers=auth("owner-B", org_b)).json() == []
