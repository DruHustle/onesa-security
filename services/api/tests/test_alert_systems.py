"""Alerts, events and weaknesses name the computer they are about."""
from datetime import datetime, timedelta, timezone

from conftest import event


def enroll(client, headers, name, ref=None, label=None):
    made = client.post("/v1/collectors", headers=headers, json={"name": name}).json()
    as_collector = {"Authorization": "Collector " + made["credential"]}
    if ref:
        asset = {"external_ref": ref, "category": "server", "label": label, "os_family": "linux"}
        assert client.post("/v1/collector/assets", headers=as_collector, json=asset).status_code == 200
    return as_collector


def report(client, as_collector, external_id, ref=None, subject="ssh-user:root", event_type="auth.failure", ago=0):
    body = {**event(external_id, event_type, subject), **({"asset_ref": ref} if ref else {}),
            "occurred_at": (datetime.now(timezone.utc) - timedelta(seconds=ago)).isoformat()}
    response = client.post("/v1/collector/events", headers=as_collector, json=body)
    assert response.status_code == 200, response.text
    return response.json()["alert_id"]


def named(alert):
    return [s["asset_label"] for s in alert["systems"]]


def test_one_failure_on_each_of_three_computers_still_raises_one_alert_naming_all(harness):
    client, auth, _, org_b = harness
    for i in (3, 1, 2):
        as_collector = enroll(client, auth(), f"Collector {i}", f"linux-{i:04d}", f"web-{i}")
        raised = report(client, as_collector, f"failure-{i:04d}", f"linux-{i:04d}")
    assert raised, "the rule keeps counting one user name across all computers"
    alerts = client.get("/v1/alerts", headers=auth("viewer-A")).json()
    assert len(alerts) == 1 and named(alerts[0]) == ["web-1", "web-2", "web-3"]
    assert alerts[0]["systems"][0] == {"asset_ref": "linux-0001", "asset_label": "web-1"}
    assert alerts[0]["unnamed_events"] is False
    assert client.get("/v1/alerts", headers=auth("owner-B", org_b)).json() == []


def test_a_long_burst_on_one_computer_does_not_push_another_out(harness):
    client, auth, _, _ = harness
    first = enroll(client, auth(), "First", "linux-0001", "web-1")
    second = enroll(client, auth(), "Second", "linux-0002", "web-2")
    for i in range(4):
        report(client, first, f"first-{i:04d}", "linux-0001")
    for i in range(45):
        last = report(client, second, f"second-{i:04d}", "linux-0002")
    alert = client.get("/v1/alerts", headers=auth()).json()[0]
    assert alert["id"] == last and named(alert) == ["web-1", "web-2"]
    assert len(alert["event_ids"]) == 30 and len(set(alert["event_ids"])) == 30
    assert alert["systems_limited"] is False


def test_an_alert_says_when_it_may_not_name_every_computer(harness):
    client, auth, _, _ = harness
    for i in range(31):
        report(client, enroll(client, auth(), f"Collector {i}", f"linux-{i:04d}", f"web-{i}"), "failure-0001", f"linux-{i:04d}")
    alert = client.get("/v1/alerts", headers=auth()).json()[0]
    assert len(alert["systems"]) == 30 and alert["systems_limited"] is True


def test_alerts_without_a_known_computer_say_so(harness):
    client, auth, _, _ = harness
    as_collector = enroll(client, auth(), "Collector", "linux-0001", "web-1")
    report(client, as_collector, "no-computer", subject="user-a", event_type="iam.privilege_change")
    report(client, as_collector, "not-in-list", "linux-9999", "user-b", "iam.privilege_change")
    report(client, as_collector, "mixed-0001", "linux-0001", "user-c", "iam.privilege_change")
    report(client, as_collector, "mixed-0002", None, "user-c", "iam.privilege_change")
    alerts = {a["subject_ref"]: a for a in client.get("/v1/alerts", headers=auth()).json()}
    assert alerts["user-a"]["systems"] == [] and alerts["user-a"]["unnamed_events"] is True
    assert alerts["user-b"]["systems"] == [{"asset_ref": "linux-9999", "asset_label": None}]
    assert named(alerts["user-c"]) == ["web-1"] and alerts["user-c"]["unnamed_events"] is True
    events = {e["subject_ref"]: e for e in client.get("/v1/events", headers=auth()).json() if e["subject_ref"] != "user-c"}
    assert (events["user-a"]["asset_ref"], events["user-a"]["asset_label"]) == (None, None)
    assert (events["user-b"]["asset_ref"], events["user-b"]["asset_label"]) == ("linux-9999", None)


def test_a_name_comes_from_the_collector_that_reported_the_event(harness):
    client, auth, _, org_b = harness
    # Two collectors may reuse one code for different computers, also in another organization.
    enroll(client, auth("owner-B", org_b), "Elsewhere", "shared-code", "their-server")
    enroll(client, auth(), "First", "shared-code", "web-1")
    second = enroll(client, auth(), "Second", "shared-code", "web-2")
    report(client, second, "change-0001", "shared-code", "user-a", "iam.privilege_change")
    finding = {"external_id": "ssh-root-0001", "asset_ref": "shared-code", "title": "SSH permits root login",
               "category": "configuration", "severity": "high", "evidence_ref": "audit-check-0001"}
    assert client.post("/v1/collector/findings", headers=second, json=finding).status_code == 200
    assert named(client.get("/v1/alerts", headers=auth()).json()[0]) == ["web-2"]
    assert client.get("/v1/events", headers=auth()).json()[0]["asset_label"] == "web-2"
    weakness = client.get("/v1/findings", headers=auth()).json()[0]
    assert (weakness["asset_ref"], weakness["asset_label"]) == ("shared-code", "web-2")


def test_a_failure_uploaded_late_joins_the_open_alert(harness):
    client, auth, _, org_b = harness
    first = enroll(client, auth(), "First", "linux-0001", "web-1")
    late = enroll(client, auth(), "Late", "linux-0002", "web-2")
    elsewhere = enroll(client, auth("owner-B", org_b), "Elsewhere", "linux-0003", "their-server")
    assert report(client, elsewhere, "their-0001", "linux-0003", ago=35) is None
    raised = [report(client, first, f"first-{ago:04d}", "linux-0001", ago=ago) for ago in (30, 20, 10)]
    assert raised[:2] == [None, None] and raised[2], "an alert is raised exactly when it was before"

    # web-2 failed twice shortly before, but uploads only now.
    assert [report(client, late, f"late-{ago:04d}", "linux-0002", ago=ago) for ago in (50, 40)] == [raised[2]] * 2
    alerts = client.get("/v1/alerts", headers=auth()).json()
    assert len(alerts) == 1 and named(alerts[0]) == ["web-1", "web-2"] and len(alerts[0]["event_ids"]) == 5
    assert client.get("/v1/alerts", headers=auth("owner-B", org_b)).json() == []

    # A failure of another user, or one that is not among 3 within 5 minutes, is not evidence for it.
    assert report(client, late, "another-user", "linux-0002", subject="ssh-user:admin", ago=25) is None
    assert report(client, late, "long-before", "linux-0002", ago=355) is None
    assert len(client.get("/v1/alerts", headers=auth()).json()[0]["event_ids"]) == 5

    # Once the alert is closed, a late failure neither changes it nor raises another one.
    closing = {"status": "closed", "disposition": "Password reset after review"}
    assert client.patch(f"/v1/alerts/{raised[2]}", headers=auth("analyst-A"), json=closing).status_code == 200
    assert report(client, late, "after-closing", "linux-0002", ago=60) is None
    alerts = client.get("/v1/alerts", headers=auth()).json()
    assert len(alerts) == 1 and len(alerts[0]["event_ids"]) == 5


def test_a_late_failure_between_two_others_is_counted_with_them(harness):
    client, auth, _, _ = harness
    computers = [enroll(client, auth(), f"Collector {i}", f"linux-{i:04d}", f"web-{i}") for i in range(5)]
    order = ((0, 2000), (0, 1990), (0, 1980), (1, 1000), (1, 600), (2, 800), (3, 290), (3, 20), (4, 150))
    found = [report(client, computers[i], f"failure-{ago:04d}", f"linux-{i:04d}", ago=ago) for i, ago in order]
    # 1000, 800 and 600 seconds ago is no run of 3 within 5 minutes; 290, 150 and 20 seconds ago is one.
    assert found == [None, None, found[2], None, None, None, None, None, found[2]] and found[2]
    assert named(client.get("/v1/alerts", headers=auth()).json()[0]) == ["web-0", "web-3", "web-4"]


def test_a_new_alert_names_computers_whose_failures_arrived_out_of_order(harness):
    client, auth, _, org_b = harness
    computers = [enroll(client, auth(), f"Collector {i}", f"linux-{i:04d}", f"web-{i}") for i in range(5)]
    elsewhere = enroll(client, auth("owner-B", org_b), "Elsewhere", "linux-0009", "their-server")
    report(client, elsewhere, "their-0001", "linux-0009", ago=35)
    # None of these has two failures before it at the time it arrives.
    order = ((0, 30), (1, 40), (2, 50), (3, 60), (4, 400), (0, 20))
    raised = [report(client, computers[i], f"failure-{ago:04d}", f"linux-{i:04d}", ago=ago) for i, ago in order]
    assert raised[:5] == [None] * 5 and raised[5]
    alert = client.get("/v1/alerts", headers=auth()).json()[0]
    assert named(alert) == ["web-0", "web-1", "web-2", "web-3"], "web-4 failed more than 5 minutes earlier"
