"""Alerts, events and weaknesses name the computer they are about."""
from conftest import event


def enroll(client, headers, name, ref=None, label=None):
    made = client.post("/v1/collectors", headers=headers, json={"name": name}).json()
    as_collector = {"Authorization": "Collector " + made["credential"]}
    if ref:
        asset = {"external_ref": ref, "category": "server", "label": label, "os_family": "linux"}
        assert client.post("/v1/collector/assets", headers=as_collector, json=asset).status_code == 200
    return as_collector


def report(client, as_collector, external_id, ref=None, subject="ssh-user:root", event_type="auth.failure"):
    body = {**event(external_id, event_type, subject), **({"asset_ref": ref} if ref else {})}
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
