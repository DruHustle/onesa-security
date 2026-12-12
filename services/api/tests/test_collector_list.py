"""Administrators can see their collectors; nobody can read a credential back."""


def test_admin_lists_own_collectors_without_secrets(harness):
    client, auth, org_a, org_b = harness
    first = client.post("/v1/collectors", headers=auth(), json={"name": "Branch office"})
    second = client.post("/v1/collectors", headers=auth(), json={"name": "Data centre"})
    assert first.status_code == second.status_code == 200
    assert client.post(f"/v1/collectors/{first.json()['collector_id']}/revoke", headers=auth()).status_code == 200
    client.post("/v1/collectors", headers=auth("owner-B", org_b), json={"name": "Other tenant"})

    # Reading needs the role, not a fresh factor.
    listed = client.get("/v1/collectors", headers=auth(mfa_age=3600))
    assert listed.status_code == 200
    body = listed.json()
    assert body["uploads"] == "isolated_development"
    by_name = {c["name"]: c for c in body["collectors"]}
    assert set(by_name) == {"Branch office", "Data centre"}
    assert by_name["Branch office"]["status"] == "revoked"
    assert by_name["Data centre"]["status"] == "active"
    assert by_name["Data centre"]["systems"] == 0 and by_name["Data centre"]["last_report"] is None
    flat = listed.text
    assert second.json()["credential"] not in flat
    assert "token_digest" not in flat and "credential" not in flat


def test_collector_list_counts_reported_systems(harness):
    client, auth, _, _ = harness
    enrolled = client.post("/v1/collectors", headers=auth(), json={"name": "Endpoint agent"}).json()
    asset = {"external_ref": "host:finance-07", "category": "endpoint", "label": "finance-07", "os_family": "windows"}
    assert client.post("/v1/collector/assets", headers={"Authorization": "Collector " + enrolled["credential"]}, json=asset).status_code == 200
    item = client.get("/v1/collectors", headers=auth()).json()["collectors"][0]
    assert item["systems"] == 1 and item["last_report"] is not None


def test_collector_list_is_for_administrators_only(harness):
    client, auth, _, _ = harness
    assert client.get("/v1/collectors", headers=auth("analyst-A")).status_code == 403
    assert client.get("/v1/collectors", headers=auth("viewer-A", mfa_age=None)).status_code == 403
