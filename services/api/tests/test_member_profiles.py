"""Members are shown by the name their own verified sign-in reports, never matched by email."""
from urllib.parse import quote


def named(headers, name):
    return {**headers, "X-Onesa-Display-Name": quote(name)}


def test_a_member_is_listed_by_their_own_name(harness):
    client, auth, org_a, org_b = harness
    # Even a read stores the name; the request's own transaction is untouched.
    assert client.get("/v1/overview", headers=named(auth(), "Olivia Owner")).status_code == 200
    assert client.get("/v1/overview", headers=named(auth("analyst-A"), "Ana  Analyst​\n")).status_code == 200
    people = client.get("/v1/people", headers=auth("viewer-A", mfa_age=None)).json()["people"]
    assert people == {"owner-A": "Olivia Owner", "analyst-A": "Ana Analyst"}
    # Another tenant sees none of them.
    assert client.get("/v1/people", headers=auth("owner-B", org_b)).json()["people"] == {}


def test_a_name_changes_when_the_member_renames_themselves(harness):
    client, auth, _, _ = harness
    client.get("/v1/overview", headers=named(auth(), "Olivia Owner"))
    client.get("/v1/overview", headers=named(auth(), "Olivia M. Owner"))
    assert client.get("/v1/people", headers=auth()).json()["people"] == {"owner-A": "Olivia M. Owner"}


def test_emails_unreadable_and_oversized_names_are_ignored(harness):
    client, auth, _, _ = harness
    for bad in ["olivia@example.com", "x" * 121, "   "]:
        assert client.get("/v1/overview", headers=named(auth(), bad)).status_code == 200
    assert client.get("/v1/overview", headers={**auth(), "X-Onesa-Display-Name": "%FF%FE"}).status_code == 200
    assert client.get("/v1/people", headers=auth()).json()["people"] == {}


def test_names_need_membership(harness):
    client, auth, org_a, _ = harness
    # Someone with a valid sign-in but no membership is refused before any name is stored.
    assert client.get("/v1/overview", headers=named(auth("stranger", org_a), "Mallory")).status_code == 403
    assert "stranger" not in client.get("/v1/people", headers=auth()).json()["people"]
