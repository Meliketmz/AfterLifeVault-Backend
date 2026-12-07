from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import re
from unittest.mock import patch
from uuid import uuid4

import pytest

from test_faz3a_people import environment, invitation_mail, new_invitee, sent_proof

PATH = "/api/activity-control"
SETTINGS = {"interval_days": 7, "waiting_days": 1}


@pytest.fixture
def clock():
    now = [datetime(2031, 1, 1, 12, tzinfo=timezone.utc)]
    with patch("activity_control.now_utc", side_effect=lambda: now[0]):
        yield now


@pytest.fixture
def mail():
    with patch("activity_control.get_email_sender") as sender:
        yield sender.return_value.send


def verified_contact(client, invitation_mail, email=None, role="trusted-contacts"):
    contact_id, address = new_invitee(client, role, email)
    assert client.post(f"/api/person-invitations/{role}/{contact_id}").status_code == 204
    assert client.post("/api/person-invitations/verify", json=sent_proof(invitation_mail), headers={}).status_code == 204
    return contact_id, address


def approvals(mail):
    return {
        delivery.kwargs["recipients"]: {
            "event_id": re.search(r"Olay kimliği: ([0-9a-f-]{36})", delivery.kwargs["body"])[1],
            "approval_id": re.search(r"Onay kimliği: ([0-9a-f-]{36})", delivery.kwargs["body"])[1],
            "code": re.search(r"Onay kodu: ([0-9]{12})", delivery.kwargs["body"])[1],
        }
        for delivery in mail.call_args_list if "Onay kodu:" in delivery.kwargs["body"]
    }


def approve(client, offer):
    return client.post(PATH + "/approve", json=offer, headers={})


def advance(clock, **elapsed):
    from activity_control import run_due_checks

    clock[0] += timedelta(**elapsed)
    run_due_checks()


def test_owner_to_two_verified_contacts(environment, invitation_mail, clock, mail):
    client, db, current, owner, other = environment
    assert client.get(PATH, headers={}).status_code == 401
    assert client.post(PATH + "/active").status_code == 409
    assert client.put(PATH, json={**SETTINGS, "last_active_at": "1970-01-01"}).status_code == 422
    assert client.get(PATH).json()["phase"] == "unconfigured"
    _, first = verified_contact(client, invitation_mail)
    _, second = verified_contact(client, invitation_mail)
    verified_contact(client, invitation_mail, role="recipients")
    new_invitee(client, "trusted-contacts")
    verified_contact(client, invitation_mail, email=f"{owner}@example.test")

    state = client.put(PATH, json=SETTINGS).json()
    assert state["phase"] == "scheduled"
    assert datetime.fromisoformat(state["last_active_at"]) == clock[0]
    assert state["verified_contact_count"] == 2
    try:
        current["id"] = other
        assert client.get(PATH).json()["phase"] == "unconfigured"
        assert client.post(PATH + "/active").status_code == 409
    finally:
        current["id"] = owner

    advance(clock, days=6, hours=23)
    assert not mail.called
    from activity_control import run_due_checks

    clock[0] += timedelta(hours=1)
    with ThreadPoolExecutor(max_workers=2) as workers:
        list(workers.map(lambda _: run_due_checks(), range(2)))
    assert client.get(PATH).json()["phase"] == "waiting"
    assert mail.call_count == 1
    advance(clock)
    assert mail.call_count == 1
    advance(clock, days=1)
    assert client.get(PATH).json()["phase"] == "approvals"
    offers = approvals(mail)
    assert set(offers) == {first, second}
    advance(clock)
    assert mail.call_count == 3
    assert client.post(PATH + "/approve", json=offers[first]).status_code == 403
    assert approve(client, {**offers[first], "event_id": str(uuid4())}).status_code == 400
    assert approve(client, {**offers[first], "approval_id": str(uuid4())}).status_code == 400
    assert approve(client, {**offers[first], "code": offers[second]["code"]}).status_code == 400
    assert approve(client, offers[first]).status_code == 204
    assert approve(client, offers[first]).status_code == 400
    assert client.get(PATH).json()["approved_count"] == 1
    assert client.get(PATH).json()["phase"] == "approvals"
    assert approve(client, offers[second]).status_code == 204
    final = client.get(PATH).json()
    assert final["phase"] == "approved" and final["approved_count"] == 2
    assert set(final) == {"interval_days", "waiting_days", "last_active_at", "next_check_at", "phase",
                          "reminder_sent_at", "wait_until", "approved_count", "verified_contact_count",
                          "required_approvals"}
    assert db.fetch_one("SELECT count(*) AS n FROM activity_event WHERE owner_id = %s", (owner,))["n"] == 1
    assert client.post(PATH + "/active").json()["phase"] == "scheduled"


def test_retry_revoke_limit_expiry_and_active_cancel(environment, invitation_mail, clock, mail):
    client, db, current, first_owner, owner = environment
    current["id"] = owner
    try:
        revoked_id, revoked = verified_contact(client, invitation_mail)
        _, limited = verified_contact(client, invitation_mail)
        _, expires = verified_contact(client, invitation_mail)
        _, still_valid = verified_contact(client, invitation_mail)
        assert client.put(PATH, json=SETTINGS).status_code == 200
        mail.side_effect = RuntimeError("synthetic provider failure")
        advance(clock, days=7)
        waiting = client.get(PATH).json()
        assert waiting["phase"] == "waiting" and waiting["reminder_sent_at"] is None
        advance(clock, days=1)
        assert client.get(PATH).json()["phase"] == "waiting"
        mail.side_effect = None
        advance(clock)
        assert client.get(PATH).json()["reminder_sent_at"] is not None

        advance(clock, days=1)
        offers = approvals(mail)
        assert set(offers) == {revoked, limited, expires, still_valid}
        assert approve(client, offers[revoked]).status_code == 204
        assert client.get(PATH).json()["approved_count"] == 1
        assert client.put("/api/trusted-contacts/" + revoked_id, json={
            "name": "Changed", "email": f"{uuid4()}@example.test",
        }).status_code == 200
        assert approve(client, offers[revoked]).status_code == 400
        assert client.get(PATH).json()["approved_count"] == 0

        offer = offers[limited]
        wrong = ("1" if offer["code"][0] == "0" else "0") + offer["code"][1:]
        for _ in range(5):
            assert approve(client, {**offer, "code": wrong}).status_code == 400
        assert approve(client, offer).status_code == 400
        assert db.fetch_one("SELECT attempts FROM activity_approval WHERE id = %s",
                            (offer["approval_id"],))["attempts"] == 5

        # Kontrollü saatle bir kodu dolmuş, diğerini hâlâ kullanılabilir bırak.
        db.execute("UPDATE activity_approval SET expires_at = %s WHERE id = %s",
                   (clock[0], offers[expires]["approval_id"]))
        assert approve(client, offers[expires]).status_code == 400
        assert client.post(PATH + "/active").json()["phase"] == "scheduled"
        assert approve(client, offers[still_valid]).status_code == 400
        assert db.fetch_one("SELECT phase FROM activity_event WHERE owner_id = %s", (owner,))["phase"] == "cancelled"
    finally:
        current["id"] = first_owner


def test_active_cancels_waiting_without_notifying_contacts(environment, clock, mail):
    client, db, _, owner, _ = environment
    if client.get(PATH).json()["phase"] != "unconfigured":
        assert client.post(PATH + "/active").status_code == 200
    assert client.put(PATH, json=SETTINGS).status_code == 200
    advance(clock, days=7)
    assert client.get(PATH).json()["phase"] == "waiting"
    assert client.post(PATH + "/active").json()["phase"] == "scheduled"
    advance(clock, days=1)
    assert approvals(mail) == {}
    assert db.fetch_one("SELECT count(*) AS n FROM activity_event WHERE owner_id = %s AND closed_at IS NULL",
                        (owner,))["n"] == 0
