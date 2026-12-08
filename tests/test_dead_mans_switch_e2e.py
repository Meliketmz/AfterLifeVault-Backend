import hashlib
from datetime import timedelta
from secrets import token_bytes
from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap

from test_activity_control import PATH, SETTINGS, advance, approvals, approve, clock, mail, verified_contact
from test_faz3a_people import environment, invitation_mail
from test_recipient_release import (
    BASE, OAEP, VAULT, authorize, challenge, credentials, release_test, verified_recipient,
)


def test_scheduled_checks_to_distinct_approvals_and_recipient_decryption(
    release_test, clock, mail, invitation_mail,
):
    from recipient_release import encode_part
    from vault_recovery import decode_segment

    (client, db, _, owner, _), release_mail = release_test
    contact_a, address_a = verified_contact(client, invitation_mail)
    contact_b, address_b = verified_contact(client, invitation_mail)
    recipient, invite = verified_recipient(client, invitation_mail)
    assert invitation_mail.call_count == 3
    for delivery in invitation_mail.call_args_list:
        assert delivery.kwargs["recipients"].endswith("@example.test")
        assert delivery.kwargs["subject"] == "AfterLife Vault davet doğrulaması"
        assert "Doğrulama kodu:" in delivery.kwargs["body"]

    state = client.put(PATH, json=SETTINGS)
    assert state.status_code == 200
    assert state.json()["phase"] == "scheduled"
    assert state.json()["verified_contact_count"] == 2
    saved = db.fetch_one(
        "SELECT interval_days, waiting_days, last_active_at FROM activity_settings WHERE owner_id = %s",
        (owner,),
    )
    assert saved == {**SETTINGS, "last_active_at": clock[0]}

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def recipient_authorization():
        request = challenge(client, release_mail, invite, private_key)
        assert request.status_code == 200
        return authorize(client, credentials(request, release_mail, private_key))

    enrollment = recipient_authorization()
    assert enrollment.status_code == 200 and enrollment.json()["token"] is None
    owner_recovery_fixture = ".".join((
        "alr1", str(uuid4()), encode_part(token_bytes(32)),
        encode_part(token_bytes(12)), encode_part(token_bytes(48)),
    ))
    assert client.put("/api/vault-recovery", json={"envelope": owner_recovery_fixture}).status_code == 200

    owner_wrap_key = token_bytes(32)

    def encrypted_item(plaintext):
        item_id, data_key, nonce = str(uuid4()), token_bytes(32), token_bytes(12)
        aad = f"afterlife-vault|alv1|{owner}|{item_id}".encode()
        sealed = AESGCM(data_key).encrypt(nonce, plaintext, aad)
        content = ".".join(("alv1", item_id, encode_part(nonce), encode_part(sealed),
                            encode_part(aes_key_wrap(owner_wrap_key, data_key))))
        assert client.post(VAULT, json={"content": content}).status_code == 201
        return item_id, data_key, aad, content

    plaintext = b"Synthetic assigned text for release verification."
    item_id, data_key, aad, content = encrypted_item(plaintext)
    unassigned_id, _, _, _ = encrypted_item(b"Synthetic unassigned text.")
    assert client.put(f"/api/recipient-assignments/{recipient}/{item_id}").status_code == 204
    keys = client.get(f"{BASE}/owner/{item_id}")
    assert keys.status_code == 200
    assert [row["recipient_id"] for row in keys.json()] == [recipient]
    wrapped = private_key.public_key().encrypt(data_key, OAEP)
    assert client.put(f"{BASE}/owner/{item_id}/{recipient}", json={
        "revision": hashlib.sha256(content.encode()).hexdigest(),
        "fingerprint": keys.json()[0]["fingerprint"],
        "wrapped_key": encode_part(wrapped),
    }).status_code == 204

    def event():
        return db.fetch_one(
            "SELECT id, phase, reminder_sent_at, wait_until FROM activity_event WHERE owner_id = %s",
            (owner,),
        )

    advance(clock, days=6, hours=23)
    assert event() is None and not mail.called
    advance(clock, hours=1)
    waiting = event()
    assert waiting["phase"] == "waiting"
    assert waiting["reminder_sent_at"] == clock[0]
    assert waiting["wait_until"] == clock[0] + timedelta(days=1)
    assert mail.call_count == 1
    reminder = mail.call_args.kwargs
    assert reminder["recipients"] == f"{owner}@example.test"
    assert reminder["subject"] == "AfterLife Vault aktiflik hatırlatması"
    assert "Aktifim" in reminder["body"]
    advance(clock)
    assert event()["id"] == waiting["id"] and mail.call_count == 1

    advance(clock, days=1)
    assert event()["phase"] == "approvals"
    offers = approvals(mail)
    assert mail.call_count == 3 and set(offers) == {address_a, address_b}
    for message in mail.call_args_list[1:]:
        assert message.kwargs["subject"] == "AfterLife Vault vekil onayı"
        assert "Kod 7 gün geçerlidir" in message.kwargs["body"]
    assert client.post(PATH + "/approve", json=offers[address_a]).status_code == 403
    assert approve(client, offers[address_a]).status_code == 204
    assert approve(client, offers[address_a]).status_code == 400
    assert event()["phase"] == "approvals"
    denied = recipient_authorization()
    assert denied.status_code == 200 and denied.json()["token"] is None
    assert client.get(BASE + "/items", headers={}).status_code == 401

    assert approve(client, offers[address_b]).status_code == 204
    assert event()["phase"] == "approved"
    approvals_in_db = db.fetch_all(
        "SELECT contact_id, approved_at FROM activity_approval WHERE event_id = %s",
        (waiting["id"],),
    )
    assert len(approvals_in_db) == 2
    assert {str(row["contact_id"]) for row in approvals_in_db} == {contact_a, contact_b}
    assert all(row["approved_at"] is not None for row in approvals_in_db)

    for _ in range(2):
        advance(clock, minutes=1)
        access = recipient_authorization()
        assert access.status_code == 200 and access.json()["token"]
        headers = {"Authorization": "Recipient " + access.json()["token"]}
        listing = client.get(BASE + "/items", headers=headers)
        assert listing.status_code == 200 and listing.json() == [{"item_id": item_id}]
        assert client.get(f"{BASE}/items/{unassigned_id}", headers=headers).status_code == 404
        detail = client.get(f"{BASE}/items/{item_id}", headers=headers)
        assert detail.status_code == 200
        payload = detail.json()
        key = private_key.decrypt(decode_segment(payload["wrapped_key"]), OAEP)
        nonce = decode_segment(payload["nonce"])
        ciphertext = decode_segment(payload["ciphertext"])
        assert AESGCM(key).decrypt(nonce, ciphertext, aad) == plaintext
        with pytest.raises(InvalidTag):
            AESGCM(key).decrypt(nonce, ciphertext, f"afterlife-vault|alv1|{owner}|{unassigned_id}".encode())

    assert release_mail.call_count == 4
    assert len({message.kwargs["recipients"] for message in release_mail.call_args_list}) == 1
    assert all(message.kwargs["subject"] == "AfterLife Vault alıcı doğrulaması"
               for message in release_mail.call_args_list)
