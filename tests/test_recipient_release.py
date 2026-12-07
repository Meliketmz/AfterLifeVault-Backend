import hashlib
import re
from pathlib import Path
from secrets import token_bytes
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from psycopg import sql
import pytest

from test_activity_control import advance, approvals, approve, clock, mail, verified_contact
from test_faz3a_people import environment, invitation_mail, new_invitee, sent_proof

BASE = "/api/vault-release"
VAULT = "/api/vault-items"
SETTINGS = {"interval_days": 7, "waiting_days": 1}
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA256(), label=None)


@pytest.fixture
def release_test(environment):
    from main import app
    from vault_recovery import encrypted_vault_available

    with patch.dict(app.dependency_overrides, {encrypted_vault_available: lambda: True}), \
            patch("recipient_release.get_email_sender") as sender:
        yield environment, sender.return_value.send


def verified_recipient(client, fake_mail):
    person, _ = new_invitee(client, "recipients")
    assert client.post(f"/api/person-invitations/recipients/{person}").status_code == 204
    payload = sent_proof(fake_mail)
    assert client.post("/api/person-invitations/verify", json=payload, headers={}).status_code == 204
    return person, payload["invitation_id"]


def challenge(client, sender, invitation, key):
    from recipient_release import encode_part

    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return client.post(BASE + "/challenge", headers={}, json={"invitation_id": invitation, "public_key": encode_part(public)})


def credentials(response, sender, key):
    from recipient_release import encode_part
    from vault_recovery import decode_segment

    assert response.status_code == 200
    row = response.json()
    return {
        "challenge_id": row["challenge_id"],
        "code": re.search(r"Alıcı kodu: (\d{12})", sender.call_args.kwargs["body"])[1],
        "proof": encode_part(key.decrypt(decode_segment(row["encrypted_proof"]), OAEP)),
    }


def authorize(client, payload):
    return client.post(BASE + "/authorize", headers={}, json=payload)


def vault_item(client):
    from recipient_release import encode_part

    part = lambda size: encode_part(token_bytes(size))
    recovery = ".".join(("alr1", str(uuid4()), part(32), part(12), part(48)))
    assert client.put("/api/vault-recovery", json={"envelope": recovery}).status_code == 200
    item = str(uuid4())
    content = ".".join(("alv1", item, part(12), part(40), part(40)))
    assert client.post(VAULT, json={"content": content}).status_code == 201
    return item, content


def test_release_requires_prior_envelope_live_approval_and_bound_account(
    release_test, clock, mail, invitation_mail,
):
    from recipient_release import encode_part
    from security import create_access_token
    from vault_recovery import decode_segment

    (client, db, current, owner, other), sender = release_test
    owner_token = create_access_token(owner)
    person, invite = verified_recipient(client, invitation_mail)
    person_b, invite_b = verified_recipient(client, invitation_mail)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_b = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    first = credentials(challenge(client, sender, invite, key), sender, key)
    rejected = authorize(client, {**first, "proof": encode_part(bytes(32))})
    assert rejected.status_code == 400 and "token" not in rejected.json()
    enrollment = authorize(client, first)
    assert enrollment.status_code == 200 and enrollment.json()["token"] is None
    assert authorize(client, first).status_code == 400
    assert challenge(client, sender, invite, key_b).status_code == 409
    assert authorize(client, credentials(challenge(client, sender, invite_b, key_b), sender, key_b)).status_code == 200

    item, content = vault_item(client)
    assert client.put(f"/api/recipient-assignments/{person}/{item}").status_code == 204
    assert client.put(f"/api/recipient-assignments/{person_b}/{item}").status_code == 204
    first_contact, _ = verified_contact(client, invitation_mail)
    verified_contact(client, invitation_mail)
    assert client.put("/api/activity-control", json=SETTINGS).status_code == 200
    owner_key = next(row for row in client.get(f"{BASE}/owner/{item}").json() if row["recipient_id"] == person)
    revision = hashlib.sha256(content.encode()).hexdigest()
    material = token_bytes(32)
    wrapped = encode_part(key.public_key().encrypt(material, OAEP))
    envelope = {"revision": revision, "fingerprint": owner_key["fingerprint"], "wrapped_key": wrapped}
    try:
        current["id"] = other
        assert client.get(f"{BASE}/owner/{item}").json() == []
        assert client.put(f"{BASE}/owner/{item}/{person}", json=envelope).status_code == 404
    finally:
        current["id"] = owner
    assert client.put(f"{BASE}/owner/{item}/{person}", json={**envelope, "revision": "0" * 64}).status_code == 409
    assert client.put(f"{BASE}/owner/{item}/{person}", json=envelope).status_code == 204
    assert client.put(f"{VAULT}/{item}", json={"content": content}, headers={
        "Authorization": f"Bearer {owner_token}", "If-Match": '"' + revision + '"',
    }).status_code == 409

    assert client.get(BASE + "/items", headers={}).status_code == 401
    assert client.get(BASE + "/items").status_code == 401
    advance(clock, days=7)
    assert client.put(f"{BASE}/owner/{item}/{person}", json=envelope).status_code == 409
    advance(clock, days=1)
    first_approval, second_approval = approvals(mail).values()
    assert approve(client, first_approval).status_code == 204
    before = authorize(client, credentials(challenge(client, sender, invite, key), sender, key))
    assert before.json()["token"] is None
    assert approve(client, second_approval).status_code == 204
    advance(clock, minutes=1)
    allowed = authorize(client, credentials(challenge(client, sender, invite, key), sender, key))
    headers = {"Authorization": "Recipient " + allowed.json()["token"]}
    other_access = authorize(client, credentials(challenge(client, sender, invite_b, key_b), sender, key_b))
    other_headers = {"Authorization": "Recipient " + other_access.json()["token"]}
    assert client.get(BASE + "/items", headers=headers).json() == [{"item_id": item}]
    assert client.get(BASE + "/items", headers=other_headers).json() == []
    assert client.get(f"{BASE}/items/{item}", headers=other_headers).status_code == 404
    assert client.get(f"{BASE}/items/{uuid4()}", headers=headers).status_code == 404
    row = client.get(f"{BASE}/items/{item}", headers=headers).json()
    assert row["ciphertext"] == content.split(".")[3]
    assert set(row) == {"owner_id", "recipient_id", "item_id", "version", "nonce", "ciphertext", "revision", "wrapped_key"}
    assert key.decrypt(decode_segment(row["wrapped_key"]), OAEP) == material

    assert client.delete(f"/api/recipient-assignments/{person}/{item}").status_code == 204
    assert client.get(f"{BASE}/items/{item}", headers=headers).status_code == 404

    # Olay statüsü sonradan değişmese de güncel vekil doğrulaması her okumada aranır.
    assert client.delete(f"/api/trusted-contacts/{first_contact}").status_code == 204
    assert client.get(BASE + "/items", headers=headers).status_code == 403
    assert client.post("/api/activity-control/active").status_code == 200
    assert client.get(BASE + "/items", headers=headers).status_code == 403
    assert client.delete(f"/api/recipient-assignments/{person}/{item}").status_code == 204
    assert db.fetch_one("SELECT count(*) AS n FROM recipient_release_envelope WHERE item_id=%s", (item,))["n"] == 0
    new_content = ".".join(("alv1", item, encode_part(token_bytes(12)), encode_part(token_bytes(40)),
                            encode_part(token_bytes(40))))
    assert client.put(f"{VAULT}/{item}", json={"content": new_content},
                      headers={"Authorization": f"Bearer {owner_token}", "If-Match": '"' + revision + '"'}).status_code == 200
    assert client.put(f"/api/recipient-assignments/{person}/{item}").status_code == 204
    assert client.put(f"{BASE}/owner/{item}/{person}", json=envelope).status_code == 409


def test_expiry_attempt_cap_and_runtime_gate(release_test, clock, invitation_mail):
    from main import app
    from vault_recovery import encrypted_vault_available

    (client, _, _, _, _), sender = release_test
    _, invitation = verified_recipient(client, invitation_mail)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert challenge(client, sender, str(uuid4()), key).status_code == 404
    pending = credentials(challenge(client, sender, invitation, key), sender, key)
    assert challenge(client, sender, invitation, key).status_code == 429
    wrong = ("0" if pending["code"][0] != "0" else "1") + pending["code"][1:]
    for _ in range(5):
        assert authorize(client, {**pending, "code": wrong}).status_code == 400
    assert authorize(client, pending).status_code == 400
    advance(clock, minutes=1)
    pending = credentials(challenge(client, sender, invitation, key), sender, key)
    advance(clock, minutes=5)
    assert authorize(client, pending).status_code == 400
    with patch.dict(app.dependency_overrides, {encrypted_vault_available: lambda: False}):
        assert challenge(client, sender, invitation, key).status_code == 403
        assert client.get(BASE + "/items", headers={}).status_code == 403


def test_release_migration_repeat_and_rollback(environment):
    _, db, _, _, _ = environment
    schema = sql.Identifier("release_rollback_" + uuid4().hex)
    migrations = Path(__file__).resolve().parents[1] / "migrations"
    from schema import SCHEMA_SQL

    with db.connection() as conn, conn.cursor() as cursor:
        with conn.transaction(force_rollback=True):
            cursor.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
            cursor.execute(sql.SQL("SET LOCAL search_path TO {}").format(schema))
            cursor.execute(SCHEMA_SQL)
            for path in sorted(migrations.glob("000[1-6]_*.sql")):
                cursor.execute(path.read_text(encoding="utf-8"))
            cursor.execute("""INSERT INTO "USER" ("Name", "Email") VALUES ('Synthetic','legacy@example.test')""")
            with conn.transaction(force_rollback=True):
                for _ in range(2):
                    cursor.execute((migrations / "0007_recipient_release.sql").read_text(encoding="utf-8"))
                cursor.execute("SELECT to_regclass('recipient_release_envelope') AS table_name")
                assert cursor.fetchone()["table_name"] is not None
            cursor.execute("SELECT to_regclass('recipient_release_envelope') AS table_name")
            assert cursor.fetchone()["table_name"] is None
            cursor.execute('SELECT count(*) AS n FROM "USER"')
            assert cursor.fetchone()["n"] == 1
