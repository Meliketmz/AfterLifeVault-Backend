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
    if client.get("/api/vault-recovery").json()["envelope"] is None:
        recovery = ".".join(("alr1", str(uuid4()), part(32), part(12), part(48)))
        assert client.put("/api/vault-recovery", json={"envelope": recovery}).status_code == 200
    item = str(uuid4())
    content = ".".join(("alv1", item, part(12), part(40), part(40)))
    assert client.post(VAULT, json={"content": content}).status_code == 201
    return item, content


def file_manifest(item_id):
    from recipient_release import encode_part

    return ".".join(("alv1", str(item_id), encode_part(token_bytes(12)),
                     encode_part(token_bytes(80)), encode_part(token_bytes(40))))


def upload_file(client, item_id, size_bytes, ciphertext):
    manifest = file_manifest(item_id)
    response = client.post("/api/vault-files/uploads", json={
        "item_id": str(item_id), "content": manifest,
        "transfer_size_bytes": ((size_bytes + 262143) // 262144) * 262144,
    })
    assert response.status_code == 201, response.text
    upload_id = response.json()["upload_id"]
    assert response.json()["chunk_count"] == 1
    chunk = client.put(f"/api/vault-files/uploads/{upload_id}/chunks/0", content=ciphertext)
    assert chunk.status_code == 204, chunk.text
    complete = client.post(f"/api/vault-files/uploads/{upload_id}/complete")
    assert complete.status_code == 200, complete.text
    return manifest, complete.json()["revision"]


def test_vault_file_upload_is_bounded_private_versioned_and_owner_scoped(release_test, invitation_mail):
    (client, db, current, owner, other), _ = release_test
    from security import create_access_token

    owner_headers = {"Authorization": f"Bearer {create_access_token(owner)}"}
    seed_item, seed_content = vault_item(client)
    item = uuid4()
    content = file_manifest(item)
    size = 17
    upload = client.post("/api/vault-files/uploads", json={
        "item_id": str(item), "content": content, "transfer_size_bytes": 262144,
    })
    assert upload.status_code == 201
    upload_id = upload.json()["upload_id"]
    chunks = "/api/vault-files/uploads/" + upload_id + "/chunks/0"
    assert client.put(chunks, content=b"truncated").status_code == 422
    assert client.post(f"/api/vault-files/uploads/{upload_id}/complete").status_code == 409
    assert all(row["id"] != str(item) for row in client.get(VAULT).json())
    assert client.delete(f"/api/vault-files/uploads/{upload_id}").status_code == 204

    too_large_id = uuid4()
    assert client.post("/api/vault-files/uploads", json={
        "item_id": str(too_large_id), "content": file_manifest(too_large_id),
        "transfer_size_bytes": 52_690_944,
    }).status_code == 422
    large_uploads = []
    for _ in range(2):
        large_id = uuid4()
        response = client.post("/api/vault-files/uploads", json={
            "item_id": str(large_id), "content": file_manifest(large_id),
            "transfer_size_bytes": 52_428_800,
        })
        assert response.status_code == 201
        large_uploads.append(response.json()["upload_id"])
    rejected_id = uuid4()
    assert client.post("/api/vault-files/uploads", json={
        "item_id": str(rejected_id), "content": file_manifest(rejected_id),
        "transfer_size_bytes": 262_144,
    }).status_code == 429
    for pending_id in large_uploads:
        assert client.delete(f"/api/vault-files/uploads/{pending_id}").status_code == 204

    first_ciphertext = token_bytes(262144 + 28)
    manifest, first_revision = upload_file(client, item, size, first_ciphertext)
    stored = next(row for row in client.get(VAULT).json() if row["id"] == str(item))
    assert stored["type"] == "encrypted_file" and stored["title"] == "Encrypted text"
    assert stored["content"] == manifest and "private-document.pdf" not in stored["content"]
    assert client.get(f"/api/vault-files/items/{item}/chunks/0").content == first_ciphertext
    assert client.put(f"{VAULT}/{item}", json={"content": manifest}, headers={
        **owner_headers, "If-Match": f'"{first_revision}"',
    }).status_code == 409

    person, _ = new_invitee(client, "recipients")
    assert client.put(f"/api/recipient-assignments/{person}/{item}").status_code == 204
    catalog = client.get("/api/recipient-assignments/catalog").json()
    assert next(row for row in catalog if row["id"] == str(item))["category"] == "files"

    second_ciphertext = token_bytes(262144 + 28)
    second_manifest = file_manifest(item)
    updated = client.put(f"/api/vault-files/{item}/uploads", json={
        "item_id": str(item), "content": second_manifest, "transfer_size_bytes": 262144,
    }, headers={**owner_headers, "If-Match": f'"{first_revision}"'})
    assert updated.status_code == 200
    upload_id = updated.json()["upload_id"]
    assert client.put(f"/api/vault-files/uploads/{upload_id}/chunks/0", content=second_ciphertext).status_code == 204
    completed = client.post(f"/api/vault-files/uploads/{upload_id}/complete")
    assert completed.status_code == 200
    assert client.get(f"/api/vault-files/items/{item}/chunks/0").content == second_ciphertext
    assert client.put(f"/api/vault-files/{item}/uploads", json={
        "item_id": str(item), "content": file_manifest(item), "transfer_size_bytes": 262144,
    }, headers={**owner_headers, "If-Match": f'"{first_revision}"'}).status_code == 412

    current["id"] = other
    try:
        part = lambda length: __import__("recipient_release").encode_part(token_bytes(length))
        recovery = ".".join(("alr1", str(uuid4()), part(32), part(12), part(48)))
        assert client.put("/api/vault-recovery", json={"envelope": recovery}).status_code == 200
        assert client.get(VAULT).json() == []
        assert client.get(f"/api/vault-files/items/{item}/chunks/0").status_code == 404
        assert client.get("/api/recipient-assignments/catalog").json() == []
    finally:
        current["id"] = owner

    revision = completed.json()["revision"]
    assert client.delete(f"{VAULT}/{item}", headers={**owner_headers, "If-Match": f'"{revision}"'}).status_code == 204
    assert client.get(f"/api/vault-files/items/{item}/chunks/0").status_code == 404
    seed_revision = hashlib.sha256(seed_content.encode()).hexdigest()
    assert client.delete(f"{VAULT}/{seed_item}",
                         headers={**owner_headers, "If-Match": f'"{seed_revision}"'}).status_code == 204
    assert client.delete(f"/api/recipients/{person}").status_code == 204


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


def test_recipient_release_streams_only_assigned_file_chunks_after_live_approvals(
    release_test, clock, mail, invitation_mail,
):
    from recipient_release import encode_part

    (client, _, _, owner, _), sender = release_test
    vault_item(client)
    recipient_id, invitation = verified_recipient(client, invitation_mail)
    other_id, other_invitation = verified_recipient(client, invitation_mail)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert authorize(client, credentials(challenge(client, sender, invitation, key), sender, key)).status_code == 200
    assert authorize(client, credentials(challenge(client, sender, other_invitation, other_key), sender, other_key)).status_code == 200

    item = uuid4()
    size = 23
    content = file_manifest(item)
    ciphertext = token_bytes(262144 + 28)
    manifest, _ = upload_file(client, item, size, ciphertext)
    assert manifest == content or manifest.startswith("alv1.")
    assert client.put(f"/api/recipient-assignments/{recipient_id}/{item}").status_code == 204
    assert client.put(f"/api/recipient-assignments/{other_id}/{item}").status_code == 204
    for existing in client.get("/api/trusted-contacts").json():
        assert client.delete(f"/api/trusted-contacts/{existing['id']}").status_code == 204
    first_contact, _ = verified_contact(client, invitation_mail)
    second_contact, _ = verified_contact(client, invitation_mail)
    reset_activity = client.post("/api/activity-control/active")
    assert reset_activity.status_code in (200, 409)
    assert client.put("/api/activity-control", json=SETTINGS).status_code == 200
    row = next(entry for entry in client.get(f"{BASE}/owner/{item}").json()
               if entry["recipient_id"] == recipient_id)
    revision = hashlib.sha256(manifest.encode()).hexdigest()
    owner_data_key = token_bytes(32)
    envelope = {
        "revision": revision,
        "fingerprint": row["fingerprint"],
        "wrapped_key": encode_part(key.public_key().encrypt(owner_data_key, OAEP)),
    }
    assert client.put(f"{BASE}/owner/{item}/{recipient_id}", json=envelope).status_code == 204

    advance(clock, days=7)
    advance(clock, days=1)
    offers = list(approvals(mail).values())
    assert len(offers) == 2
    assert approve(client, offers[0]).status_code == 204
    advance(clock, minutes=1)
    before_second = authorize(client, credentials(challenge(client, sender, invitation, key), sender, key))
    assert before_second.json()["token"] is None
    assert approve(client, offers[1]).status_code == 204
    advance(clock, minutes=1)

    allowed = authorize(client, credentials(challenge(client, sender, invitation, key), sender, key))
    other = authorize(client, credentials(challenge(client, sender, other_invitation, other_key), sender, other_key))
    owner_grant = {"Authorization": "Recipient " + allowed.json()["token"]}
    other_grant = {"Authorization": "Recipient " + other.json()["token"]}
    assert client.get(BASE + "/items", headers=owner_grant).json() == [{"item_id": str(item)}]
    assert client.get(f"{BASE}/items/{item}/chunks/0", headers=owner_grant).content == ciphertext
    assert client.get(BASE + "/items", headers=other_grant).json() == []
    assert client.get(f"{BASE}/items/{item}/chunks/0", headers=other_grant).status_code == 404

    assert client.delete(f"/api/recipient-assignments/{recipient_id}/{item}").status_code == 204
    assert client.get(f"{BASE}/items/{item}/chunks/0", headers=owner_grant).status_code == 404
    assert client.post("/api/activity-control/active").status_code == 200
    assert client.get(BASE + "/items", headers=owner_grant).status_code == 403

    assert client.delete(f"/api/trusted-contacts/{first_contact}").status_code == 204
    assert client.delete(f"/api/trusted-contacts/{second_contact}").status_code == 204
    assert client.delete(f"/api/recipients/{recipient_id}").status_code == 204
    assert client.delete(f"/api/recipients/{other_id}").status_code == 204
    revision_header = '"' + revision + '"'
    assert client.delete(f"{VAULT}/{item}", headers={
        "Authorization": f"Bearer {__import__('security').create_access_token(owner)}",
        "If-Match": revision_header,
    }).status_code == 204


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


def test_vault_file_migration_repeat_and_rollback(environment):
    _, db, _, _, _ = environment
    migration = Path(__file__).resolve().parents[1] / "migrations" / "0008_encrypted_vault_files.sql"
    schema = sql.Identifier("file_rollback_" + uuid4().hex)
    from schema import SCHEMA_SQL

    with db.connection() as conn, conn.cursor() as cursor:
        with conn.transaction(force_rollback=True):
            cursor.execute(sql.SQL("CREATE SCHEMA {}").format(schema))
            cursor.execute(sql.SQL("SET LOCAL search_path TO {}").format(schema))
            cursor.execute(SCHEMA_SQL)
            for path in sorted(migration.parent.glob("000[1-7]_*.sql")):
                cursor.execute(path.read_text(encoding="utf-8"))
            cursor.execute("INSERT INTO \"USER\" (\"Name\", \"Email\") VALUES ('Synthetic', 'file@example.test')")
            with conn.transaction(force_rollback=True):
                for _ in range(2):
                    cursor.execute(migration.read_text(encoding="utf-8"))
                for table in ("vault_file_upload", "vault_file_upload_chunk", "vault_file_chunk"):
                    cursor.execute("SELECT to_regclass(%s) AS table_name", (table,))
                    assert cursor.fetchone()["table_name"] is not None
            for table in ("vault_file_upload", "vault_file_upload_chunk", "vault_file_chunk"):
                cursor.execute("SELECT to_regclass(%s) AS table_name", (table,))
                assert cursor.fetchone()["table_name"] is None
            cursor.execute('SELECT count(*) AS n FROM "USER"')
            assert cursor.fetchone()["n"] == 1
