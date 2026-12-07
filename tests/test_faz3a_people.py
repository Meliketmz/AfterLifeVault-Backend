"""Isolated HTTP/SQL regression tests for FAZ 3A person and assignment APIs.

Run with: python -m pytest tests/test_faz3a_people.py -q
Requires AFTERLIFE_TEST_DATABASE_URL pointing to disposable localhost
'afterlife_auth_test' database; NEVER a live database.
"""
import os
import re
import secrets
from contextlib import ExitStack
from pathlib import Path
from uuid import UUID, uuid4
from unittest.mock import patch

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.errors import ForeignKeyViolation


@pytest.fixture(scope="module")
def environment():
    dsn = os.getenv("AFTERLIFE_TEST_DATABASE_URL", "")
    if not dsn:
        pytest.skip("AFTERLIFE_TEST_DATABASE_URL must point to disposable test DB")
    params = conninfo_to_dict(dsn)
    if (params.get("host") != "127.0.0.1" or
            params.get("dbname") != "afterlife_auth_test" or
            params.get("port") != "55432" or
            any(k in params for k in ("hostaddr", "service"))):
        pytest.fail("Refusing non-isolated database: require 127.0.0.1:55432/afterlife_auth_test")
    schema_name = "faz3a_" + uuid4().hex
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema_name)))
        try:
            safe_dsn = make_conninfo(dsn, options=f"-c search_path={schema_name}")
            with patch.dict(os.environ, {
                "DATABASE_URL_POOLED": safe_dsn, "PYTHON_DOTENV_DISABLED": "1",
                "JWT_SECRET_KEY": secrets.token_urlsafe(32),
                "EMAIL_VERIFICATION_SECRET": secrets.token_urlsafe(32),
            }):
                import main
                import activity_control
                import recipient_release
                import recipient
                import trusted_contact
                import vault
                import vault_recovery
                import vault_files
                import recipient_assignment
                import access_code
                import person_invitation
                from database import Database
                from schema import create_schema
                import security

                db = Database(dsn=safe_dsn)
                create_schema(db)
                owner_a, owner_b = uuid4(), uuid4()
                with db.connection() as conn, conn.cursor() as cursor:
                    for uid in (owner_a, owner_b):
                        cursor.execute('INSERT INTO "USER" ("Id", "Name", "Email") VALUES (%s,%s,%s)',
                                       (uid, "Test Owner", f"{uid}@example.test"))
                current = {"id": owner_a}
                tokens = {owner: security.create_access_token(owner) for owner in (owner_a, owner_b)}

                class AuthenticatedClient(TestClient):
                    def request(self, *args, **kwargs):
                        if kwargs.get("headers") is None and current["id"] is not None:
                            kwargs["headers"] = {"Authorization": f"Bearer {tokens[current['id']]}"}
                        return super().request(*args, **kwargs)

                modules = (recipient, trusted_contact, recipient_assignment, access_code, person_invitation, activity_control, recipient_release, vault, vault_recovery, vault_files, security)
                with ExitStack() as stack:
                    for module in modules:
                        stack.enter_context(patch.object(module, "database", db))
                    with AuthenticatedClient(main.app) as client:
                        yield client, db, current, owner_a, owner_b
                db.close()
        finally:
            admin.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema_name)))


def test_contacts_and_recipient_owner_isolation(environment):
    client, db, current, owner_a, owner_b = environment
    person = {"name": "Example Person", "email": "person@example.test"}
    contact = client.post("/api/trusted-contacts", json=person)
    assert contact.status_code == 201, contact.text
    cid = contact.json()["id"]
    assert contact.json()["status"] == "draft"
    assert client.post("/api/trusted-contacts", json=person).status_code == 200
    recipient = client.post("/api/recipients", json=person)
    assert recipient.status_code == 201, recipient.text
    rid = recipient.json()["id"]
    assert client.post("/api/recipients", json=person).status_code == 200
    assert client.post("/api/recipients", json={**person, "name": "Different"}).status_code == 409
    assert client.post("/api/trusted-contacts", json={**person, "status": "verified"}).status_code == 422
    current["id"] = owner_b
    try:
        assert client.get("/api/trusted-contacts").json() == []
        assert client.get("/api/recipients").json() == []
        assert client.put(f"/api/trusted-contacts/{cid}", json=person).status_code == 404
        assert client.put(f"/api/recipients/{rid}", json=person).status_code == 404
        assert client.delete(f"/api/trusted-contacts/{cid}").status_code == 404
        assert client.delete(f"/api/recipients/{rid}").status_code == 404
    finally:
        current["id"] = owner_a
    assert client.delete(f"/api/trusted-contacts/{cid}").status_code == 204
    assert client.delete(f"/api/recipients/{rid}").status_code == 204


def test_assignment_is_owner_scoped_and_idempotent(environment):
    client, db, current, owner_a, owner_b = environment
    r = client.post("/api/recipients", json={"name": "Recipient A", "email": "assign-a@example.test"})
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    key_id = uuid4()
    vault_id = uuid4()
    with db.connection() as conn, conn.cursor() as cursor:
        cursor.execute('INSERT INTO "VAULT_RECOVERY" ("OwnerUserId", "KeyId", "Envelope") VALUES (%s,%s,%s)',
                       (owner_a, key_id, "x" * 167))
        cursor.execute('''INSERT INTO "VAULT_ITEM"
            ("Id", "OwnerUserId", "Title", "Type", "Content", "Status", "EncryptionVersion", "AccountKeyId")
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s)''',
            (vault_id, owner_a, "Encrypted", "encrypted_text", "synthetic-ciphertext", "active", 1, key_id))
    url = f"/api/recipient-assignments/{rid}/{vault_id}"
    assert client.put(url).status_code == 204
    assert client.put(url).status_code == 204
    assert [x["id"] for x in client.get(f"/api/recipient-assignments/{rid}").json()] == [str(vault_id)]
    with db.connection() as conn, conn.cursor() as cursor:
        cursor.execute('''SELECT count(*) AS n FROM "VAULT_RECIPIENT_ASSIGNMENT"
            WHERE "OwnerUserId"=%s AND "RecipientId"=%s AND "VaultItemId"=%s''',
            (owner_a, rid, vault_id))
        assert cursor.fetchone()["n"] == 1
    current["id"] = owner_b
    try:
        assert client.get(f"/api/recipient-assignments/{rid}").status_code == 404
        assert client.put(url).status_code == 404
        assert client.delete(url).status_code == 404
        assert client.get("/api/recipient-assignments/catalog").json() == []
    finally:
        current["id"] = owner_a
    assert client.delete(url).status_code == 204
    assert client.get(f"/api/recipient-assignments/{rid}").json() == []


def test_many_to_many_wrong_role_and_cascades(environment):
    client, db, current, owner_a, owner_b = environment

    def person(path):
        response = client.post(path, json={"name": "Synthetic Person", "email": f"{uuid4()}@example.test"})
        assert response.status_code == 201
        return response.json()["id"]

    path = "/api/recipient-assignments"
    first, second = person("/api/recipients"), person("/api/recipients")
    contact = person("/api/trusted-contacts")
    with db.connection() as conn, conn.cursor() as cur:
        cur.execute('SELECT "KeyId" AS id FROM "VAULT_RECOVERY" WHERE "OwnerUserId" = %s', (owner_a,))
        row = cur.fetchone()
        key = row["id"] if row else uuid4()
        if row is None:
            cur.execute('INSERT INTO "VAULT_RECOVERY" VALUES (%s,%s,%s)', (owner_a, key, "x" * 167))
        item_a, item_b = uuid4(), uuid4()
        for item in (item_a, item_b):
            cur.execute(
                '''INSERT INTO "VAULT_ITEM"
                ("Id","OwnerUserId","Title","Type","Content","Status","EncryptionVersion","AccountKeyId")
                VALUES (%s,%s,'Synthetic hidden title','encrypted_text','synthetic-ciphertext','active',1,%s)''',
                (item, owner_a, key),
            )
    assert client.put(f"{path}/{contact}/{item_a}").status_code == 404
    assert client.get(f"{path}/{first}", headers={}).status_code == 401
    import security
    wrong_role = security.create_access_token(contact)
    assert client.get(path + "/catalog", headers={"Authorization": f"Bearer {wrong_role}"}).status_code == 401
    for recipient, item in ((first, item_a), (first, item_b), (second, item_a)):
        assert client.put(f"{path}/{recipient}/{item}").status_code == 204
    assert {x["id"] for x in client.get(f"{path}/{first}").json()} == {str(item_a), str(item_b)}
    assert client.get(f"{path}/{second}").json() == [{"id": str(item_a), "category": "messages"}]
    assert client.put(f"/api/recipients/{first}", json={"name": "Renamed", "email": "new@example.test"}).status_code == 409
    current["id"] = owner_b
    try:
        other = person("/api/recipients")
        assert client.put(f"{path}/{other}/{item_a}").status_code == 404
        with pytest.raises(ForeignKeyViolation):
            with db.connection() as conn, conn.cursor() as cur:
                cur.execute('INSERT INTO "VAULT_RECIPIENT_ASSIGNMENT" VALUES (%s,%s,%s)', (owner_b, item_a, other))
    finally:
        current["id"] = owner_a
    assert client.delete(f"/api/recipients/{first}").status_code == 204
    assert client.get(f"{path}/{first}").status_code == 404
    assert client.get(f"{path}/{second}").json() == [{"id": str(item_a), "category": "messages"}]
    with db.connection() as conn, conn.cursor() as cur:
        cur.execute('DELETE FROM "VAULT_ITEM" WHERE "Id" = %s', (item_a,))
    assert client.get(f"{path}/{second}").json() == []


def test_0004_rollback_preserves_preexisting_rows(environment):
    _, db, _, _, _ = environment
    from schema import SCHEMA_SQL

    migration = (Path(__file__).parents[1] / "migrations/0004_recipient_assignments.sql").read_text(encoding="utf-8")
    isolated = sql.Identifier(f"rollback_3a_{uuid4().hex}")
    with db.connection() as conn, conn.cursor() as cur, conn.transaction(force_rollback=True):
        cur.execute(sql.SQL("CREATE SCHEMA {}").format(isolated))
        cur.execute(sql.SQL("SET LOCAL search_path TO {}").format(isolated))
        cur.execute(SCHEMA_SQL)
        cur.execute("""INSERT INTO "USER" ("Name", "Email") VALUES ('Synthetic', 'owner@example.test') RETURNING "Id" AS id""")
        owner = cur.fetchone()["id"]
        cur.execute(
            """INSERT INTO "RECIPIENT" ("OwnerUserId", "Name", "Email") VALUES
            (%s, 'First legacy', 'legacy@example.test'), (%s, 'Second legacy', 'LEGACY@example.test')""", (owner, owner),
        )
        with conn.transaction(force_rollback=True):
            cur.execute(migration)
            cur.execute(migration)
            cur.execute("""SELECT to_regclass('"VAULT_RECIPIENT_ASSIGNMENT"') IS NOT NULL AS present""")
            assert cur.fetchone()["present"]
        cur.execute("""SELECT to_regclass('"VAULT_RECIPIENT_ASSIGNMENT"') IS NULL AS absent""")
        assert cur.fetchone()["absent"]
        cur.execute('SELECT count(*) AS n FROM "RECIPIENT" WHERE "OwnerUserId" = %s', (owner,))
        assert cur.fetchone()["n"] == 2


@pytest.fixture
def invitation_mail():
    with patch("person_invitation.get_email_sender") as factory:
        yield factory.return_value.send


def new_invitee(client, role, email=None):
    address = email or f"{uuid4()}@example.test"
    response = client.post(f"/api/{role}", json={"name": "Sentetik davet kişisi", "email": address})
    assert response.status_code == 201
    assert response.json()["status"] == "draft"
    return response.json()["id"], address


def sent_proof(invitation_mail):
    email = invitation_mail.call_args.kwargs
    body = email["body"]
    return {"invitation_id": re.search(r"Davet kimliği: ([a-f0-9-]{36})", body)[1],
            "code": re.search(r"Doğrulama kodu: ([0-9]{6})", body)[1]}


@pytest.mark.parametrize("role", ["trusted-contacts", "recipients"])
def test_invitation_verifies_own_person_once_without_an_owner_token(environment, invitation_mail, role):
    client, db, current, owner_a, owner_b = environment
    person, email = new_invitee(client, role)
    path = f"/api/person-invitations/{role}/{person}"
    current["id"] = owner_b
    try:
        assert client.post(path).status_code == 404
        assert not invitation_mail.called
    finally:
        current["id"] = owner_a
    assert client.post(path, headers={}).status_code == 401
    assert client.post(path).status_code == 204
    assert invitation_mail.call_args.kwargs["recipients"] == email
    proof = sent_proof(invitation_mail)
    assert client.post(path).status_code == 429
    assert next(p for p in client.get(f"/api/{role}").json() if p["id"] == person)["status"] == "pending"
    with db.connection() as conn, conn.cursor() as cur:
        cur.execute('SELECT "CodeHash" AS hash FROM "PERSON_INVITATION" WHERE "Id"=%s', (UUID(proof["invitation_id"]),))
        digest = cur.fetchone()["hash"]
        assert len(digest) == 64 and digest != proof["code"]
    verified = client.post("/api/person-invitations/verify", json=proof, headers={})
    assert verified.status_code == 204 and not verified.content
    assert client.post("/api/person-invitations/verify", json=proof, headers={}).status_code == 400
    assert client.post(path).status_code == 409
    assert next(p for p in client.get(f"/api/{role}").json() if p["id"] == person)["status"] == "verified"
    with db.connection() as conn, conn.cursor() as cur:
        cur.execute('SELECT "CodeHash" IS NULL AS cleared FROM "PERSON_INVITATION" WHERE "Id"=%s',
                    (UUID(proof["invitation_id"]),))
        assert cur.fetchone()["cleared"]


def test_invitation_failures_expiry_attempts_resend_and_address_change(environment, invitation_mail):
    client, db, _, _, _ = environment
    role = "recipients"
    person, _ = new_invitee(client, role)
    path = f"/api/person-invitations/{role}/{person}"
    verify = "/api/person-invitations/verify"

    invitation_mail.side_effect = RuntimeError("synthetic provider failure")
    assert client.post(path).status_code == 503
    assert client.get(f"/api/{role}/{person}").json()["status"] == "draft"
    invitation_mail.side_effect = None
    assert client.post(path).status_code == 204
    original = sent_proof(invitation_mail)
    bad = "000001" if original["code"] == "000000" else "000000"
    for _ in range(5):
        assert client.post(verify, json={**original, "code": bad}, headers={}).status_code == 400
    assert client.post(verify, json=original, headers={}).status_code == 400
    assert client.get(f"/api/{role}/{person}").json()["status"] == "draft"

    def age_invitation():
        with db.connection() as conn, conn.cursor() as cur:
            cur.execute('''UPDATE "PERSON_INVITATION"
                SET "SentAt" = now() - interval '6 minutes', "ExpiresAt" = now() - interval '1 minute'
                WHERE "RecipientId" = %s''', (person,))

    age_invitation()
    assert client.post(path).status_code == 204
    expired = sent_proof(invitation_mail)
    assert expired["invitation_id"] != original["invitation_id"]
    assert client.post(verify, json=original, headers={}).status_code == 400
    age_invitation()
    assert client.post(verify, json=expired, headers={}).status_code == 400
    assert client.post(path).status_code == 204
    current = sent_proof(invitation_mail)
    update = client.put(f"/api/{role}/{person}", json={"name": "Yeni adres", "email": f"{uuid4()}@example.test"})
    assert update.json()["status"] == "draft"
    assert client.post(verify, json=current, headers={}).status_code == 400
    malformed = client.post(verify, json={**current, "code": "private-marker"}, headers={})
    assert malformed.status_code == 422 and "private-marker" not in malformed.text


def test_same_email_has_independent_role_invitations(environment, invitation_mail):
    client, _, _, _, _ = environment
    contact, email = new_invitee(client, "trusted-contacts")
    recipient, _ = new_invitee(client, "recipients", email)
    send = "/api/person-invitations"
    with patch("person_invitation.secrets.randbelow", side_effect=[123, 456]):
        assert client.post(f"{send}/trusted-contacts/{contact}").status_code == 204
        for_contact = sent_proof(invitation_mail)
        assert client.post(f"{send}/recipients/{recipient}").status_code == 204
        for_recipient = sent_proof(invitation_mail)
    assert client.post(f"{send}/verify", headers={}, json={**for_recipient, "code": for_contact["code"]}).status_code == 400
    assert client.post(f"{send}/verify", headers={}, json=for_contact).status_code == 204
    assert client.get(f"/api/recipients/{recipient}").json()["status"] == "pending"
    assert client.post(f"{send}/verify", headers={}, json=for_recipient).status_code == 204
