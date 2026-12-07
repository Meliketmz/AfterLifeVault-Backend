"""Isolated HTTP/SQL regression tests for FAZ 3A person and assignment APIs.

Run with: python -m pytest tests/test_faz3a_people.py -q
Requires AFTERLIFE_TEST_DATABASE_URL pointing to disposable localhost
'afterlife_auth_test' database; NEVER a live database.
"""
import os
import secrets
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4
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
            }):
                import main
                import recipient
                import trusted_contact
                import recipient_assignment
                import access_code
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

                modules = (recipient, trusted_contact, recipient_assignment, access_code, security)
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
