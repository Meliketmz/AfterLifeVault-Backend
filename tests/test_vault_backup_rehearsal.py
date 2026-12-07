"""A pg_dump/pg_restore rehearsal scoped to a labelled disposable test container."""

import base64
import os
import re
import secrets
import subprocess
from pathlib import Path
from uuid import uuid4

import pytest

from schema import SCHEMA_SQL


def test_backup_restore_before_and_after_ordered_vault_migrations():
    container = os.environ.get("AFTERLIFE_BACKUP_TEST_CONTAINER")
    if not container:
        pytest.skip("A disposable backup test container is required")
    assert re.fullmatch(r"alv-recovery-pg-[0-9a-f]{12}", container)
    label = subprocess.run(
        ["docker", "inspect", "--format", '{{index .Config.Labels "afterlife.backup-test"}}', container],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    assert label == "disposable"

    def pg(*args, input_text=None):
        result = subprocess.run(
            ["docker", "exec", "-i", container, *args],
            input=input_text, capture_output=True, text=True,
        )
        assert result.returncode == 0, f"{args[0]} failed inside the disposable PostgreSQL container"
        return result.stdout.strip()

    def query(db, sql_text):
        return pg("psql", "-XqAt", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", db, input_text=sql_text)

    run_id = uuid4().hex[:12]
    source, pre, post = (f"vault_c_{stage}_{run_id}" for stage in ("source", "pre", "post"))
    for database in (source, pre, post):
        pg("createdb", "-U", "postgres", database)
    query(source, SCHEMA_SQL)
    owner, legacy, current, deleted, key = (uuid4() for _ in range(5))
    query(source, f"""
        INSERT INTO "USER" ("Id", "Name", "Email") VALUES ('{owner}', 'Synthetic', 'backup@example.test');
        INSERT INTO "VAULT_ITEM" ("Id", "OwnerUserId", "Title", "Type", "Content")
        VALUES ('{legacy}', '{owner}', 'Synthetic legacy', 'message', 'synthetic legacy sentinel');
    """)
    before = f"/tmp/{pre}.dump"
    after = f"/tmp/{post}.dump"
    pg("pg_dump", "-U", "postgres", "--no-owner", "-Fc", "-f", before, source)
    migrations = Path(__file__).parents[1] / "migrations"
    query(source, (migrations / "0002_encrypted_vault.sql").read_text(encoding="utf-8"))
    assert query(source, 'SELECT "EncryptionVersion" IS NULL FROM "VAULT_ITEM";') == "t"
    query(source, (migrations / "0003_vault_recovery.sql").read_text(encoding="utf-8"))

    def segment(size):
        return base64.urlsafe_b64encode(secrets.token_bytes(size)).decode().rstrip("=")

    recovery = f"alr1.{key}.{segment(32)}.{segment(12)}.{segment(48)}"
    envelope = f"alv1.{current}.{segment(12)}.{segment(32)}.{segment(40)}"
    deleted_envelope = f"alv1.{deleted}.{segment(12)}.{segment(32)}.{segment(40)}"
    query(source, f"""
        INSERT INTO "VAULT_RECOVERY" VALUES ('{owner}', '{key}', '{recovery}');
        INSERT INTO "VAULT_ITEM" ("Id", "OwnerUserId", "Title", "Type", "Content", "EncryptionVersion", "AccountKeyId")
        VALUES ('{current}', '{owner}', 'Encrypted text', 'encrypted_text', '{envelope}', 1, '{key}'),
               ('{deleted}', '{owner}', 'Encrypted text', 'encrypted_text', '{deleted_envelope}', 1, '{key}');
        DELETE FROM "VAULT_ITEM" WHERE "Id" = '{deleted}';
    """)
    pg("pg_dump", "-U", "postgres", "--no-owner", "-Fc", "-f", after, source)

    pg("pg_restore", "-U", "postgres", "--no-owner", "--exit-on-error", "-d", pre, before)
    assert query(pre, """SELECT to_regclass('"VAULT_RECOVERY"') IS NULL
        AND NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'VAULT_ITEM'
                        AND column_name IN ('EncryptionVersion', 'AccountKeyId'));""") == "t"
    assert query(pre, """SELECT "Content" = 'synthetic legacy sentinel' FROM "VAULT_ITEM";""") == "t"

    pg("pg_restore", "-U", "postgres", "--no-owner", "--exit-on-error", "-d", post, after)
    assert query(post, f"""
        SELECT EXISTS (SELECT 1 FROM "VAULT_ITEM" i JOIN "VAULT_RECOVERY" r
            ON (r."OwnerUserId", r."KeyId") = (i."OwnerUserId", i."AccountKeyId")
            WHERE i."Id" = '{current}' AND i."Content" = '{envelope}' AND r."Envelope" = '{recovery}')
        AND EXISTS (SELECT 1 FROM "VAULT_ITEM" WHERE "Id" = '{legacy}' AND "AccountKeyId" IS NULL)
        AND NOT EXISTS (SELECT 1 FROM "VAULT_ITEM" WHERE "Id" = '{deleted}')
        AND EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'vault_item_recovery_key_fk');
    """) == "t"
