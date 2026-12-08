import base64
import importlib
import os
import re
import secrets
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from threading import Barrier
from unittest.mock import patch
from uuid import uuid4

import jwt
import psycopg
from fastapi.testclient import TestClient
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.errors import UndefinedTable


AUTH = "/api/auth"
EMAIL = f"{AUTH}/email-verification"
VAULT = "/api/vault-items"
RECOVERY = "/api/vault-recovery"
RECIPIENTS = "/api/recipients"
CODES = "/api/access-codes"


class AuthIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        dsn = os.getenv("AFTERLIFE_TEST_DATABASE_URL")
        if not dsn:
            raise unittest.SkipTest("AFTERLIFE_TEST_DATABASE_URL is not configured")
        parameters = conninfo_to_dict(dsn)
        if (
            parameters.get("host") != "127.0.0.1"
            or parameters.get("dbname") != "afterlife_auth_test"
            or any(key in parameters for key in ("hostaddr", "service"))
        ):
            raise ValueError("Use a disposable afterlife_auth_test database on 127.0.0.1")

        schema_name = f"auth_test_{uuid4().hex}"
        cls.schema_name = sql.Identifier(schema_name)
        cls.connection = psycopg.connect(
            make_conninfo(dsn, connect_timeout=5), autocommit=True,
        )
        cls.addClassCleanup(cls.connection.close)
        cls.connection.execute(sql.SQL("CREATE SCHEMA {}").format(cls.schema_name))
        cls.addClassCleanup(
            cls.connection.execute,
            sql.SQL("DROP SCHEMA {} CASCADE").format(cls.schema_name),
        )
        cls.connection.execute(sql.SQL("SET search_path TO {}").format(cls.schema_name))

        cls.jwt_key = secrets.token_urlsafe(32)
        environment = patch.dict(os.environ, {
            "PYTHON_DOTENV_DISABLED": "1",
            "DATABASE_URL_POOLED": make_conninfo(
                dsn, options=f"-c search_path={schema_name}", connect_timeout=5,
            ),
            "EMAIL_VERIFICATION_SECRET": secrets.token_urlsafe(32),
            "JWT_SECRET_KEY": cls.jwt_key,
        })
        environment.start()
        cls.addClassCleanup(environment.stop)

        from database import Database
        from main import app
        from schema import SCHEMA_SQL, create_schema
        from vault_recovery import encrypted_vault_available

        cls.connection.execute(SCHEMA_SQL)
        cls.legacy_email = f"{uuid4().hex}@example.test"
        cls.connection.execute(
            """
            INSERT INTO "EMAIL_VERIFICATION"
                ("Email", "CodeHash", "ExpiresAt", "LastSentAt", "VerifiedAt")
            VALUES (%s, '', now(), now() - interval '1 day', now() - interval '1 day')
            """,
            (cls.legacy_email,),
        )
        test_database = Database()
        cls.addClassCleanup(test_database.close)
        create_schema(test_database)
        create_schema(test_database)
        for name in (
            "auth", "email_verification", "security", "vault", "vault_recovery", "recipient",
            "access_code", "trusted_contact", "recipient_assignment", "person_invitation", "activity_control", "recipient_release",
        ):
            router_database = Database()
            cls.addClassCleanup(router_database.close)
            binding = patch.object(importlib.import_module(name), "database", router_database)
            binding.start()
            cls.addClassCleanup(binding.stop)
        cls.client = TestClient(app)
        cls.addClassCleanup(cls.client.close)
        cls.app = app
        cls.vault_flag = staticmethod(encrypted_vault_available)

    def setUp(self):
        self.app.dependency_overrides[self.vault_flag] = lambda: True
        self.addCleanup(self.app.dependency_overrides.pop, self.vault_flag, None)
        self.password = secrets.token_urlsafe(24)
        self.outbox = {}
        sender = patch("email_verification.get_email_sender")
        mock_sender = sender.start()
        self.addCleanup(sender.stop)
        mock_sender.return_value.send.side_effect = self.capture_mail

    def capture_mail(self, *, recipients, subject, body):
        self.outbox[recipients] = re.search(r"\b[0-9]{6}\b", body).group()

    def email(self):
        return f"{uuid4().hex}@example.test"

    def request_code(self, email):
        response = self.client.post(f"{EMAIL}/request", json={"email": email})
        self.assertEqual(response.status_code, 202)
        return self.outbox[email.strip().lower()]

    def confirm(self, email, code):
        return self.client.post(f"{EMAIL}/confirm", json={"email": email, "code": code})

    def verify_email(self, email):
        response = self.confirm(email, self.request_code(email))
        self.assertEqual(response.status_code, 200)
        return response.json()

    def register(self, email, proof):
        return self.client.post(f"{AUTH}/register", json={
            "name": "Synthetic User", "email": email, "password": self.password,
            "registration_proof": proof,
        })

    def create_account(self, email):
        proof = self.verify_email(email)["registration_proof"]
        response = self.register(email, proof)
        self.assertEqual(response.status_code, 201)
        return response.json()

    def login(self, email, password):
        return self.client.post(f"{AUTH}/login", json={"email": email, "password": password})

    def authorization(self, email):
        response = self.login(email, self.password)
        self.assertEqual(response.status_code, 200)
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    def test_verification_cooldown_attempt_limit_and_code_reuse(self):
        email = self.email()
        code = self.request_code(email)
        resend = self.client.post(f"{EMAIL}/request", json={"email": email})
        self.assertEqual(resend.status_code, 429)
        incorrect = f"{(int(code) + 1) % 1_000_000:06d}"
        for _ in range(5):
            self.assertEqual(self.confirm(email, incorrect).status_code, 400)
        self.assertEqual(self.confirm(email, code).status_code, 400)

        another_email = self.email()
        another_code = self.request_code(another_email)
        self.assertEqual(self.confirm(another_email, another_code).status_code, 200)
        self.assertEqual(self.confirm(another_email, another_code).status_code, 400)

    def test_expired_email_code_is_rejected(self):
        email = self.email()
        code = self.request_code(email)
        self.connection.execute(
            'UPDATE "EMAIL_VERIFICATION" SET "ExpiresAt" = now() - interval \'1 second\' WHERE "Email" = %s',
            (email,),
        )
        self.assertEqual(self.confirm(email, code).status_code, 400)

    def test_verification_requires_a_bare_email_address(self):
        response = self.client.post(
            f"{EMAIL}/request", json={"email": f"Synthetic User <{self.email()}>"},
        )
        self.assertEqual(response.status_code, 422)
        self.assertFalse(self.outbox)

    def test_simultaneous_first_code_requests_send_one_message(self):
        email = self.email()
        barrier = Barrier(2, timeout=5)

        def request_code():
            barrier.wait()
            return self.client.post(f"{EMAIL}/request", json={"email": email}).status_code

        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(request_code)
            second = executor.submit(request_code)
        self.assertEqual(sorted((first.result(), second.result())), [202, 429])
        self.assertIn(email, self.outbox)

    def test_registration_requires_verified_email_and_normalizes_address(self):
        email = self.email()
        self.assertEqual(self.register(email, secrets.token_urlsafe(32)).status_code, 403)
        account = self.create_account(f" {email.upper()} ")
        self.assertEqual(account["email"], email)
        self.assertEqual(set(account), {"id", "name", "email"})
        stored = self.connection.execute(
            'SELECT "PasswordHash", "EmailVerified" FROM "USER" WHERE "Id" = %s',
            (account["id"],),
        ).fetchone()
        self.assertTrue(stored[0].startswith("$argon2id$"))
        self.assertTrue(stored[1])

    def test_confirmation_returns_only_one_proof_and_stores_its_digest(self):
        email = self.email()
        code = self.request_code(email)
        response = self.confirm(email, code)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        proof = response.json()["registration_proof"]
        self.assertRegex(proof, r"^[A-Za-z0-9_-]{43}$")
        digest, lifetime = self.connection.execute(
            """
            SELECT "RegistrationProofHash", "RegistrationProofExpiresAt" - "VerifiedAt"
            FROM "EMAIL_VERIFICATION" WHERE "Email" = %s
            """,
            (email,),
        ).fetchone()
        self.assertEqual(digest, sha256(proof.encode()).hexdigest())
        self.assertEqual(lifetime, timedelta(minutes=5))
        self.assertEqual(self.confirm(email, code).status_code, 400)
        self.outbox.clear()
        self.assertEqual(self.client.post(f"{EMAIL}/request", json={"email": email}).status_code, 202)
        self.assertNotIn(email, self.outbox)
        self.assertEqual(self.register(email, proof).status_code, 201)
        self.assertEqual(self.register(email, proof).status_code, 403)
        self.assertEqual(self.connection.execute(
            'SELECT "RegistrationProofHash", "RegistrationProofExpiresAt" '
            'FROM "EMAIL_VERIFICATION" WHERE "Email" = %s', (email,),
        ).fetchone(), (None, None))

    def test_registration_validation_does_not_serialize_credentials(self):
        email = self.email()
        proof = self.verify_email(email)["registration_proof"]
        payload = {"email": email, "password": self.password}
        missing = self.client.post(f"{AUTH}/register", json={**payload, "name": "Synthetic User"})
        self.assertEqual(missing.status_code, 422)
        self.assertEqual(missing.json()["detail"][0]["loc"], ["body", "registration_proof"])
        invalid = self.client.post(
            f"{AUTH}/register", json={**payload, "registration_proof": proof},
        )
        self.assertEqual(invalid.status_code, 422)
        self.assertNotIn(proof, invalid.text)
        self.assertNotIn(self.password, invalid.text)

    def test_proof_cannot_register_a_different_verified_email(self):
        first, second = self.email(), self.email()
        first_proof = self.verify_email(first)["registration_proof"]
        second_proof = self.verify_email(second)["registration_proof"]
        self.assertEqual(self.register(second, first_proof).status_code, 403)
        self.assertEqual(self.register(second, second_proof).status_code, 201)
        self.assertEqual(self.register(first, first_proof).status_code, 201)

    def test_expired_proof_is_rejected_and_can_be_replaced(self):
        email = self.email()
        old_proof = self.verify_email(email)["registration_proof"]
        past = datetime.now(timezone.utc) - timedelta(minutes=5)
        self.connection.execute(
            """
            UPDATE "EMAIL_VERIFICATION"
            SET "RegistrationProofExpiresAt" = %s, "LastSentAt" = %s
            WHERE "Email" = %s
            """,
            (past, past, email),
        )
        self.assertEqual(self.register(email, old_proof).status_code, 403)
        new_proof = self.verify_email(email)["registration_proof"]
        self.assertNotEqual(old_proof, new_proof)
        self.assertEqual(self.register(email, old_proof).status_code, 403)
        self.assertEqual(self.register(email, new_proof).status_code, 201)

    def test_legacy_verification_row_needs_a_new_code(self):
        email = self.legacy_email
        self.assertEqual(self.register(email, secrets.token_urlsafe(32)).status_code, 403)
        self.assertIsNotNone(self.connection.execute(
            'SELECT "VerifiedAt" FROM "EMAIL_VERIFICATION" WHERE "Email" = %s', (email,),
        ).fetchone()[0])
        self.create_account(email)

    def test_account_conflict_rolls_back_proof_consumption(self):
        email = self.email()
        proof = self.verify_email(email)["registration_proof"]
        self.connection.execute(
            'INSERT INTO "USER" ("Name", "Email") VALUES (%s, %s)',
            ("Synthetic Existing User", email),
        )
        self.assertEqual(self.register(email, proof).status_code, 409)
        self.assertEqual(self.connection.execute(
            'SELECT "RegistrationProofHash" FROM "EMAIL_VERIFICATION" WHERE "Email" = %s',
            (email,),
        ).fetchone()[0], sha256(proof.encode()).hexdigest())

    def test_concurrent_registrations_create_one_account(self):
        email = self.email()
        proof = self.verify_email(email)["registration_proof"]
        barrier = Barrier(2, timeout=5)

        def attempt(address):
            barrier.wait()
            return self.register(address, proof).status_code

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(attempt, (email, email.upper())))
        self.assertEqual(sorted(results), [201, 403])
        self.assertEqual(self.connection.execute(
            'SELECT count(*) FROM "USER" WHERE lower("Email") = %s', (email,),
        ).fetchone()[0], 1)

    def test_login_credentials_and_token_contract(self):
        email = self.email()
        account = self.create_account(email)
        response = self.login(email.upper(), self.password)
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["token_type"], "bearer")
        self.assertEqual(body["expires_in"], 900)
        self.assertEqual(body["user"], account)
        claims = jwt.decode(
            body["access_token"], self.jwt_key, algorithms=["HS256"], issuer="afterlifevault-api",
        )
        self.assertEqual(claims["sub"], account["id"])
        self.assertEqual(claims["exp"] - claims["iat"], 900)
        wrong_password = self.login(email, secrets.token_urlsafe(24))
        unknown_email = self.login(self.email(), self.password)
        self.assertEqual(wrong_password.status_code, 401)
        self.assertEqual(unknown_email.status_code, 401)
        self.assertEqual(wrong_password.json(), unknown_email.json())

    def test_missing_invalid_and_expired_jwt_are_unauthorized(self):
        email = self.email()
        account = self.create_account(email)
        valid = self.authorization(email)
        self.setup_vault_recovery(valid)
        now = datetime.now(timezone.utc)
        claims = {
            "iss": "afterlifevault-api", "sub": account["id"],
            "iat": now - timedelta(minutes=20), "exp": now + timedelta(minutes=1),
        }
        invalid = jwt.encode(claims, secrets.token_urlsafe(32), algorithm="HS256")
        expired = jwt.encode(
            {**claims, "exp": now - timedelta(minutes=5)}, self.jwt_key, algorithm="HS256",
        )
        for path in (VAULT, RECOVERY, RECIPIENTS, CODES):
            self.assertEqual(self.client.get(path, headers=valid).status_code, 200)
            for case, token in (("missing", None), ("invalid signature", invalid), ("expired", expired)):
                with self.subTest(path=path, case=case):
                    headers = {} if token is None else {"Authorization": f"Bearer {token}"}
                    response = self.client.get(path, headers=headers)
                    self.assertEqual(response.status_code, 401)
                    self.assertEqual(response.headers["WWW-Authenticate"], "Bearer")

    @staticmethod
    def encrypted_fixture(record_id=None):
        # API zarfın şeklini denetler. AEAD doğrulaması Android istemcisinin sorumluluğundadır.
        def segment(size):
            return base64.urlsafe_b64encode(secrets.token_bytes(size)).decode("ascii").rstrip("=")

        return {"content": f"alv1.{record_id or uuid4()}.{segment(12)}.{segment(32)}.{segment(40)}"}

    def create_owned_records(self, headers):
        self.setup_vault_recovery(headers)
        vault = self.encrypted_fixture()
        recipient = {"name": "Synthetic Recipient", "email": self.email()}
        vault_response = self.client.post(VAULT, json=vault, headers=headers)
        recipient_response = self.client.post(RECIPIENTS, json=recipient, headers=headers)
        self.assertEqual(vault_response.status_code, 201)
        self.assertEqual(recipient_response.status_code, 201)
        code = {
            "recipient_id": recipient_response.json()["id"], "code_hash": "synthetic-hash",
            "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
        }
        code_response = self.client.post(CODES, json=code, headers=headers)
        self.assertEqual(code_response.status_code, 201)
        return {
            VAULT: (vault_response.json()["id"], vault),
            RECIPIENTS: (recipient_response.json()["id"], recipient),
            CODES: (code_response.json()["id"], code),
        }

    def test_two_accounts_cannot_access_each_others_records(self):
        email_a, email_b = self.email(), self.email()
        for email in (email_a, email_b):
            self.create_account(email)
        owner = self.authorization(email_a)
        other = self.authorization(email_b)
        owner_records = self.create_owned_records(owner)
        other_records = self.create_owned_records(other)

        for path, (owner_id, fields) in owner_records.items():
            with self.subTest(path=path):
                other_id = other_records[path][0]
                owner_path = f"{path}/{owner_id}"
                other_list = self.client.get(path, headers=other)
                self.assertEqual(other_list.status_code, 200)
                self.assertEqual([row["id"] for row in other_list.json()], [other_id])
                self.assertEqual(self.client.get(owner_path, headers=other).status_code, 404)
                mutation_headers = {
                    **other, "If-Match": '"' + sha256(fields["content"].encode()).hexdigest() + '"',
                } if path == VAULT else other
                if path != RECIPIENTS:
                    update = fields if path == VAULT else {
                        "code_hash": fields["code_hash"], "expires_at": fields["expires_at"], "used": True,
                    }
                    self.assertEqual(
                        self.client.put(owner_path, json=update, headers=mutation_headers).status_code, 404,
                    )
                self.assertEqual(self.client.delete(owner_path, headers=mutation_headers).status_code, 404)
                self.assertEqual(self.client.get(owner_path, headers=owner).status_code, 200)
        self.assertEqual(
            self.client.post(CODES, json=owner_records[CODES][1], headers=other).status_code, 404,
        )

    def test_people_and_assignments_persist_across_separate_logins(self):
        contacts = "/api/trusted-contacts"
        assignments = "/api/recipient-assignments"
        email_a, email_b = self.email(), self.email()
        for email in (email_a, email_b):
            self.create_account(email)

        first_login = self.authorization(email_a)
        records = self.create_owned_records(first_login)
        item_id = records[VAULT][0]
        recipient_id = records[RECIPIENTS][0]
        contact = self.client.post(
            contacts, json={"name": "Synthetic Trustee", "email": self.email()}, headers=first_login,
        )
        self.assertEqual(contact.status_code, 201)
        contact_id = contact.json()["id"]
        person_update = {"name": "Updated Trustee", "email": contact.json()["email"]}
        self.assertEqual(self.client.put(f"{contacts}/{contact_id}", json=person_update, headers=first_login).status_code, 200)
        recipient_update = {**records[RECIPIENTS][1], "name": "Updated Recipient"}
        self.assertEqual(
            self.client.put(f"{RECIPIENTS}/{recipient_id}", json=recipient_update, headers=first_login).status_code, 200,
        )
        link = f"{assignments}/{recipient_id}/{item_id}"
        self.assertEqual(self.client.put(link, headers=first_login).status_code, 204)

        def assert_saved(headers):
            for path, record_id, name in (
                (contacts, contact_id, "Updated Trustee"), (RECIPIENTS, recipient_id, "Updated Recipient"),
            ):
                rows = self.client.get(path, headers=headers)
                self.assertEqual(rows.status_code, 200)
                self.assertEqual([(row["id"], row["name"], row["status"]) for row in rows.json()],
                                 [(record_id, name, "draft")])
            self.assertEqual(self.client.get(f"{assignments}/{recipient_id}", headers=headers).json(),
                             [{"id": item_id, "category": "messages"}])

        self.assertEqual(self.client.get(contacts).status_code, 401)
        assert_saved(self.authorization(email_a))
        other = self.authorization(email_b)
        for path in (contacts, RECIPIENTS, f"{assignments}/catalog"):
            response = self.client.get(path, headers=other)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json(), [])
        self.assertEqual(self.client.get(f"{assignments}/{recipient_id}", headers=other).status_code, 404)
        self.assertEqual(self.client.put(link, headers=other).status_code, 404)
        final_login = self.authorization(email_a)
        assert_saved(final_login)
        self.assertEqual(self.client.delete(link, headers=final_login).status_code, 204)
        self.assertEqual(self.client.get(f"{assignments}/{recipient_id}", headers=final_login).json(), [])
        self.assertEqual(self.client.delete(f"{RECIPIENTS}/{recipient_id}", headers=final_login).status_code, 204)
        self.assertEqual(self.client.delete(f"{contacts}/{contact_id}", headers=final_login).status_code, 204)

    def test_encrypted_crud_keeps_legacy_plaintext_out_of_api(self):
        email = self.email()
        account = self.create_account(email)
        headers = self.authorization(email)
        self.setup_vault_recovery(headers)
        legacy_id = uuid4()
        self.connection.execute(
            'INSERT INTO "VAULT_ITEM" ("Id", "OwnerUserId", "Title", "Type", "Content") '
            "VALUES (%s, %s, 'legacy', 'message', 'synthetic legacy text')",
            (legacy_id, account["id"]),
        )
        legacy_path = f"{VAULT}/{legacy_id}"
        legacy_mutation = {**headers, "If-Match": '"' + sha256(b"synthetic legacy text").hexdigest() + '"'}
        self.assertEqual(self.client.get(VAULT, headers=headers).json(), [])
        self.assertEqual(self.client.get(legacy_path, headers=headers).status_code, 404)
        self.assertEqual(self.client.put(
            legacy_path, json=self.encrypted_fixture(legacy_id), headers=legacy_mutation,
        ).status_code, 404)
        self.assertEqual(self.client.delete(legacy_path, headers=legacy_mutation).status_code, 404)
        stored = self.connection.execute(
            'SELECT "Content", "EncryptionVersion" FROM "VAULT_ITEM" WHERE "Id" = %s', (legacy_id,),
        ).fetchone()
        self.assertEqual(stored, ("synthetic legacy text", None))

        body = self.encrypted_fixture()
        created = self.client.post(VAULT, json=body, headers=headers)
        self.assertEqual(created.status_code, 201)
        record = created.json()
        self.assertEqual(record["content"], body["content"])
        self.assertEqual(record["owner_user_id"], account["id"])
        self.assertEqual(record["title"], "Encrypted text")
        path = f"{VAULT}/{record['id']}"
        original_revision = {**headers, "If-Match": created.headers["ETag"]}
        self.assertEqual(self.client.post(VAULT, json=body, headers=headers).status_code, 409)
        self.assertEqual(self.client.get(path, headers=headers).json(), record)
        self.assertEqual(self.client.get(VAULT, headers=headers).json(), [record])

        self.assertEqual(self.client.put(path, json=self.encrypted_fixture(), headers=original_revision).status_code, 422)
        revised = self.encrypted_fixture(record["id"])
        self.assertEqual(self.client.put(path, json=revised, headers=headers).status_code, 428)
        self.assertEqual(self.client.delete(path, headers={**headers, "If-Match": "*"}).status_code, 422)
        updated = self.client.put(path, json=revised, headers=original_revision)
        self.assertEqual(updated.status_code, 200)
        self.assertEqual(updated.json()["content"], revised["content"])
        self.assertEqual(self.client.put(path, json=body, headers=original_revision).status_code, 412)
        self.assertEqual(self.client.delete(path, headers=original_revision).status_code, 412)
        self.assertEqual(self.client.get(path, headers=headers).json(), updated.json())
        self.assertEqual(self.client.delete(path, headers={**headers, "If-Match": updated.headers["ETag"]}).status_code, 204)
        self.assertEqual(self.client.get(path, headers=headers).status_code, 404)
        self.assertEqual(self.client.get(VAULT, headers=headers).json(), [])

    def test_vault_rejects_invalid_envelopes_without_echoing_input(self):
        email = self.email()
        self.create_account(email)
        headers = self.authorization(email)
        self.setup_vault_recovery(headers)
        valid = self.encrypted_fixture()
        parts = valid["content"].split(".")
        sentinel = "synthetic-sensitive-field"
        invalid_bodies = (
            {"content": sentinel},
            {"text": sentinel},
            {**valid, "title": sentinel},
            {"content": ".".join(["alv2", *parts[1:]])},
            {"content": ".".join([*parts[:2], "AA", *parts[3:]])},
            {"content": ".".join([*parts[:2], parts[2] + "=", *parts[3:]])},
            {"content": ".".join([*parts[:3], "AA", parts[4]])},
            {"content": ".".join([*parts[:4], "AA"])},
            {"content": "a" * 87521},
        )
        for i, body in enumerate(invalid_bodies):
            with self.subTest(case=i):
                response = self.client.post(VAULT, json=body, headers=headers)
                self.assertEqual(response.status_code, 422)
                self.assertNotIn(sentinel, response.text)
                self.assertNotIn('"input"', response.text)
        self.assertEqual(self.client.get(VAULT, headers=headers).json(), [])

    def test_vault_is_closed_without_test_override(self):
        email = self.email()
        self.create_account(email)
        headers = self.authorization(email)
        self.app.dependency_overrides.pop(self.vault_flag)
        self.assertEqual(self.client.get(VAULT).status_code, 401)
        self.assertEqual(self.client.get(VAULT, headers=headers).status_code, 403)
        self.assertEqual(self.client.post(VAULT, json=self.encrypted_fixture(), headers=headers).status_code, 403)
        self.assertEqual(self.client.get(RECOVERY, headers=headers).status_code, 403)

    @staticmethod
    def recovery_fixture():
        def segment(size):
            return base64.urlsafe_b64encode(secrets.token_bytes(size)).decode("ascii").rstrip("=")

        return {"envelope": f"alr1.{uuid4()}.{segment(32)}.{segment(12)}.{segment(48)}"}

    def setup_vault_recovery(self, headers):
        data = self.recovery_fixture()
        response = self.client.put(RECOVERY, json=data, headers=headers)
        self.assertEqual(response.status_code, 200)
        return data

    def test_recovery_is_owner_scoped_immutable_and_idempotent(self):
        first, second = self.email(), self.email()
        first_account = self.create_account(first)
        self.create_account(second)
        owner, other = self.authorization(first), self.authorization(second)
        self.assertEqual(self.client.get(VAULT, headers=owner).status_code, 409)
        self.assertIsNone(self.client.get(RECOVERY, headers=owner).json()["envelope"])
        original = self.setup_vault_recovery(owner)
        replay = self.client.put(RECOVERY, json=original, headers=owner)
        self.assertEqual(replay.status_code, 200)
        self.assertEqual(replay.headers["Cache-Control"], "no-store")
        self.assertEqual(replay.json(), {"owner_user_id": first_account["id"], **original})
        self.assertEqual(self.client.put(RECOVERY, json=self.recovery_fixture(), headers=owner).status_code, 409)
        self.assertIsNone(self.client.get(RECOVERY, headers=other).json()["envelope"])
        self.assertEqual(self.client.put(RECOVERY, json=original, headers=other).status_code, 409)
        self.assertIsNone(self.client.get(RECOVERY, headers=other).json()["envelope"])
        distinct = self.setup_vault_recovery(other)
        self.assertEqual(self.client.get(RECOVERY, headers=owner).json()["envelope"], original["envelope"])
        self.assertEqual(self.client.get(RECOVERY, headers=other).json()["envelope"], distinct["envelope"])

    def test_recovery_rejects_plaintext_bad_lengths_and_versions_without_echo(self):
        email = self.email()
        self.create_account(email)
        headers = self.authorization(email)
        valid = self.recovery_fixture()["envelope"]
        sentinel = "synthetic-recovery-sentinel"
        for payload in (
            {"envelope": valid, "recovery_secret": sentinel},
            {"envelope": sentinel},
            {"envelope": valid.replace("alr1.", "alr2.")},
            {"envelope": valid[:-1]},
            {"envelope": valid[:-1] + "="},
        ):
            response = self.client.put(RECOVERY, json=payload, headers=headers)
            self.assertEqual(response.status_code, 422)
            self.assertNotIn(sentinel, response.text)

    def test_concurrent_recovery_initializations_do_not_overwrite(self):
        email = self.email()
        self.create_account(email)
        headers = self.authorization(email)
        candidates = [self.recovery_fixture(), self.recovery_fixture()]
        gate = Barrier(len(candidates))

        def create(payload):
            gate.wait(timeout=5)
            return self.client.put(RECOVERY, json=payload, headers=headers).status_code

        with ThreadPoolExecutor(max_workers=2) as workers:
            outcomes = list(workers.map(create, candidates))
        self.assertEqual(sorted(outcomes), [200, 409])
        winner = candidates[outcomes.index(200)]
        self.assertEqual(self.client.get(RECOVERY, headers=headers).json()["envelope"], winner["envelope"])
        self.assertEqual(self.client.put(RECOVERY, json=winner, headers=headers).status_code, 200)

    def test_old_schema_returns_service_unavailable_without_leaking_details(self):
        email = self.email()
        self.create_account(email)
        headers = self.authorization(email)
        with patch("vault_recovery.database.fetch_one", side_effect=UndefinedTable()):
            for path in (RECOVERY, VAULT):
                response = self.client.get(path, headers=headers)
                self.assertEqual(response.status_code, 503)
                self.assertNotIn("VAULT_RECOVERY", response.text)
        with patch("vault_recovery.database.execute_returning", side_effect=UndefinedTable()):
            response = self.client.put(RECOVERY, headers=headers, json=self.recovery_fixture())
            self.assertEqual(response.status_code, 503)
            self.assertNotIn("VAULT_RECOVERY", response.text)

    def test_migration_rehearsal_rolls_back_columns_and_preserves_legacy_rows(self):
        migration_schema = sql.Identifier(f"rollback_{uuid4().hex}")
        path = Path(__file__).parents[1] / "migrations" / "0003_vault_recovery.sql"
        from schema import SCHEMA_SQL

        with self.connection.transaction(force_rollback=True):
            self.connection.execute(sql.SQL("CREATE SCHEMA {}").format(migration_schema))
            self.connection.execute(sql.SQL("SET LOCAL search_path TO {}").format(migration_schema))
            self.connection.execute(SCHEMA_SQL)
            owner_id = self.connection.execute(
                """INSERT INTO "USER" ("Name", "Email") VALUES ('Synthetic', 'migration@example.test')
                RETURNING "Id" """
            ).fetchone()[0]
            legacy_id = self.connection.execute(
                """INSERT INTO "VAULT_ITEM" ("OwnerUserId", "Title", "Type", "Content")
                VALUES (%s, 'Legacy', 'message', 'synthetic legacy') RETURNING "Id" """,
                (owner_id,),
            ).fetchone()[0]
            with self.connection.transaction(force_rollback=True):
                self.connection.execute(path.read_text(encoding="utf-8"))
                self.connection.execute(path.read_text(encoding="utf-8"))
                record = self.connection.execute(
                    'SELECT "Content", "AccountKeyId" FROM "VAULT_ITEM" WHERE "Id" = %s', (legacy_id,),
                ).fetchone()
                self.assertEqual(record, ("synthetic legacy", None))
            self.assertIsNone(self.connection.execute(
                "SELECT to_regclass('\"VAULT_RECOVERY\"')",
            ).fetchone()[0])
            self.assertEqual(self.connection.execute(
                'SELECT "Content" FROM "VAULT_ITEM" WHERE "Id" = %s', (legacy_id,),
            ).fetchone()[0], "synthetic legacy")
