import importlib
import os
import re
import secrets
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from threading import Barrier
from unittest.mock import patch
from uuid import uuid4

import jwt
import psycopg
from fastapi.testclient import TestClient
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo


AUTH = "/api/auth"
EMAIL = f"{AUTH}/email-verification"
VAULT = "/api/vault-items"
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
        try:
            create_schema(test_database)
            create_schema(test_database)
        finally:
            test_database.close()
        for name in ("auth", "email_verification", "security", "vault", "recipient", "access_code"):
            cls.addClassCleanup(importlib.import_module(name).database.close)
        cls.client = TestClient(app)
        cls.addClassCleanup(cls.client.close)

    def setUp(self):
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
        now = datetime.now(timezone.utc)
        claims = {
            "iss": "afterlifevault-api", "sub": account["id"],
            "iat": now - timedelta(minutes=20), "exp": now + timedelta(minutes=1),
        }
        invalid = jwt.encode(claims, secrets.token_urlsafe(32), algorithm="HS256")
        expired = jwt.encode(
            {**claims, "exp": now - timedelta(minutes=5)}, self.jwt_key, algorithm="HS256",
        )
        for path in (VAULT, RECIPIENTS, CODES):
            self.assertEqual(self.client.get(path, headers=valid).status_code, 200)
            for case, token in (("missing", None), ("invalid signature", invalid), ("expired", expired)):
                with self.subTest(path=path, case=case):
                    headers = {} if token is None else {"Authorization": f"Bearer {token}"}
                    response = self.client.get(path, headers=headers)
                    self.assertEqual(response.status_code, 401)
                    self.assertEqual(response.headers["WWW-Authenticate"], "Bearer")

    def create_owned_records(self, headers):
        vault = {"title": "Synthetic item", "type": "message", "content": "Synthetic", "status": "active"}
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
                if path != RECIPIENTS:
                    update = fields if path == VAULT else {
                        "code_hash": fields["code_hash"], "expires_at": fields["expires_at"], "used": True,
                    }
                    self.assertEqual(
                        self.client.put(owner_path, json=update, headers=other).status_code, 404,
                    )
                self.assertEqual(self.client.delete(owner_path, headers=other).status_code, 404)
                self.assertEqual(self.client.get(owner_path, headers=owner).status_code, 200)
        self.assertEqual(
            self.client.post(CODES, json=owner_records[CODES][1], headers=other).status_code, 404,
        )
