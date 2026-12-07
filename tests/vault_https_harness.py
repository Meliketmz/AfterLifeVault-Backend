"""Serve the opt-in vault HTTPS test against a disposable loopback database."""

import json
import os
import re
import secrets
import socket
import sys
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch

import psycopg
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo


def seed_accounts(directory: Path) -> Path:
    dsn = os.environ["AFTERLIFE_TEST_DATABASE_URL"]
    properties = conninfo_to_dict(dsn)
    if (
        properties.get("host") != "127.0.0.1"
        or properties.get("dbname") != "afterlife_auth_test"
        or any(key in properties for key in ("hostaddr", "service", "options"))
    ):
        raise ValueError("Use the isolated loopback test database.")
    schema = f"vault_https_{uuid4().hex}"
    (directory / "schema.txt").write_text(schema, encoding="ascii")
    with psycopg.connect(dsn) as connection:
        connection.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))

    os.environ.update({
        "PYTHON_DOTENV_DISABLED": "1",
        "DATABASE_URL_POOLED": make_conninfo(dsn, options=f"-c search_path={schema}"),
        "JWT_SECRET_KEY": secrets.token_urlsafe(32),
        "EMAIL_VERIFICATION_SECRET": secrets.token_urlsafe(32),
    })

    from database import Database
    from schema import create_schema
    from security import hash_password

    database = Database()
    try:
        create_schema(database)
        accounts = []
        for _ in range(4):
            email = f"{uuid4().hex}@vault.example.test"
            password = secrets.token_urlsafe(32)
            database.execute(
                'INSERT INTO "USER" ("Name", "Email", "PasswordHash", "EmailVerified") VALUES (%s, %s, %s, TRUE)',
                ("Synthetic Vault User", email, hash_password(password)),
            )
            accounts.append({"email": email, "password": password})
    finally:
        database.close()
    fixture = directory / "fixture.json"
    fixture.write_text(json.dumps(accounts), encoding="utf-8")
    return fixture


class SyntheticSender:
    def __init__(self):
        self.outbox = []

    def send(self, *, recipients, subject, body):
        if not recipients.endswith("@example.test") and not recipients.endswith("@vault.example.test"):
            raise ValueError("Only synthetic test addresses are allowed.")
        self.outbox.append(body)


def prepare_invitation_test(account: dict) -> dict:
    from fastapi.testclient import TestClient
    from main import app
    import email_verification
    import person_invitation

    sender = SyntheticSender()
    person_invitation.get_email_sender = lambda: sender
    email_verification.get_email_sender = lambda: sender
    with TestClient(app) as client:
        login = client.post("/api/auth/login", json=account)
        login.raise_for_status()
        headers = {"Authorization": "Bearer " + login.json()["access_token"]}
        contact = client.post(
            "/api/trusted-contacts", headers=headers,
            json={"name": "Sentetik davet vekili", "email": f"{uuid4()}@example.test"},
        )
        contact.raise_for_status()
        recipient = client.post(
            "/api/recipients", headers=headers,
            json={"name": "Sentetik davet alıcısı", "email": f"{uuid4()}@example.test"},
        )
        recipient.raise_for_status()
        person_id = contact.json()["id"]
        client.post(f"/api/person-invitations/trusted-contacts/{person_id}", headers=headers).raise_for_status()
    return {
        "invitation_id": re.search(r"Davet kimliği: ([0-9a-f-]{36})", sender.outbox[0])[1],
        "code": re.search(r"Doğrulama kodu: ([0-9]{6})", sender.outbox[0])[1],
    }


def prepare_activity_test(account: dict) -> list[dict]:
    from fastapi.testclient import TestClient
    import activity_control
    import person_invitation
    from main import app

    sender = SyntheticSender()
    activity_control.get_email_sender = lambda: sender
    person_invitation.get_email_sender = lambda: sender
    start = datetime.now(timezone.utc) - timedelta(days=8)
    with TestClient(app) as client:
        login = client.post("/api/auth/login", json=account)
        login.raise_for_status()
        headers = {"Authorization": "Bearer " + login.json()["access_token"]}
        for _ in range(2):
            contact = client.post("/api/trusted-contacts", headers=headers,
                                  json={"name": "Sentetik vekil", "email": f"{uuid4()}@example.test"})
            contact.raise_for_status()
            person_id = contact.json()["id"]
            client.post(f"/api/person-invitations/trusted-contacts/{person_id}", headers=headers).raise_for_status()
            body = sender.outbox[-1]
            client.post("/api/person-invitations/verify", json={
                "invitation_id": re.search(r"Davet kimliği: ([0-9a-f-]{36})", body)[1],
                "code": re.search(r"Doğrulama kodu: ([0-9]{6})", body)[1],
            }).raise_for_status()
        with patch.object(activity_control, "now_utc", return_value=start):
            client.put("/api/activity-control", headers=headers, json={"interval_days": 7, "waiting_days": 1}).raise_for_status()
        with patch.object(activity_control, "now_utc", return_value=start + timedelta(days=7)):
            activity_control.run_due_checks()
        activity_control.run_due_checks()
    return [
        {"event_id": re.search(r"Olay kimliği: ([0-9a-f-]{36})", body)[1],
         "approval_id": re.search(r"Onay kimliği: ([0-9a-f-]{36})", body)[1],
         "code": re.search(r"Onay kodu: ([0-9]{12})", body)[1]}
        for body in sender.outbox if "Onay kodu:" in body
    ]


def prepare_release_test(account: dict) -> dict:
    from fastapi import Header, HTTPException
    from fastapi.testclient import TestClient
    import activity_control
    import person_invitation
    import recipient_release
    from main import app

    guard = secrets.token_urlsafe(32)
    sender = SyntheticSender()
    person_invitation.get_email_sender = lambda: sender
    activity_control.get_email_sender = lambda: sender
    recipient_release.get_email_sender = lambda: sender
    clock = [datetime.now(timezone.utc)]
    activity_control.now_utc = lambda: clock[0]

    @app.post("/__release_test/tick", include_in_schema=False)
    def tick(step: str, x_test_guard: str = Header()):
        if not secrets.compare_digest(guard, x_test_guard):
            raise HTTPException(404)
        clock[0] += {"interval": timedelta(days=7), "waiting": timedelta(days=1),
                     "resend": timedelta(minutes=1)}[step]
        activity_control.run_due_checks()
        return {}

    @app.get("/__release_test/codes", include_in_schema=False)
    def fixture_codes(x_test_guard: str = Header()):
        if not secrets.compare_digest(guard, x_test_guard):
            raise HTTPException(404)
        return {
            "codes": [re.search(r"Alıcı kodu: (\d{12})", body)[1]
                      for body in sender.outbox if "Alıcı kodu:" in body],
            "offers": [{"event_id": re.search(r"Olay kimliği: ([0-9a-f-]{36})", body)[1],
                        "approval_id": re.search(r"Onay kimliği: ([0-9a-f-]{36})", body)[1],
                        "code": re.search(r"Onay kodu: ([0-9]{12})", body)[1]}
                       for body in sender.outbox if "Onay kodu:" in body],
        }

    contact_invites = []
    with TestClient(app) as client:
        login = client.post("/api/auth/login", json=account)
        login.raise_for_status()
        headers = {"Authorization": "Bearer " + login.json()["access_token"]}
        for role in ("trusted-contacts", "trusted-contacts", "recipients", "recipients"):
            person = client.post(f"/api/{role}", headers=headers,
                                 json={"name": "Sentetik " + ("alıcı" if role == "recipients" else "vekil"),
                                       "email": f"{uuid4()}@example.test"})
            person.raise_for_status()
            person_id = person.json()["id"]
            client.post(f"/api/person-invitations/{role}/{person_id}", headers=headers).raise_for_status()
            body = sender.outbox[-1]
            proof = {"invitation_id": re.search(r"Davet kimliği: ([0-9a-f-]{36})", body)[1],
                     "code": re.search(r"Doğrulama kodu: ([0-9]{6})", body)[1]}
            client.post("/api/person-invitations/verify", json=proof).raise_for_status()
            if role == "recipients":
                contact_invites.append({"recipient_id": person_id, "invitation_id": proof["invitation_id"]})
        client.put("/api/activity-control", headers=headers, json={"interval_days": 7, "waiting_days": 1}).raise_for_status()
    return {"guard": guard, "recipients": contact_invites}


def make_certificate(directory: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    address = ip_address("127.0.0.1")
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, str(address))])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(address)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))
    return cert_path, key_path


def main() -> None:
    directory = Path(sys.argv[1]).resolve(strict=True)
    fixture = seed_accounts(directory)
    cert, private_key = make_certificate(directory)
    from main import app
    from vault_recovery import encrypted_vault_available

    app.dependency_overrides[encrypted_vault_available] = lambda: True
    accounts = json.loads(fixture.read_text(encoding="utf-8"))
    invitation = prepare_invitation_test(accounts[1]) if os.getenv("AFTERLIFE_PERSON_INVITATION_FIXTURE") == "1" else None
    activity = prepare_activity_test(accounts[0]) if os.getenv("AFTERLIFE_ACTIVITY_FIXTURE") == "1" else None
    release = prepare_release_test(accounts[2]) if os.getenv("AFTERLIFE_RELEASE_FIXTURE") == "1" else None
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        ready = directory / "fixture-ready.json"
        ready.write_text(json.dumps({
            "origin": f"https://127.0.0.1:{port}",
            "certificate": str(cert),
            "accounts": accounts,
            "invitation": invitation,
            "activity": activity,
            "release": release,
        }), encoding="utf-8")
        fixture.unlink()
        config = uvicorn.Config(app, ssl_certfile=str(cert), ssl_keyfile=str(private_key), access_log=False)
        uvicorn.Server(config).run(sockets=[listener])


if __name__ == "__main__":
    main()
