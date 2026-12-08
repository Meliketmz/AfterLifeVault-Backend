import hashlib
import hmac
import logging
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from database import Database
from email_verification import _verification_secret
from mail import BrevoEmailSender, get_email_sender
from people import lock_owner
from security import get_current_user_id

router = APIRouter(prefix="/api/activity-control", tags=["activity-control"])
database = Database()
logger = logging.getLogger(__name__)
REQUIRED_APPROVALS = 2
MAX_ATTEMPTS = 5
APPROVAL_LIFETIME = timedelta(days=7)

# Aynı hesaptaki, hâlâ aynı e-posta kanıtıyla doğrulanmış vekiller.
VERIFIED_CONTACTS = '''
    SELECT i."TrustedContactId" AS contact_id, i."Id" AS invitation_id, i."Email" AS email
    FROM "PERSON_INVITATION" i
    JOIN "TRUSTED_CONTACT" t ON t."Id" = i."TrustedContactId" AND t."OwnerUserId" = i."OwnerUserId"
    JOIN "USER" u ON u."Id" = i."OwnerUserId"
    WHERE i."OwnerUserId" = %s AND i."VerifiedAt" IS NOT NULL
      AND i."Email" = lower(btrim(t."Email")) AND i."Email" <> lower(btrim(u."Email"))
'''


class SettingsWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    interval_days: Literal[7, 14, 30, 60, 90]
    waiting_days: Literal[1, 3, 7, 14, 30]


class ApprovalWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: UUID
    approval_id: UUID
    code: str = Field(pattern=r"^[0-9]{12}$")


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def current_event(cursor, owner_id: UUID):
    cursor.execute("SELECT * FROM activity_event WHERE owner_id = %s AND closed_at IS NULL", (owner_id,))
    return cursor.fetchone()


def approved_count(cursor, owner_id: UUID, event_id: UUID) -> int:
    cursor.execute(f'''
        SELECT count(DISTINCT a.email) AS total FROM activity_approval a
        JOIN ({VERIFIED_CONTACTS}) v USING (contact_id, invitation_id, email)
        WHERE a.event_id = %s AND a.owner_id = %s AND a.approved_at IS NOT NULL
    ''', (owner_id, event_id, owner_id))
    return cursor.fetchone()["total"]


def snapshot(cursor, owner_id: UUID) -> dict:
    cursor.execute("SELECT * FROM activity_settings WHERE owner_id = %s", (owner_id,))
    settings = cursor.fetchone()
    event = current_event(cursor, owner_id)
    cursor.execute(f"SELECT count(DISTINCT email) AS total FROM ({VERIFIED_CONTACTS}) v", (owner_id,))
    verified_count = cursor.fetchone()["total"]
    last_active = settings["last_active_at"] if settings else None
    return {
        "interval_days": settings["interval_days"] if settings else 30,
        "waiting_days": settings["waiting_days"] if settings else 7,
        "last_active_at": last_active,
        "next_check_at": last_active + timedelta(days=settings["interval_days"]) if last_active else None,
        "phase": event["phase"] if event else ("scheduled" if settings else "unconfigured"),
        "reminder_sent_at": event["reminder_sent_at"] if event else None,
        "wait_until": event["wait_until"] if event else None,
        "approved_count": (REQUIRED_APPROVALS if event["phase"] == "approved"
                           else approved_count(cursor, owner_id, event["id"])) if event else 0,
        "verified_contact_count": verified_count,
        "required_approvals": REQUIRED_APPROVALS,
    }


@router.get("")
def get_settings(owner_id: UUID = Depends(get_current_user_id)):
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, owner_id)
        return snapshot(cursor, owner_id)


@router.put("")
def put_settings(payload: SettingsWrite, owner_id: UUID = Depends(get_current_user_id)):
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, owner_id)
        cursor.execute("""
            INSERT INTO activity_settings (owner_id, interval_days, waiting_days, last_active_at)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT (owner_id) DO UPDATE
            SET interval_days = EXCLUDED.interval_days, waiting_days = EXCLUDED.waiting_days
        """, (owner_id, payload.interval_days, payload.waiting_days, now_utc()))
        return snapshot(cursor, owner_id)


@router.post("/active")
def mark_active(owner_id: UUID = Depends(get_current_user_id)):
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, owner_id)
        now = now_utc()
        cursor.execute("UPDATE activity_settings SET last_active_at = %s WHERE owner_id = %s", (now, owner_id))
        if not cursor.rowcount:
            raise HTTPException(status_code=409, detail="Önce aktiflik ayarlarını kaydedin.")
        cursor.execute("""
            UPDATE activity_event
            SET phase = CASE WHEN phase = 'approved' THEN phase ELSE 'cancelled' END, closed_at = %s
            WHERE owner_id = %s AND closed_at IS NULL
        """, (now, owner_id))
        return snapshot(cursor, owner_id)


def approval_code(event_id: UUID, approval_id: UUID, invitation_id: UUID) -> str:
    message = b"activity-approval-v1:" + event_id.bytes + approval_id.bytes + invitation_id.bytes
    digest = hmac.new(_verification_secret(), message, hashlib.sha256).digest()
    return f"{int.from_bytes(digest, 'big') % 1_000_000_000_000:012d}"


@router.post("/approve", status_code=204)
def approve(payload: ApprovalWrite, response: Response, authorization: Annotated[str | None, Header()] = None):
    if authorization is not None:
        raise HTTPException(status_code=403, detail="Vekil onayı için e-postadaki kodu kullanın.")
    accepted = False
    with database.connection() as connection, connection.cursor() as cursor:
        cursor.execute("SELECT owner_id FROM activity_approval WHERE id = %s AND event_id = %s",
                       (payload.approval_id, payload.event_id))
        identity = cursor.fetchone()
        if identity is not None:
            owner_id = identity["owner_id"]
            lock_owner(cursor, owner_id)
            event = current_event(cursor, owner_id)
            now = now_utc()
            if event is not None and event["id"] == payload.event_id and event["phase"] == "approvals":
                cursor.execute(f"""
                    SELECT a.* FROM activity_approval a
                    JOIN ({VERIFIED_CONTACTS}) v USING (contact_id, invitation_id, email)
                    WHERE a.id = %s AND a.event_id = %s AND a.owner_id = %s
                      AND a.approved_at IS NULL AND a.expires_at > %s AND a.attempts < %s
                """, (owner_id, payload.approval_id, payload.event_id, owner_id, now, MAX_ATTEMPTS))
                approval = cursor.fetchone()
                if approval is not None:
                    expected = approval_code(event["id"], approval["id"], approval["invitation_id"])
                    accepted = hmac.compare_digest(expected, payload.code)
                    if accepted:
                        cursor.execute("UPDATE activity_approval SET approved_at = %s WHERE id = %s",
                                       (now, approval["id"]))
                        if approved_count(cursor, owner_id, event["id"]) >= REQUIRED_APPROVALS:
                            cursor.execute("UPDATE activity_event SET phase = 'approved' WHERE id = %s",
                                           (event["id"],))
                    else:
                        cursor.execute("UPDATE activity_approval SET attempts = attempts + 1 WHERE id = %s",
                                       (approval["id"],))
    if not accepted:
        raise HTTPException(status_code=400, detail="Onay kodu geçersiz, süresi dolmuş veya kullanılmış.")
    response.headers["Cache-Control"] = "no-store"


def send_notice(email: str, subject: str, body: str, notice_id: UUID) -> bool:
    try:
        sender = get_email_sender()
        if isinstance(sender, BrevoEmailSender):
            sender.send(recipients=email, subject=subject, body=body, idempotency_key=str(notice_id))
        else:
            sender.send(recipients=email, subject=subject, body=body)
    except Exception:
        # Sağlayıcı hata gövdesi, adres ve kod loglara yazılmaz.
        logger.warning("Aktiflik bildirimi gönderilemedi. Sonraki kontrolde yeniden denenecek.")
        return False
    return True


def advance_owner(owner_id: UUID) -> None:
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, owner_id)
        now = now_utc()
        cursor.execute("SELECT * FROM activity_settings WHERE owner_id = %s", (owner_id,))
        settings = cursor.fetchone()
        if settings is None:
            return
        event = current_event(cursor, owner_id)
        if event is None:
            if now < settings["last_active_at"] + timedelta(days=settings["interval_days"]):
                return
            cursor.execute("""
                INSERT INTO activity_event (id, owner_id, waiting_days, phase, opened_at)
                VALUES (%s, %s, %s, 'waiting', %s) RETURNING *
            """, (uuid4(), owner_id, settings["waiting_days"], now))
            event = cursor.fetchone()
        event_id = event["id"]
        if event["phase"] == "waiting":
            if event["wait_until"] is None or now < event["wait_until"]:
                return
            cursor.execute("UPDATE activity_event SET phase = 'approvals' WHERE id = %s", (event_id,))
        elif event["phase"] != "approvals":
            return
        queue_approvals(cursor, owner_id, event_id)


def queue_approvals(cursor, owner_id: UUID, event_id: UUID) -> None:
    cursor.execute(f"""
        SELECT v.* FROM ({VERIFIED_CONTACTS}) v
        LEFT JOIN activity_approval a ON a.event_id = %s AND a.invitation_id = v.invitation_id
        WHERE a.id IS NULL
    """, (owner_id, event_id))
    for contact in cursor.fetchall():
        cursor.execute("""
            INSERT INTO activity_approval (id, event_id, owner_id, contact_id, invitation_id, email)
            VALUES (%s, %s, %s, %s, %s, %s)
        """, (uuid4(), event_id, owner_id, contact["contact_id"], contact["invitation_id"], contact["email"]))


def deliver_owner_notices(owner_id: UUID) -> int:
    # Olay ve onay kimliklerini e-posta çağrısından önce kalıcılaştır.
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, owner_id)
        event = current_event(cursor, owner_id)
        if event is None:
            return 0
        event_id = event["id"]
        if event["phase"] == "waiting" and event["reminder_sent_at"] is None:
            cursor.execute('SELECT "Email" AS email FROM "USER" WHERE "Id" = %s', (owner_id,))
            owner = cursor.fetchone()
            if send_notice(owner["email"], "AfterLife Vault aktiflik hatırlatması",
                           "Aktiflik Kontrolü ekranında Aktifim düğmesine basın. Bekleme sonunda vekil onayı istenir.", event_id):
                sent = now_utc()
                cursor.execute("UPDATE activity_event SET reminder_sent_at = %s, wait_until = %s WHERE id = %s",
                               (sent, sent + timedelta(days=event["waiting_days"]), event_id))
                return 0
            return 1
        if event["phase"] == "approvals":
            return deliver_approval_codes(cursor, owner_id, event_id)
        return 0


def deliver_approval_codes(cursor, owner_id: UUID, event_id: UUID) -> int:
    cursor.execute(f"""
        SELECT v.*, a.id AS approval_id FROM ({VERIFIED_CONTACTS}) v
        JOIN activity_approval a ON a.event_id = %s AND a.invitation_id = v.invitation_id
        WHERE a.sent_at IS NULL
    """, (owner_id, event_id))
    failures = 0
    for contact in cursor.fetchall():
        approval_id = contact["approval_id"]
        code = approval_code(event_id, approval_id, contact["invitation_id"])
        if send_notice(contact["email"], "AfterLife Vault vekil onayı",
                       f"Olay kimliği: {event_id}\nOnay kimliği: {approval_id}\nOnay kodu: {code}\n"
                       "Yetkili Giriş ekranındaki Vekil Onayı bölümünü kullanın. Kod 7 gün geçerlidir.", approval_id):
            sent = now_utc()
            cursor.execute("UPDATE activity_approval SET sent_at = %s, expires_at = %s WHERE id = %s",
                           (sent, sent + APPROVAL_LIFETIME, approval_id))
        else:
            failures += 1
    return failures


def run_due_checks() -> int:
    now = now_utc()
    owners = database.fetch_all("""
        SELECT s.owner_id FROM activity_settings s
        LEFT JOIN activity_event e ON e.owner_id = s.owner_id AND e.closed_at IS NULL
        WHERE (e.id IS NULL AND s.last_active_at + s.interval_days * interval '1 day' <= %s)
           OR (e.phase = 'waiting' AND (e.wait_until IS NULL OR e.wait_until <= %s))
           OR e.phase = 'approvals'
    """, (now, now))
    failures = 0
    for owner in owners:
        try:
            advance_owner(owner["owner_id"])
            failures += deliver_owner_notices(owner["owner_id"])
        except HTTPException as failure:
            if failure.status_code != 404:
                raise
    return failures


if __name__ == "__main__":
    raise SystemExit(1 if run_due_checks() else 0)
