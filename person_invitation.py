import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from database import Database
from email_verification import _verification_secret
from mail import get_email_sender
from people import INVITE_MAX_ATTEMPTS, PersonRole, clear_person_invite, lock_owner
from security import get_current_user_id


router = APIRouter(prefix="/api/person-invitations", tags=["person-invitations"])
database = Database()
LIFETIME = timedelta(minutes=5)
COOLDOWN = timedelta(minutes=1)


class InvitationCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")
    invitation_id: UUID
    code: str = Field(pattern=r"^[0-9]{6}$")


def code_digest(invitation_id: UUID, owner_id: UUID, role: PersonRole, person_id: UUID, email: str, code: str) -> str:
    message = json.dumps(["person-invitation-v1", str(invitation_id), str(owner_id),
                          role.value, str(person_id), email, code], separators=(",", ":")).encode()
    return hmac.new(_verification_secret(), message, hashlib.sha256).hexdigest()


@router.post("/{role}/{person_id}", status_code=204)
def send_invitation(role: PersonRole, person_id: UUID, owner_id: UUID = Depends(get_current_user_id)) -> None:
    invitation_id = uuid4()
    code = f"{secrets.randbelow(1_000_000):06d}"
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, owner_id)
        cursor.execute(
            f'SELECT lower(btrim("Email")) AS email FROM "{role.table}" WHERE "Id" = %s AND "OwnerUserId" = %s',
            (person_id, owner_id),
        )
        person = cursor.fetchone()
        if person is None:
            raise HTTPException(status_code=404, detail="Kişi bulunamadı.")
        cursor.execute(
            f'SELECT "SentAt", "VerifiedAt" FROM "PERSON_INVITATION" WHERE "OwnerUserId" = %s AND "{role.invite_column}" = %s',
            (owner_id, person_id),
        )
        previous = cursor.fetchone()
        now = datetime.now(timezone.utc)
        if previous is not None:
            if previous["VerifiedAt"] is not None:
                raise HTTPException(status_code=409, detail="Bu kişi zaten doğrulandı.")
            if now - previous["SentAt"] < COOLDOWN:
                raise HTTPException(status_code=429, detail="Yeni davet için bir dakika bekleyin.",
                                    headers={"Retry-After": str(int(COOLDOWN.total_seconds()))})
        email = person["email"]
        digest = code_digest(invitation_id, owner_id, role, person_id, email, code)
        clear_person_invite(cursor, role, owner_id, person_id)
        cursor.execute(
            f'''INSERT INTO "PERSON_INVITATION"
                ("Id", "OwnerUserId", "{role.invite_column}", "Email", "CodeHash", "SentAt", "ExpiresAt")
                VALUES (%s,%s,%s,%s,%s,%s,%s)''',
            (invitation_id, owner_id, person_id, email, digest, now, now + LIFETIME),
        )
        try:
            get_email_sender().send(
                recipients=email, subject="AfterLife Vault davet doğrulaması",
                body=f"Davet kimliği: {invitation_id}\nDoğrulama kodu: {code}\n"
                     "Kod 5 dakika geçerlidir. Davet yalnızca e-posta adresinizi doğrular.",
            )
        except Exception:
            # Sağlayıcı ayrıntıları, adres veya kod API yanıtında yer almaz.
            raise HTTPException(status_code=503, detail="Davet gönderilemedi. Yeniden deneyin.") from None


@router.post("/verify", status_code=204)
def verify_invitation(payload: InvitationCheck, response: Response) -> None:
    verified = False
    with database.connection() as connection, connection.cursor() as cursor:
        cursor.execute('SELECT "OwnerUserId" FROM "PERSON_INVITATION" WHERE "Id" = %s', (payload.invitation_id,))
        owner = cursor.fetchone()
        if owner is not None:
            owner_id = owner["OwnerUserId"]
            lock_owner(cursor, owner_id)
            cursor.execute(
                'SELECT * FROM "PERSON_INVITATION" WHERE "Id" = %s AND "OwnerUserId" = %s FOR UPDATE',
                (payload.invitation_id, owner_id),
            )
            invite = cursor.fetchone()
            now = datetime.now(timezone.utc)
            if (invite is not None and invite["VerifiedAt"] is None
                    and invite["ExpiresAt"] > now and invite["Attempts"] < INVITE_MAX_ATTEMPTS):
                role = PersonRole.TRUSTED_CONTACT if invite["TrustedContactId"] is not None else PersonRole.RECIPIENT
                person_id = invite[role.invite_column]
                cursor.execute(
                    f'SELECT 1 FROM "{role.table}" WHERE "OwnerUserId" = %s AND "Id" = %s AND lower(btrim("Email")) = %s',
                    (owner_id, person_id, invite["Email"]),
                )
                same_address = cursor.fetchone() is not None
                expected = code_digest(payload.invitation_id, owner_id, role, person_id, invite["Email"], payload.code)
                verified = same_address and hmac.compare_digest(invite["CodeHash"], expected)
                if verified:
                    cursor.execute(
                        'UPDATE "PERSON_INVITATION" SET "VerifiedAt" = %s, "CodeHash" = NULL WHERE "Id" = %s',
                        (now, payload.invitation_id),
                    )
                else:
                    cursor.execute('UPDATE "PERSON_INVITATION" SET "Attempts" = "Attempts" + 1 WHERE "Id" = %s',
                                   (payload.invitation_id,))
    if not verified:
        raise HTTPException(status_code=400, detail="Davet kodu geçersiz, süresi dolmuş veya kullanılmış.")
    response.headers["Cache-Control"] = "no-store"
