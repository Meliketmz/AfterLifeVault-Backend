import base64
import binascii
import re
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response
from psycopg.errors import UndefinedColumn, UndefinedTable
from pydantic import BaseModel, ConfigDict, Field, field_validator

from database import Database
from security import get_current_user_id


router = APIRouter(prefix="/api/vault-recovery", tags=["vault-recovery"])
database = Database()
BASE64URL = re.compile(r"[A-Za-z0-9_-]+")
RECOVERY_ENVELOPE_LENGTH = 167


def decode_segment(segment: str) -> bytes:
    if not BASE64URL.fullmatch(segment):
        raise ValueError("Geçersiz Base64URL alanı.")
    try:
        decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (ValueError, binascii.Error):
        raise ValueError("Geçersiz Base64URL alanı.") from None
    if base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=") != segment:
        raise ValueError("Base64URL alanı kanonik olmalıdır.")
    return decoded


def encrypted_vault_available() -> bool:
    # Bu kapı yalnızca izole test uygulamasının bağımlılık değişimiyle açılır.
    return False


def get_vault_owner(
    user_id: UUID = Depends(get_current_user_id),
    available: bool = Depends(encrypted_vault_available),
) -> UUID:
    if not available:
        raise HTTPException(status_code=403, detail="Şifreli emanet erişimi henüz etkin değil.")
    return user_id


class RecoveryWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    envelope: str = Field(min_length=RECOVERY_ENVELOPE_LENGTH, max_length=RECOVERY_ENVELOPE_LENGTH)

    @field_validator("envelope")
    @classmethod
    def validate_envelope(cls, value: str) -> str:
        parts = value.split(".")
        if len(parts) != 5 or parts[0] != "alr1":
            raise ValueError("Kurtarma zarfı biçimi geçersiz.")
        _, key_id, salt, nonce, ciphertext = parts
        identifier = UUID(key_id)
        if str(identifier) != key_id or identifier.version != 4:
            raise ValueError("Anahtar kimliği kanonik UUIDv4 olmalıdır.")
        if tuple(len(decode_segment(part)) for part in (salt, nonce, ciphertext)) != (32, 12, 48):
            raise ValueError("Kurtarma alanı uzunluğu geçersiz.")
        return value

    @property
    def key_id(self) -> UUID:
        return UUID(self.envelope.split(".", 2)[1])


class RecoveryResponse(BaseModel):
    owner_user_id: UUID
    envelope: str | None


def find_recovery(owner_user_id: UUID) -> dict | None:
    try:
        return database.fetch_one(
            'SELECT "KeyId" AS key_id, "Envelope" AS envelope FROM "VAULT_RECOVERY" WHERE "OwnerUserId" = %s',
            (owner_user_id,),
        )
    except (UndefinedTable, UndefinedColumn):
        raise HTTPException(status_code=503, detail="Kurtarma şeması hazır değil.") from None


@router.get("", response_model=RecoveryResponse)
def get_recovery(response: Response, owner_user_id: UUID = Depends(get_vault_owner)) -> dict:
    response.headers["Cache-Control"] = "no-store"
    record = find_recovery(owner_user_id)
    return {"owner_user_id": owner_user_id, "envelope": record["envelope"] if record else None}


@router.put("", response_model=RecoveryResponse)
def create_recovery(
    payload: RecoveryWrite, response: Response, owner_user_id: UUID = Depends(get_vault_owner),
) -> dict:
    response.headers["Cache-Control"] = "no-store"
    try:
        record = database.execute_returning(
            'INSERT INTO "VAULT_RECOVERY" ("OwnerUserId", "KeyId", "Envelope") VALUES (%s, %s, %s) '
            'ON CONFLICT DO NOTHING RETURNING "Envelope" AS envelope',
            (owner_user_id, payload.key_id, payload.envelope),
        )
    except (UndefinedTable, UndefinedColumn):
        raise HTTPException(status_code=503, detail="Kurtarma şeması hazır değil.") from None
    record = record or find_recovery(owner_user_id)
    if record is None or record["envelope"] != payload.envelope:
        raise HTTPException(status_code=409, detail="Kurtarma zarfı zaten oluşturulmuş.")
    return {"owner_user_id": owner_user_id, "envelope": record["envelope"]}
