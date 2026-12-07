import base64
import binascii
import re
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from database import Database
from security import get_current_user_id


router = APIRouter(prefix="/api/vault-items", tags=["vault"])
database = Database()

ENCRYPTED_TYPE = "encrypted_text"
ENCRYPTED_TITLE = "Encrypted text"
MAX_PLAINTEXT_BYTES = 64 * 1024
MAX_ENVELOPE_LENGTH = 87520
BASE64URL = re.compile(r"[A-Za-z0-9_-]+")


def _decode_segment(segment: str) -> bytes:
    if not BASE64URL.fullmatch(segment):
        raise ValueError("Geçersiz Base64URL alanı.")
    try:
        decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (ValueError, binascii.Error):
        raise ValueError("Geçersiz Base64URL alanı.") from None
    if base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=") != segment:
        raise ValueError("Base64URL alanı kanonik olmalıdır.")
    return decoded


class EncryptedVaultWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")

    content: str = Field(min_length=1, max_length=MAX_ENVELOPE_LENGTH)

    @field_validator("content")
    @classmethod
    def validate_envelope(cls, value: str) -> str:
        parts = value.split(".")
        if len(parts) != 5 or parts[0] != "alv1":
            raise ValueError("Desteklenen şifreli zarf biçimi alv1.")
        _, record_id, nonce, ciphertext, wrapped_key = parts
        try:
            parsed_id = UUID(record_id)
        except ValueError:
            raise ValueError("Geçersiz emanet kimliği.") from None
        if str(parsed_id) != record_id or parsed_id.version != 4:
            raise ValueError("Emanet kimliği kanonik UUIDv4 olmalıdır.")
        if len(_decode_segment(nonce)) != 12 or len(_decode_segment(wrapped_key)) != 40:
            raise ValueError("Nonce veya sarılı anahtar uzunluğu geçersiz.")
        if not 17 <= len(_decode_segment(ciphertext)) <= MAX_PLAINTEXT_BYTES + 16:
            raise ValueError("Şifreli içerik uzunluğu geçersiz.")
        return value

    @property
    def record_id(self) -> UUID:
        return UUID(self.content.split(".", 2)[1])


class VaultItemResponse(BaseModel):
    id: UUID
    owner_user_id: UUID
    title: str
    type: str
    content: str
    status: str


VAULT_ITEM_COLUMNS = """
    "Id" AS id,
    "OwnerUserId" AS owner_user_id,
    "Title" AS title,
    "Type" AS type,
    "Content" AS content,
    "Status" AS status
"""


def encrypted_vault_available() -> bool:
    # Kurtarma ve alıcı anahtarları hazır olana kadar yalnızca testler bu bağımlılığı değiştirir.
    return False


def get_vault_owner(
    user_id: UUID = Depends(get_current_user_id),
    available: bool = Depends(encrypted_vault_available),
) -> UUID:
    if not available:
        raise HTTPException(status_code=403, detail="Şifreli emanet erişimi henüz etkin değil.")
    return user_id


@router.post("", response_model=VaultItemResponse, status_code=status.HTTP_201_CREATED)
def create_vault_item(payload: EncryptedVaultWrite, owner_user_id: UUID = Depends(get_vault_owner)) -> dict:
    item = database.execute_returning(
        f"""
        INSERT INTO "VAULT_ITEM"
            ("Id", "OwnerUserId", "Title", "Type", "Content", "Status", "EncryptionVersion")
        VALUES (%s, %s, %s, %s, %s, 'active', 1)
        ON CONFLICT ("Id") DO NOTHING
        RETURNING {VAULT_ITEM_COLUMNS}
        """,
        (payload.record_id, owner_user_id, ENCRYPTED_TITLE, ENCRYPTED_TYPE, payload.content),
    )
    if item is None:
        raise HTTPException(status_code=409, detail="Emanet oluşturulamadı.")
    return item


@router.get("", response_model=list[VaultItemResponse])
def list_vault_items(owner_user_id: UUID = Depends(get_vault_owner)) -> list[dict]:
    return database.fetch_all(
        f"""
        SELECT {VAULT_ITEM_COLUMNS} FROM "VAULT_ITEM"
        WHERE "OwnerUserId" = %s AND "EncryptionVersion" = 1
        ORDER BY "Id"
        """,
        (owner_user_id,),
    )


@router.get("/{item_id}", response_model=VaultItemResponse)
def get_vault_item(item_id: UUID, owner_user_id: UUID = Depends(get_vault_owner)) -> dict:
    item = database.fetch_one(
        f"""
        SELECT {VAULT_ITEM_COLUMNS} FROM "VAULT_ITEM"
        WHERE "Id" = %s AND "OwnerUserId" = %s AND "EncryptionVersion" = 1
        """,
        (item_id, owner_user_id),
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Emanet bulunamadı.")
    return item


@router.put("/{item_id}", response_model=VaultItemResponse)
def update_vault_item(
    item_id: UUID, payload: EncryptedVaultWrite, owner_user_id: UUID = Depends(get_vault_owner),
) -> dict:
    if payload.record_id != item_id:
        raise HTTPException(status_code=422, detail="Şifreli zarf ve URL kimliği eşleşmiyor.")
    item = database.execute_returning(
        f"""
        UPDATE "VAULT_ITEM" SET "Content" = %s
        WHERE "Id" = %s AND "OwnerUserId" = %s AND "EncryptionVersion" = 1
        RETURNING {VAULT_ITEM_COLUMNS}
        """,
        (payload.content, item_id, owner_user_id),
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Emanet bulunamadı.")
    return item


@router.delete("/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_vault_item(item_id: UUID, owner_user_id: UUID = Depends(get_vault_owner)) -> None:
    item = database.execute_returning(
        'DELETE FROM "VAULT_ITEM" WHERE "Id" = %s AND "OwnerUserId" = %s AND "EncryptionVersion" = 1 '
        'RETURNING "Id"',
        (item_id, owner_user_id),
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Emanet bulunamadı.")
