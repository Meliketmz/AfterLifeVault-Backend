from dataclasses import dataclass
from hashlib import sha256
import re
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from database import Database
from people import lock_owner
from vault_recovery import decode_segment, find_recovery, get_vault_owner


router = APIRouter(prefix="/api/vault-items", tags=["vault"])
database = Database()

ENCRYPTED_TYPE = "encrypted_text"
ENCRYPTED_TITLE = "Encrypted text"
MAX_PLAINTEXT_BYTES = 64 * 1024
MAX_ENVELOPE_LENGTH = 87520
REVISION_SQL = """encode(sha256(convert_to("Content", 'UTF8')), 'hex')"""
OWNER_SCOPE_SQL = '"Id" = %s AND "OwnerUserId" = %s AND "AccountKeyId" = %s AND "EncryptionVersion" = 1'
ETAG_PATTERN = re.compile(r'"([a-f0-9]{64})"')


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
        if len(decode_segment(nonce)) != 12 or len(decode_segment(wrapped_key)) != 40:
            raise ValueError("Nonce veya sarılı anahtar uzunluğu geçersiz.")
        if not 17 <= len(decode_segment(ciphertext)) <= MAX_PLAINTEXT_BYTES + 16:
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


@dataclass(frozen=True)
class VaultAccess:
    owner_id: UUID
    key_id: UUID


def get_vault_access(owner_id: UUID = Depends(get_vault_owner)) -> VaultAccess:
    record = find_recovery(owner_id)
    if record is None:
        raise HTTPException(status_code=409, detail="Önce kurtarma anahtarı kurulmalıdır.")
    return VaultAccess(owner_id, record["key_id"])


def item_headers(response: Response, item: dict) -> dict:
    response.headers["Cache-Control"] = "no-store"
    response.headers["ETag"] = '"' + sha256(item["content"].encode("utf-8")).hexdigest() + '"'
    return item


def expected_revision(if_match: str | None) -> str:
    if if_match is None:
        raise HTTPException(status_code=428, detail="Emanet sürümü gerekli.")
    match = ETAG_PATTERN.fullmatch(if_match)
    if match is None:
        raise HTTPException(status_code=422, detail="Emanet sürümü geçersiz.")
    return match[1]


def reject_stale_mutation(item_id: UUID, access: VaultAccess) -> None:
    item = database.fetch_one(
        f'SELECT 1 FROM "VAULT_ITEM" WHERE {OWNER_SCOPE_SQL}',
        (item_id, access.owner_id, access.key_id),
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Emanet bulunamadı.")
    raise HTTPException(status_code=412, detail="Emanet sürümü değişti.")


@router.post("", response_model=VaultItemResponse, status_code=status.HTTP_201_CREATED)
def create_vault_item(
    payload: EncryptedVaultWrite, response: Response, access: VaultAccess = Depends(get_vault_access),
) -> dict:
    item = database.execute_returning(
        f"""
        INSERT INTO "VAULT_ITEM"
            ("Id", "OwnerUserId", "Title", "Type", "Content", "Status", "AccountKeyId", "EncryptionVersion")
        VALUES (%s, %s, %s, %s, %s, 'active', %s, 1)
        ON CONFLICT ("Id") DO NOTHING
        RETURNING {VAULT_ITEM_COLUMNS}
        """,
        (payload.record_id, access.owner_id, ENCRYPTED_TITLE, ENCRYPTED_TYPE, payload.content, access.key_id),
    )
    if item is None:
        raise HTTPException(status_code=409, detail="Emanet oluşturulamadı.")
    return item_headers(response, item)


@router.get("", response_model=list[VaultItemResponse])
def list_vault_items(response: Response, access: VaultAccess = Depends(get_vault_access)) -> list[dict]:
    response.headers["Cache-Control"] = "no-store"
    return database.fetch_all(
        f"""
        SELECT {VAULT_ITEM_COLUMNS} FROM "VAULT_ITEM"
        WHERE "OwnerUserId" = %s AND "AccountKeyId" = %s AND "EncryptionVersion" = 1
        ORDER BY "Id"
        """,
        (access.owner_id, access.key_id),
    )


@router.get("/{item_id}", response_model=VaultItemResponse)
def get_vault_item(item_id: UUID, response: Response, access: VaultAccess = Depends(get_vault_access)) -> dict:
    item = database.fetch_one(
        f"""
        SELECT {VAULT_ITEM_COLUMNS} FROM "VAULT_ITEM"
        WHERE {OWNER_SCOPE_SQL}
        """,
        (item_id, access.owner_id, access.key_id),
    )
    if item is None:
        raise HTTPException(status_code=404, detail="Emanet bulunamadı.")
    return item_headers(response, item)


@router.put("/{item_id}", response_model=VaultItemResponse)
def update_vault_item(
    item_id: UUID, payload: EncryptedVaultWrite, response: Response,
    access: VaultAccess = Depends(get_vault_access), if_match: str | None = Header(default=None),
) -> dict:
    if payload.record_id != item_id:
        raise HTTPException(status_code=422, detail="Şifreli zarf ve URL kimliği eşleşmiyor.")
    revision = expected_revision(if_match)
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, access.owner_id)
        cursor.execute(f'SELECT "Type" AS item_type FROM "VAULT_ITEM" WHERE {OWNER_SCOPE_SQL}',
                       (item_id, access.owner_id, access.key_id))
        current = cursor.fetchone()
        if current is not None and current["item_type"] != ENCRYPTED_TYPE:
            raise HTTPException(409, "Dosya emanetleri dosya güncelleme uç noktasını kullanmalıdır.")
        cursor.execute("SELECT 1 FROM recipient_release_envelope WHERE owner_id=%s AND item_id=%s LIMIT 1",
                       (access.owner_id, item_id))
        if cursor.fetchone():
            raise HTTPException(409, "Düzenlemeden önce alıcı atamalarını kaldırın. Sonra yeni zarflar hazırlayın.")
        cursor.execute(f"""
            UPDATE "VAULT_ITEM" SET "Content" = %s
            WHERE {OWNER_SCOPE_SQL} AND "Type" = %s AND {REVISION_SQL} = %s
            RETURNING {VAULT_ITEM_COLUMNS}
        """, (payload.content, item_id, access.owner_id, access.key_id, ENCRYPTED_TYPE, revision))
        item = cursor.fetchone()
    if item is None:
        reject_stale_mutation(item_id, access)
    return item_headers(response, item)


@router.delete("/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_vault_item(
    item_id: UUID, access: VaultAccess = Depends(get_vault_access), if_match: str | None = Header(default=None),
) -> None:
    revision = expected_revision(if_match)
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, access.owner_id)
        cursor.execute(
            f'DELETE FROM "VAULT_ITEM" WHERE {OWNER_SCOPE_SQL} AND {REVISION_SQL} = %s RETURNING "Id"',
            (item_id, access.owner_id, access.key_id, revision),
        )
        item = cursor.fetchone()
    if item is None:
        reject_stale_mutation(item_id, access)
