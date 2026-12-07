from hashlib import sha256
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Path as ApiPath, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from database import Database
from people import lock_owner
from vault import ENCRYPTED_TITLE, REVISION_SQL, EncryptedVaultWrite, VaultAccess, expected_revision, get_vault_access

router = APIRouter(prefix="/api/vault-files", tags=["vault-files"])
database = Database()
CHUNK_SIZE = 256 * 1024
MAX_FILE_SIZE = 50 * 1024 * 1024
MAX_CHUNKS = 200
MAX_STAGED_FILES = 3
MAX_STAGED_BYTES = 100 * 1024 * 1024
MAX_STORED_BYTES = 512 * 1024 * 1024


class FileUploadWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    item_id: UUID
    content: str = Field(min_length=1, max_length=87_520)
    transfer_size_bytes: int = Field(gt=0, le=MAX_FILE_SIZE)


def _validated(payload: FileUploadWrite) -> tuple[str, int]:
    try:
        envelope = EncryptedVaultWrite(content=payload.content)
    except ValueError:
        raise HTTPException(422, "Geçersiz şifreli dosya manifesti.") from None
    if envelope.record_id != payload.item_id:
        raise HTTPException(422, "Manifest ve dosya kimliği eşleşmiyor.")
    if payload.transfer_size_bytes % CHUNK_SIZE:
        raise HTTPException(422, "Dosya aktarım boyutu geçersiz.")
    chunks = payload.transfer_size_bytes // CHUNK_SIZE
    if not 1 <= chunks <= MAX_CHUNKS:
        raise HTTPException(413, "Dosya parça sınırını aşıyor.")
    return envelope.content, chunks


def _create_upload(
    payload: FileUploadWrite,
    content: str,
    chunks: int,
    access: VaultAccess,
    expected: str | None,
) -> dict:
    upload_id = uuid4()
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, access.owner_id)
        cursor.execute("DELETE FROM vault_file_upload WHERE created_at < now() - interval '24 hours'")
        cursor.execute("SELECT 1 FROM vault_file_upload WHERE owner_id=%s AND item_id=%s",
                       (access.owner_id, payload.item_id))
        if cursor.fetchone():
            raise HTTPException(409, "Bu emanet için devam eden dosya yüklemesi var.")
        cursor.execute("""
            SELECT count(*) AS count, COALESCE(sum(file_size), 0) AS bytes
            FROM vault_file_upload WHERE owner_id=%s
        """, (access.owner_id,))
        pending = cursor.fetchone()
        if (pending["count"] >= MAX_STAGED_FILES
                or pending["bytes"] + payload.transfer_size_bytes > MAX_STAGED_BYTES):
            raise HTTPException(429, "Bekleyen dosya yükleme sınırı aşıldı.")
        if expected is None:
            cursor.execute('SELECT 1 FROM "VAULT_ITEM" WHERE "Id"=%s', (payload.item_id,))
            if cursor.fetchone():
                raise HTTPException(409, "Emanet kimliği zaten kullanılıyor.")
        else:
            cursor.execute(f'''
                SELECT "Type" AS item_type, "Status" AS item_status, {REVISION_SQL} AS revision
                FROM "VAULT_ITEM" WHERE "Id"=%s AND "OwnerUserId"=%s AND "AccountKeyId"=%s
                  AND "EncryptionVersion"=1 FOR UPDATE
            ''', (payload.item_id, access.owner_id, access.key_id))
            current = cursor.fetchone()
            if current is None:
                raise HTTPException(404, "Dosya emaneti bulunamadı.")
            if current["item_type"] != "encrypted_file" or current["item_status"] != "active":
                raise HTTPException(409, "Yalnızca etkin dosya emanetleri güncellenebilir.")
            if current["revision"] != expected:
                raise HTTPException(412, "Dosya emaneti sürümü değişti.")
            cursor.execute("SELECT 1 FROM recipient_release_envelope WHERE owner_id=%s AND item_id=%s LIMIT 1",
                           (access.owner_id, payload.item_id))
            if cursor.fetchone():
                raise HTTPException(409, "Güncellemeden önce alıcı atamalarını kaldırın.")
        cursor.execute("""
            INSERT INTO vault_file_upload
                (upload_id, owner_id, item_id, account_key_id, content, file_size, chunk_size,
                 chunk_count, expected_revision, created_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,now())
        """, (upload_id, access.owner_id, payload.item_id, access.key_id, content,
              payload.transfer_size_bytes, CHUNK_SIZE, chunks, expected))
    return {"upload_id": upload_id, "chunk_size": CHUNK_SIZE, "chunk_count": chunks}


@router.post("/uploads", status_code=201)
def begin_upload(payload: FileUploadWrite, access: VaultAccess = Depends(get_vault_access)) -> dict:
    content, chunks = _validated(payload)
    return _create_upload(payload, content, chunks, access, None)


@router.put("/{item_id}/uploads")
def begin_update(
    item_id: UUID,
    payload: FileUploadWrite,
    if_match: str | None = Header(default=None),
    access: VaultAccess = Depends(get_vault_access),
) -> dict:
    if payload.item_id != item_id:
        raise HTTPException(422, "Dosya kimliği ve URL eşleşmiyor.")
    content, chunks = _validated(payload)
    return _create_upload(payload, content, chunks, access, expected_revision(if_match))


@router.put("/uploads/{upload_id}/chunks/{chunk_index}", status_code=204)
async def upload_chunk(
    upload_id: UUID,
    request: Request,
    chunk_index: int = ApiPath(ge=0, lt=MAX_CHUNKS),
    access: VaultAccess = Depends(get_vault_access),
) -> Response:
    with database.connection() as connection, connection.cursor() as cursor:
        cursor.execute("""
            SELECT file_size, chunk_count FROM vault_file_upload
            WHERE upload_id=%s AND owner_id=%s AND account_key_id=%s
        """, (upload_id, access.owner_id, access.key_id))
        upload = cursor.fetchone()
    if upload is None or chunk_index >= upload["chunk_count"]:
        raise HTTPException(404, "Yükleme bulunamadı.")

    expected_size = CHUNK_SIZE + 28
    body = bytearray()
    async for part in request.stream():
        if len(body) + len(part) > expected_size:
            raise HTTPException(413, "Şifreli parça boyutu geçersiz.")
        body.extend(part)
    if len(body) != expected_size:
        raise HTTPException(422, "Şifreli parça eksik veya kesildi.")

    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, access.owner_id)
        cursor.execute("""
            SELECT 1 FROM vault_file_upload
            WHERE upload_id=%s AND owner_id=%s AND account_key_id=%s FOR UPDATE
        """, (upload_id, access.owner_id, access.key_id))
        if cursor.fetchone() is None:
            raise HTTPException(404, "Yükleme bulunamadı.")
        cursor.execute("""
            SELECT ciphertext FROM vault_file_upload_chunk WHERE upload_id=%s AND chunk_index=%s
        """, (upload_id, chunk_index))
        prior = cursor.fetchone()
        if prior is not None:
            if bytes(prior["ciphertext"]) != bytes(body):
                raise HTTPException(409, "Bu parça farklı içerikle zaten yüklendi.")
            return Response(status_code=204)
        cursor.execute("SELECT count(*) AS count FROM vault_file_upload_chunk WHERE upload_id=%s", (upload_id,))
        if cursor.fetchone()["count"] != chunk_index:
            raise HTTPException(409, "Dosya parçaları sırayla yüklenmelidir.")
        cursor.execute("""
            INSERT INTO vault_file_upload_chunk (upload_id, chunk_index, ciphertext) VALUES (%s,%s,%s)
        """, (upload_id, chunk_index, bytes(body)))
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


@router.post("/uploads/{upload_id}/complete")
def complete_upload(upload_id: UUID, access: VaultAccess = Depends(get_vault_access)) -> dict:
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, access.owner_id)
        cursor.execute("""
            SELECT * FROM vault_file_upload
            WHERE upload_id=%s AND owner_id=%s AND account_key_id=%s FOR UPDATE
        """, (upload_id, access.owner_id, access.key_id))
        upload = cursor.fetchone()
        if upload is None:
            raise HTTPException(404, "Yükleme bulunamadı.")
        cursor.execute("""
            SELECT count(*) AS count, min(chunk_index) AS first, max(chunk_index) AS last,
                   sum(octet_length(ciphertext)) AS total_bytes
            FROM vault_file_upload_chunk WHERE upload_id=%s
        """, (upload_id,))
        chunks = cursor.fetchone()
        if (chunks["count"] != upload["chunk_count"] or chunks["first"] != 0
                or chunks["last"] != upload["chunk_count"] - 1
                or chunks["total_bytes"] != upload["file_size"] + 28 * upload["chunk_count"]):
            raise HTTPException(409, "Yükleme tamamlanmadı; eksik veya kesilmiş parça var.")

        cursor.execute("""
            SELECT COALESCE(sum(octet_length(ciphertext)), 0) AS bytes
            FROM vault_file_chunk WHERE owner_id=%s
        """, (access.owner_id,))
        stored_bytes = cursor.fetchone()["bytes"]
        cursor.execute("""
            SELECT COALESCE(sum(octet_length(ciphertext)), 0) AS bytes
            FROM vault_file_chunk WHERE owner_id=%s AND item_id=%s
        """, (access.owner_id, upload["item_id"]))
        old_file_bytes = cursor.fetchone()["bytes"]
        new_file_bytes = upload["file_size"] + 28 * upload["chunk_count"]
        if stored_bytes - old_file_bytes + new_file_bytes > MAX_STORED_BYTES:
            raise HTTPException(413, "Hesap için toplam şifreli dosya saklama sınırı aşıldı.")

        if upload["expected_revision"] is None:
            cursor.execute('''
                INSERT INTO "VAULT_ITEM"
                    ("Id", "OwnerUserId", "Title", "Type", "Content", "Status", "AccountKeyId", "EncryptionVersion")
                VALUES (%s,%s,%s,'encrypted_file',%s,'active',%s,1)
                ON CONFLICT ("Id") DO NOTHING RETURNING "Id" AS id, "Content" AS content
            ''', (upload["item_id"], access.owner_id, ENCRYPTED_TITLE, upload["content"], access.key_id))
            item = cursor.fetchone()
            if item is None:
                raise HTTPException(409, "Emanet kimliği zaten kullanılıyor.")
        else:
            cursor.execute(f'''
                SELECT {REVISION_SQL} AS revision FROM "VAULT_ITEM"
                WHERE "Id"=%s AND "OwnerUserId"=%s AND "AccountKeyId"=%s
                  AND "Type"='encrypted_file' AND "Status"='active' FOR UPDATE
            ''', (upload["item_id"], access.owner_id, access.key_id))
            current = cursor.fetchone()
            if current is None:
                raise HTTPException(404, "Dosya emaneti bulunamadı.")
            if current["revision"] != upload["expected_revision"]:
                raise HTTPException(412, "Dosya emaneti sürümü değişti.")
            cursor.execute("SELECT 1 FROM recipient_release_envelope WHERE owner_id=%s AND item_id=%s LIMIT 1",
                           (access.owner_id, upload["item_id"]))
            if cursor.fetchone():
                raise HTTPException(409, "Güncellemeden önce alıcı atamalarını kaldırın.")
            cursor.execute('''
                UPDATE "VAULT_ITEM" SET "Content"=%s
                WHERE "Id"=%s AND "OwnerUserId"=%s AND "AccountKeyId"=%s
                RETURNING "Id" AS id, "Content" AS content
            ''', (upload["content"], upload["item_id"], access.owner_id, access.key_id))
            item = cursor.fetchone()
            cursor.execute("DELETE FROM vault_file_chunk WHERE owner_id=%s AND item_id=%s",
                           (access.owner_id, upload["item_id"]))

        cursor.execute("""
            INSERT INTO vault_file_chunk (owner_id, item_id, chunk_index, ciphertext)
            SELECT %s, %s, chunk_index, ciphertext FROM vault_file_upload_chunk WHERE upload_id=%s
        """, (access.owner_id, upload["item_id"], upload_id))
        cursor.execute("DELETE FROM vault_file_upload WHERE upload_id=%s", (upload_id,))

    return {"item_id": item["id"], "revision": sha256(item["content"].encode("utf-8")).hexdigest()}


@router.delete("/uploads/{upload_id}", status_code=204)
def abort_upload(upload_id: UUID, access: VaultAccess = Depends(get_vault_access)) -> None:
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, access.owner_id)
        cursor.execute("""
            DELETE FROM vault_file_upload WHERE upload_id=%s AND owner_id=%s AND account_key_id=%s
            RETURNING upload_id
        """, (upload_id, access.owner_id, access.key_id))
        if cursor.fetchone() is None:
            raise HTTPException(404, "Yükleme bulunamadı.")


@router.get("/items/{item_id}/chunks/{chunk_index}")
def get_file_chunk(
    item_id: UUID,
    chunk_index: int = ApiPath(ge=0, lt=MAX_CHUNKS),
    access: VaultAccess = Depends(get_vault_access),
) -> Response:
    result = database.fetch_one('''
        SELECT c.ciphertext FROM vault_file_chunk c
        JOIN "VAULT_ITEM" v ON (v."OwnerUserId", v."Id")=(c.owner_id, c.item_id)
        WHERE c.owner_id=%s AND c.item_id=%s AND c.chunk_index=%s AND v."AccountKeyId"=%s
          AND v."Type"='encrypted_file' AND v."Status"='active' AND v."EncryptionVersion"=1
    ''', (access.owner_id, item_id, chunk_index, access.key_id))
    if result is None:
        raise HTTPException(404, "Dosya parçası bulunamadı.")
    return Response(content=bytes(result["ciphertext"]), media_type="application/octet-stream",
                    headers={"Cache-Control": "no-store"})