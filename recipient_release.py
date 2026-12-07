import base64
import hashlib
import hmac
import secrets
from datetime import timedelta
from typing import Annotated
from uuid import UUID, uuid4

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import APIRouter, Depends, Header, HTTPException, Path as ApiPath, Response
from pydantic import BaseModel, ConfigDict, Field

from activity_control import REQUIRED_APPROVALS, approved_count, current_event
from database import Database
from email_verification import _verification_secret
from mail import get_email_sender
from people import lock_owner
from vault import REVISION_SQL
from vault_recovery import decode_segment, encrypted_vault_available, get_vault_owner
import activity_control

database = Database()
router = APIRouter(prefix="/api/vault-release", tags=["vault-release"])
WINDOW = timedelta(minutes=5)
COOLDOWN = timedelta(minutes=1)
MAX_ATTEMPTS = 5

VERIFIED = '''
    SELECT i."Id" AS invitation_id, i."OwnerUserId" AS owner_id, r."Id" AS recipient_id, i."Email" AS email
    FROM "PERSON_INVITATION" i JOIN "RECIPIENT" r
      ON (i."OwnerUserId", i."RecipientId") = (r."OwnerUserId", r."Id")
    WHERE i."VerifiedAt" IS NOT NULL AND i."Email" = lower(btrim(r."Email"))
'''
ELIGIBLE = f'''
    SELECT v."Content" AS content, v."Type" AS item_type, e.item_id, e.revision, e.wrapped_key
    FROM recipient_release_envelope e
    JOIN "VAULT_ITEM" v ON (v."OwnerUserId", v."Id") = (e.owner_id, e.item_id)
    WHERE e.owner_id = %s AND e.recipient_id = %s AND e.invitation_id = %s AND e.prepared_at < %s
      AND v."AccountKeyId" IS NOT NULL AND v."EncryptionVersion" = 1
    AND v."Type" IN ('encrypted_text', 'encrypted_file') AND v."Status" = 'active'
    AND e.revision = {REVISION_SQL}
'''


class ChallengeWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    invitation_id: UUID
    public_key: str = Field(min_length=392, max_length=400)


class AuthorizeWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge_id: UUID
    code: str = Field(pattern=r"^[0-9]{12}$")
    proof: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")


class EnvelopeWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: str = Field(pattern=r"^[a-f0-9]{64}$")
    fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    wrapped_key: str = Field(min_length=342, max_length=342)


def enabled(available: bool = Depends(encrypted_vault_available)) -> None:
    if not available:
        raise HTTPException(403, "Alıcı açılımı bu sunucuda kapalı.")


def no_owner_token(authorization: Annotated[str | None, Header()] = None) -> None:
    if authorization is not None:
        raise HTTPException(403, "Bu işlem alıcı doğrulaması gerektirir.")


def encode_part(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def public_key(value: str) -> tuple[rsa.RSAPublicKey, str]:
    try:
        der = decode_segment(value)
        key = serialization.load_der_public_key(der)
        if (not isinstance(key, rsa.RSAPublicKey) or key.key_size != 2048 or key.public_numbers().e != 65537
                or der != key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)):
            raise ValueError
    except (ValueError, UnsupportedAlgorithm):
        raise HTTPException(422, "Alıcı açık anahtarı geçersiz.") from None
    return key, hashlib.sha256(der).hexdigest()


def verification_digest(identifier: UUID, code: str) -> bytes:
    return hmac.digest(_verification_secret(), b"recipient-release-v1:" + identifier.bytes + code.encode("ascii"), "sha256")


def identity(cursor, invitation_id: UUID):
    cursor.execute(f"SELECT * FROM ({VERIFIED}) v WHERE invitation_id = %s", (invitation_id,))
    return cursor.fetchone()


def released_event(cursor, owner_id: UUID):
    event = current_event(cursor, owner_id)
    if (event is not None and event["phase"] == "approved" and event["opened_at"] is not None
            and approved_count(cursor, owner_id, event["id"]) >= REQUIRED_APPROVALS):
        return event
    return None


def verify_not_rotated(cursor, invitation_id: UUID, candidate: str):
    cursor.execute("SELECT public_key, fingerprint FROM recipient_release_key WHERE invitation_id = %s",
                   (invitation_id,))
    current = cursor.fetchone()
    if current is not None and current["public_key"] != candidate:
        raise HTTPException(409, "Bu davet başka bir cihaza bağlı.")
    return current


@router.post("/challenge", dependencies=[Depends(enabled), Depends(no_owner_token)])
def begin(payload: ChallengeWrite, response: Response):
    key, _ = public_key(payload.public_key)
    with database.connection() as connection, connection.cursor() as cursor:
        recipient = identity(cursor, payload.invitation_id)
        if recipient is None:
            raise HTTPException(404, "Doğrulanmış alıcı daveti bulunamadı.")
        lock_owner(cursor, recipient["owner_id"])
        recipient = identity(cursor, payload.invitation_id)
        if recipient is None:
            raise HTTPException(404, "Doğrulanmış alıcı daveti bulunamadı.")
        verify_not_rotated(cursor, payload.invitation_id, payload.public_key)
        cursor.execute("SELECT sent_at FROM recipient_release_challenge WHERE invitation_id = %s",
                       (payload.invitation_id,))
        previous = cursor.fetchone()
        now = activity_control.now_utc()
        if previous and now - previous["sent_at"] < COOLDOWN:
            raise HTTPException(429, "Yeniden kod istemeden önce bir dakika bekleyin.")
        challenge_id = uuid4()
        code = f"{secrets.randbelow(10**12):012d}"
        proof = secrets.token_bytes(32)
        encrypted_proof = key.encrypt(proof, padding.OAEP(
            mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA256(), label=None,
        ))
        try:
            get_email_sender().send(
                recipients=recipient["email"], subject="AfterLife Vault alıcı doğrulaması",
                body=f"Alıcı kodu: {code}\nKod 5 dakika geçerlidir. Bu kodu kimseyle paylaşmayın.",
            )
        except Exception:
            raise HTTPException(503, "Alıcı doğrulama e-postası gönderilemedi.") from None
        now = activity_control.now_utc()
        cursor.execute("""
            INSERT INTO recipient_release_challenge
                (invitation_id, id, public_key, code_hash, proof_hash, sent_at, expires_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (invitation_id) DO UPDATE SET id=excluded.id, public_key=excluded.public_key,
                code_hash=excluded.code_hash, proof_hash=excluded.proof_hash, sent_at=excluded.sent_at,
                expires_at=excluded.expires_at, attempts=0, used=FALSE
        """, (payload.invitation_id, challenge_id, payload.public_key,
              verification_digest(challenge_id, code), hashlib.sha256(proof).digest(), now, now + WINDOW))
    response.headers["Cache-Control"] = "no-store"
    return {"challenge_id": challenge_id, "encrypted_proof": encode_part(encrypted_proof)}


@router.post("/authorize", dependencies=[Depends(enabled), Depends(no_owner_token)])
def authorize(payload: AuthorizeWrite, response: Response):
    accepted = None
    with database.connection() as connection, connection.cursor() as cursor:
        cursor.execute(f"""
            SELECT v.* FROM ({VERIFIED}) v
            JOIN recipient_release_challenge c USING (invitation_id) WHERE c.id = %s
        """, (payload.challenge_id,))
        recipient = cursor.fetchone()
        if recipient:
            lock_owner(cursor, recipient["owner_id"])
            recipient = identity(cursor, recipient["invitation_id"])
        if recipient:
            cursor.execute("SELECT * FROM recipient_release_challenge WHERE id = %s AND invitation_id = %s",
                           (payload.challenge_id, recipient["invitation_id"]))
            pending = cursor.fetchone()
            now = activity_control.now_utc()
            if pending and not pending["used"] and pending["attempts"] < MAX_ATTEMPTS and now < pending["expires_at"]:
                code_ok = hmac.compare_digest(pending["code_hash"], verification_digest(payload.challenge_id, payload.code))
                try:
                    proof_ok = hmac.compare_digest(pending["proof_hash"], hashlib.sha256(decode_segment(payload.proof)).digest())
                except ValueError:
                    proof_ok = False
                if code_ok and proof_ok:
                    accepted = issue_recipient_session(cursor, recipient, pending, now)
                else:
                    cursor.execute("UPDATE recipient_release_challenge SET attempts=attempts+1 WHERE id=%s",
                                   (payload.challenge_id,))
    if accepted is None:
        raise HTTPException(400, "Alıcı kodu geçersiz, süresi dolmuş veya kullanılmış.")
    response.headers["Cache-Control"] = "no-store"
    return accepted


def issue_recipient_session(cursor, recipient, pending, now):
    invitation = recipient["invitation_id"]
    existing = verify_not_rotated(cursor, invitation, pending["public_key"])
    if existing is None:
        _, fingerprint = public_key(pending["public_key"])
        cursor.execute("INSERT INTO recipient_release_key VALUES (%s,%s,%s)",
                       (invitation, pending["public_key"], fingerprint))
    else:
        fingerprint = existing["fingerprint"]
    cursor.execute("UPDATE recipient_release_challenge SET used=TRUE WHERE id=%s", (pending["id"],))
    event = released_event(cursor, recipient["owner_id"])
    token = None
    if event:
        token = secrets.token_urlsafe(32)
        cursor.execute("""
            INSERT INTO recipient_release_session VALUES (%s,%s,%s,%s)
            ON CONFLICT (invitation_id) DO UPDATE SET event_id=excluded.event_id,
                token_hash=excluded.token_hash, expires_at=excluded.expires_at
        """, (invitation, event["id"], hashlib.sha256(token.encode()).digest(), now + WINDOW))
    return {"fingerprint": fingerprint, "token": token, "expires_in": int(WINDOW.total_seconds()) if token else None}


@router.get("/owner/{item_id}")
def owner_keys(item_id: UUID, response: Response, owner: UUID = Depends(get_vault_owner)):
    rows = database.fetch_all(f"""
        SELECT a."RecipientId" AS recipient_id, r."Name" AS name, k.public_key, k.fingerprint,
               COALESCE(e.revision = {REVISION_SQL}, FALSE) AS prepared
        FROM "VAULT_RECIPIENT_ASSIGNMENT" a
        JOIN "RECIPIENT" r ON r."Id" = a."RecipientId"
        JOIN "VAULT_ITEM" v ON v."Id" = a."VaultItemId"
        LEFT JOIN ({VERIFIED}) i ON (i.owner_id, i.recipient_id) = (a."OwnerUserId", a."RecipientId")
        LEFT JOIN recipient_release_key k USING (invitation_id)
        LEFT JOIN recipient_release_envelope e
          ON (e.owner_id, e.recipient_id, e.item_id, e.invitation_id) =
             (a."OwnerUserId", a."RecipientId", a."VaultItemId", i.invitation_id)
        WHERE a."OwnerUserId"=%s AND a."VaultItemId"=%s
        ORDER BY a."RecipientId"
    """, (owner, item_id))
    response.headers["Cache-Control"] = "no-store"
    return rows


@router.put("/owner/{item_id}/{recipient_id}", status_code=204)
def prepare_envelope(item_id: UUID, recipient_id: UUID, payload: EnvelopeWrite,
                     owner: UUID = Depends(get_vault_owner)):
    try:
        if len(decode_segment(payload.wrapped_key)) != 256:
            raise ValueError
    except ValueError:
        raise HTTPException(422, "Alıcı anahtar zarfı geçersiz.") from None
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, owner)
        if current_event(cursor, owner):
            raise HTTPException(409, "Açık olay varken zarf hazırlanamaz.")
        cursor.execute(f"""
            SELECT i.invitation_id, k.fingerprint, {REVISION_SQL} AS revision
            FROM "VAULT_RECIPIENT_ASSIGNMENT" a
            JOIN "VAULT_ITEM" v ON v."Id" = a."VaultItemId"
            JOIN ({VERIFIED}) i ON (i.owner_id, i.recipient_id) = (a."OwnerUserId", a."RecipientId")
            JOIN recipient_release_key k USING (invitation_id)
            WHERE a."OwnerUserId"=%s AND a."VaultItemId"=%s AND a."RecipientId"=%s
              AND v."AccountKeyId" IS NOT NULL AND v."EncryptionVersion"=1
              AND v."Type" IN ('encrypted_text', 'encrypted_file') AND v."Status"='active'
        """, (owner, item_id, recipient_id))
        row = cursor.fetchone()
        if row is None:
            raise HTTPException(404, "Hazırlanabilir alıcı ataması bulunamadı.")
        if row["revision"] != payload.revision or row["fingerprint"] != payload.fingerprint:
            raise HTTPException(409, "Emanet sürümü veya alıcı anahtarı değişti.")
        cursor.execute("""
            INSERT INTO recipient_release_envelope VALUES (%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (owner_id, recipient_id, item_id) DO UPDATE SET invitation_id=excluded.invitation_id,
                revision=excluded.revision, wrapped_key=excluded.wrapped_key, prepared_at=excluded.prepared_at
        """, (owner, recipient_id, item_id, row["invitation_id"], payload.revision, payload.wrapped_key,
              activity_control.now_utc()))


def read_released(authorization: str | None, item_id: UUID | None, chunk_index: int | None = None):
    if not authorization or not authorization.startswith("Recipient "):
        raise HTTPException(401, "Geçerli alıcı oturumu gerekli.")
    token = authorization.removeprefix("Recipient ")
    if len(token) != 43 or not token.isascii():
        raise HTTPException(401, "Geçerli alıcı oturumu gerekli.")
    digest = hashlib.sha256(token.encode()).digest()
    with database.connection() as connection, connection.cursor() as cursor:
        cursor.execute(f"""
            SELECT v.* FROM ({VERIFIED}) v
            JOIN recipient_release_session s USING (invitation_id) WHERE s.token_hash=%s
        """, (digest,))
        recipient = cursor.fetchone()
        if recipient is None:
            raise HTTPException(401, "Geçerli alıcı oturumu gerekli.")
        owner = recipient["owner_id"]
        lock_owner(cursor, owner)
        invitation = recipient["invitation_id"]
        cursor.execute("SELECT * FROM recipient_release_session WHERE invitation_id=%s AND token_hash=%s",
                       (invitation, digest))
        session = cursor.fetchone()
        if session is None or session["expires_at"] <= activity_control.now_utc() or identity(cursor, invitation) is None:
            raise HTTPException(401, "Geçerli alıcı oturumu gerekli.")
        event = released_event(cursor, owner)
        if event is None or session["event_id"] != event["id"]:
            raise HTTPException(403, "Alıcı açılım yetkisi yok.")
        params = (owner, recipient["recipient_id"], invitation, event["opened_at"])
        if item_id is None:
            cursor.execute(f"SELECT item_id FROM ({ELIGIBLE}) e ORDER BY item_id", params)
            return cursor.fetchall()
        cursor.execute(ELIGIBLE + ' AND e.item_id=%s', (*params, item_id))
        item = cursor.fetchone()
        if item is None:
            raise HTTPException(404, "Emanet bulunamadı.")
        if chunk_index is not None:
            if item["item_type"] != "encrypted_file":
                raise HTTPException(404, "Emanet bulunamadı.")
            cursor.execute("""
                SELECT ciphertext FROM vault_file_chunk
                WHERE owner_id=%s AND item_id=%s AND chunk_index=%s
            """, (owner, item_id, chunk_index))
            chunk = cursor.fetchone()
            if chunk is None:
                raise HTTPException(404, "Emanet bulunamadı.")
            return bytes(chunk["ciphertext"])
        version, _, nonce, ciphertext, _ = item["content"].split(".")
        return {"owner_id": owner, "recipient_id": recipient["recipient_id"], "item_id": item_id,
                "version": version, "nonce": nonce, "ciphertext": ciphertext,
                "revision": item["revision"], "wrapped_key": item["wrapped_key"]}


@router.get("/items", dependencies=[Depends(enabled)])
def items(response: Response, authorization: Annotated[str | None, Header()] = None):
    response.headers["Cache-Control"] = "no-store"
    return read_released(authorization, None)


@router.get("/items/{item_id}", dependencies=[Depends(enabled)])
def detail(item_id: UUID, response: Response, authorization: Annotated[str | None, Header()] = None):
    response.headers["Cache-Control"] = "no-store"
    return read_released(authorization, item_id)


@router.get("/items/{item_id}/chunks/{chunk_index}", dependencies=[Depends(enabled)])
def released_chunk(
    item_id: UUID,
    chunk_index: int = ApiPath(ge=0, lt=200),
    authorization: Annotated[str | None, Header()] = None,
) -> Response:
    return Response(content=read_released(authorization, item_id, chunk_index),
                    media_type="application/octet-stream", headers={"Cache-Control": "no-store"})
