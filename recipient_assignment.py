from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from database import Database
from people import lock_owner
from security import get_current_user_id


router = APIRouter(prefix="/api/recipient-assignments", tags=["recipient-assignments"])
database = Database()
ASSIGNABLE = '''v."OwnerUserId" = %s AND v."AccountKeyId" IS NOT NULL AND v."EncryptionVersion" = 1
    AND v."Type" IN ('encrypted_text', 'encrypted_file') AND v."Status" = 'active' '''


class AssignableItem(BaseModel):
    id: UUID
    category: Literal["messages", "files"]


def require_recipient(cursor, owner_id: UUID, recipient_id: UUID) -> None:
    cursor.execute(
        'SELECT 1 FROM "RECIPIENT" WHERE "OwnerUserId" = %s AND "Id" = %s',
        (owner_id, recipient_id),
    )
    if cursor.fetchone() is None:
        raise HTTPException(status_code=404, detail="Alıcı bulunamadı.")


@router.get("/catalog", response_model=list[AssignableItem])
def list_assignable_items(owner_id: UUID = Depends(get_current_user_id)) -> list[dict]:
    return database.fetch_all(
        f'''SELECT v."Id" AS id,
                   CASE WHEN v."Type"='encrypted_file' THEN 'files' ELSE 'messages' END AS category
            FROM "VAULT_ITEM" v WHERE {ASSIGNABLE} ORDER BY v."Id"''', (owner_id,),
    )


@router.get("/{recipient_id}", response_model=list[AssignableItem])
def list_assignments(recipient_id: UUID, owner_id: UUID = Depends(get_current_user_id)) -> list[dict]:
    with database.connection() as connection, connection.cursor() as cursor:
        cursor.execute(
            'SELECT 1 FROM "RECIPIENT" WHERE "OwnerUserId" = %s AND "Id" = %s FOR KEY SHARE',
            (owner_id, recipient_id),
        )
        if cursor.fetchone() is None:
            raise HTTPException(status_code=404, detail="Alıcı bulunamadı.")
        cursor.execute(
            f'''SELECT v."Id" AS id,
                       CASE WHEN v."Type"='encrypted_file' THEN 'files' ELSE 'messages' END AS category
                FROM "VAULT_RECIPIENT_ASSIGNMENT" a JOIN "VAULT_ITEM" v
                ON (v."OwnerUserId", v."Id") = (a."OwnerUserId", a."VaultItemId")
                WHERE {ASSIGNABLE} AND a."RecipientId" = %s ORDER BY v."Id"''',
            (owner_id, recipient_id),
        )
        return cursor.fetchall()


def write_assignment(owner_id: UUID, recipient_id: UUID, item_id: UUID, add: bool) -> None:
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, owner_id)
        require_recipient(cursor, owner_id, recipient_id)
        cursor.execute(
            f'SELECT 1 FROM "VAULT_ITEM" v WHERE {ASSIGNABLE} AND v."Id" = %s FOR KEY SHARE',
            (owner_id, item_id),
        )
        if cursor.fetchone() is None:
            raise HTTPException(status_code=404, detail="Emanet bulunamadı.")
        if add:
            cursor.execute(
                'INSERT INTO "VAULT_RECIPIENT_ASSIGNMENT" ("OwnerUserId", "RecipientId", "VaultItemId") '
                'VALUES (%s, %s, %s) ON CONFLICT DO NOTHING', (owner_id, recipient_id, item_id),
            )
        else:
            cursor.execute(
                'DELETE FROM "VAULT_RECIPIENT_ASSIGNMENT" '
                'WHERE "OwnerUserId" = %s AND "RecipientId" = %s AND "VaultItemId" = %s',
                (owner_id, recipient_id, item_id),
            )


@router.put("/{recipient_id}/{item_id}", status_code=204)
def assign_item(recipient_id: UUID, item_id: UUID, owner_id: UUID = Depends(get_current_user_id)) -> None:
    write_assignment(owner_id, recipient_id, item_id, add=True)


@router.delete("/{recipient_id}/{item_id}", status_code=204)
def unassign_item(recipient_id: UUID, item_id: UUID, owner_id: UUID = Depends(get_current_user_id)) -> None:
    write_assignment(owner_id, recipient_id, item_id, add=False)
