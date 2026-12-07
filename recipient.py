from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response, status

from database import Database
from people import PersonResponse, PersonRole, PersonWrite, clear_person_invite, lock_owner, person_columns
from security import get_current_user_id


router = APIRouter(prefix="/api/recipients", tags=["recipients"])
database = Database()


EMAIL_MATCH = '"OwnerUserId" = %s AND lower(btrim("Email")) = %s'
ROLE = PersonRole.RECIPIENT
RECIPIENT_COLUMNS = person_columns(ROLE)


@router.post("", response_model=PersonResponse, status_code=status.HTTP_201_CREATED)
def create_recipient(
    payload: PersonWrite, response: Response,
    owner_user_id: UUID = Depends(get_current_user_id),
) -> dict[str, Any]:
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, owner_user_id)
        cursor.execute(
            f'SELECT {RECIPIENT_COLUMNS} FROM "RECIPIENT" WHERE {EMAIL_MATCH} ORDER BY "Id" LIMIT 2',
            (owner_user_id, payload.email),
        )
        existing = cursor.fetchall()
        if existing:
            if len(existing) != 1 or existing[0]["name"] != payload.name:
                raise HTTPException(status_code=409, detail="Bu adres zaten bir alıcıya ait.")
            response.status_code = 200
            return existing[0]
        cursor.execute(
            f'INSERT INTO "RECIPIENT" ("OwnerUserId", "Name", "Email") VALUES (%s, %s, %s) RETURNING {RECIPIENT_COLUMNS}',
            (owner_user_id, payload.name, payload.email),
        )
        return cursor.fetchone()


@router.get("", response_model=list[PersonResponse])
def list_recipients(
    owner_user_id: UUID = Depends(get_current_user_id),
) -> list[dict[str, Any]]:
    return database.fetch_all(
        f"""
        SELECT {RECIPIENT_COLUMNS}
        FROM "RECIPIENT"
        WHERE "OwnerUserId" = %s
        ORDER BY "Name", "Id"
        """,
        (owner_user_id,),
    )


@router.get("/{recipient_id}", response_model=PersonResponse)
def get_recipient(
    recipient_id: UUID,
    owner_user_id: UUID = Depends(get_current_user_id),
) -> dict[str, Any]:
    recipient = database.fetch_one(
        f"""
        SELECT {RECIPIENT_COLUMNS}
        FROM "RECIPIENT"
        WHERE "Id" = %s AND "OwnerUserId" = %s
        """,
        (recipient_id, owner_user_id),
    )
    if recipient is None:
        raise HTTPException(status_code=404, detail="Alıcı bulunamadı.")
    return recipient


@router.put("/{recipient_id}", response_model=PersonResponse)
def update_recipient(
    recipient_id: UUID, payload: PersonWrite, owner_user_id: UUID = Depends(get_current_user_id),
) -> dict:
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, owner_user_id)
        cursor.execute(
            'SELECT lower(btrim("Email")) AS email FROM "RECIPIENT" WHERE "Id" = %s AND "OwnerUserId" = %s',
            (recipient_id, owner_user_id),
        )
        current = cursor.fetchone()
        if current is None:
            raise HTTPException(status_code=404, detail="Alıcı bulunamadı.")
        if current["email"] != payload.email:
            cursor.execute(
                f'SELECT 1 FROM "RECIPIENT" WHERE {EMAIL_MATCH} AND "Id" <> %s LIMIT 1',
                (owner_user_id, payload.email, recipient_id),
            )
            if cursor.fetchone():
                raise HTTPException(status_code=409, detail="Bu adres zaten bir alıcıya ait.")
            cursor.execute(
                """SELECT 1 FROM "VAULT_RECIPIENT_ASSIGNMENT" WHERE "OwnerUserId" = %s AND "RecipientId" = %s
                UNION ALL SELECT 1 FROM "ACCESS_CODE" WHERE "RecipientId" = %s
                UNION ALL SELECT 1 FROM "VAULT_RECIPIENT" WHERE "RecipientId" = %s LIMIT 1""",
                (owner_user_id, recipient_id, recipient_id, recipient_id),
            )
            if cursor.fetchone():
                raise HTTPException(status_code=409, detail="Bağlı kayıtları kaldırmadan alıcının adresi değiştirilemez.")
            clear_person_invite(cursor, ROLE, owner_user_id, recipient_id)
        cursor.execute(
            f'UPDATE "RECIPIENT" SET "Name" = %s, "Email" = %s WHERE "Id" = %s AND "OwnerUserId" = %s '
            f'RETURNING {RECIPIENT_COLUMNS}', (payload.name, payload.email, recipient_id, owner_user_id),
        )
        return cursor.fetchone()


@router.delete("/{recipient_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_recipient(
    recipient_id: UUID,
    owner_user_id: UUID = Depends(get_current_user_id),
) -> None:
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, owner_user_id)
        cursor.execute(
            'DELETE FROM "RECIPIENT" WHERE "Id" = %s AND "OwnerUserId" = %s RETURNING "Id"',
            (recipient_id, owner_user_id),
        )
        if cursor.fetchone() is None:
            raise HTTPException(status_code=404, detail="Alıcı bulunamadı.")
