from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response
from psycopg.errors import UniqueViolation

from database import Database
from people import PERSON_COLUMNS, PersonResponse, PersonWrite, lock_owner
from security import get_current_user_id


router = APIRouter(prefix="/api/trusted-contacts", tags=["trusted-contacts"])
database = Database()


class TrustedContactResponse(PersonResponse):
    status: Literal["draft"] = "draft"


@router.get("", response_model=list[TrustedContactResponse])
def list_contacts(owner_id: UUID = Depends(get_current_user_id)) -> list[dict]:
    return database.fetch_all(
        f'SELECT {PERSON_COLUMNS} FROM "TRUSTED_CONTACT" WHERE "OwnerUserId" = %s ORDER BY "Name", "Id"',
        (owner_id,),
    )


@router.post("", status_code=201, response_model=TrustedContactResponse)
def create_contact(payload: PersonWrite, response: Response, owner_id: UUID = Depends(get_current_user_id)) -> dict:
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, owner_id)
        cursor.execute(
            f'SELECT {PERSON_COLUMNS} FROM "TRUSTED_CONTACT" WHERE "OwnerUserId" = %s AND "Email" = %s',
            (owner_id, payload.email),
        )
        existing = cursor.fetchone()
        if existing:
            if existing["name"] != payload.name:
                raise HTTPException(status_code=409, detail="Bu adres zaten bir vekile ait.")
            response.status_code = 200
            return existing
        cursor.execute(
            f'INSERT INTO "TRUSTED_CONTACT" ("OwnerUserId", "Name", "Email") VALUES (%s, %s, %s) '
            f'RETURNING {PERSON_COLUMNS}', (owner_id, payload.name, payload.email),
        )
        return cursor.fetchone()


@router.put("/{contact_id}", response_model=TrustedContactResponse)
def update_contact(contact_id: UUID, payload: PersonWrite, owner_id: UUID = Depends(get_current_user_id)) -> dict:
    try:
        with database.connection() as connection, connection.cursor() as cursor:
            lock_owner(cursor, owner_id)
            cursor.execute(
                f'UPDATE "TRUSTED_CONTACT" SET "Name" = %s, "Email" = %s WHERE "Id" = %s AND "OwnerUserId" = %s '
                f'RETURNING {PERSON_COLUMNS}', (payload.name, payload.email, contact_id, owner_id),
            )
            contact = cursor.fetchone()
    except UniqueViolation:
        raise HTTPException(status_code=409, detail="Bu adres zaten bir vekile ait.") from None
    if contact is None:
        raise HTTPException(status_code=404, detail="Vekil bulunamadı.")
    return contact


@router.delete("/{contact_id}", status_code=204)
def delete_contact(contact_id: UUID, owner_id: UUID = Depends(get_current_user_id)) -> None:
    with database.connection() as connection, connection.cursor() as cursor:
        lock_owner(cursor, owner_id)
        cursor.execute(
            'DELETE FROM "TRUSTED_CONTACT" WHERE "Id" = %s AND "OwnerUserId" = %s RETURNING "Id"',
            (contact_id, owner_id),
        )
        if cursor.fetchone() is None:
            raise HTTPException(status_code=404, detail="Vekil bulunamadı.")
