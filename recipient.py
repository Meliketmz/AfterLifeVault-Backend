from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator

from database import Database
from email_verification import normalize_email
from security import get_current_user_id


router = APIRouter(prefix="/api/recipients", tags=["recipients"])
database = Database()


class RecipientCreate(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    email: str = Field(min_length=3, max_length=320)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Ad boş bırakılamaz.")
        return value.strip()

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return normalize_email(value)


class RecipientResponse(BaseModel):
    id: UUID
    name: str
    email: str


RECIPIENT_COLUMNS = """
    "Id" AS id,
    "Name" AS name,
    "Email" AS email
"""


@router.post("", response_model=RecipientResponse, status_code=status.HTTP_201_CREATED)
def create_recipient(
    payload: RecipientCreate,
    owner_user_id: UUID = Depends(get_current_user_id),
) -> dict[str, Any]:
    recipient = database.execute_returning(
        f"""
        INSERT INTO "RECIPIENT" ("OwnerUserId", "Name", "Email")
        VALUES (%s, %s, %s)
        RETURNING {RECIPIENT_COLUMNS}
        """,
        (owner_user_id, payload.name, payload.email),
    )
    if recipient is None:
        raise HTTPException(status_code=500, detail="Alıcı kaydı oluşturulamadı.")
    return recipient


@router.get("", response_model=list[RecipientResponse])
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


@router.get("/{recipient_id}", response_model=RecipientResponse)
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


@router.delete("/{recipient_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_recipient(
    recipient_id: UUID,
    owner_user_id: UUID = Depends(get_current_user_id),
) -> None:
    recipient = database.execute_returning(
        'DELETE FROM "RECIPIENT" '
        'WHERE "Id" = %s AND "OwnerUserId" = %s '
        'RETURNING "Id"',
        (recipient_id, owner_user_id),
    )
    if recipient is None:
        raise HTTPException(status_code=404, detail="Alıcı bulunamadı.")
