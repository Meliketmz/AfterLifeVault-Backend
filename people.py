from enum import Enum
from typing import Literal
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator

from email_verification import normalize_email

PERSON_COLUMNS = '"Id" AS id, "Name" AS name, "Email" AS email'
INVITE_MAX_ATTEMPTS = 5


class PersonRole(str, Enum):
    TRUSTED_CONTACT = "trusted-contacts"
    RECIPIENT = "recipients"

    @property
    def table(self) -> str:
        return "TRUSTED_CONTACT" if self == PersonRole.TRUSTED_CONTACT else "RECIPIENT"

    @property
    def invite_column(self) -> str:
        return "TrustedContactId" if self == PersonRole.TRUSTED_CONTACT else "RecipientId"


def person_columns(role: PersonRole) -> str:
    return PERSON_COLUMNS + f''', COALESCE((
        SELECT CASE
            WHEN i."VerifiedAt" IS NOT NULL THEN 'verified'
            WHEN i."ExpiresAt" > now() AND i."Attempts" < {INVITE_MAX_ATTEMPTS} THEN 'pending'
            ELSE 'draft'
        END FROM "PERSON_INVITATION" i
        WHERE i."{role.invite_column}" = "{role.table}"."Id"
          AND i."OwnerUserId" = "{role.table}"."OwnerUserId"
          AND i."Email" = lower(btrim("{role.table}"."Email"))
    ), 'draft') AS status'''


def clear_person_invite(cursor, role: PersonRole, owner_id: UUID, person_id: UUID) -> None:
    cursor.execute(
        f'DELETE FROM "PERSON_INVITATION" WHERE "OwnerUserId" = %s AND "{role.invite_column}" = %s',
        (owner_id, person_id),
    )


class PersonResponse(BaseModel):
    id: UUID
    name: str
    email: str
    status: Literal["draft", "pending", "verified"] = "draft"


class PersonWrite(BaseModel):
    model_config = ConfigDict(extra="forbid")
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


def lock_owner(cursor, owner_id: UUID) -> None:
    # Aynı hesaptaki kişi ve ilişki yazmaları tek bir transaction sırasına girer.
    cursor.execute('SELECT "Id" FROM "USER" WHERE "Id" = %s FOR NO KEY UPDATE', (owner_id,))
    if cursor.fetchone() is None:
        raise HTTPException(status_code=404, detail="Hesap bulunamadı.")
