from typing import Any
from uuid import UUID

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field, field_validator

from database import Database
from email_verification import hash_registration_proof, normalize_email
from security import create_access_token, hash_password, verify_password


router = APIRouter(prefix="/api/auth", tags=["authentication"])
database = Database()


class RegisterRequest(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=12, max_length=128)
    registration_proof: str = Field(pattern=r"^[A-Za-z0-9_-]{43}$")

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


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return normalize_email(value)


class UserResponse(BaseModel):
    id: UUID
    name: str
    email: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = 900
    user: UserResponse


USER_COLUMNS = """
    "Id" AS id,
    "Name" AS name,
    "Email" AS email
"""


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
)
def register(payload: RegisterRequest) -> dict[str, Any]:
    with database.connection() as connection:
        with connection.cursor() as cursor:
            # Commit proof consumption only if the user insert also succeeds.
            cursor.execute(
                """
                UPDATE "EMAIL_VERIFICATION"
                SET "RegistrationProofHash" = NULL, "RegistrationProofExpiresAt" = NULL
                WHERE "Email" = %s
                  AND "VerifiedAt" IS NOT NULL
                  AND "RegistrationProofHash" = %s
                  AND "RegistrationProofExpiresAt" > clock_timestamp()
                RETURNING "Id"
                """,
                (payload.email, hash_registration_proof(payload.registration_proof)),
            )
            if cursor.fetchone() is None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Kayıt kanıtı geçersiz veya süresi dolmuş.",
                )

            cursor.execute(
                f"""
                INSERT INTO "USER" ("Name", "Email", "EmailVerified", "PasswordHash")
                VALUES (%s, %s, TRUE, %s)
                ON CONFLICT DO NOTHING
                RETURNING {USER_COLUMNS}
                """,
                (payload.name, payload.email, hash_password(payload.password)),
            )
            user = cursor.fetchone()
            if user is None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Bu e-posta adresi zaten kayıtlı.",
                )
    return user


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest) -> dict[str, Any]:
    user = database.fetch_one(
        f"""
        SELECT {USER_COLUMNS}, "PasswordHash" AS password_hash, "EmailVerified" AS email_verified
        FROM "USER"
        WHERE lower("Email") = %s
        """,
        (payload.email,),
    )
    if (
        user is None
        or not user["email_verified"]
        or not user["password_hash"]
        or not verify_password(payload.password, user["password_hash"])
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="E-posta veya parola hatalı.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    public_user = UserResponse.model_validate(user)
    return {
        "access_token": create_access_token(public_user.id),
        "token_type": "bearer",
        "expires_in": 900,
        "user": public_user,
    }
