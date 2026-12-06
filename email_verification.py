import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone
from email.utils import parseaddr
from typing import Any

from fastapi import APIRouter, HTTPException, Response, status
from dotenv import load_dotenv
from pydantic import BaseModel, Field, field_validator

from database import Database
from mail import get_email_sender


router = APIRouter(prefix="/api/auth/email-verification", tags=["authentication"])
database = Database()
load_dotenv()

CODE_LIFETIME = timedelta(minutes=1)
SEND_COOLDOWN = timedelta(minutes=1)
MAX_ATTEMPTS = 5
REGISTRATION_PROOF_LIFETIME = timedelta(minutes=5)


def normalize_email(value: str) -> str:
    email = value.strip().lower()
    _, address = parseaddr(email)
    if address != email or "@" not in address or address.startswith("@") or address.endswith("@"):
        raise ValueError("Geçerli bir e-posta adresi girilmelidir.")
    return email


def _verification_secret() -> bytes:
    secret = os.getenv("EMAIL_VERIFICATION_SECRET")
    if not secret:
        raise RuntimeError("EMAIL_VERIFICATION_SECRET .env içinde tanımlanmalıdır.")
    return secret.encode()


def _hash_code(code: str) -> str:
    return hmac.new(
        _verification_secret(),
        code.encode(),
        hashlib.sha256,
    ).hexdigest()


def hash_registration_proof(proof: str) -> str:
    return hashlib.sha256(proof.encode()).hexdigest()


class EmailVerificationRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return normalize_email(value)


class EmailVerificationCode(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    code: str = Field(pattern=r"^\d{6}$")

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        return normalize_email(value)


class EmailVerificationResponse(BaseModel):
    message: str


class EmailVerificationConfirmation(EmailVerificationResponse):
    registration_proof: str


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _generic_response() -> EmailVerificationResponse:
    return EmailVerificationResponse(
        message="E-posta adresi kayıtlıysa doğrulama kodu gönderildi."
    )


@router.post(
    "/request",
    response_model=EmailVerificationResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def request_email_verification(
    payload: EmailVerificationRequest,
) -> EmailVerificationResponse:
    code = f"{secrets.randbelow(1_000_000):06d}"
    with database.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT "Id", "LastSentAt", "VerifiedAt", "RegistrationProofExpiresAt"
                FROM "EMAIL_VERIFICATION"
                WHERE "Email" = %s
                FOR UPDATE
                """,
                (payload.email,),
            )
            verification: dict[str, Any] | None = cursor.fetchone()
            now = _utc_now()
            if verification is not None and verification["VerifiedAt"] is not None:
                proof_expires_at = verification["RegistrationProofExpiresAt"]
                if proof_expires_at is not None and proof_expires_at > now:
                    return _generic_response()
                cursor.execute('SELECT 1 FROM "USER" WHERE lower("Email") = %s', (payload.email,))
                if cursor.fetchone() is not None:
                    return _generic_response()

            if (
                verification is not None
                and now - verification["LastSentAt"] < SEND_COOLDOWN
            ):
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Yeni kod göndermek için bir dakika bekleyin.",
                )

            if verification is None:
                cursor.execute(
                    """
                    INSERT INTO "EMAIL_VERIFICATION"
                        ("Email", "CodeHash", "ExpiresAt", "Attempts", "LastSentAt")
                    VALUES (%s, %s, %s, 0, %s)
                    ON CONFLICT ("Email") DO NOTHING
                    RETURNING "Id"
                    """,
                    (
                        payload.email,
                        _hash_code(code),
                        now + CODE_LIFETIME,
                        now,
                    ),
                )
                if cursor.fetchone() is None:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Yeni kod göndermek için bir dakika bekleyin.",
                    )
            else:
                cursor.execute(
                    """
                    UPDATE "EMAIL_VERIFICATION"
                    SET "CodeHash" = %s,
                        "ExpiresAt" = %s,
                        "Attempts" = 0,
                        "LastSentAt" = %s,
                        "VerifiedAt" = NULL,
                        "RegistrationProofHash" = NULL,
                        "RegistrationProofExpiresAt" = NULL
                    WHERE "Id" = %s
                    """,
                    (
                        _hash_code(code),
                        now + CODE_LIFETIME,
                        now,
                        verification["Id"],
                    ),
                )

    get_email_sender().send(
        recipients=payload.email,
        subject="E-posta doğrulama kodunuz",
        body=f"Doğrulama kodunuz: {code}\nBu kod 1 dakika geçerlidir.",
    )
    return _generic_response()


@router.post(
    "/confirm",
    response_model=EmailVerificationConfirmation,
)
def confirm_email_verification(
    payload: EmailVerificationCode,
    response: Response,
) -> EmailVerificationConfirmation:
    registration_proof = None
    with database.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """
                SELECT "Id", "CodeHash", "ExpiresAt", "Attempts", "VerifiedAt"
                FROM "EMAIL_VERIFICATION"
                WHERE "Email" = %s
                FOR UPDATE
                """,
                (payload.email,),
            )
            verification: dict[str, Any] | None = cursor.fetchone()
            if verification is not None and verification["VerifiedAt"] is None:
                now = _utc_now()
                expires_at = verification["ExpiresAt"]
                attempts = verification["Attempts"]
                code_hash = verification["CodeHash"]
                is_valid = (
                    bool(code_hash)
                    and bool(expires_at)
                    and now <= expires_at
                    and attempts < MAX_ATTEMPTS
                    and hmac.compare_digest(_hash_code(payload.code), code_hash)
                )

                if not is_valid:
                    cursor.execute(
                        """
                        UPDATE "EMAIL_VERIFICATION"
                        SET "Attempts" = LEAST("Attempts" + 1, %s)
                        WHERE "Id" = %s
                        """,
                        (MAX_ATTEMPTS, verification["Id"]),
                    )
                else:
                    registration_proof = secrets.token_urlsafe(32)
                    cursor.execute(
                        """
                        UPDATE "EMAIL_VERIFICATION"
                        SET "VerifiedAt" = %s,
                            "CodeHash" = '',
                            "ExpiresAt" = %s,
                            "Attempts" = 0,
                            "RegistrationProofHash" = %s,
                            "RegistrationProofExpiresAt" = %s
                        WHERE "Id" = %s
                        """,
                        (
                            now, now, hash_registration_proof(registration_proof),
                            now + REGISTRATION_PROOF_LIFETIME, verification["Id"],
                        ),
                    )
                    cursor.execute(
                        """
                        UPDATE "USER"
                        SET "EmailVerified" = TRUE
                        WHERE lower("Email") = %s
                        """,
                        (payload.email,),
                    )

    if registration_proof is None:
        raise HTTPException(status_code=400, detail="Kod geçersiz.")

    response.headers["Cache-Control"] = "no-store"
    return EmailVerificationConfirmation(
        message="E-posta başarıyla doğrulandı.", registration_proof=registration_proof,
    )
