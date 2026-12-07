from pathlib import Path

from database import Database


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS "USER" (
    "Id" UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    "Name" VARCHAR(150) NOT NULL,
    "Email" VARCHAR(320) NOT NULL UNIQUE,
    CONSTRAINT user_email_not_blank CHECK (btrim("Email") <> '')
);

ALTER TABLE "USER"
    ADD COLUMN IF NOT EXISTS "EmailVerified" BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE "USER"
    ADD COLUMN IF NOT EXISTS "EmailVerificationCodeHash" TEXT;

ALTER TABLE "USER"
    ADD COLUMN IF NOT EXISTS "EmailVerificationExpiresAt" TIMESTAMPTZ;

ALTER TABLE "USER"
    ADD COLUMN IF NOT EXISTS "EmailVerificationAttempts" INTEGER NOT NULL DEFAULT 0;

ALTER TABLE "USER"
    ADD COLUMN IF NOT EXISTS "EmailVerificationLastSentAt" TIMESTAMPTZ;

ALTER TABLE "USER"
    ADD COLUMN IF NOT EXISTS "PasswordHash" TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS user_email_lower_unique_idx
    ON "USER" (lower("Email"));

CREATE TABLE IF NOT EXISTS "EMAIL_VERIFICATION" (
    "Id" UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    "Email" VARCHAR(320) NOT NULL UNIQUE,
    "CodeHash" TEXT NOT NULL,
    "ExpiresAt" TIMESTAMPTZ NOT NULL,
    "Attempts" INTEGER NOT NULL DEFAULT 0,
    "LastSentAt" TIMESTAMPTZ NOT NULL,
    "VerifiedAt" TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS "RECIPIENT" (
    "Id" UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    "OwnerUserId" UUID NOT NULL,
    "Name" VARCHAR(150) NOT NULL,
    "Email" VARCHAR(320) NOT NULL,
    CONSTRAINT recipient_owner_fk
        FOREIGN KEY ("OwnerUserId") REFERENCES "USER" ("Id") ON DELETE CASCADE,
    CONSTRAINT recipient_email_not_blank CHECK (btrim("Email") <> '')
);

ALTER TABLE "RECIPIENT"
    ADD COLUMN IF NOT EXISTS "OwnerUserId" UUID
    REFERENCES "USER" ("Id") ON DELETE CASCADE;

CREATE TABLE IF NOT EXISTS "VAULT_ITEM" (
    "Id" UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    "OwnerUserId" UUID NOT NULL,
    "Title" VARCHAR(255) NOT NULL,
    "Type" VARCHAR(50) NOT NULL,
    "Content" TEXT NOT NULL,
    "Status" VARCHAR(30) NOT NULL DEFAULT 'active',
    CONSTRAINT vault_item_owner_fk
        FOREIGN KEY ("OwnerUserId") REFERENCES "USER" ("Id") ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "VAULT_RECIPIENT" (
    "VaultItemId" UUID NOT NULL,
    "RecipientId" UUID NOT NULL,
    PRIMARY KEY ("VaultItemId", "RecipientId"),
    CONSTRAINT vault_recipient_vault_item_fk
        FOREIGN KEY ("VaultItemId") REFERENCES "VAULT_ITEM" ("Id") ON DELETE CASCADE,
    CONSTRAINT vault_recipient_recipient_fk
        FOREIGN KEY ("RecipientId") REFERENCES "RECIPIENT" ("Id") ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS "ACCESS_CODE" (
    "Id" UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    "RecipientId" UUID NOT NULL,
    "CodeHash" TEXT NOT NULL,
    "ExpiresAt" TIMESTAMPTZ NOT NULL,
    "Used" BOOLEAN NOT NULL DEFAULT FALSE,
    CONSTRAINT access_code_recipient_fk
        FOREIGN KEY ("RecipientId") REFERENCES "RECIPIENT" ("Id") ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS vault_item_owner_idx
    ON "VAULT_ITEM" ("OwnerUserId");

CREATE INDEX IF NOT EXISTS recipient_owner_idx
    ON "RECIPIENT" ("OwnerUserId");

CREATE INDEX IF NOT EXISTS access_code_recipient_idx
    ON "ACCESS_CODE" ("RecipientId");

CREATE INDEX IF NOT EXISTS access_code_active_idx
    ON "ACCESS_CODE" ("RecipientId", "Used", "ExpiresAt");
"""


def create_schema(database: Database) -> None:
    """Create the base schema and apply the versioned migrations."""
    migrations = Path(__file__).with_name("migrations")
    with database.connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(SCHEMA_SQL)
            for filename in (
                "0001_registration_proof.sql", "0002_encrypted_vault.sql",
                "0003_vault_recovery.sql", "0004_recipient_assignments.sql", "0005_person_invitations.sql", "0006_activity_control.sql",
                "0007_recipient_release.sql", "0008_encrypted_vault_files.sql",
            ):
                cursor.execute((migrations / filename).read_text(encoding="utf-8"))
