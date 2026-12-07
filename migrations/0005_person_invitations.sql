CREATE UNIQUE INDEX IF NOT EXISTS trusted_contact_owner_id_unique_idx
    ON "TRUSTED_CONTACT" ("OwnerUserId", "Id");

CREATE TABLE IF NOT EXISTS "PERSON_INVITATION" (
    "Id" UUID PRIMARY KEY,
    "OwnerUserId" UUID NOT NULL,
    "TrustedContactId" UUID UNIQUE,
    "RecipientId" UUID UNIQUE,
    "Email" VARCHAR(320) NOT NULL,
    "CodeHash" VARCHAR(64),
    "SentAt" TIMESTAMPTZ NOT NULL,
    "ExpiresAt" TIMESTAMPTZ NOT NULL,
    "Attempts" INTEGER NOT NULL DEFAULT 0 CHECK ("Attempts" BETWEEN 0 AND 5),
    "VerifiedAt" TIMESTAMPTZ,
    CHECK (num_nonnulls("TrustedContactId", "RecipientId") = 1),
    CHECK (("VerifiedAt" IS NULL) = ("CodeHash" IS NOT NULL)),
    FOREIGN KEY ("OwnerUserId", "TrustedContactId") REFERENCES "TRUSTED_CONTACT" ("OwnerUserId", "Id") ON DELETE CASCADE,
    FOREIGN KEY ("OwnerUserId", "RecipientId") REFERENCES "RECIPIENT" ("OwnerUserId", "Id") ON DELETE CASCADE
);
