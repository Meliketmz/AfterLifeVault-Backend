CREATE TABLE IF NOT EXISTS "TRUSTED_CONTACT" (
    "Id" UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    "OwnerUserId" UUID NOT NULL REFERENCES "USER" ("Id") ON DELETE CASCADE,
    "Name" VARCHAR(150) NOT NULL CHECK (btrim("Name") <> ''),
    "Email" VARCHAR(320) NOT NULL CHECK ("Email" = lower(btrim("Email")) AND "Email" <> ''),
    CONSTRAINT trusted_contact_owner_email_unique UNIQUE ("OwnerUserId", "Email")
);

CREATE INDEX IF NOT EXISTS recipient_normalized_email_idx
    ON "RECIPIENT" ("OwnerUserId", lower(btrim("Email")));

CREATE UNIQUE INDEX IF NOT EXISTS recipient_owner_id_unique_idx ON "RECIPIENT" ("OwnerUserId", "Id");
CREATE UNIQUE INDEX IF NOT EXISTS vault_item_owner_id_unique_idx ON "VAULT_ITEM" ("OwnerUserId", "Id");

CREATE TABLE IF NOT EXISTS "VAULT_RECIPIENT_ASSIGNMENT" (
    "OwnerUserId" UUID NOT NULL,
    "VaultItemId" UUID NOT NULL,
    "RecipientId" UUID NOT NULL,
    PRIMARY KEY ("OwnerUserId", "RecipientId", "VaultItemId"),
    FOREIGN KEY ("OwnerUserId", "VaultItemId") REFERENCES "VAULT_ITEM" ("OwnerUserId", "Id") ON DELETE CASCADE,
    FOREIGN KEY ("OwnerUserId", "RecipientId") REFERENCES "RECIPIENT" ("OwnerUserId", "Id") ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS vault_recipient_assignment_item_idx
    ON "VAULT_RECIPIENT_ASSIGNMENT" ("OwnerUserId", "VaultItemId");
