CREATE TABLE IF NOT EXISTS "VAULT_RECOVERY" (
    "OwnerUserId" UUID PRIMARY KEY REFERENCES "USER" ("Id") ON DELETE CASCADE,
    "KeyId" UUID NOT NULL UNIQUE,
    "Envelope" TEXT NOT NULL,
    CONSTRAINT vault_recovery_owner_key_unique UNIQUE ("OwnerUserId", "KeyId"),
    CONSTRAINT vault_recovery_envelope_length CHECK (length("Envelope") = 167)
);

ALTER TABLE "VAULT_ITEM" ADD COLUMN IF NOT EXISTS "AccountKeyId" UUID;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conrelid = '"VAULT_ITEM"'::regclass AND conname = 'vault_item_recovery_key_fk'
    ) THEN
        ALTER TABLE "VAULT_ITEM" ADD CONSTRAINT vault_item_recovery_key_fk
            FOREIGN KEY ("OwnerUserId", "AccountKeyId")
            REFERENCES "VAULT_RECOVERY" ("OwnerUserId", "KeyId");
    END IF;
END
$$;
