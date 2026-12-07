ALTER TABLE activity_event ADD COLUMN IF NOT EXISTS opened_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS recipient_release_key (
    invitation_id UUID PRIMARY KEY REFERENCES "PERSON_INVITATION" ("Id") ON DELETE CASCADE,
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recipient_release_challenge (
    invitation_id UUID PRIMARY KEY REFERENCES "PERSON_INVITATION" ("Id") ON DELETE CASCADE,
    id UUID UNIQUE NOT NULL,
    public_key TEXT NOT NULL,
    code_hash BYTEA NOT NULL,
    proof_hash BYTEA NOT NULL,
    sent_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    used BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS recipient_release_session (
    invitation_id UUID PRIMARY KEY REFERENCES recipient_release_key (invitation_id) ON DELETE CASCADE,
    event_id UUID NOT NULL REFERENCES activity_event (id) ON DELETE CASCADE,
    token_hash BYTEA UNIQUE NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS recipient_release_envelope (
    owner_id UUID NOT NULL,
    recipient_id UUID NOT NULL,
    item_id UUID NOT NULL,
    invitation_id UUID NOT NULL REFERENCES recipient_release_key (invitation_id) ON DELETE CASCADE,
    revision TEXT NOT NULL CHECK (revision ~ '^[a-f0-9]{64}$'),
    wrapped_key TEXT NOT NULL,
    prepared_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (owner_id, recipient_id, item_id),
    FOREIGN KEY (owner_id, recipient_id, item_id)
        REFERENCES "VAULT_RECIPIENT_ASSIGNMENT" ("OwnerUserId", "RecipientId", "VaultItemId") ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS recipient_release_envelope_item_idx ON recipient_release_envelope (owner_id, item_id);
