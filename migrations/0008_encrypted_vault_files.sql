CREATE TABLE IF NOT EXISTS vault_file_upload (
    upload_id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES "USER" ("Id") ON DELETE CASCADE,
    item_id UUID NOT NULL,
    account_key_id UUID NOT NULL,
    content TEXT NOT NULL,
    file_size BIGINT NOT NULL CHECK (file_size BETWEEN 262144 AND 52428800 AND file_size % 262144 = 0),
    chunk_size INTEGER NOT NULL CHECK (chunk_size = 262144),
    chunk_count INTEGER NOT NULL CHECK (chunk_count BETWEEN 1 AND 200 AND chunk_count = file_size / 262144),
    expected_revision TEXT CHECK (expected_revision IS NULL OR expected_revision ~ '^[a-f0-9]{64}$'),
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (owner_id, item_id)
);

CREATE TABLE IF NOT EXISTS vault_file_upload_chunk (
    upload_id UUID NOT NULL REFERENCES vault_file_upload (upload_id) ON DELETE CASCADE,
    chunk_index INTEGER NOT NULL CHECK (chunk_index BETWEEN 0 AND 199),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) = 262172),
    PRIMARY KEY (upload_id, chunk_index)
);

CREATE TABLE IF NOT EXISTS vault_file_chunk (
    owner_id UUID NOT NULL,
    item_id UUID NOT NULL,
    chunk_index INTEGER NOT NULL CHECK (chunk_index BETWEEN 0 AND 199),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) = 262172),
    PRIMARY KEY (owner_id, item_id, chunk_index),
    FOREIGN KEY (owner_id, item_id)
        REFERENCES "VAULT_ITEM" ("OwnerUserId", "Id") ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS vault_file_upload_expiry_idx ON vault_file_upload (created_at);