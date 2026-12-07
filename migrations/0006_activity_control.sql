CREATE TABLE IF NOT EXISTS activity_settings (
    owner_id UUID PRIMARY KEY REFERENCES "USER" ("Id") ON DELETE CASCADE,
    interval_days INTEGER NOT NULL CHECK (interval_days IN (7, 14, 30, 60, 90)),
    waiting_days INTEGER NOT NULL CHECK (waiting_days IN (1, 3, 7, 14, 30)),
    last_active_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS activity_event (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES activity_settings (owner_id) ON DELETE CASCADE,
    waiting_days INTEGER NOT NULL,
    reminder_sent_at TIMESTAMPTZ,
    wait_until TIMESTAMPTZ,
    phase TEXT NOT NULL CHECK (phase IN ('waiting', 'approvals', 'approved', 'cancelled')),
    closed_at TIMESTAMPTZ,
    UNIQUE (id, owner_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS activity_one_open_event
    ON activity_event (owner_id) WHERE closed_at IS NULL;

CREATE TABLE IF NOT EXISTS activity_approval (
    id UUID PRIMARY KEY,
    event_id UUID NOT NULL,
    owner_id UUID NOT NULL,
    contact_id UUID NOT NULL,
    invitation_id UUID NOT NULL,
    email VARCHAR(320) NOT NULL,
    sent_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    approved_at TIMESTAMPTZ,
    UNIQUE (event_id, invitation_id),
    FOREIGN KEY (event_id, owner_id) REFERENCES activity_event (id, owner_id) ON DELETE CASCADE,
    FOREIGN KEY (owner_id, contact_id) REFERENCES "TRUSTED_CONTACT" ("OwnerUserId", "Id") ON DELETE CASCADE
);
