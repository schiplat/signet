-- 045 Directory sync conflicts: open problems, ignored entries, and a
-- per-link exception for the username.
--
-- A conflict used to exist only as one audit row per entry per run, so the same
-- problem was reported again on every run and nothing distinguished "new" from
-- "still not solved". It is now a row with a state: opened once, resolved once.

-- Set when an admin decided that this account keeps its own username although a
-- directory manages it: a second person with the same directory username, or a
-- directory username that is already taken locally. The sync then never writes
-- `users.username` for this link.
ALTER TABLE directory_entries
    ADD COLUMN skip_username BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE directory_conflicts (
    id UUID PRIMARY KEY,
    source_id UUID NOT NULL REFERENCES directory_sources(id) ON DELETE CASCADE,
    external_id TEXT NOT NULL,
    external_dn TEXT,
    kind TEXT NOT NULL CHECK (kind IN ('new_entry', 'duplicate_in_run', 'linked_change')),
    field TEXT NOT NULL CHECK (field IN ('email', 'username')),
    value TEXT NOT NULL,
    -- The account that holds `value`. No constraint beyond the reference: the
    -- row must outlive the account, so an operator can still see what happened
    -- after it was deleted.
    owner_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    -- The entry as the directory last reported it, for the review screen.
    entry_email TEXT NOT NULL,
    entry_username TEXT,
    entry_display_name TEXT NOT NULL,
    reason TEXT NOT NULL,
    -- `pending`: an admin decided, and the next run has to confirm it.
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'pending')),
    action TEXT CHECK (action IN ('link', 'separate', 'keep_username')),
    action_by UUID REFERENCES users(id) ON DELETE SET NULL,
    action_at TIMESTAMPTZ,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    -- One open problem per entry. Resolved rows are deleted (the audit log
    -- keeps the history), so this is also the upsert key.
    UNIQUE (source_id, external_id)
);

-- Entries an admin told the sync to leave alone entirely.
CREATE TABLE directory_ignored_entries (
    id UUID PRIMARY KEY,
    source_id UUID NOT NULL REFERENCES directory_sources(id) ON DELETE CASCADE,
    external_id TEXT NOT NULL,
    external_dn TEXT,
    entry_email TEXT NOT NULL,
    entry_username TEXT,
    entry_display_name TEXT NOT NULL,
    ignored_by UUID REFERENCES users(id) ON DELETE SET NULL,
    ignored_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (source_id, external_id)
);
