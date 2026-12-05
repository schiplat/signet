-- 046 Instance initialisation marker and the founder account.
--
-- `/setup` used to re-open whenever no active `admin` row existed, which made
-- "the last administrator disappeared" and "the instance was never set up"
-- indistinguishable -- and answered both with "anyone on the internet may now
-- create the administrator". From this migration the two questions are
-- separate: `instance_setup.initialised` records that the instance was set up
-- ONCE, `/setup` refuses while it is true, and a lost administrator is a
-- recovery problem (`signet admin create`), never a re-run of setup.
--
-- founder: the account `/setup` created. It carries no extra powers -- it is
-- exactly as disableable as every other administrator -- but it cannot be
-- demoted or deleted, so the account a deployment was born with is always
-- still identifiable. A partial unique index keeps there ever being one.

ALTER TABLE users ADD COLUMN is_founder BOOLEAN NOT NULL DEFAULT FALSE;

-- The founder is whoever the earliest `setup.complete` names; a database that
-- predates that audit event falls back to its longest-standing administrator.
-- No admin rows: no founder, nothing to pin.
UPDATE users SET is_founder = TRUE
WHERE id = COALESCE(
    (SELECT actor_user_id FROM audit_logs
     WHERE action = 'setup.complete' AND actor_user_id IS NOT NULL
     ORDER BY created_at, id LIMIT 1),
    (SELECT id FROM users WHERE role = 'admin' ORDER BY created_at, id LIMIT 1)
);

CREATE UNIQUE INDEX users_one_founder ON users (is_founder) WHERE is_founder;

CREATE TABLE instance_setup (
    id BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    initialised BOOLEAN NOT NULL DEFAULT FALSE,
    founder_user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    initialised_at TIMESTAMPTZ
);

-- The decision the side chat settled: ANY account at all means the instance
-- was initialised -- the user's words were that a database with ordinary
-- accounts has certainly been set up, so such a database never re-opens
-- `/setup`. Only a database with no accounts at all starts uninitialised.
INSERT INTO instance_setup (id, initialised, founder_user_id, initialised_at)
SELECT TRUE,
       EXISTS (SELECT 1 FROM users),
       (SELECT id FROM users WHERE is_founder),
       (SELECT MIN(created_at) FROM users)
WHERE NOT EXISTS (SELECT 1 FROM instance_setup);
