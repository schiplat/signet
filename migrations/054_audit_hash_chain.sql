-- 054 Audit hash chain (tamper evidence beyond DB permissions).
--
-- Each audit row carries `row_hash = SHA256(prev_row_hash || canonical_row)`,
-- where canonical_row is a deterministic serialization of the row's content
-- (computed in the application, see `audit.rs::chain_canonical`) and
-- prev_row_hash is the hash of the row that precedes it in `seq` order. The
-- canonical form deliberately excludes `actor_user_id`: it is an FK with
-- ON DELETE SET NULL, so it changes when the account behind an audit row is
-- deleted — the hashed attribution is the actor_email/actor_role TEXT
-- snapshots, which survive deletion by design. The

-- chain starts at the first row written after this migration; rows written
-- before it keep a NULL hash and live outside the chain (the retention window
-- prunes them in due course).
--
-- `seq` is the canonical order of the chain. `created_at` cannot serve: two
-- rows can share a timestamp, and `id` (UUID v4) is random — a tie broken by
-- id would order verification differently from how the chain was written.
-- `prev_hash` is stored alongside `row_hash` so verification can name *which*
-- predecessor a row expected — that is what turns a deleted middle row into a
-- precise, localised break instead of a vague mismatch.
--
-- Writers serialize on the `audit_chain` advisory lock while they read the
-- chain head and stamp their rows, so two concurrent writes can never both
-- claim the same predecessor. The lock is the reason a single active instance
-- can keep the chain fork-free.
--
-- Verification semantics (see `audit verify`): integrity is verifiable within
-- the retained, chained range — the earliest retained chained row is the trust
-- anchor. This is a tamper-EVIDENCE mechanism, not permanent tamper-proofing:
-- a database-level attacker who recomputes the whole tail leaves no trace,
-- which is why exporting the chain head belongs to the operator's routine.

ALTER TABLE audit_logs
    ADD COLUMN seq BIGINT GENERATED ALWAYS AS IDENTITY,
    ADD COLUMN prev_hash BYTEA,
    ADD COLUMN row_hash BYTEA;

-- Identity columns do not create their own uniqueness: the chain walk (and
-- every "head" lookup) relies on seq being unique and totally ordered.
CREATE UNIQUE INDEX audit_logs_seq_key ON audit_logs (seq);
