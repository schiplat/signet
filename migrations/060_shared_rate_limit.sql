-- Shared rate-limit buckets, for multi-replica deployments that opt in with
-- `SIGNET_RATE_LIMIT_SHARED=1`.
--
-- One row per client IP (the same key the in-process limiter uses: the client
-- address after trusted-proxy resolution). `hits` holds the epoch-millisecond
-- timestamps of admissions inside the current 60-second window; the check is a
-- single conditional upsert, so replicas behind one bucket agree on one budget.
--
-- The table is a cache of recent traffic, not a record: rows untouched for a
-- day are swept by maintenance. `id` is generated solely so the generic
-- retention sweeper (which deletes `WHERE id IN (SELECT id ... LIMIT n)`)
-- applies unchanged; the identity is `key`.
CREATE TABLE rate_limit_buckets (
    id BIGSERIAL PRIMARY KEY,
    key TEXT NOT NULL UNIQUE,
    hits BIGINT[] NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX rate_limit_buckets_updated_idx ON rate_limit_buckets (updated_at);
