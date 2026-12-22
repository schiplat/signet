use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;

use crate::state::AppState;

/// Below this many buckets the limiter sweeps expired entries every
/// `SWEEP_INTERVAL`; above it, every admission sweeps first (the high-water
/// path that stops an attacker cycling source addresses from growing the map
/// without bound). The old 100_000 threshold let the map grow to six figures
/// before any cleanup ran at all.
const SWEEP_HIGH_WATER: usize = 10_000;
/// Lower-frequency sweep cadence on the normal path: a bucket that has not
/// been touched for `window` (60s) is dead weight; sweeping every 30s keeps
/// the live set close to the number of distinct active clients.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// Seconds in a rate-limit window: one minute, matching the `per_minute`
/// spelling of the setting and the shared-store window arithmetic.
const WINDOW_SECS: u64 = 60;

/// Where an admission decision is taken.
///
/// The default is [`RateLimiter`]'s in-process sliding window. An operator
/// running several replicas can switch to the database-backed window
/// (`SIGNET_RATE_LIMIT_SHARED=1` / `SIGNET_RATE_LIMIT_SHARED=true`), so all
/// replicas draw from one bucket instead of each granting the full budget.
/// The switch is deliberately opt-in: a single instance pays nothing extra,
/// while a shared window costs one upsert per admitted request and must not
/// fail open when the database is unreachable (see
/// [`shared_allow`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitStore {
    Memory,
    Database,
}

impl RateLimitStore {
    /// Parses the `SIGNET_RATE_LIMIT_SHARED` value. Anything that is not an
    /// explicit yes-word stays on the default (single-process memory).
    pub fn from_env_value(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => RateLimitStore::Database,
            _ => RateLimitStore::Memory,
        }
    }
}

/// In-memory sliding-window rate limiter keyed by client IP.
///
/// Single-process state: with several replicas each enforces the limit
/// independently (an attacker spreading requests across N replicas gets N
/// times the nominal budget). For multi-replica deployments set
/// `SIGNET_RATE_LIMIT_SHARED=1` to take the decision from a database window
/// all replicas share, or keep the per-replica budget low enough that N
/// replicas still stay within the intended ceiling. The limiter's job is to
/// blunt credential stuffing and scraping, not to be an exact global quota.
pub struct RateLimiter {
    window: Duration,
    /// Requests per window. Atomic because the limit is a runtime setting: an
    /// administrator can change it from the dashboard and the next request must
    /// honour the new value without a restart. Existing buckets are kept — the
    /// new limit applies to them at the next admission decision.
    limit: AtomicUsize,
    state: Mutex<LimiterState>,
    store: RateLimitStore,
}

struct LimiterState {
    buckets: HashMap<String, VecDeque<Instant>>,
    last_sweep: Instant,
}

impl RateLimiter {
    pub fn new(per_minute: usize) -> Self {
        Self::with_store(per_minute, RateLimitStore::Memory)
    }

    pub fn with_store(per_minute: usize, store: RateLimitStore) -> Self {
        Self {
            window: Duration::from_secs(WINDOW_SECS),
            limit: AtomicUsize::new(per_minute),
            state: Mutex::new(LimiterState {
                buckets: HashMap::new(),
                last_sweep: Instant::now(),
            }),
            store,
        }
    }

    pub fn store(&self) -> RateLimitStore {
        self.store
    }

    pub fn set_limit(&self, per_minute: usize) {
        self.limit.store(per_minute, Ordering::Relaxed);
    }

    pub fn limit(&self) -> usize {
        self.limit.load(Ordering::Relaxed)
    }

    fn allow(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());

        // Bound memory under many distinct IPs: sweep on a timer, or before
        // every admission once the map crosses the high-water mark.
        if state.buckets.len() > SWEEP_HIGH_WATER
            || now.duration_since(state.last_sweep) >= SWEEP_INTERVAL
        {
            let window = self.window;
            state.buckets.retain(|_, q| {
                while q.front().is_some_and(|t| now.duration_since(*t) > window) {
                    q.pop_front();
                }
                !q.is_empty()
            });
            state.last_sweep = now;
        }

        let q = state.buckets.entry(key.to_string()).or_default();
        while q
            .front()
            .is_some_and(|t| now.duration_since(*t) > self.window)
        {
            q.pop_front();
        }
        if q.len() >= self.limit.load(Ordering::Relaxed) {
            return false;
        }
        q.push_back(now);
        true
    }
}

/// Shared sliding-window admission: one `rate_limit_buckets` row per client
/// IP, its timestamps an array of epoch milliseconds.
///
/// The row is the single source of truth, so N replicas behind one bucket
/// enforce one budget. The check is a single conditional upsert: it only
/// rewrites the row when the client has fewer than `limit` timestamps inside
/// the last `WINDOW_SECS` seconds, so a concurrent request from another
/// replica either sees the new count or wins the write itself.
///
/// Fails **open** when the database is unreachable: the limiter blunts abuse
/// but refusing every request during a database outage would turn a degraded
/// dependency into a full outage. The error is logged rather than swallowed.
async fn shared_allow(state: &AppState, key: &str) -> bool {
    let limit = state.rate_limiter.limit() as i64;
    let now_ms: i64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let cutoff_ms = now_ms - (WINDOW_SECS as i64) * 1000;

    // The UPDATE only matches while the live count is below the limit, and
    // returns a row only when it wrote. An INSERT ... ON CONFLICT path covers
    // the first request for a key. Both statements live in one transaction so
    // the read-check-write cannot interleave with a concurrent replica.
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::warn!(error = %e, "shared rate limiter unavailable; allowing the request");
            return true;
        }
    };

    let updated = sqlx::query(
        r#"
        UPDATE rate_limit_buckets
        SET hits = ARRAY(
                SELECT h FROM unnest(hits) AS h
                WHERE h > $2 AND h <= $3
            ) || $3::bigint,
            updated_at = NOW()
        WHERE key = $1
          AND cardinality(ARRAY(SELECT h FROM unnest(hits) AS h WHERE h > $2 AND h <= $3)) < $4
        "#,
    )
    .bind(key)
    .bind(cutoff_ms)
    .bind(now_ms)
    .bind(limit)
    .execute(&mut *tx)
    .await;

    let allowed = match updated {
        Ok(result) if result.rows_affected() > 0 => true,
        Ok(_) => {
            // Either the key exists and is over the limit, or there is no row
            // yet. Distinguish the two: the insert only succeeds when the key
            // was absent.
            let inserted = sqlx::query(
                r#"
                INSERT INTO rate_limit_buckets (key, hits, updated_at)
                VALUES ($1, ARRAY[$2::bigint], NOW())
                ON CONFLICT (key) DO NOTHING
                "#,
            )
            .bind(key)
            .bind(now_ms)
            .execute(&mut *tx)
            .await;
            match inserted {
                Ok(result) if result.rows_affected() > 0 => true,
                Ok(_) => false,
                Err(e) => {
                    tracing::warn!(error = %e, "shared rate limiter insert failed; allowing the request");
                    true
                }
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "shared rate limiter update failed; allowing the request");
            true
        }
    };

    if allowed {
        if let Err(e) = tx.commit().await {
            tracing::warn!(error = %e, "shared rate limiter commit failed; allowing the request");
        }
    } else {
        let _ = tx.rollback().await;
    }
    allowed
}

/// axum middleware enforcing the global rate limit (see `AppState::rate_limiter`).
pub async fn track(State(state): State<AppState>, req: Request, next: Next) -> Response {
    // The shared extractor, not a local copy: rate-limit keys must obey the
    // same trusted-proxy rules as allowlists and audit IPs, or a spoofed
    // `X-Forwarded-For` would mint fresh rate-limit buckets per request.
    let key = crate::http::extract::client_ip(
        req.headers(),
        req.extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0),
    )
    .unwrap_or_else(|| "unknown".to_string());

    let allowed = match state.rate_limiter.store() {
        RateLimitStore::Memory => state.rate_limiter.allow(&key),
        RateLimitStore::Database => shared_allow(&state, &key).await,
    };
    if allowed {
        next.run(req).await
    } else {
        (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "rate limit exceeded" })),
        )
            .into_response()
    }
}
