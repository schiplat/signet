use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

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

/// In-memory sliding-window rate limiter keyed by client IP.
///
/// Single-process state: with several replicas each enforces the limit
/// independently (an attacker spreading requests across N replicas gets N
/// times the nominal budget). For multi-replica deployments the budget should
/// be set per-replica, or the ingress must rate-limit. The limiter's job is to
/// blunt credential stuffing and scraping, not to be an exact global quota.
pub struct RateLimiter {
    window: Duration,
    /// Requests per window. Atomic because the limit is a runtime setting: an
    /// administrator can change it from the dashboard and the next request must
    /// honour the new value without a restart. Existing buckets are kept — the
    /// new limit applies to them at the next admission decision.
    limit: AtomicUsize,
    state: Mutex<LimiterState>,
}

struct LimiterState {
    buckets: HashMap<String, VecDeque<Instant>>,
    last_sweep: Instant,
}

impl RateLimiter {
    pub fn new(per_minute: usize) -> Self {
        Self {
            window: Duration::from_secs(60),
            limit: AtomicUsize::new(per_minute),
            state: Mutex::new(LimiterState {
                buckets: HashMap::new(),
                last_sweep: Instant::now(),
            }),
        }
    }

    pub fn set_limit(&self, per_minute: usize) {
        self.limit.store(per_minute, Ordering::Relaxed);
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

    if state.rate_limiter.allow(&key) {
        next.run(req).await
    } else {
        (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "rate limit exceeded" })),
        )
            .into_response()
    }
}
