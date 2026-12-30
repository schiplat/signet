//! A wall-clock budget for every request.
//!
//! Before this layer existed a handler that never came back — a wedged
//! database call, a bug that skipped a return — held its connection, its task
//! and its memory indefinitely, and nothing on the server ever noticed: the
//! only timeout was the client's. The budget turns that into a bounded event:
//! the handler future is dropped (its task unwinds, pooled resources go
//! home) and the client gets a terminal response instead of a hang.
//!
//! Two boundaries make a single global budget workable rather than a tuning
//! burden:
//!
//! * The slowest *legitimate* requests are the bulk import (one Argon2 hash
//!   per row) and cold pages, not interactive flows — hence a generous
//!   default. The fine-grained guard for pathological statements is the
//!   pooled-connection `statement_timeout` (`db::DbTimeouts`): a query that
//!   outlives its session budget is killed by PostgreSQL even though the
//!   request future was merely dropped, so the two settings land together.
//! * The budget covers up to the response (headers produced), not a streamed
//!   body's full delivery — the handlers here return small JSON bodies, and
//!   the SPA fallback serves embedded files.
//!
//! `503 Service Unavailable` rather than `408 Request Timeout`: 408 tells the
//! client *its* transmission was too slow, while a budget cut-off is the
//! server giving up on its own work — the same transient, retry-worthy signal
//! `AppError::Unavailable` uses.
//!
//! The budget lives in a process global rather than `AppState` for the same
//! reason the trusted-proxy list does (`http::extract`): the middleware is a
//! free function on the hot path, and unit tests can set a budget without
//! building a whole application state.

use std::sync::RwLock;
use std::time::Duration;

use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

/// The request budget, published once at boot from
/// `SIGNET_REQUEST_TIMEOUT_SECS`. `None` (never initialised — the test
/// harness) disables the cut-off, as does an explicit zero.
static BUDGET: RwLock<Option<Duration>> = RwLock::new(None);

/// Publishes the request budget. Called once from `build_app`; tests call it
/// per scenario. A poisoned lock means a panic while writing the budget — a
/// programmer error, not a runtime condition — so make it loud.
pub fn init(budget: Duration) {
    BUDGET
        .write()
        .expect("request-timeout budget lock poisoned")
        .replace(budget);
}

fn budget() -> Option<Duration> {
    *BUDGET.read().expect("request-timeout budget lock poisoned")
}

pub async fn track(req: Request, next: Next) -> Response {
    // `Duration::ZERO` is the documented "off": pass through untouched rather
    // than wrapping every request in a no-op timer.
    let Some(budget) = budget().filter(|b| !b.is_zero()) else {
        return next.run(req).await;
    };

    // Captured before the request moves into `next`: the log line is the only
    // record of *what* hung, since the handler never gets to respond.
    let method = req.method().clone();
    let path = req.uri().path().to_owned();

    match tokio::time::timeout(budget, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => {
            tracing::warn!(
                method = %method,
                path = %path,
                budget_secs = budget.as_secs(),
                "request exceeded the time budget and was cancelled"
            );
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "request timed out" })),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use axum::body::Body;
    use axum::routing::get;
    use axum::Router;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn slow_handler() -> &'static str {
        // Long enough that only the budget can end the request: with a 20 ms
        // budget the cut-off wins long before this sleep would finish (and a
        // cancelled future stops running — the handler never completes).
        tokio::time::sleep(Duration::from_millis(300)).await;
        "done"
    }

    async fn fast_handler() -> &'static str {
        "ok"
    }

    fn app() -> Router {
        Router::new()
            .route("/slow", get(slow_handler))
            .route("/fast", get(fast_handler))
            .layer(axum::middleware::from_fn(track))
    }

    fn request(path: &str) -> axum::http::Request<Body> {
        axum::http::Request::builder()
            .uri(path)
            .body(Body::empty())
            .expect("static test request")
    }

    /// One sequential scenario matrix instead of three tests: the budget is a
    /// process global, and parallel tests setting it independently would race.
    /// Real (short) durations rather than tokio's paused clock: `test-util`
    /// would be a production feature flag for a test convenience.
    #[tokio::test]
    async fn budget_behaviour() {
        // A hung handler is cut off at the budget with the documented
        // response: 503 and the dashboard's `{"error": ...}` envelope.
        init(Duration::from_millis(20));
        let resp = app().oneshot(request("/slow")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers()[axum::http::header::CONTENT_TYPE],
            "application/json"
        );
        let body = BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            json!({ "error": "request timed out" })
        );

        // A fast request under a budget passes through untouched.
        let resp = app().oneshot(request("/fast")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");

        // A zero budget disables the cut-off: the slow handler runs to
        // completion.
        init(Duration::ZERO);
        let resp = app().oneshot(request("/slow")).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
        assert_eq!(&body[..], b"done");
    }
}
