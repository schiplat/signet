//! Panic supervision for the background loops.
//!
//! Every loop spawned here is load-bearing: the outbox delivers webhooks,
//! emails and back-channel logout; the directory scheduler keeps accounts in
//! step with the upstream; maintenance owns retention; the settings refresher
//! and key watcher carry hot configuration. Their failure mode before this
//! module existed was silent: a panic inside one tick unwinds only that
//! task, and nothing ever awaited the `JoinHandle` — so the loop died and
//! the process kept serving, with no webhooks going out and nothing in the
//! logs but the panic hook's own line.
//!
//! [`spawn`] wraps each loop in a supervisor that restarts it after a short
//! delay, logging the panic payload so the root cause is greppable. The
//! supervisor's own body is trivial (spawn, await, sleep — no user code, no
//! awaits on fallible work), so it does not need supervision itself; a
//! restart is bounded-attempt on purpose: a loop that deterministically
//! panics every cycle is *meant* to produce one error line per five seconds,
//! because that is a bug an operator must see rather than a crash to hide.
//!
//! Restart-on-panic complements, not replaces, the loops' own error
//! handling: anticipated failures (a database down, an upstream refusing)
//! are logged inside the loop and retried next tick, because restarting
//! cannot fix them — the delay alone would just idle the worker.

use std::future::Future;
use std::time::Duration;

use tokio::task::{JoinError, JoinHandle};

/// How long to wait before restarting a task that died. Short enough that a
/// blip self-heals well before anyone investigates; long enough that a
/// deterministic panic produces a readable error stream rather than a
/// busy-loop.
const RESTART_DELAY: Duration = Duration::from_secs(5);

/// Runs `f(state)` under supervision: if the future panics, or completes at
/// all (every supervised future is a `loop`, so returning means a bug — an
/// accidental early return), log it and run it again after [`RESTART_DELAY`].
///
/// Returns the supervisor's own `JoinHandle`, so tests can abort it.
pub fn spawn<S, F, Fut>(task: &'static str, state: S, f: F) -> JoinHandle<()>
where
    S: Clone + Send + 'static,
    F: FnMut(S) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    spawn_with_delay(task, state, RESTART_DELAY, f)
}

/// [`spawn`] with the restart delay as a parameter, so tests do not wait five
/// seconds between restarts.
fn spawn_with_delay<S, F, Fut>(
    task: &'static str,
    state: S,
    delay: Duration,
    mut f: F,
) -> JoinHandle<()>
where
    S: Clone + Send + 'static,
    F: FnMut(S) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            // The loop future runs as its own task so a panic unwinds *there*:
            // awaiting the future inline would carry the unwind into — and
            // kill — this supervisor.
            let inner = tokio::spawn(f(state.clone()));
            match inner.await {
                Ok(()) => {
                    tracing::error!(
                        task,
                        "background task exited unexpectedly; restarting in {delay:?}"
                    );
                }
                // This supervisor was dropped or aborted (process shutdown, a
                // test finishing): let the runtime take the restart loop with it.
                Err(e) if e.is_cancelled() => break,
                Err(e) => {
                    tracing::error!(
                        task,
                        panic = %panic_message(e),
                        "background task panicked; restarting in {delay:?}"
                    );
                }
            }
            tokio::time::sleep(delay).await;
        }
    })
}

/// The human-readable part of a panic payload. Most panics carry a `&str` or
/// `String` (the `panic!` message); anything else — an `AssertUnwindSafe`
/// guard, a non-string value — is reported as such rather than dropped.
fn panic_message(err: JoinError) -> String {
    let payload = err.into_panic();
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn a_panicking_task_is_restarted() {
        let runs = Arc::new(AtomicUsize::new(0));
        let counter = runs.clone();
        let supervisor = spawn_with_delay("test-task", (), Duration::from_millis(10), move |()| {
            let runs = counter.clone();
            async move {
                match runs.fetch_add(1, Ordering::SeqCst) {
                    // Panic twice, then settle into the never-ending loop a
                    // real supervised task is: reaching the third run proves
                    // both restarts happened.
                    0 | 1 => panic!("synthetic failure"),
                    _ => std::future::pending::<()>().await,
                }
            }
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while runs.load(Ordering::SeqCst) < 3 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "task was not restarted after panics"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        supervisor.abort();
    }
}
