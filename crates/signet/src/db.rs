use anyhow::{Context, Result};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, PgConnection, PgPool};
use std::time::Duration;

/// Server-side guardrails applied to every pooled connection.
///
/// Without them a single pathological statement — a query that lost its index,
/// a lock queue behind a long transaction — pins a pooled connection for as
/// long as PostgreSQL feels like running it, and the pool simply shrinks by
/// one. `statement_timeout` hands that verdict to the database: the statement
/// is killed server-side, the connection reports an error and returns to the
/// pool. `idle_in_transaction_session_timeout` is the counterpart for the
/// application-side bug: a transaction opened and abandoned between statements
/// (its work dropped mid-flight, or a `begin()` that never reached its commit)
/// holds locks and a snapshot until the session dies — this cap turns that
/// leak into a visible error within the minute.
///
/// Both are per-connection *session* settings sent at connect time; `Duration::ZERO`
/// sends `0`, which is PostgreSQL's "no limit".
///
/// Migrations deliberately do NOT run under these caps — see [`migrate`].
#[derive(Clone, Copy, Debug)]
pub struct DbTimeouts {
    /// Maximum wall-clock time one statement may run (`statement_timeout`).
    pub statement: Duration,
    /// Maximum time a transaction may sit idle between statements
    /// (`idle_in_transaction_session_timeout`).
    pub idle_in_transaction: Duration,
}

/// Sends the caps as session options: milliseconds per PostgreSQL's units for
/// both settings, `0` meaning disabled.
fn apply_timeouts(mut opts: PgConnectOptions, timeouts: &DbTimeouts) -> PgConnectOptions {
    opts = opts.options([
        (
            "statement_timeout",
            timeouts.statement.as_millis().to_string(),
        ),
        (
            "idle_in_transaction_session_timeout",
            timeouts.idle_in_transaction.as_millis().to_string(),
        ),
    ]);
    opts
}

/// Connects with a bounded, explicit pool.
///
/// `max_connections` is configurable because the right number depends on the
/// deployment: `/admin/stats` alone fans out six queries per dashboard open, so
/// a fixed 10 leaves everyone else queueing behind a two-person ops team.
/// `acquire_timeout` turns sqlx's 30-second default wait into a fast, visible
/// failure: a request that cannot get a connection in five seconds should
/// return an error, not hang until the client gives up.
///
/// `timeouts` rides along as session options on every pooled connection (see
/// [`DbTimeouts`]) — they are what kills a runaway statement the request
/// timeout (`http::timeout`) can only disconnect from.
pub async fn connect(
    database_url: &str,
    max_connections: u32,
    timeouts: DbTimeouts,
) -> Result<PgPool> {
    let opts: PgConnectOptions = database_url
        .parse()
        .context("invalid database connection string")?;
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .min_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .idle_timeout(Duration::from_secs(300))
        .connect_with(apply_timeouts(opts, &timeouts))
        .await
        .context("connect to postgres")?;
    Ok(pool)
}

pub async fn migrate(database_url: &str) -> Result<()> {
    // Migrations live at workspace root `migrations/`
    //
    // They run on their own connection WITHOUT the pooled statement cap: an
    // upgrade migration building an index over a large audit table is exactly
    // the slow statement that must be allowed to finish, while request traffic
    // is exactly what the cap exists to police. A migration killed halfway is
    // also the one failure sqlx cannot retry cleanly — fail closed on boot is
    // loud enough without help.
    let opts: PgConnectOptions = database_url
        .parse()
        .context("invalid database connection string")?;
    let mut conn = PgConnection::connect_with(&opts)
        .await
        .context("connect to postgres for migrations")?;
    sqlx::migrate!("../../migrations")
        .run(&mut conn)
        .await
        .context("run migrations")?;
    Ok(())
}
