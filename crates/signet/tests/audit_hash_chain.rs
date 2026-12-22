//! The audit hash chain (migration 054).
//!
//! Each audit row commits to its content and to its predecessor's hash, in
//! `seq` order. What the tests must hold: ordinary writes land chained and the
//! walk passes; an edited detail or a deleted middle row is reported as the
//! first break; retention pruning the chain's genesis leaves the rest intact;
//! rows without a hash are outside the chain, not breaks in it; and concurrent
//! writers never fork the chain. The destructive cases run against a throwaway
//! copy of the table — a break is by definition permanent, and these tests
//! must not leave one behind in the shared trail.
//!
//! Integration tests live in `crates/signet/tests/`, never inline in `src/` sources.

mod common;

use serde_json::{json, Value};
use signet::audit::{record, record_many, verify_chain, verify_chain_on, AuditEvent};
use sqlx::postgres::PgConnection;
use sqlx::Connection;
use sqlx::PgPool;
use uuid::Uuid;

/// The chain is global: `write_and_ids` must land its rows contiguously, so
/// the tests in this binary cannot interleave their writes. (Other binaries
/// writing in between only shift seq numbers — links are by hash, not seq —
/// but two writes *from here* interleaved would split a probe's sub-chain.)
static LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

/// The audit trail is shared with every other test binary, so all assertions
/// against the real table are deltas or scoped to rows this test created.
fn event(resource_id: Uuid) -> AuditEvent {
    AuditEvent {
        actor: None,
        action: "auth.login",
        resource_type: "user",
        resource_id: Some(resource_id.to_string()),
        detail: json!({ "probe": resource_id.to_string() }),
        ip: Some("127.0.0.1".into()),
        user_agent: Some("chain-test/1".to_string()),
        client_id: None,
    }
}

/// Writes `n` events through the ordinary path and returns their ids (found by
/// the unique resource_id each carries), **in seq order**.
///
/// The order matters to every caller: `probe_table` copies the rows ordered by
/// `seq`, and the destructive cases index this list (`ids[1]` is "the middle
/// row"). A bare `ANY` query returns rows in whatever order the planner likes —
/// which usually looked sequential and occasionally was not. Deleting the last
/// row instead of the middle one leaves the chain unbroken, so the assertion
/// fails against correct behaviour; the failure showed up only when the suite
/// ran under full parallel load.
async fn write_and_ids(pool: &PgPool, n: usize) -> Vec<Uuid> {
    let ids: Vec<Uuid> = (0..n).map(|_| Uuid::new_v4()).collect();
    let events: Vec<AuditEvent> = ids.iter().map(|id| event(*id)).collect();
    record_many(&common::state().await.expect("state"), events).await;
    let written: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM audit_logs WHERE resource_id = ANY($1) AND action = 'auth.login' \
         ORDER BY seq",
    )
    .bind(ids.iter().map(|u| u.to_string()).collect::<Vec<String>>())
    .fetch_all(pool)
    .await
    .expect("read back the written rows");
    assert_eq!(written.len(), n, "every event landed");
    written
}

#[tokio::test]
async fn ordinary_writes_land_chained_and_the_walk_passes() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let ids = write_and_ids(&state.pool, 3).await;
    // Delta-scoped to the rows this test wrote: the trail is shared, and other
    // binaries chain their own rows while this assertion runs.
    let stamped: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE id = ANY($1) AND row_hash IS NOT NULL",
    )
    .bind(&ids)
    .fetch_one(&state.pool)
    .await
    .expect("count the stamped rows");
    assert_eq!(stamped, 3, "every written row carries its chain stamp");

    // Every stamped row links to whatever the chain head was when it was
    // written; the walk over the whole retained trail must agree.
    let report = verify_chain(&state.pool).await.expect("the walk answers");
    assert!(
        report.ok,
        "a fresh write set must not break the chain: {report:?}"
    );
    assert!(report.break_reason.is_none());

    // `write_and_ids` holds the binary's LOCK, so no other test in this file
    // interleaves — but other binaries still can. Assert linkage in seq order
    // per row (previous chained row), not merely among this batch.
    let broken: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT cur.id
        FROM audit_logs cur
        JOIN LATERAL (
            SELECT prev.row_hash FROM audit_logs prev
            WHERE prev.seq < cur.seq AND prev.row_hash IS NOT NULL
            ORDER BY prev.seq DESC LIMIT 1
        ) p ON TRUE
        WHERE cur.id = ANY($1)
          AND cur.prev_hash IS DISTINCT FROM p.row_hash
        "#,
    )
    .bind(&ids)
    .fetch_all(&state.pool)
    .await
    .expect("read the stamped rows");
    assert!(
        broken.is_empty(),
        "each row links to its seq predecessor: {broken:?}"
    );
}

/// Concurrent writers must not fork the chain: they serialize on the chain
/// advisory lock, so every row's prev_hash is whatever the head was at its
/// own stamp, and the walk still passes afterwards.
#[tokio::test]
async fn concurrent_writers_do_not_fork_the_chain() {
    // Deliberately NOT under `LOCK`: the point is that the production write
    // path serializes itself. Racing writers here, while the other tests in
    // this binary are serialized, gives real concurrency without letting the
    // probe tests' contiguous batches interleave.
    let Some(state) = common::state().await else {
        return;
    };
    let ids: Vec<Uuid> = (0..8).map(|_| Uuid::new_v4()).collect();
    let mut tasks = tokio::task::JoinSet::new();
    for id in &ids {
        let id = *id;
        let state = state.clone();
        tasks.spawn(async move {
            record(&state, event(id)).await;
        });
    }
    while tasks.join_next().await.is_some() {}

    // The whole trail must still be one linear chain. That is the global
    // invariant, and the only correct one here: other test binaries write the
    // same table in parallel, so these eight rows need not be seq-adjacent —
    // they only have to link onto whatever preceded each of them. The walk
    // asserts exactly that, row by row, over everything retained.
    let report = verify_chain(&state.pool).await.expect("the walk answers");
    assert!(
        report.ok,
        "concurrent writes must leave one linear chain: {report:?}"
    );

    // Each of this test's own rows must link to the chain row immediately
    // before it in seq order (which may be another binary's write).
    let broken: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT cur.id
        FROM audit_logs cur
        JOIN LATERAL (
            SELECT prev.row_hash FROM audit_logs prev
            WHERE prev.seq < cur.seq AND prev.row_hash IS NOT NULL
            ORDER BY prev.seq DESC LIMIT 1
        ) p ON TRUE
        WHERE cur.id = ANY($1)
          AND cur.prev_hash IS DISTINCT FROM p.row_hash
        "#,
    )
    .bind(&ids)
    .fetch_all(&state.pool)
    .await
    .expect("read the raced rows");
    assert!(
        broken.is_empty(),
        "a raced write must chain onto its seq predecessor, not fork: {broken:?}"
    );
}

/// A throwaway copy of the audit table for the destructive cases, on its own
/// connection (temp tables are per-connection). Returns the connection and the
/// ids of `n` freshly chained rows copied into it.
async fn probe_table(state: &signet::state::AppState, n: usize) -> (PgConnection, Vec<Uuid>) {
    let ids = write_and_ids(&state.pool, n).await;
    let mut conn = PgConnection::connect(&state.config.database_url)
        .await
        .expect("connect for the probe table");
    // A session-scoped temp table: it exists for this connection's lifetime
    // and vanishes with it, so the destructive cases leave nothing behind.
    sqlx::query("CREATE TEMP TABLE audit_chain_probe AS SELECT * FROM audit_logs WITH NO DATA")
        .execute(&mut conn)
        .await
        .expect("create the probe table");
    // Exactly the rows this test wrote, in seq order: other test binaries write
    // the shared table in parallel, and an unrelated row copied between them
    // would not link to its neighbours in the probe's sub-chain.
    sqlx::query(
        "INSERT INTO audit_chain_probe SELECT * FROM audit_logs \
         WHERE id = ANY($1) AND row_hash IS NOT NULL ORDER BY seq",
    )
    .bind(&ids)
    .execute(&mut conn)
    .await
    .expect("copy the probe rows");
    (conn, ids)
}

#[tokio::test]
async fn an_edited_detail_is_reported_as_the_first_break() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let (mut conn, ids) = probe_table(&state, 2).await;

    let (original,): (Value,) =
        sqlx::query_as("SELECT detail FROM audit_chain_probe WHERE id = $1")
            .bind(ids[0])
            .fetch_one(&mut conn)
            .await
            .expect("read the probe row");
    sqlx::query(
        "UPDATE audit_chain_probe SET detail = '{\"probe\":\"forged\"}'::jsonb WHERE id = $1",
    )
    .bind(ids[0])
    .execute(&mut conn)
    .await
    .expect("tamper with the row");

    let report = verify_chain_on(&mut conn, "audit_chain_probe")
        .await
        .expect("the walk answers");
    assert!(!report.ok, "an edited row must break the walk: {report:?}");
    assert_eq!(
        report.break_id,
        Some(ids[0]),
        "the walk names the edited row"
    );

    // Restoring the original content re-verifies: the break was the edit.
    sqlx::query("UPDATE audit_chain_probe SET detail = $2 WHERE id = $1")
        .bind(ids[0])
        .bind(&original)
        .execute(&mut conn)
        .await
        .expect("restore the row");
    let report = verify_chain_on(&mut conn, "audit_chain_probe")
        .await
        .expect("the walk answers");
    assert!(report.ok, "restored content must verify again: {report:?}");
}

#[tokio::test]
async fn a_deleted_middle_row_is_reported_as_a_linkage_break() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let (mut conn, ids) = probe_table(&state, 3).await;

    sqlx::query("DELETE FROM audit_chain_probe WHERE id = $1")
        .bind(ids[1])
        .execute(&mut conn)
        .await
        .expect("delete the middle row");

    let report = verify_chain_on(&mut conn, "audit_chain_probe")
        .await
        .expect("the walk answers");
    assert!(!report.ok, "a deletion must break the walk: {report:?}");
    // The successor is named, not the deleted row: what it expected no longer
    // exists behind it.
    assert_eq!(
        report.break_id,
        Some(ids[2]),
        "the walk names the orphaned successor"
    );
}

#[tokio::test]
async fn pruning_the_genesis_leaves_the_rest_intact() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let (mut conn, ids) = probe_table(&state, 3).await;

    // Retention removes the oldest rows; the earliest *retained* chained row
    // becomes the new trust anchor and the walk stays green.
    sqlx::query("DELETE FROM audit_chain_probe WHERE id = $1")
        .bind(ids[0])
        .execute(&mut conn)
        .await
        .expect("prune the genesis row");

    let (survivor_seq,): (i64,) = sqlx::query_as("SELECT seq FROM audit_chain_probe WHERE id = $1")
        .bind(ids[1])
        .fetch_one(&mut conn)
        .await
        .expect("read the survivor's seq");
    let report = verify_chain_on(&mut conn, "audit_chain_probe")
        .await
        .expect("the walk answers");
    assert!(
        report.ok,
        "the anchor moves forward, nothing breaks: {report:?}"
    );
    assert_eq!(
        report.genesis_seq,
        Some(survivor_seq),
        "the new genesis is the survivor"
    );
}

#[tokio::test]
async fn rows_without_a_hash_are_outside_the_chain_not_breaks_in_it() {
    let _guard = LOCK.lock().await;
    let Some(state) = common::state().await else {
        return;
    };
    let (mut conn, ids) = probe_table(&state, 2).await;
    let _ = ids;

    // A row written before migration 054 (no hash): reported as unchained,
    // and the chained rows around it still verify.
    sqlx::query(
        "INSERT INTO audit_chain_probe (id, actor_user_id, actor_email, actor_role, \
         action, resource_type, resource_id, detail, ip, user_agent, browser, os, client_id) \
         VALUES ($1, NULL, NULL, NULL, 'auth.login', 'user', NULL, '{}'::jsonb, \
         NULL, NULL, NULL, NULL, NULL)",
    )
    .bind(Uuid::new_v4())
    .execute(&mut conn)
    .await
    .expect("insert an unchained row");

    let report = verify_chain_on(&mut conn, "audit_chain_probe")
        .await
        .expect("the walk answers");
    assert!(report.ok, "unchained rows are not breaks: {report:?}");
    assert_eq!(report.unchained_rows, 1);
    assert!(report.chained_rows >= 2);
}
