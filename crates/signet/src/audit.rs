use crate::error::{AppError, AppResult};
use crate::models::User;
use crate::roles::{require_staff, Role};
use crate::state::AppState;
use axum::extract::{Query, State};
use axum::http::header::{CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/admin/audit-logs", get(list_audit_logs))
        .route("/admin/audit-logs/export", get(export_audit_logs))
        .route("/admin/audit-logs/facets", get(audit_log_facets))
}

#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub actor: Option<User>,
    pub action: &'static str,
    pub resource_type: &'static str,
    pub resource_id: Option<String>,
    pub detail: Value,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// OAuth client attribution (TEXT snapshot of `client_apps.client_id`,
    /// intentionally not a UUID FK so attribution survives client deletion).
    /// When `None` and the event targets a client resource, it is derived
    /// from `resource_id`.
    pub client_id: Option<String>,
}

/// Records an audit event and fans it out to webhooks.
///
/// Takes the whole [`AppState`] rather than a bare `&PgPool` because the
/// webhook fan-out needs the application encryptor to decrypt stored secrets.
pub async fn record(state: &AppState, event: AuditEvent) {
    write(state, vec![event]).await;
}

/// Records a batch of events, then fans each one out to webhooks.
///
/// The compliance record is one row per event either way; this changes only how
/// many times the database is asked. A directory sync produces an event per
/// created, disabled, conflicted or unreadable entry, and one `INSERT` — on one
/// pooled connection — per entry is the dominant cost of the run's audit trail
/// once the actor is no longer re-read for each of them.
pub async fn record_many(state: &AppState, events: Vec<AuditEvent>) {
    write(state, events).await;
}

/// An event with everything derived from it already computed.
///
/// Split out because a batch has to be laid out as parallel arrays, and doing
/// that derivation twice (once for the columns, once for the webhook payload)
/// is how the two would drift apart.
struct Prepared {
    id: Uuid,
    action: &'static str,
    resource_type: &'static str,
    resource_id: Option<String>,
    detail: Value,
    ip: Option<String>,
    user_agent: Option<String>,
    actor_id: Option<Uuid>,
    actor_email: Option<String>,
    actor_role: Option<String>,
    browser: Option<String>,
    os: Option<String>,
    client_id: Option<String>,
    now: DateTime<Utc>,
}

fn prepare(event: AuditEvent) -> Prepared {
    // The CLI identity carries the nil UUID as its id: there is no account
    // behind it, and `actor_user_id` is a foreign key to `users` — so nil maps
    // to NULL (see `recovery::cli_actor`). Any real account has a non-nil id.
    let (actor_id, actor_email, actor_role) = match &event.actor {
        Some(u) => (
            (u.id != Uuid::nil()).then_some(u.id),
            Some(u.email.clone()),
            Some(u.role.clone()),
        ),
        None => (None, None, None),
    };
    let (browser, os) = match event.user_agent.as_deref() {
        Some(ua) => crate::http::user_agent::parse(ua),
        None => (None, None),
    };
    // Derive client attribution from the resource for client-targeted events
    // (client.create / update / delete / ...) so all existing call sites are
    // attributed without touching them.
    let client_id = event.client_id.clone().or_else(|| {
        if event.resource_type == "client" {
            event.resource_id.clone()
        } else {
            None
        }
    });
    Prepared {
        id: Uuid::new_v4(),
        action: event.action,
        resource_type: event.resource_type,
        resource_id: event.resource_id,
        detail: event.detail,
        ip: event.ip,
        user_agent: event.user_agent,
        actor_id,
        actor_email,
        actor_role,
        browser,
        os,
        client_id,
        now: Utc::now(),
    }
}

/// Writes one audit row inside a caller-owned transaction, as part of that
/// transaction rather than best-effort after it.
///
/// The ordinary [`write`] path is best-effort by design — a mutation commits
/// and a failed audit insert only warns. That is wrong for the events whose
/// existence is load-bearing: the setup row identifies the founder (the
/// migration backfill and `is_founder` both key off it), so `/setup` writes it
/// in the same transaction as the account itself, and a failure rolls the
/// whole setup back. No webhook fan-out: nothing is configured to listen at
/// setup time, and the transaction should not grow a delivery attempt.
///
/// Column order mirrors the batch INSERT in [`write`]; keep them in step.
/// Both paths stamp the hash chain through [`stamp_chain_rows`], and both
/// take the chain advisory lock **last** in their transaction — every writer
/// acquires business locks first and the chain lock second, so the shared
/// lock cannot form a cycle.
pub async fn record_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    event: AuditEvent,
) -> AppResult<()> {
    let p = prepare(event);
    // The chain lock precedes the INSERT so seq assignment happens under it
    // (see [`lock_audit_chain`]); it is taken last in the caller's transaction,
    // after all business locks — the one order that cannot deadlock.
    lock_audit_chain(tx).await?;
    sqlx::query(
        r#"
        INSERT INTO audit_logs (
            id, actor_user_id, actor_email, actor_role,
            action, resource_type, resource_id, detail, ip,
            user_agent, browser, os, client_id
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9, $10, $11, $12, $13)
        "#,
    )
    .bind(p.id)
    .bind(p.actor_id)
    .bind(p.actor_email.clone())
    .bind(p.actor_role.clone())
    .bind(p.action)
    .bind(p.resource_type)
    .bind(p.resource_id.clone())
    .bind(p.detail.to_string())
    .bind(p.ip.clone())
    .bind(p.user_agent.clone())
    .bind(p.browser.clone())
    .bind(p.os.clone())
    .bind(p.client_id.clone())
    .execute(&mut **tx)
    .await?;
    stamp_chain_rows(tx, std::slice::from_ref(&p)).await?;
    Ok(())
}

// --- audit hash chain (migration 054) --------------------------------------
//
// Every row carries `row_hash = SHA256(prev_row_hash || canonical(row))`, in
// `seq` order. The chain gives the retention window tamper evidence: an
// altered detail, a deleted middle row or a forged row all break the walk,
// and `signet audit verify` names the first break.

/// The advisory-lock key serializing every audit write from its INSERT (which
/// assigns the row's seq) through its chain stamp. Holding it across the whole
/// write is what stops two concurrent writers from claiming the same
/// predecessor — or from stamping in a different order than their rows' seqs,
/// which is the same fork seen from the walk's side. It spells "auditchn", in
/// step with the other spelled advisory keys (`setup::SETUP_LOCK_KEY` spells
/// "Signet").
const AUDIT_CHAIN_LOCK_KEY: i64 = 0x6175_6469_7463_686E;

/// Takes the audit-chain advisory lock. Must run **before** the INSERT whose
/// rows will be stamped: `seq` is assigned at insert time, and the chain's
/// order *is* seq order — so the insert has to happen while holding the lock,
/// or a writer whose insert landed first could stamp last and invert the two
/// orders (a fork on the very next walk).
async fn lock_audit_chain(executor: &mut sqlx::PgConnection) -> AppResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(AUDIT_CHAIN_LOCK_KEY)
        .execute(&mut *executor)
        .await?;
    Ok(())
}

/// Stamps `prev_hash`/`row_hash` onto rows that were just inserted, chaining
/// them onto the current head.
///
/// Rows are inserted first and read back (`RETURNING`), because the hash must
/// cover what the database actually stored: PostgreSQL normalizes jsonb, so
/// the canonical form uses `detail::text` as the database returns it — the
/// verifier hashes exactly that text, and the two agree byte for byte. The
/// caller holds the chain advisory lock (see [`lock_audit_chain`]), so the
/// head read and the stamp are one atomic step and all audit writers stamp in
/// seq order.
async fn stamp_chain_rows(
    executor: &mut sqlx::PgConnection,
    prepared: &[Prepared],
) -> AppResult<()> {
    if prepared.is_empty() {
        return Ok(());
    }

    // The newest row that is part of the chain — read BEFORE stamping, so this
    // batch chains onto it even though its own rows are already visible.
    let head: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT row_hash FROM audit_logs WHERE row_hash IS NOT NULL ORDER BY seq DESC LIMIT 1",
    )
    .fetch_optional(&mut *executor)
    .await?;
    let mut prev: Option<[u8; 32]> =
        head.map(|b| b.try_into().expect("row_hash is a SHA-256 digest"));

    // id -> (seq, created_at, detail text) for exactly the rows just written.
    let written: Vec<(Uuid, i64, DateTime<Utc>, String)> = sqlx::query_as(
        "SELECT id, seq, created_at, detail::text FROM audit_logs WHERE id = ANY($1) ORDER BY seq",
    )
    .bind(prepared.iter().map(|p| p.id).collect::<Vec<Uuid>>())
    .fetch_all(&mut *executor)
    .await?;
    debug_assert_eq!(
        written.len(),
        prepared.len(),
        "just-inserted rows are visible"
    );

    let mut ids = Vec::with_capacity(written.len());
    let mut prev_hashes = Vec::with_capacity(written.len());
    let mut row_hashes = Vec::with_capacity(written.len());
    for (id, _seq, created_at, detail_text) in &written {
        let p = prepared
            .iter()
            .find(|p| &p.id == id)
            .expect("returned rows are the ones inserted");
        let canonical = chain_canonical(&CanonicalRow {
            id: &id.to_string(),
            created_at,
            actor_email: p.actor_email.as_deref(),
            actor_role: p.actor_role.as_deref(),
            action: p.action,
            resource_type: p.resource_type,
            resource_id: p.resource_id.as_deref(),
            detail_text,
            ip: p.ip.as_deref(),
            user_agent: p.user_agent.as_deref(),
            browser: p.browser.as_deref(),
            os: p.os.as_deref(),
            client_id: p.client_id.as_deref(),
        });
        let h = chain_hash(prev, &canonical);
        ids.push(*id);
        prev_hashes.push(prev.map(|b| b.to_vec()));
        row_hashes.push(h.to_vec());
        prev = Some(h);
    }
    sqlx::query(
        r#"
        UPDATE audit_logs SET prev_hash = s.prev_hash, row_hash = s.row_hash
        FROM UNNEST($1::uuid[], $2::bytea[], $3::bytea[]) AS s(id, prev_hash, row_hash)
        WHERE audit_logs.id = s.id
        "#,
    )
    .bind(&ids)
    .bind(&prev_hashes)
    .bind(&row_hashes)
    .execute(&mut *executor)
    .await?;
    Ok(())
}

/// The canonical bytes one chained row is hashed over: length-prefixed fields
/// (`len \x1f bytes`, `-1 \x1f` for NULL) so no separator can be smuggled
/// through a value and `None` can never collide with an empty string. The
/// writer and the verifier both build this — it is the definition of "the
/// row's content" the chain commits to. `detail_text` is the database's own
/// jsonb text form (see [`stamp_chain_rows`]).
///
/// `actor_user_id` is deliberately NOT hashed: it is an FK to `users` with
/// `ON DELETE SET NULL`, so it changes when the account behind an audit row is
/// deleted — hashing it would break the chain on every account deletion. The
/// hashed attribution is the `actor_email`/`actor_role` TEXT snapshots, which
/// survive deletion by design (the same reason `client_id` is a TEXT
/// snapshot).
struct CanonicalRow<'a> {
    id: &'a str,
    created_at: &'a DateTime<Utc>,
    actor_email: Option<&'a str>,
    actor_role: Option<&'a str>,
    action: &'a str,
    resource_type: &'a str,
    resource_id: Option<&'a str>,
    detail_text: &'a str,
    ip: Option<&'a str>,
    user_agent: Option<&'a str>,
    browser: Option<&'a str>,
    os: Option<&'a str>,
    client_id: Option<&'a str>,
}

fn chain_canonical(r: &CanonicalRow) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512);
    fn field(buf: &mut Vec<u8>, v: Option<&str>) {
        match v {
            Some(s) => {
                buf.extend_from_slice(s.len().to_string().as_bytes());
            }
            None => buf.extend_from_slice(b"-1"),
        }
        buf.push(0x1f);
        if let Some(s) = v {
            buf.extend_from_slice(s.as_bytes());
        }
    }
    field(&mut buf, Some(r.id));
    field(
        &mut buf,
        Some(&r.created_at.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()),
    );
    field(&mut buf, r.actor_email);
    field(&mut buf, r.actor_role);
    field(&mut buf, Some(r.action));
    field(&mut buf, Some(r.resource_type));
    field(&mut buf, r.resource_id);
    field(&mut buf, Some(r.detail_text));
    field(&mut buf, r.ip);
    field(&mut buf, r.user_agent);
    field(&mut buf, r.browser);
    field(&mut buf, r.os);
    field(&mut buf, r.client_id);
    buf
}

/// `SHA256(prev_hash || canonical)`; a `None` predecessor (chain genesis)
/// hashes over the canonical bytes alone.
fn chain_hash(prev: Option<[u8; 32]>, canonical: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    if let Some(prev) = prev {
        h.update(prev);
    }
    h.update(canonical);
    h.finalize().into()
}

/// A row as the verifier reads it back from the database.
#[derive(sqlx::FromRow)]
struct ChainRow {
    seq: i64,
    id: Uuid,
    created_at: DateTime<Utc>,
    actor_email: Option<String>,
    actor_role: Option<String>,
    action: String,
    resource_type: String,
    resource_id: Option<String>,
    detail_text: String,
    ip: Option<String>,
    user_agent: Option<String>,
    browser: Option<String>,
    os: Option<String>,
    client_id: Option<String>,
    prev_hash: Option<Vec<u8>>,
    row_hash: Vec<u8>,
}

/// What one walk of the chain found. `ok` means every chained row's content
/// matches its hash and every row links to its predecessor (in `seq` order).
/// Rows written before migration 054 have no hash and count as `unchained`;
/// they are outside the chain, not a break in it.
#[derive(Debug, Serialize)]
pub struct ChainVerification {
    pub ok: bool,
    pub chained_rows: i64,
    pub unchained_rows: i64,
    pub genesis_seq: Option<i64>,
    pub head_seq: Option<i64>,
    pub break_seq: Option<i64>,
    pub break_id: Option<Uuid>,
    pub break_reason: Option<String>,
}

/// Walks the whole retained chain and reports the first break, if any.
///
/// The earliest retained chained row is the trust anchor: its `prev_hash`
/// may point at a row retention has already pruned, so linkage is not checked
/// for it — its *content* is (the stored hash must reproduce from the stored
/// fields). Every later row is checked twice: its `prev_hash` must equal the
/// previous chained row's `row_hash` (catches deletions, out-of-order inserts
/// and altered predecessors), and its stored `row_hash` must reproduce from
/// its content (catches in-place edits).
pub async fn verify_chain(pool: &PgPool) -> AppResult<ChainVerification> {
    let mut conn = pool.acquire().await?;
    verify_chain_on(&mut conn, "audit_logs").await
}

/// [`verify_chain`] against an arbitrary relation with the audit shape.
///
/// Public only so the integration tests can run the destructive cases
/// (tampered detail, deleted rows) against a throwaway copy — a break is by
/// definition permanent, and the tests must not leave one behind in the real
/// trail. Every production caller passes `"audit_logs"`.
pub async fn verify_chain_on(
    conn: &mut sqlx::PgConnection,
    relation: &str,
) -> AppResult<ChainVerification> {
    let unchained: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM {relation} WHERE row_hash IS NULL"
    ))
    .fetch_one(&mut *conn)
    .await?;
    let rows: Vec<ChainRow> = sqlx::query_as(&format!(
        r#"
        SELECT seq, id, created_at, actor_email, actor_role,
               action, resource_type, resource_id, detail::text AS detail_text,
               ip, user_agent, browser, os, client_id, prev_hash, row_hash
        FROM {relation} WHERE row_hash IS NOT NULL ORDER BY seq
        "#
    ))
    .fetch_all(&mut *conn)
    .await?;

    let mut report = ChainVerification {
        ok: true,
        chained_rows: rows.len() as i64,
        unchained_rows: unchained,
        genesis_seq: rows.first().map(|r| r.seq),
        head_seq: rows.last().map(|r| r.seq),
        break_seq: None,
        break_id: None,
        break_reason: None,
    };

    let mut prev: Option<&ChainRow> = None;
    for row in &rows {
        if let Some(prev_row) = prev {
            if row.prev_hash.as_deref() != Some(prev_row.row_hash.as_slice()) {
                report.ok = false;
                report.break_seq = Some(row.seq);
                report.break_id = Some(row.id);
                report.break_reason = Some(format!(
                    "links to predecessor hash {} but the previous retained chained row (seq {}) hashes to {}",
                    hex(row.prev_hash.as_deref().unwrap_or(&[])),
                    prev_row.seq,
                    hex(&prev_row.row_hash)
                ));
                return Ok(report);
            }
        }
        let canonical = chain_canonical(&CanonicalRow {
            id: &row.id.to_string(),
            created_at: &row.created_at,
            actor_email: row.actor_email.as_deref(),
            actor_role: row.actor_role.as_deref(),
            action: &row.action,
            resource_type: &row.resource_type,
            resource_id: row.resource_id.as_deref(),
            detail_text: &row.detail_text,
            ip: row.ip.as_deref(),
            user_agent: row.user_agent.as_deref(),
            browser: row.browser.as_deref(),
            os: row.os.as_deref(),
            client_id: row.client_id.as_deref(),
        });
        let stored: Option<[u8; 32]> = row.row_hash.as_slice().try_into().ok();
        // The row committed against its own recorded predecessor, not against
        // its own hash: recompute with what it stored as prev.
        let recorded_prev: Option<[u8; 32]> = row
            .prev_hash
            .as_deref()
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        let recomputed = chain_hash(recorded_prev, &canonical);
        if stored != Some(recomputed) {
            report.ok = false;
            report.break_seq = Some(row.seq);
            report.break_id = Some(row.id);
            report.break_reason = Some(format!(
                "content does not reproduce its hash (recomputed {}, stored {})",
                hex(&recomputed),
                hex(&row.row_hash)
            ));
            return Ok(report);
        }
        prev = Some(row);
    }
    Ok(report)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn write(state: &AppState, events: Vec<AuditEvent>) {
    if events.is_empty() {
        return;
    }
    let prepared: Vec<Prepared> = events.into_iter().map(prepare).collect();

    // One statement for the whole batch. The columns are named once, here, so a
    // new column cannot be added to a single-row path and forgotten in this one.
    //
    // `created_at` is left to its `DEFAULT NOW()`: the timestamp of the
    // compliance record stays the database's clock, as it was before batching.
    // The webhook payload keeps using the application's clock, also as before.
    //
    // `detail` is bound as text and cast in SQL: `jsonb[]` has no encoder for a
    // `Vec<serde_json::Value>` here, and the cast is exact — the text is
    // `serde_json`'s own output.
    // Insert and hash-stamp share one transaction: a row without its chain
    // stamp is a row outside the chain, so the stamp is part of "the audit was
    // written". The whole write stays best-effort — any failure warns and the
    // operation that produced the event still succeeds.
    let mut tx = match state.pool.begin().await {
        Ok(tx) => tx,
        Err(e) => {
            tracing::warn!(error = %e, events = prepared.len(), "audit write failed: no transaction");
            return;
        }
    };
    // The chain lock precedes the INSERT so seq assignment happens under it
    // (see [`lock_audit_chain`]).
    if let Err(e) = lock_audit_chain(&mut tx).await {
        tracing::warn!(error = %e, events = prepared.len(), "audit write failed: chain lock");
        return;
    }
    let insert = sqlx::query(
        r#"
        INSERT INTO audit_logs (
            id, actor_user_id, actor_email, actor_role,
            action, resource_type, resource_id, detail, ip,
            user_agent, browser, os, client_id
        )
        SELECT
            ids.id, ids.actor_user_id, ids.actor_email, ids.actor_role,
            ids.action, ids.resource_type, ids.resource_id, ids.detail::jsonb,
            ids.ip, ids.user_agent, ids.browser, ids.os, ids.client_id
        FROM UNNEST(
            $1::uuid[], $2::uuid[], $3::text[], $4::text[],
            $5::text[], $6::text[], $7::text[], $8::text[], $9::text[],
            $10::text[], $11::text[], $12::text[], $13::text[]
        ) AS ids(
            id, actor_user_id, actor_email, actor_role,
            action, resource_type, resource_id, detail, ip,
            user_agent, browser, os, client_id
        )
        "#,
    )
    .bind(prepared.iter().map(|p| p.id).collect::<Vec<Uuid>>())
    .bind(prepared.iter().map(|p| p.actor_id).collect::<Vec<_>>())
    .bind(
        prepared
            .iter()
            .map(|p| p.actor_email.clone())
            .collect::<Vec<_>>(),
    )
    .bind(
        prepared
            .iter()
            .map(|p| p.actor_role.clone())
            .collect::<Vec<_>>(),
    )
    .bind(prepared.iter().map(|p| p.action).collect::<Vec<_>>())
    .bind(prepared.iter().map(|p| p.resource_type).collect::<Vec<_>>())
    .bind(
        prepared
            .iter()
            .map(|p| p.resource_id.clone())
            .collect::<Vec<_>>(),
    )
    .bind(
        prepared
            .iter()
            .map(|p| p.detail.to_string())
            .collect::<Vec<String>>(),
    )
    .bind(prepared.iter().map(|p| p.ip.clone()).collect::<Vec<_>>())
    .bind(
        prepared
            .iter()
            .map(|p| p.user_agent.clone())
            .collect::<Vec<_>>(),
    )
    .bind(
        prepared
            .iter()
            .map(|p| p.browser.clone())
            .collect::<Vec<_>>(),
    )
    .bind(prepared.iter().map(|p| p.os.clone()).collect::<Vec<_>>())
    .bind(
        prepared
            .iter()
            .map(|p| p.client_id.clone())
            .collect::<Vec<_>>(),
    );

    if let Err(e) = insert.execute(&mut *tx).await {
        // Still named, for the same reason as before: the batch is best-effort.
        tracing::warn!(
            error = %e,
            events = prepared.len(),
            first_action = prepared.first().map(|p| p.action).unwrap_or_default(),
            "failed to write audit log"
        );
        return;
    }
    if let Err(e) = stamp_chain_rows(&mut tx, &prepared).await {
        tracing::warn!(
            error = %e,
            events = prepared.len(),
            "audit rows written but the hash chain stamp failed; they stay outside the chain"
        );
        // Roll back so the rows do not linger unchained: the caller's operation
        // still succeeded, and the next attempt at these actions will re-audit.
        let _ = tx.rollback().await;
        return;
    }
    if let Err(e) = tx.commit().await {
        tracing::warn!(error = %e, events = prepared.len(), "failed to commit audit log");
        return;
    }

    for p in prepared {
        // Best-effort webhook fan-out (fire-and-forget).
        //
        // Per-entry directory sync events are recorded but not fanned out: with
        // 100k users, one sync would otherwise produce 100k webhook deliveries,
        // with no retry and no aggregation (§11.1). Each run's
        // `directory.sync.finished` event carries the same totals, which is the
        // intended delivery. The audit row above is still written for every
        // event — that is the compliance record, and it is deliberately
        // unaffected.
        if crate::directory::is_summary_only_action(p.action) {
            continue;
        }
        let payload = json!({
            "id": p.id,
            "action": p.action,
            "resource_type": p.resource_type,
            "resource_id": p.resource_id,
            "client_id": p.client_id,
            "actor_user_id": p.actor_id,
            "actor_email": p.actor_email,
            "actor_role": p.actor_role,
            "detail": p.detail,
            "ip": p.ip,
            "browser": p.browser,
            "os": p.os,
            "created_at": p.now.to_rfc3339(),
        });
        crate::webhooks::dispatch(state, p.id, payload);
    }
}

/// Extracts the OAuth `client_id` from a login `return_to` URL of the form
/// `/oauth/authorize?...&client_id=webapp` and validates it against
/// `client_apps` so only known apps are attributed. Returns `None` for
/// absent/malformed input or unknown clients — never blocks the login flow.
pub async fn resolve_audit_client_id(pool: &PgPool, return_to: Option<&str>) -> Option<String> {
    let client_id = resolve_audit_client_id_contract(return_to)?;
    sqlx::query_scalar::<_, i8>("SELECT 1 FROM client_apps WHERE client_id = $1")
        .bind(&client_id)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .map(|_| client_id)
}

/// Pure parsing half of [`resolve_audit_client_id`]: pulls `client_id` out of
/// a `return_to` query string without any DB validation.
///
/// Exposed for tests (`tests/audit_client_id.rs`); not part of the public API.
pub fn resolve_audit_client_id_contract(return_to: Option<&str>) -> Option<String> {
    let return_to = return_to?.trim();
    let query = return_to.strip_prefix("/oauth/authorize?")?;
    let client_id = query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == "client_id").then(|| v.to_string())
    })?;
    let client_id = urlencoding::decode(&client_id).ok()?.into_owned();
    if client_id.is_empty() {
        None
    } else {
        Some(client_id)
    }
}

#[derive(Debug, sqlx::FromRow, Serialize)]
struct AuditLogRow {
    id: Uuid,
    actor_user_id: Option<Uuid>,
    actor_email: Option<String>,
    actor_role: Option<String>,
    action: String,
    resource_type: String,
    resource_id: Option<String>,
    detail: Value,
    ip: Option<String>,
    user_agent: Option<String>,
    browser: Option<String>,
    os: Option<String>,
    client_id: Option<String>,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    q: Option<String>,
    action: Option<String>,
    client_id: Option<String>,
    browser: Option<String>,
    os: Option<String>,
    page: Option<i64>,
    page_size: Option<i64>,
    sort: Option<String>,
    dir: Option<String>,
}

#[derive(Debug, Serialize)]
struct ListResponse {
    items: Vec<AuditLogRow>,
    total: i64,
    page: i64,
    page_size: i64,
}

/// The actions a manager may see. `pub(crate)` so the global search applies
/// the same restriction: a manager searching must not surface rows their
/// audit view would not list.
pub(crate) const MANAGER_ACTIONS: &[&str] = &[
    "auth.login",
    "auth.login_failed",
    "auth.password_change",
    "me.profile_update",
    "user.create",
    "user.update",
    "user.disable",
    "user.enable",
    "client.create",
    "client.update",
    "client.disable",
    "client.enable",
    "client.rotate_secret",
    "mfa.verify",
    "mfa.enroll",
    "mfa.recovery_use",
    "mfa.recovery_regen",
    "mfa.rebind",
];

async fn list_audit_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> AppResult<Json<ListResponse>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_staff(&actor)?;

    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(20).clamp(1, 100);
    // (page - 1) * page_size overflows i64 for huge `page` values: a client
    // error, answered as 400 rather than a wrapped offset or a 500.
    let offset = (page - 1)
        .checked_mul(page_size)
        .ok_or_else(|| AppError::bad_request("page is out of range"))?;

    let sort = match q.sort.as_deref() {
        Some("action") => "action",
        Some("actor_email") => "actor_email",
        Some("ip") => "ip",
        Some("resource_type") => "resource_type",
        Some("resource_id") => "resource_id",
        _ => "created_at",
    };
    let dir = if q.dir.as_deref() == Some("asc") {
        "ASC"
    } else {
        "DESC"
    };

    let search_owned =
        q.q.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            });
    let search = search_owned.as_deref();
    let action_filter = q.action.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let client_filter = q
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let browser_filter = q
        .browser
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let os_filter = q.os.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let allowed: Option<Vec<String>> = if actor.role_enum() == Role::Manager {
        Some(MANAGER_ACTIONS.iter().map(|s| (*s).to_string()).collect())
    } else {
        None // admin: all (including user.delete / client.delete)
    };

    if let (Some(allowed), Some(a)) = (&allowed, action_filter) {
        if !allowed.iter().any(|x| x == a) {
            return Ok(Json(ListResponse {
                items: vec![],
                total: 0,
                page,
                page_size,
            }));
        }
    }

    let (total, items) = fetch_logs(
        &state.pool,
        allowed.as_deref(),
        search,
        action_filter,
        client_filter,
        browser_filter,
        os_filter,
        sort,
        dir,
        page_size,
        offset,
    )
    .await?;

    Ok(Json(ListResponse {
        items,
        total,
        page,
        page_size,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn fetch_logs(
    pool: &PgPool,
    allowed_actions: Option<&[String]>,
    search: Option<&str>,
    action_filter: Option<&str>,
    client_filter: Option<&str>,
    browser_filter: Option<&str>,
    os_filter: Option<&str>,
    sort: &str,
    dir: &str,
    limit: i64,
    offset: i64,
) -> AppResult<(i64, Vec<AuditLogRow>)> {
    let order = format!("{sort} {dir}");

    if let Some(allowed) = allowed_actions {
        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*) FROM audit_logs
            WHERE action = ANY($1)
              AND ($2::text IS NULL OR action = $2)
              AND (
                $3::text IS NULL
                OR actor_email ILIKE '%' || $3 || '%'
                OR action ILIKE '%' || $3 || '%'
                OR resource_type ILIKE '%' || $3 || '%'
                OR COALESCE(resource_id, '') ILIKE '%' || $3 || '%'
                OR COALESCE(ip, '') ILIKE '%' || $3 || '%'
              )
              AND ($4::text IS NULL OR client_id = $4)
              AND ($5::text IS NULL OR browser = $5)
              AND ($6::text IS NULL OR os = $6)
            "#,
        )
        .bind(allowed)
        .bind(action_filter)
        .bind(search)
        .bind(client_filter)
        .bind(browser_filter)
        .bind(os_filter)
        .fetch_one(pool)
        .await?;

        let sql = format!(
            r#"
            SELECT id, actor_user_id, actor_email, actor_role, action, resource_type,
                   resource_id, detail, ip, user_agent, browser, os, client_id, created_at
            FROM audit_logs
            WHERE action = ANY($1)
              AND ($2::text IS NULL OR action = $2)
              AND (
                $3::text IS NULL
                OR actor_email ILIKE '%' || $3 || '%'
                OR action ILIKE '%' || $3 || '%'
                OR resource_type ILIKE '%' || $3 || '%'
                OR COALESCE(resource_id, '') ILIKE '%' || $3 || '%'
                OR COALESCE(ip, '') ILIKE '%' || $3 || '%'
              )
              AND ($4::text IS NULL OR client_id = $4)
              AND ($5::text IS NULL OR browser = $5)
              AND ($6::text IS NULL OR os = $6)
            ORDER BY {order}
            LIMIT $7 OFFSET $8
            "#
        );
        let items = sqlx::query_as::<_, AuditLogRow>(&sql)
            .bind(allowed)
            .bind(action_filter)
            .bind(search)
            .bind(client_filter)
            .bind(browser_filter)
            .bind(os_filter)
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await?;
        Ok((total, items))
    } else {
        let total: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*) FROM audit_logs
            WHERE ($1::text IS NULL OR action = $1)
              AND (
                $2::text IS NULL
                OR actor_email ILIKE '%' || $2 || '%'
                OR action ILIKE '%' || $2 || '%'
                OR resource_type ILIKE '%' || $2 || '%'
                OR COALESCE(resource_id, '') ILIKE '%' || $2 || '%'
                OR COALESCE(ip, '') ILIKE '%' || $2 || '%'
              )
              AND ($3::text IS NULL OR client_id = $3)
              AND ($4::text IS NULL OR browser = $4)
              AND ($5::text IS NULL OR os = $5)
            "#,
        )
        .bind(action_filter)
        .bind(search)
        .bind(client_filter)
        .bind(browser_filter)
        .bind(os_filter)
        .fetch_one(pool)
        .await?;

        let sql = format!(
            r#"
            SELECT id, actor_user_id, actor_email, actor_role, action, resource_type,
                   resource_id, detail, ip, user_agent, browser, os, client_id, created_at
            FROM audit_logs
            WHERE ($1::text IS NULL OR action = $1)
              AND (
                $2::text IS NULL
                OR actor_email ILIKE '%' || $2 || '%'
                OR action ILIKE '%' || $2 || '%'
                OR resource_type ILIKE '%' || $2 || '%'
                OR COALESCE(resource_id, '') ILIKE '%' || $2 || '%'
                OR COALESCE(ip, '') ILIKE '%' || $2 || '%'
              )
              AND ($3::text IS NULL OR client_id = $3)
              AND ($4::text IS NULL OR browser = $4)
              AND ($5::text IS NULL OR os = $5)
            ORDER BY {order}
            LIMIT $6 OFFSET $7
            "#
        );
        let items = sqlx::query_as::<_, AuditLogRow>(&sql)
            .bind(action_filter)
            .bind(search)
            .bind(client_filter)
            .bind(browser_filter)
            .bind(os_filter)
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await?;
        Ok((total, items))
    }
}

async fn export_audit_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> AppResult<Response> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_staff(&actor)?;

    let allowed: Option<Vec<String>> = if actor.role_enum() == Role::Manager {
        Some(MANAGER_ACTIONS.iter().map(|s| (*s).to_string()).collect())
    } else {
        None
    };
    let search_owned =
        q.q.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                s.replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            });
    let search = search_owned.as_deref();
    let action_filter = q.action.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let client_filter = q
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let browser_filter = q
        .browser
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let os_filter = q.os.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let rows = if let Some(allowed) = &allowed {
        sqlx::query_as::<_, AuditLogRow>(
            r#"
            SELECT id, actor_user_id, actor_email, actor_role, action, resource_type,
                   resource_id, detail, ip, user_agent, browser, os, client_id, created_at
            FROM audit_logs
            -- Export cap: bounded memory and a bounded file; the dashboard filters are
            -- the way to get more than this.
            LIMIT 50000
            WHERE action = ANY($1)
              AND ($2::text IS NULL OR action = $2)
              AND (
                $3::text IS NULL
                OR actor_email ILIKE '%' || $3 || '%'
                OR action ILIKE '%' || $3 || '%'
                OR resource_type ILIKE '%' || $3 || '%'
                OR COALESCE(resource_id, '') ILIKE '%' || $3 || '%'
                OR COALESCE(ip, '') ILIKE '%' || $3 || '%'
              )
              AND ($4::text IS NULL OR client_id = $4)
              AND ($5::text IS NULL OR browser = $5)
              AND ($6::text IS NULL OR os = $6)
            ORDER BY created_at DESC
            "#,
        )
        .bind(allowed)
        .bind(action_filter)
        .bind(search)
        .bind(client_filter)
        .bind(browser_filter)
        .bind(os_filter)
        .fetch_all(&state.pool)
        .await?
    } else {
        sqlx::query_as::<_, AuditLogRow>(
            r#"
            SELECT id, actor_user_id, actor_email, actor_role, action, resource_type,
                   resource_id, detail, ip, user_agent, browser, os, client_id, created_at
            FROM audit_logs
            WHERE ($1::text IS NULL OR action = $1)
              AND (
                $2::text IS NULL
                OR actor_email ILIKE '%' || $2 || '%'
                OR action ILIKE '%' || $2 || '%'
                OR resource_type ILIKE '%' || $2 || '%'
                OR COALESCE(resource_id, '') ILIKE '%' || $2 || '%'
                OR COALESCE(ip, '') ILIKE '%' || $2 || '%'
              )
              AND ($3::text IS NULL OR client_id = $3)
              AND ($4::text IS NULL OR browser = $4)
              AND ($5::text IS NULL OR os = $5)
            ORDER BY created_at DESC
            "#,
        )
        .bind(action_filter)
        .bind(search)
        .bind(client_filter)
        .bind(browser_filter)
        .bind(os_filter)
        .fetch_all(&state.pool)
        .await?
    };

    let csv = to_csv(&rows);
    let body = axum::body::Body::from(csv);
    let mut resp = Response::new(body);
    resp.headers_mut().insert(
        CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    resp.headers_mut().insert(
        CONTENT_DISPOSITION,
        axum::http::HeaderValue::from_static("attachment; filename=\"signet-audit-logs.csv\""),
    );
    Ok(resp)
}

fn to_csv(rows: &[AuditLogRow]) -> String {
    let mut out = String::with_capacity(rows.len() * 90);
    out.push_str(
        "created_at,actor_email,actor_role,action,resource_type,resource_id,client_id,ip,browser,os,detail\n",
    );
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{}\n",
            r.created_at.to_rfc3339(),
            csv_escape(r.actor_email.as_deref().unwrap_or("")),
            csv_escape(r.actor_role.as_deref().unwrap_or("")),
            csv_escape(&r.action),
            csv_escape(&r.resource_type),
            csv_escape(r.resource_id.as_deref().unwrap_or("")),
            csv_escape(r.client_id.as_deref().unwrap_or("")),
            csv_escape(r.ip.as_deref().unwrap_or("")),
            csv_escape(r.browser.as_deref().unwrap_or("")),
            csv_escape(r.os.as_deref().unwrap_or("")),
            csv_escape(&r.detail.to_string()),
        ));
    }
    out
}

/// Public for the users CSV export, which needs the same formula defense.
pub fn csv_cell(s: &str) -> String {
    csv_escape(s)
}

fn csv_escape(s: &str) -> String {
    // A cell beginning with one of these is a formula in Excel/LibreOffice, and
    // the export carries user-influenced values (actor emails, detail JSON,
    // user agents). Prefixing an apostrophe keeps the text and defuses the
    // formula; quoting alone does not.
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// Deletes audit log rows older than the configured retention window.
pub async fn prune_audit_logs(pool: &PgPool, retention_days: i64) -> AppResult<u64> {
    let res = sqlx::query(
        "DELETE FROM audit_logs WHERE created_at < NOW() - ($1::int * INTERVAL '1 day')",
    )
    .bind(retention_days)
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

#[derive(Debug, Serialize)]
struct AuditFacetsResponse {
    /// Distinct browsers seen in the last 90 days (ascending).
    browsers: Vec<String>,
    /// Distinct OSes seen in the last 90 days (ascending).
    oses: Vec<String>,
    /// All registered OAuth apps for filter dropdowns.
    clients: Vec<AuditFacetClient>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
struct AuditFacetClient {
    client_id: String,
    enabled: bool,
}

async fn audit_log_facets(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> AppResult<Json<AuditFacetsResponse>> {
    let actor = crate::auth::current_user(&state, &headers).await?;
    require_staff(&actor)?;

    let browsers: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT DISTINCT browser FROM audit_logs
        WHERE browser IS NOT NULL
          AND created_at > NOW() - INTERVAL '90 days'
        ORDER BY browser
        "#,
    )
    .fetch_all(&state.pool)
    .await?;

    let oses: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT DISTINCT os FROM audit_logs
        WHERE os IS NOT NULL
          AND created_at > NOW() - INTERVAL '90 days'
        ORDER BY os
        "#,
    )
    .fetch_all(&state.pool)
    .await?;

    let clients: Vec<AuditFacetClient> =
        sqlx::query_as("SELECT client_id, enabled FROM client_apps ORDER BY client_id")
            .fetch_all(&state.pool)
            .await?;

    Ok(Json(AuditFacetsResponse {
        browsers,
        oses,
        clients,
    }))
}

#[cfg(test)]
mod tests {
    use super::{chain_canonical, chain_hash, CanonicalRow};
    use chrono::TimeZone;
    use sha2::{Digest, Sha256};

    /// Builds the canonical bytes for a row with the given identity/action and
    /// everything else fixed, so the assertions below compare exactly one
    /// field's contribution.
    fn canonical<'a>(id: &'a str, action: &'a str, resource_id: Option<&'a str>) -> Vec<u8> {
        let created = chrono::Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        chain_canonical(&CanonicalRow {
            id,
            created_at: &created,
            actor_email: Some("admin@example"),
            actor_role: Some("admin"),
            action,
            resource_type: "user",
            resource_id,
            detail_text: "{}",
            ip: Some("10.0.0.1"),
            user_agent: None,
            browser: Some("chrome"),
            os: None,
            client_id: None,
        })
    }

    #[test]
    fn field_boundaries_cannot_smear() {
        // A plain concatenation cannot tell "ab"+"c" from "a"+"bc"; the
        // per-field length prefix is what keeps two colliding rows from
        // verifying as each other. The property is the point of the framing.
        assert_ne!(canonical("ab", "c", None), canonical("a", "bc", None));
    }

    #[test]
    fn a_null_field_is_not_a_literal_dash_one() {
        // `None` frames as the marker "-1"; a row whose actual value is the
        // string "-1" must still encode differently (its length prefix says
        // "2" and the bytes follow), or a falsified NULL could impersonate a
        // value.
        assert_ne!(
            canonical("id", "action", None),
            canonical("id", "action", Some("-1"))
        );
    }

    #[test]
    fn the_genesis_hash_is_the_canonical_alone() {
        let c = canonical("id", "action", None);
        let expected: [u8; 32] = Sha256::digest(&c).into();
        assert_eq!(chain_hash(None, &c), expected);
    }

    #[test]
    fn each_row_binds_to_its_predecessor() {
        // Chained order is prev-hash FIRST, then the canonical bytes — the
        // inverse order would still be deterministic but would not agree with
        // any independent verifier of the chain.
        let c = canonical("id", "action", None);
        let prev = [7u8; 32];
        let mut h = Sha256::new();
        h.update(prev);
        h.update(&c);
        let expected: [u8; 32] = h.finalize().into();
        assert_eq!(chain_hash(Some(prev), &c), expected);
    }

    #[test]
    fn a_one_byte_change_moves_the_hash() {
        let prev = [7u8; 32];
        let c = canonical("id", "action", None);
        let tampered = canonical("id", "action!", None);
        let different_prev = [8u8; 32];

        assert_ne!(
            chain_hash(Some(prev), &c),
            chain_hash(Some(prev), &tampered)
        );
        assert_ne!(
            chain_hash(Some(prev), &c),
            chain_hash(Some(different_prev), &c)
        );
    }
}
