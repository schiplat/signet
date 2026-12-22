//! Sync orchestration: counters, run history, audit, and the writes (§6.1, §11).
//!
//! The shape is always the same: fetch the whole upstream set, snapshot the local
//! side, plan (pure), then apply. Because the plan is computed before anything is
//! written, a connector failure aborts without touching the database, and
//! `--dry-run` produces exactly the report a real run would.

use crate::audit::AuditEvent;
use crate::directory::http_json;
use crate::directory::ldap::LdapConnector;
use crate::directory::model::{self, RunRow};
use crate::directory::plan::{self, Change, ConflictKind, Counts, Outcome, PlanOptions, SyncPlan};
use crate::directory::source::{self, SourceConfig, SourceRow};
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// Audit actions written by the engine (§11.1).
pub const AUDIT_SYNC_STARTED: &str = "directory.sync.started";
pub const AUDIT_SYNC_FINISHED: &str = "directory.sync.finished";
pub const AUDIT_SYNC_FAILED: &str = "directory.sync.failed";
pub const AUDIT_USER_CREATED: &str = "directory.user.created";
pub const AUDIT_USER_DISABLED: &str = "directory.user.disabled";
/// The counterpart of [`AUDIT_USER_DISABLED`]: a user who was absent upstream
/// came back. Written per user, for the same reason as the disable.
pub const AUDIT_USER_ENABLED: &str = "directory.user.enabled";
/// A user the run meant to disable but held back because it was the last
/// active administrator — disabling it would re-arm `/setup`.
pub const AUDIT_USER_DISABLE_HELD: &str = "directory.user.disable_held";
/// An entry collided for the first time, or again after its problem was
/// resolved. Written once per problem, not once per run — see
/// [`reconcile_conflicts`].
pub const AUDIT_CONFLICT_OPENED: &str = "directory.conflict.opened";
/// The counterpart: a run no longer found the conflict. `detail.resolution`
/// says which decision closed it, or that the entry simply stopped colliding.
pub const AUDIT_CONFLICT_RESOLVED: &str = "directory.conflict.resolved";

/// Entries per transaction. Small enough that a failure mid-run does not discard
/// much work, large enough that a 100k-user sync is not 100k round trips.
const CHUNK: usize = 200;

/// A run still marked `running` after this long is assumed to be a crash
/// leftover (no sync legitimately takes two hours) and is closed so the source
/// is not wedged permanently.
///
/// Published because the scheduler needs the same number: see
/// [`crate::directory::model::due_sources`], where a run older than this must not
/// be treated as blocking. Two constants drifting apart would either wedge a
/// source forever or start a second run alongside a live one.
pub const STALE_RUN_MINUTES: i64 = 15;

/// Why a run happened. Mirrors the `directory_sync_runs.trigger` CHECK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    Manual,
    Schedule,
    Cli,
    Push,
}

impl Trigger {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Schedule => "schedule",
            Self::Cli => "cli",
            Self::Push => "push",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SyncOptions {
    /// Compute the plan and report it without writing anything, and without
    /// opening a run row (there is no `dry_run` status to record it under).
    pub dry_run: bool,
    /// Stop after this many upstream entries. Implies no reconciliation.
    pub limit: Option<usize>,
    /// Override the mass-disable circuit breakers. CLI-only (`--force`): the
    /// dashboard trigger never sets it, so a mis-click cannot disable half the
    /// directory. The intended flow is dry-run first, then `--force`.
    pub force: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunReport {
    pub source: String,
    pub run_id: Option<Uuid>,
    pub dry_run: bool,
    pub status: String,
    /// False when the absent-upstream pass was deliberately skipped.
    pub reconciled: bool,
    pub scanned: i64,
    pub counts: Counts,
    pub changes: Vec<Change>,
    /// How the upstream was read: `incremental` (watermark delta) or `full`.
    pub mode: &'static str,
}

impl RunReport {
    fn dry(source: &str, counts: Counts, plan: &SyncPlan, mode: &FetchMode) -> Self {
        Self {
            source: source.to_string(),
            run_id: None,
            dry_run: true,
            status: "dry_run".into(),
            reconciled: plan.reconciled,
            scanned: plan.scanned,
            counts,
            changes: plan.changes.clone(),
            mode: mode.as_str(),
        }
    }
}

/// How a run read the upstream, decided while fetching and recorded in the run
/// history (`detail.mode`) and the report.
///
/// A source configured for incremental pulls (`incremental_attribute` /
/// `updated_since_param`) reads a delta — every entry changed since the last
/// successful run started, minus a safety overlap — once it has a run to
/// measure from. A delta is upsert-only: the absent-upstream pass is skipped,
/// because "not in the delta" is not evidence that a user left. When the
/// filtered fetch fails (an attribute the server does not index, a parameter
/// it does not implement) the run falls back to a full pull rather than
/// failing every sync until the config is edited.
#[derive(Debug, Clone, Default)]
pub struct FetchMode {
    /// The fetch carried a watermark and asked for the delta.
    pub incremental: bool,
    /// The delta fetch failed and the run fell back to a full pull.
    pub fallback: bool,
    /// The watermark the delta was built from (RFC3339), for the run history.
    pub watermark: Option<String>,
}

impl FetchMode {
    pub fn as_str(&self) -> &'static str {
        if self.incremental && !self.fallback {
            "incremental"
        } else {
            "full"
        }
    }

    /// True when this run must skip the absent-upstream pass: a delta that
    /// lists only changes says nothing about who left.
    pub fn delta_only(&self) -> bool {
        self.incremental && !self.fallback
    }

    /// The run-history fields describing the fetch.
    pub fn detail(&self) -> Value {
        json!({
            "mode": self.as_str(),
            "incremental_fallback": self.fallback,
            "watermark": self.watermark,
        })
    }
}

/// How far an incremental fetch rewinds before the watermark (§7.4): the
/// upstream's clock and this one need not agree, and an entry changed seconds
/// before the last fetch began must still land in the next delta.
pub const INCREMENTAL_OVERLAP_SECS: i64 = 300;

/// Loads a source and parses its config, refusing kinds the engine cannot drive.
///
/// The parse is what decides the connector for the whole run, so an unsupported
/// kind or a config that no longer validates fails here — before a run row is
/// opened — rather than halfway through a fetch.
async fn load_source(state: &AppState, code: &str) -> AppResult<(SourceRow, SourceConfig)> {
    let row = source::get_by_code(&state.pool, code).await?;
    let cfg = SourceConfig::parse(&row.kind, &row.config)?;
    Ok((row, cfg))
}

/// Closes runs left `running` by a crash, then opens a new one.
///
/// The partial unique index from migration `025` is the authority on "one run per
/// source", so losing a race to another trigger surfaces as a conflict instead of
/// two syncs interleaving.
async fn open_run(
    state: &AppState,
    row: &SourceRow,
    trigger: Trigger,
    actor_user_id: Option<Uuid>,
) -> AppResult<Uuid> {
    model::fail_stale_runs(
        &state.pool,
        row.id,
        STALE_RUN_MINUTES,
        "abandoned by a previous process",
    )
    .await?;
    model::begin_run(&state.pool, row.id, trigger.as_str(), actor_user_id).await
}

/// Runs one sync of `code` and returns what it did.
pub async fn run_source(
    state: &AppState,
    code: &str,
    trigger: Trigger,
    actor_user_id: Option<Uuid>,
    opts: &SyncOptions,
) -> AppResult<RunReport> {
    let (row, cfg) = load_source(state, code).await?;
    // A dry run opens no run row: the status CHECK has no "dry_run" value, and
    // recording a run that wrote nothing would make the history lie.
    if opts.dry_run {
        return execute(state, &row, &cfg, trigger, actor_user_id, opts, None).await;
    }
    let run_id = open_run(state, &row, trigger, actor_user_id).await?;
    execute(
        state,
        &row,
        &cfg,
        trigger,
        actor_user_id,
        opts,
        Some(run_id),
    )
    .await
}

/// Starts a sync in the background and returns its run id immediately (§10:
/// "手动触发（异步，返回 run id）").
///
/// The run row is opened synchronously, so the id is real and already visible in
/// the history, and a configuration problem is reported to the caller instead of
/// becoming a run that fails a second later.
pub async fn spawn_source(
    state: &AppState,
    code: &str,
    trigger: Trigger,
    actor_user_id: Option<Uuid>,
) -> AppResult<Uuid> {
    let (row, cfg) = load_source(state, code).await?;
    let run_id = open_run(state, &row, trigger, actor_user_id).await?;
    let source_label = row.code.clone();
    let state = state.clone();
    let opts = SyncOptions::default();
    tokio::spawn(async move {
        if let Err(e) = execute(
            &state,
            &row,
            &cfg,
            trigger,
            actor_user_id,
            &opts,
            Some(run_id),
        )
        .await
        {
            tracing::warn!(error = %e, source = %source_label, "directory sync failed");
        }
    });
    Ok(run_id)
}

/// Keeps a running sync's `heartbeat_at` fresh, for as long as this value lives.
///
/// A guard rather than explicit calls: `execute` has several early-return paths
/// (fetch failure, circuit breaker), and every one of them must stop the beat.
/// The interval covers the fetch as well as the apply, which a per-chunk beat
/// did not — a paginated walk over a slow upstream is the long phase that made
/// the old `started_at` sweep mark live runs failed.
struct Heartbeat {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Heartbeat {
    fn spawn(state: AppState, run_id: Uuid) -> Self {
        const BEAT: std::time::Duration = std::time::Duration::from_secs(60);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = stop.clone();
        let handle = tokio::spawn(async move {
            loop {
                if let Err(e) = model::heartbeat(&state.pool, run_id).await {
                    tracing::warn!(error = %e, %run_id, "failed to record sync heartbeat");
                }
                if flag.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
                tokio::time::sleep(BEAT).await;
            }
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for Heartbeat {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// The shared body: audit, fetch, plan, apply, close.
#[allow(clippy::too_many_arguments)]
async fn execute(
    state: &AppState,
    row: &SourceRow,
    cfg: &SourceConfig,
    trigger: Trigger,
    actor_user_id: Option<Uuid>,
    opts: &SyncOptions,
    run_id: Option<Uuid>,
) -> AppResult<RunReport> {
    if opts.limit.is_some() && !opts.dry_run {
        tracing::warn!(
            source = %row.code,
            limit = opts.limit.unwrap_or_default(),
            "limited sync requested; absent-upstream reconciliation is skipped"
        );
    }

    // Resolved once for the whole run. Every event below is attributed to the
    // same admin, and this used to be a `SELECT users` per audited entry.
    //
    // A CLI run has no signing-in user to resolve, but its audit rows still
    // should not read as "happened to no one": they carry the CLI identity
    // (actor_email / actor_role = `cli`). The dashboard trigger resolves as
    // before; a scheduled run stays actor-less, as it always was.
    let actor = match resolve_actor(state, actor_user_id).await {
        Some(user) => Some(user),
        None if trigger == Trigger::Cli => Some(crate::recovery::cli_actor()),
        None => None,
    };

    audit(
        state,
        AUDIT_SYNC_STARTED,
        "directory_source",
        Some(row.code.clone()),
        actor.as_ref(),
        json!({
            "source": row.code,
            "trigger": trigger.as_str(),
            "dry_run": opts.dry_run,
            "limit": opts.limit,
            "run_id": run_id,
        }),
    )
    .await;

    // ── Fetch + plan. Nothing is written until the plan is complete. ────
    let _heartbeat = run_id.map(|id| Heartbeat::spawn(state.clone(), id));
    let started = std::time::Instant::now();
    // Filled in by the fetch itself, so even a failed run records whether it
    // attempted a delta and fell back.
    let mut mode = FetchMode::default();
    let planned = fetch_and_plan(state, row, cfg, opts, &mut mode).await;

    let plan = match planned {
        Ok(plan) => plan,
        Err(e) => {
            // Nothing was written, and for a real run the row opened by the
            // caller must still be closed — a permanently `running` row would
            // block every future run of this source.
            if let Some(run_id) = run_id {
                let _ = model::finish_run(
                    &state.pool,
                    run_id,
                    "failed",
                    0,
                    Counts::default(),
                    Some(&e.to_string()),
                    &json!({
                        "dry_run": false,
                        "mode": mode.as_str(),
                        "incremental_fallback": mode.fallback,
                        "watermark": mode.watermark,
                    }),
                )
                .await;
            }
            audit(
                state,
                AUDIT_SYNC_FAILED,
                "directory_source",
                Some(row.code.clone()),
                actor.as_ref(),
                json!({
                    "source": row.code,
                    "trigger": trigger.as_str(),
                    "run_id": run_id,
                    "error": e.to_string(),
                }),
            )
            .await;
            tracing::error!(error = %e, source = %row.code, "directory sync failed before planning");
            crate::metrics::record_directory_sync_outcome("failed", 0);
            return Err(e);
        }
    };

    let counts = plan.counts();
    if opts.dry_run {
        tracing::info!(
            source = %row.code,
            scanned = plan.scanned,
            created = counts.created,
            updated = counts.updated,
            disabled = counts.disabled,
            skipped = counts.skipped,
            conflicts = counts.conflicts,
            errors = counts.errors,
            "directory sync dry run finished"
        );
        return Ok(RunReport::dry(&row.code, counts, &plan, &mode));
    }

    let run_id = run_id.expect("a non-dry run always has a run row");
    // Counted here rather than in `run_source` so a dry run can never be counted:
    // it has no run row, and a metric that disagrees with the run history is worse
    // than no metric.
    crate::metrics::inc_directory_sync_run();

    // ── Circuit breakers: refuse a reconciliation that reads like an outage. ──
    //
    // Everything loud already failed by here: a wrong `users_path`, a failed
    // search, a truncated page walk. What can still reach this point is an
    // upstream whose listing *parses* but does not mean what it used to — and
    // the absent-upstream pass turns any of those into "disable every user
    // this source manages", revoking their sessions. Save-time validation
    // cannot catch a filter or mapping that stops matching later, so this is
    // the checkpoint. Three shapes are refused unless `force` is set:
    //
    // * **zero entries read with disables planned** — a source that truly
    //   emptied out is retired by disabling the *source* (which releases its
    //   claims, §4.2), never by letting a tick disable everyone;
    // * **every entry read was skipped** — a mapping typo (say, a renamed
    //   `email_path`) reads as "everyone left"; the disabled users come from
    //   reconciliation against a seen-set that nothing entered;
    // * **disabling more than half of the linked users** — a legitimate mass
    //   offboarding exists, but it is a decision someone makes deliberately
    //   (CLI `--force`, after a dry run), not a side effect of a scope change
    //   nobody noticed.
    //
    // A dry run skips all of this on purpose: the plan itself is the
    // diagnostic an operator needs to see.
    let linked_users: i64 = if counts.disabled > 0 {
        sqlx::query_scalar("SELECT COUNT(*) FROM directory_entries WHERE source_id = $1")
            .bind(row.id)
            .fetch_one(&state.pool)
            .await
            .unwrap_or(0)
    } else {
        0
    };
    let refusal: Option<(&'static str, String)> = if opts.force {
        None
    } else if counts.disabled > 0 && plan.scanned == 0 {
        Some((
            "empty_upstream_mass_disable",
            format!(
                "the upstream returned no users but the plan would disable {} linked \
                 user(s); refusing to apply. If the directory really emptied out, \
                 disable or delete the source — that releases its claims without a \
                 mass disable",
                counts.disabled
            ),
        ))
    } else if counts.disabled > 0 && plan.scanned > 0 && counts.skipped >= plan.scanned {
        Some((
            "all_entries_skipped_mass_disable",
            format!(
                "every one of the {} entries the upstream returned was skipped as \
                 unreadable, but the plan would disable {} linked user(s); refusing \
                 to apply. That combination usually means a field mapping is wrong — \
                 compare a dry run, or run the CLI with --force if this is genuinely \
                 intended",
                plan.scanned, counts.disabled
            ),
        ))
    } else if counts.disabled > 0 && linked_users > 0 && counts.disabled * 2 > linked_users {
        Some((
            "mass_disable_ratio",
            format!(
                "the plan would disable {} of the {} user(s) this source links; refusing \
                 to apply. If the mass offboarding is intended, check a dry run and run \
                 the CLI with --force",
                counts.disabled, linked_users
            ),
        ))
    } else {
        None
    };
    if let Some((reason, message)) = refusal {
        let e = AppError::upstream(message);
        let elapsed_ms = started.elapsed().as_millis() as u64;
        if let Err(close_err) = model::finish_run(
            &state.pool,
            run_id,
            "failed",
            plan.scanned,
            counts,
            Some(&e.to_string()),
            &json!({ "elapsed_ms": elapsed_ms, "dry_run": false }),
        )
        .await
        {
            tracing::error!(error = %close_err, %run_id, "failed to close directory sync run");
        }
        crate::metrics::record_directory_sync_outcome("failed", counts.conflicts);
        audit(
            state,
            AUDIT_SYNC_FAILED,
            "directory_source",
            Some(row.code.clone()),
            actor.as_ref(),
            json!({
                "source": row.code,
                "run_id": run_id,
                "trigger": trigger.as_str(),
                "status": "failed",
                "scanned": plan.scanned,
                "disabled": counts.disabled,
                "linked": linked_users,
                "refused": reason,
                "error": e.to_string(),
            }),
        )
        .await;
        tracing::error!(
            source = %row.code,
            %run_id,
            disabled = counts.disabled,
            %reason,
            error = %e,
            "directory sync refused: the plan reads like a mass disable"
        );
        return Err(e);
    }

    let applied = apply_plan(state, row, run_id, &plan, actor.as_ref()).await;

    let elapsed_ms = started.elapsed().as_millis() as u64;
    let (status, error) = match &applied {
        // Conflicts and unreadable entries need a human, so the run is not a
        // clean success — and calling it one would train operators to ignore the
        // status (§6.4).
        Ok(()) if counts.conflicts > 0 || counts.errors > 0 => ("partial", None),
        Ok(()) => ("succeeded", None),
        Err(e) => ("failed", Some(e.to_string())),
    };
    // One call per finished run: the counters stay equal to the run history, and
    // the "last success" gauge only advances on a run nobody has to look at.
    crate::metrics::record_directory_sync_outcome(status, counts.conflicts);

    if let Err(e) = model::finish_run(
        &state.pool,
        run_id,
        status,
        plan.scanned,
        counts,
        error.as_deref(),
        &json!({
            "elapsed_ms": elapsed_ms,
            "dry_run": false,
            "ignored": plan.ignored(),
            "mode": mode.as_str(),
            "incremental_fallback": mode.fallback,
            "watermark": mode.watermark,
        }),
    )
    .await
    {
        // The sync itself may have succeeded; the history row failed to close.
        tracing::error!(error = %e, %run_id, "failed to close directory sync run");
    }

    audit(
        state,
        if status == "failed" {
            AUDIT_SYNC_FAILED
        } else {
            AUDIT_SYNC_FINISHED
        },
        "directory_source",
        Some(row.code.clone()),
        actor.as_ref(),
        json!({
            "source": row.code,
            "run_id": run_id,
            "trigger": trigger.as_str(),
            "status": status,
            "scanned": plan.scanned,
            "created": counts.created,
            "updated": counts.updated,
            "disabled": counts.disabled,
            "skipped": counts.skipped,
            "ignored": plan.ignored(),
            "conflicts": counts.conflicts,
            "errors": counts.errors,
            "elapsed_ms": elapsed_ms,
            "error": error,
        }),
    )
    .await;

    match applied {
        Ok(()) => {
            tracing::info!(
                source = %row.code,
                %run_id,
                status,
                scanned = plan.scanned,
                created = counts.created,
                updated = counts.updated,
                disabled = counts.disabled,
                skipped = counts.skipped,
                conflicts = counts.conflicts,
                errors = counts.errors,
                elapsed_ms,
                "directory sync finished"
            );
            Ok(RunReport {
                source: row.code.clone(),
                run_id: Some(run_id),
                dry_run: false,
                status: status.to_string(),
                reconciled: plan.reconciled,
                scanned: plan.scanned,
                counts,
                changes: plan.changes.clone(),
                mode: mode.as_str(),
            })
        }
        Err(e) => {
            tracing::error!(error = %e, source = %row.code, %run_id, "directory sync failed");
            Err(e)
        }
    }
}

/// Connects, reads the upstream, and plans. Never writes.
///
/// This is the only place a source kind is dispatched to a connector, so every
/// kind feeds the same planner and the same reconciliation pass: the connectors
/// return [`UpstreamUser`]s and everything after that is shared.
///
/// `mode` is filled in as the fetch decides: a source configured for
/// incremental pulls with a watermark to measure from reads a delta, and a
/// delta fetch that fails falls back to a full pull. Even the error return
/// leaves `mode` describing what was attempted, so the failed run row can
/// record it.
async fn fetch_and_plan(
    state: &AppState,
    row: &SourceRow,
    cfg: &SourceConfig,
    opts: &SyncOptions,
    mode: &mut FetchMode,
) -> AppResult<SyncPlan> {
    let credential = source::decrypt_credential(state, row)?;

    // The incremental basis: only a source configured for it, on an unbounded
    // run, with a previous success to measure from — rewound by the overlap so
    // an entry changed seconds before the last fetch began is still caught.
    let since: Option<chrono::DateTime<chrono::Utc>> =
        if cfg.incremental_ready() && opts.limit.is_none() {
            model::last_success_started_at(&state.pool, row.id)
                .await?
                .map(|at| at - chrono::Duration::seconds(INCREMENTAL_OVERLAP_SECS))
        } else {
            None
        };
    if let Some(at) = since {
        mode.incremental = true;
        mode.watermark = Some(at.to_rfc3339());
    }

    let upstream = match cfg {
        SourceConfig::Ldap(cfg) => {
            let mut connector =
                LdapConnector::connect(cfg, credential.as_deref(), row.ca_cert_pem.as_deref())
                    .await?;
            // Unbind even when the search fails, so a broken source does not
            // leak a connection for every retry.
            let fetched = match since {
                Some(at) => {
                    let attribute = cfg
                        .incremental_attribute
                        .as_deref()
                        .unwrap_or("modifyTimestamp");
                    let timestamp = super::ldap::ldap_timestamp(at);
                    connector
                        .fetch_users(opts.limit, Some((attribute, &timestamp)))
                        .await
                }
                None => connector.fetch_users(opts.limit, None).await,
            };
            // A delta the server refuses (unknown attribute, unindexable
            // filter) is not a broken sync: fall back to the full pull this
            // run would have made anyway, and let the history say so.
            let fetched = match fetched {
                Ok(users) => Ok(users),
                Err(e) if since.is_some() => {
                    mode.fallback = true;
                    tracing::warn!(
                        source = %row.code,
                        error = %e,
                        "incremental ldap search failed; falling back to a full pull"
                    );
                    connector.fetch_users(opts.limit, None).await
                }
                Err(e) => Err(e),
            };
            connector.unbind().await;
            fetched?
        }
        SourceConfig::HttpJson(cfg) => {
            let watermark = since.map(|at| at.to_rfc3339());
            // Same fallback as the LDAP arm: an upstream that rejects the
            // configured parameter costs one extra request, not the run.
            let first = http_json::fetch_users(
                cfg,
                credential.as_deref(),
                state.config.outbound_allow_private,
                opts.limit,
                watermark.as_deref(),
            )
            .await;
            match first {
                Ok(users) => users,
                Err(e) if watermark.is_some() => {
                    mode.fallback = true;
                    tracing::warn!(
                        source = %row.code,
                        error = %e,
                        "incremental http_json pull failed; falling back to a full pull"
                    );
                    http_json::fetch_users(
                        cfg,
                        credential.as_deref(),
                        state.config.outbound_allow_private,
                        opts.limit,
                        None,
                    )
                    .await?
                }
                Err(e) => return Err(e),
            }
        }
        SourceConfig::Org(cfg) => {
            let mut connector =
                super::org::OrgConnector::connect((**cfg).clone(), credential.as_deref())?;
            connector.fetch_users(opts.limit).await?
        }
    };

    let local = model::load_local_state(&state.pool, row.id, &row.code).await?;
    // Read once per run rather than per entry: it cannot change under a run's
    // feet in a way that matters, and the plan is a snapshot by construction.
    let allowed_email_domains =
        crate::admission::allowed_domains(&state.pool, &state.config.allowed_email_domains).await?;
    Ok(plan::plan(
        &upstream,
        &local,
        PlanOptions {
            sync_groups: cfg.groups_configured(row.sync_groups),
            // A limited run only saw part of the directory, so "absent" is not
            // evidence of deletion — and neither is a delta: it lists changes,
            // not the roster. A fallback run read everything, so it
            // reconciles like the full pull it is.
            reconcile: opts.limit.is_none() && !mode.delta_only(),
            // §7: the source's own scope, applied on every run including a
            // limited one. An out-of-scope entry is never created or updated; on
            // a full run a linked user who dropped out of scope is disabled with
            // the distinct `out_of_scope` reason (a limited run reconciles
            // nothing, so it disables nobody).
            scope: cfg.scope(),
            // The deployment's admission allowlist: an entry outside it is held
            // back, never disabled (§7.2.2). `scope` above is the source's own,
            // narrower question of ownership.
            allowed_email_domains,
        },
    ))
}

/// Applies an already-computed plan: user writes in chunks, then the
/// absent-upstream disables, then the per-entry audit records.
///
/// Public because it is the seam the DB-backed tests use to exercise the writes
/// without standing up an LDAP server, which is what actually pins the SQL and
/// the "a second run changes nothing" property. Production code reaches it
/// through [`run_source`], which builds the plan from a live directory.
pub async fn apply_plan(
    state: &AppState,
    row: &SourceRow,
    run_id: Uuid,
    plan: &SyncPlan,
    actor: Option<&crate::models::User>,
) -> AppResult<()> {
    for chunk in plan.changes.chunks(CHUNK) {
        let mut tx = state.pool.begin().await?;
        let mut created: Vec<(Uuid, &Change)> = Vec::new();
        // Collected per chunk so the audit entries are written after the commit,
        // like the create entries: an event for a write that rolled back would be
        // a lie, and one written inside the transaction would be lost with it.
        let mut re_enabled: Vec<Uuid> = Vec::new();

        for change in chunk {
            match change.outcome {
                Outcome::Create => {
                    let new_id = insert_user(&mut tx, row, change).await?;
                    created.push((new_id, change));
                }
                Outcome::Update => {
                    if update_user(&mut tx, row.id, change).await? {
                        re_enabled.push(change.user_id.expect("Update has a user"));
                    }
                }
                Outcome::Unchanged => {
                    touch_link(&mut tx, row.id, change).await?;
                }
                // Disabled users are handled in `apply_disables`, where the whole
                // set is applied at once; the plan already decided which ones.
                // Conflicts are rows with a state, kept in step afterwards by
                // `reconcile_conflicts`.
                Outcome::Disable
                | Outcome::Skip
                | Outcome::Ignored
                | Outcome::Conflict
                | Outcome::Error => {}
            }
        }
        tx.commit().await?;

        // Written after the commit, and in one statement per chunk: an event for
        // a write that rolled back would be a lie, and one statement per event
        // made the audit trail the slowest part of a first sync.
        let mut chunk_events: Vec<AuditEvent> =
            Vec::with_capacity(created.len() + re_enabled.len());
        for (user_id, change) in created {
            chunk_events.push(event(
                actor,
                AUDIT_USER_CREATED,
                "user",
                Some(user_id.to_string()),
                json!({
                    "source": row.code,
                    "run_id": run_id,
                    "external_id": change.external_id,
                    "email": change.fields.as_ref().map(|f| f.email.clone()),
                }),
            ));
        }
        for user_id in re_enabled {
            chunk_events.push(event(
                actor,
                AUDIT_USER_ENABLED,
                "user",
                Some(user_id.to_string()),
                json!({ "source": row.code, "run_id": run_id }),
            ));
        }
        crate::audit::record_many(state, chunk_events).await;
    }

    apply_disables(state, row, run_id, plan, actor).await?;

    // Unreadable entries need a human, so they get an audit record each. Bulk
    // outcomes (`updated`) are summarized by the run event instead (§11.1) —
    // the counts are identical, but 100k audit rows are not. Conflicts are not
    // here: they are kept as rows with a state, below.
    let mut trouble: Vec<AuditEvent> = Vec::new();
    for change in &plan.changes {
        if change.outcome == Outcome::Error {
            trouble.push(event(
                actor,
                AUDIT_SYNC_FAILED,
                "directory_entry",
                Some(change.external_id.clone()),
                json!({
                    "source": row.code,
                    "run_id": run_id,
                    "outcome": change.outcome,
                    "external_id": change.external_id,
                    "reason": change.reason,
                }),
            ));
        }
        if matches!(change.outcome, Outcome::Skip | Outcome::Ignored) {
            tracing::debug!(
                source = %row.code,
                external_id = %change.external_id,
                reason = %change.reason,
                "directory entry skipped"
            );
        }
    }
    crate::audit::record_many(state, trouble).await;

    reconcile_conflicts(state, row, run_id, plan, actor).await?;

    // A full run that owned groups is the only run that may prune: an upstream
    // group that disappeared leaves a directory-owned node with no members. The
    // sweep spares nodes with children (an admin may have organised local groups
    // under one) and tombstones rather than deletes, so a mistaken upstream
    // change can be inspected afterwards.
    if plan.reconciled && plan.groups_owned {
        let pruned = sqlx::query(
            r#"
            UPDATE scim_groups g
            SET deleted_at = NOW(), updated_at = NOW()
            WHERE g.source = 'directory'
              AND g.source_id = $1
              AND g.deleted_at IS NULL
              AND NOT EXISTS (
                  SELECT 1 FROM users u WHERE u.directory_groups @> ARRAY[g.id]
              )
              AND NOT EXISTS (
                  SELECT 1 FROM scim_groups c WHERE c.parent_id = g.id AND c.deleted_at IS NULL
              )
            "#,
        )
        .bind(row.id)
        .execute(&state.pool)
        .await?
        .rows_affected();
        if pruned > 0 {
            tracing::info!(source = %row.code, pruned, "pruned empty directory groups");
        }
    }

    Ok(())
}

/// Brings the source's open problems in line with what this run found.
///
/// A conflict is a row with a state, not an event: written once, when the entry
/// first collides; touched by every run that still reports it; deleted — with
/// one audit event — by the first full run that does not. That is what makes
/// "opened" and "resolved" worth alerting on. A row per run was the same alert
/// again and again, with nothing to say whether anyone had acted on it.
///
/// A decision made while this run was already reading is recognised by its
/// shape rather than by a timestamp. A run that did not see the new link
/// reports the entry as a *new* one; a run that did not see the username
/// exception reports a linked entry's username again. Those leave the row
/// `pending` for the run that will confirm it. Any other conflict on a pending
/// row means the decision did not settle it, and the row goes back to `open`
/// carrying the new facts.
///
/// Only a full run resolves anything: a limited run saw part of the directory,
/// so "not reported" is not evidence that the problem went away.
async fn reconcile_conflicts(
    state: &AppState,
    row: &SourceRow,
    run_id: Uuid,
    plan: &SyncPlan,
    actor: Option<&crate::models::User>,
) -> AppResult<()> {
    #[derive(sqlx::FromRow)]
    struct Existing {
        id: Uuid,
        external_id: String,
        status: String,
        action: Option<String>,
    }
    let existing: Vec<Existing> = sqlx::query_as(
        "SELECT id, external_id, status, action FROM directory_conflicts WHERE source_id = $1",
    )
    .bind(row.id)
    .fetch_all(&state.pool)
    .await?;
    let by_external: HashMap<&str, &Existing> = existing
        .iter()
        .map(|e| (e.external_id.as_str(), e))
        .collect();

    let mut opened: Vec<AuditEvent> = Vec::new();
    // Reader-facing one-liners for the administrator digest, kept beside the
    // audit events so the two can never disagree about what was opened.
    let mut opened_lines: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();

    for change in plan
        .changes
        .iter()
        .filter(|c| c.outcome == Outcome::Conflict)
    {
        let (Some(info), Some(fields)) = (&change.conflict, &change.fields) else {
            continue;
        };
        seen.insert(change.external_id.as_str());
        match by_external.get(change.external_id.as_str()) {
            None => {
                // An admin may have ignored the entry while this run was
                // already reading. The decision wins over the stale plan, so
                // the insert is conditioned on the entry not being ignored.
                let inserted = sqlx::query_scalar::<_, Uuid>(
                    r#"
                    INSERT INTO directory_conflicts
                        (id, source_id, external_id, external_dn, kind, field, value,
                         owner_user_id, entry_email, entry_username, entry_display_name, reason)
                    SELECT $1::uuid, $2::uuid, $3::text, $4::text, $5::text, $6::text, $7::text,
                           $8::uuid, $9::text, $10::text, $11::text, $12::text
                    WHERE NOT EXISTS (
                        SELECT 1 FROM directory_ignored_entries i
                        WHERE i.source_id = $2::uuid AND i.external_id = $3::text
                    )
                    ON CONFLICT (source_id, external_id) DO NOTHING
                    RETURNING id
                    "#,
                )
                .bind(Uuid::new_v4())
                .bind(row.id)
                .bind(&change.external_id)
                .bind(&change.external_dn)
                .bind(info.kind.as_str())
                .bind(info.field)
                .bind(&info.value)
                .bind(info.owner_user_id)
                .bind(&fields.email)
                .bind(&fields.username)
                .bind(&fields.display_name)
                .bind(&change.reason)
                .fetch_optional(&state.pool)
                .await?;
                if inserted.is_some() {
                    opened.push(event(
                        actor,
                        AUDIT_CONFLICT_OPENED,
                        "directory_entry",
                        Some(change.external_id.clone()),
                        json!({
                            "source": row.code,
                            "run_id": run_id,
                            "external_id": change.external_id,
                            "kind": info.kind,
                            "field": info.field,
                            "value": info.value,
                            "owner_user_id": info.owner_user_id,
                            "email": fields.email,
                        }),
                    ));
                    opened_lines.push(format!(
                        "{} - {} on {}: \"{}\"",
                        fields.email,
                        info.kind.as_str(),
                        info.field,
                        info.value,
                    ));
                }
            }
            Some(current) => {
                let settles = match current.action.as_deref() {
                    Some("link") => info.kind == ConflictKind::NewEntry,
                    Some("separate") => {
                        info.kind == ConflictKind::NewEntry && info.field == "username"
                    }
                    Some("keep_username") => {
                        info.kind == ConflictKind::LinkedChange && info.field == "username"
                    }
                    _ => false,
                };
                let keeps_pending = current.status == "pending" && settles;
                sqlx::query(
                    r#"
                    UPDATE directory_conflicts
                    SET last_seen_at = NOW(),
                        external_dn = $2::text,
                        kind = $3::text,
                        field = $4::text,
                        value = $5::text,
                        owner_user_id = $6::uuid,
                        entry_email = $7::text,
                        entry_username = $8::text,
                        entry_display_name = $9::text,
                        reason = $10::text,
                        status = CASE WHEN $11::bool THEN 'pending' ELSE 'open' END,
                        action = CASE WHEN $11::bool THEN action ELSE NULL END,
                        action_by = CASE WHEN $11::bool THEN action_by ELSE NULL END,
                        action_at = CASE WHEN $11::bool THEN action_at ELSE NULL END
                    WHERE id = $1::uuid
                    "#,
                )
                .bind(current.id)
                .bind(&change.external_dn)
                .bind(info.kind.as_str())
                .bind(info.field)
                .bind(&info.value)
                .bind(info.owner_user_id)
                .bind(&fields.email)
                .bind(&fields.username)
                .bind(&fields.display_name)
                .bind(&change.reason)
                .bind(keeps_pending)
                .execute(&state.pool)
                .await?;
            }
        }
    }

    let mut resolved: Vec<AuditEvent> = Vec::new();
    if plan.reconciled {
        let gone: Vec<Uuid> = existing
            .iter()
            .filter(|e| !seen.contains(e.external_id.as_str()))
            .map(|e| e.id)
            .collect();
        if !gone.is_empty() {
            #[derive(sqlx::FromRow)]
            struct Removed {
                external_id: String,
                action: Option<String>,
                first_seen_at: DateTime<Utc>,
            }
            let removed: Vec<Removed> = sqlx::query_as(
                "DELETE FROM directory_conflicts WHERE id = ANY($1) \
                 RETURNING external_id, action, first_seen_at",
            )
            .bind(&gone)
            .fetch_all(&state.pool)
            .await?;
            for r in removed {
                resolved.push(event(
                    actor,
                    AUDIT_CONFLICT_RESOLVED,
                    "directory_entry",
                    Some(r.external_id.clone()),
                    json!({
                        "source": row.code,
                        "run_id": run_id,
                        "external_id": r.external_id,
                        // The decision that closed it, or `gone` when the entry
                        // simply stopped colliding — renamed upstream, or the
                        // other account changed.
                        "resolution": r.action.as_deref().unwrap_or("gone"),
                        "first_seen_at": r.first_seen_at,
                    }),
                ));
            }
        }
    }

    let opened_any = !opened.is_empty() || !resolved.is_empty();
    crate::audit::record_many(state, opened).await;
    crate::audit::record_many(state, resolved).await;
    if opened_any {
        crate::directory::conflicts::refresh_open_gauge(&state.pool).await;
    }

    // Newly opened conflicts are one digest per run, not one mail per conflict
    // and not a repeat for conflicts already open from earlier runs. Off by
    // default: the sync page and the Overview banner carry the same list.
    if !opened_lines.is_empty() {
        const MAX_LINES: usize = 50;
        let mut lines = opened_lines.clone();
        lines.truncate(MAX_LINES);
        if opened_lines.len() > MAX_LINES {
            lines.push(format!(
                "... and {} more (the sync page has the full list)",
                opened_lines.len() - MAX_LINES
            ));
        }
        crate::notify::dispatch(
            state,
            "sync_conflicts_opened",
            None,
            actor.as_ref().map(|u| u.id),
            crate::notify::events::sync_conflicts(&row.code, &lines),
        )
        .await;
    }
    Ok(())
}

/// Disables users the directory no longer lists (D3: never delete).
///
/// Records the sync's own intent in `directory_disabled` rather than only
/// writing `status`: `local_disabled` stays the admin's and `scim_disabled` the
/// IdP's, so each authority's decision survives the others (migration `026`).
/// The local intent is still cleared solely by an admin enable (§4.2). Sessions
/// are revoked so a disabled directory user does not keep browsing until their
/// session expires — the same thing the admin disable path does.
async fn apply_disables(
    state: &AppState,
    row: &SourceRow,
    run_id: Uuid,
    plan: &SyncPlan,
    actor: Option<&crate::models::User>,
) -> AppResult<()> {
    let targets: Vec<Change> = plan
        .changes
        .iter()
        .filter(|c| c.outcome == Outcome::Disable)
        .cloned()
        .collect();
    if targets.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = targets.iter().filter_map(|c| c.user_id).collect();
    if ids.is_empty() {
        return Ok(());
    }

    // The plan decided *why* each user is disabled, and the two reasons are not
    // interchangeable to whoever reads the audit: `absent_upstream` is someone the
    // directory no longer lists, `out_of_scope` is someone it still lists but this
    // source no longer owns (§7). Carry the plan's own wording through instead of
    // hardcoding one of them.
    let reasons: HashMap<Uuid, &str> = targets
        .iter()
        .filter_map(|c| c.user_id.map(|id| (id, c.reason.as_str())))
        .collect();

    let mut tx = state.pool.begin().await?;
    // `/setup` re-arms when the last active administrator goes, so a run that
    // would take down every one of them holds exactly one back. The rest of
    // the batch proceeds, and the hold is audited rather than dropped.
    let held = crate::setup::last_admin_holdback(&mut tx, &ids).await?;
    let ids: Vec<Uuid> = ids.into_iter().filter(|id| !held.contains(id)).collect();
    let disabled: Vec<Uuid> = if ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_scalar(
            r#"
            UPDATE users SET directory_disabled = TRUE, status = 'disabled', updated_at = NOW()
            WHERE id = ANY($1) AND NOT directory_disabled
            RETURNING id
            "#,
        )
        .bind(&ids)
        .fetch_all(&mut *tx)
        .await?
    };

    if !disabled.is_empty() {
        sqlx::query("DELETE FROM sessions WHERE user_id = ANY($1)")
            .bind(&disabled)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;

    // Retire delegated refresh tokens with the sessions: a directory disable
    // must not leave OAuth clients minting tokens for departed workers. A
    // failure is logged, not fatal — the accounts are already `disabled`, so
    // the tokens are dead in effect and the next sync retries. The relying
    // parties are told too: a directory disable is an account-wide event,
    // exactly like the admin disable it mirrors.
    for user_id in &ids {
        if let Err(e) = crate::oidc::revoke_refresh_tokens_for_user(&state.pool, *user_id).await {
            tracing::error!(error = %e, user_id = %user_id, "failed to revoke refresh tokens on directory disable");
        }
        let state_for_enqueue = &state;
        let user_id = *user_id;
        crate::oidc::fire_backchannel_logout(state_for_enqueue, user_id).await;
    }

    let disabled_ids: Vec<Uuid> = disabled.clone();
    let events: Vec<AuditEvent> = held
        .iter()
        .map(|user_id| {
            event(
                actor,
                AUDIT_USER_DISABLE_HELD,
                "user",
                Some(user_id.to_string()),
                json!({
                    "source": row.code,
                    "run_id": run_id,
                    "reason": reasons.get(user_id).copied().unwrap_or_default(),
                    "held": "last_administrator",
                }),
            )
        })
        .chain(disabled.into_iter().map(|user_id| {
            let reason = reasons
                .get(&user_id)
                .copied()
                .filter(|reason| !reason.is_empty())
                .unwrap_or(plan::REASON_ABSENT_UPSTREAM);
            event(
                actor,
                AUDIT_USER_DISABLED,
                "user",
                Some(user_id.to_string()),
                json!({ "source": row.code, "run_id": run_id, "reason": reason }),
            )
        }))
        .collect();
    crate::audit::record_many(state, events).await;

    // Each suspended person is told, one message each - the same split as an
    // administrator disable (administrators hear once, the affected person
    // always). The reason names the directory, so the mail does not read as an
    // operator's decision. A switched-off preference or the master switch
    // silences it per person; a mass offboarding is still one mail per address,
    // which is the honest shape: every recipient is individually affected.
    let disabled_pairs: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id, email FROM users WHERE id = ANY($1)")
            .bind(&disabled_ids)
            .fetch_all(&state.pool)
            .await
            .unwrap_or_default();
    for (user_id, email) in disabled_pairs {
        // The audit keeps the machine reason; the mail gets the reader's words.
        let reason = match reasons.get(&user_id).copied() {
            Some(plan::REASON_OUT_OF_SCOPE) => "outside this sync's scope",
            _ => "no longer listed in the directory",
        };
        crate::notify::dispatch(
            state,
            "directory_suspended",
            Some(user_id),
            None,
            crate::notify::events::directory_suspended(&email, &row.code, reason),
        )
        .await;
    }
    Ok(())
}

async fn insert_user(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    row: &SourceRow,
    change: &Change,
) -> AppResult<Uuid> {
    let fields = change
        .fields
        .as_ref()
        .expect("Create always carries managed fields");
    let id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO users (id, sub, email, username, display_name, password_hash, status, role,
                           groups, phone, provisioned_via, local_disabled, directory_groups,
                           must_change_password, mfa_required, created_at, updated_at)
        VALUES ($1, $2, $3, $4, $5, '', 'active', 'member',
                '{}'::uuid[], NULL, $6, FALSE, signet_group_ids($7, 'directory', $8),
                FALSE, FALSE, NOW(), NOW())
        "#,
    )
    .bind(id)
    .bind(Uuid::new_v4().to_string())
    .bind(&fields.email)
    .bind(&fields.username)
    .bind(&fields.display_name)
    .bind(&row.kind)
    .bind(change.groups.as_deref().unwrap_or(&[]))
    .bind(row.id)
    .execute(&mut **tx)
    .await
    .map_err(|e| unique_violation(e, &change.external_id, &fields.email))?;

    // `skip_username` is written with the link, not left to the next run: the
    // account was created without the directory's username on purpose, and a
    // link without the flag would have it written straight back.
    sqlx::query(
        r#"
        INSERT INTO directory_entries
            (id, source_id, external_id, external_dn, user_id, source_hash,
             last_seen_at, last_synced_at, skip_username)
        VALUES ($1, $2, $3, $4, $5, $6, NOW(), NOW(), $7)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(row.id)
    .bind(&change.external_id)
    .bind(&change.external_dn)
    .bind(id)
    .bind(fingerprint_of(change))
    .bind(change.skip_username)
    .execute(&mut **tx)
    .await?;

    Ok(id)
}

/// Returns `true` when this update was the one that gave the account back.
///
/// Only an effective return counts: if a local or SCIM claim still holds, the
/// directory releasing its own claim changed nothing an operator can see, and
/// logging an enable would be wrong.
async fn update_user(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    source_id: Uuid,
    change: &Change,
) -> AppResult<bool> {
    let fields = change
        .fields
        .as_ref()
        .expect("Update always carries managed fields");
    let id = change.user_id.expect("Update always has a user");

    // Status is re-derived on every update so a user who reappeared upstream is
    // re-enabled, while the other authorities' intents still win (§4.2): the
    // directory releases only its own claim. `COALESCE` leaves
    // `directory_groups` alone when this run does not own groups.
    //
    // The `status` expression spells out the flags rather than using
    // `STATUS_FROM_FLAGS`: `SET` reads the old row, and this statement is the one
    // changing `directory_disabled`, so it substitutes the new value.
    //
    // Attribute ownership: a user with `scim_managed` set has been taken over
    // by the IdP's SCIM pushes (migration `027`). The managed attributes and
    // groups therefore stay the IdP's here — writing them anyway made the two
    // upstreams overwrite each other forever, each run flipping the values
    // back. The directory still releases its *own* disable claim when the user
    // is listed upstream: that claim is the directory's to give back, and
    // leaving it stuck would lock a SCIM-managed account closed. The link's
    // `source_hash` still advances, so the run after this one is a no-op
    // instead of a permanent Update.
    //
    // The `before` CTE carries the pre-update flag out through `RETURNING`, which
    // is the only way to see it: `RETURNING` reads the new row, so it cannot say
    // whether this update was the one that re-enabled the account. Without that
    // there is nothing to audit — an enable would be indistinguishable from the
    // ordinary case of updating a user who was never disabled.
    let (was_directory_disabled, status): (bool, String) = sqlx::query_as(
        r#"
        WITH before AS (SELECT directory_disabled AS was FROM users WHERE id = $1)
        UPDATE users
        SET email = CASE WHEN scim_managed THEN email ELSE $2 END,
            username = CASE WHEN scim_managed OR $7::bool THEN username ELSE $3 END,
            display_name = CASE WHEN scim_managed THEN display_name ELSE $4 END,
            directory_disabled = FALSE,
            status = CASE WHEN local_disabled OR scim_disabled THEN 'disabled' ELSE 'active' END,
            -- SCIM-owned groups ride this column too (a SCIM push writes
            -- `directory_groups`, not `users.groups`), so the sync's own
            -- resolved set keeps its order and any SCIM-owned id the row
            -- already carries is appended after it - otherwise an IdP pushing
            -- memberships and a directory owning them would erase each other
            -- on alternate runs. Order matters: the fingerprint compares it,
            -- and a reshuffle would turn an unchanged run into an Update.
            directory_groups = CASE WHEN scim_managed THEN directory_groups
                                    WHEN $5::text[] IS NULL THEN directory_groups
                                    ELSE (
                                        SELECT COALESCE(array_agg(gid ORDER BY ord), '{}')
                                        FROM (
                                            SELECT t.gid, t.ord
                                            FROM unnest(signet_group_ids($5, 'directory', $6))
                                                 WITH ORDINALITY AS t(gid, ord)
                                            UNION ALL
                                            SELECT e.gid, 100000 + e.ord
                                            FROM unnest(directory_groups)
                                                 WITH ORDINALITY AS e(gid, ord)
                                            WHERE e.gid IN (
                                                SELECT id FROM scim_groups
                                                WHERE source = 'scim' AND deleted_at IS NULL
                                            )
                                              AND e.gid NOT IN (
                                                SELECT unnest(signet_group_ids($5, 'directory', $6))
                                            )
                                        ) merged
                                    ) END,
            updated_at = NOW()
        WHERE id = $1
        RETURNING (SELECT was FROM before), status
        "#,
    )
    .bind(id)
    .bind(&fields.email)
    .bind(&fields.username)
    .bind(&fields.display_name)
    .bind(change.groups.as_deref())
    .bind(source_id)
    // `$7`: the account keeps its own username for this link. The planner
    // sends `None` then, and without this the `None` would clear the column.
    .bind(change.skip_username)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| unique_violation(e, &change.external_id, &fields.email))?;

    // An enable, as opposed to any other update, is what the audit is for.
    let re_enabled = was_directory_disabled && status == "active";

    sqlx::query(
        r#"
        UPDATE directory_entries
        SET external_dn = $3, source_hash = $4, last_seen_at = NOW(), last_synced_at = NOW()
        WHERE source_id = $1 AND external_id = $2
        "#,
    )
    .bind(source_id)
    .bind(&change.external_id)
    .bind(&change.external_dn)
    .bind(fingerprint_of(change))
    .execute(&mut **tx)
    .await?;
    Ok(re_enabled)
}

/// Refreshes `last_seen_at` for an entry that matched the directory exactly.
///
/// `external_dn` is refreshed here too, and is deliberately *not* part of the
/// fingerprint: a DN changes whenever a user moves OU, and treating that as a
/// content change would rewrite the user on every move — while failing to store
/// it would break LDAP bind-through auth (§8) for the moved user.
async fn touch_link(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    source_id: Uuid,
    change: &Change,
) -> AppResult<()> {
    sqlx::query(
        r#"
        UPDATE directory_entries SET external_dn = $3, last_seen_at = NOW()
        WHERE source_id = $1 AND external_id = $2
        "#,
    )
    .bind(source_id)
    .bind(&change.external_id)
    .bind(&change.external_dn)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn fingerprint_of(change: &Change) -> Option<String> {
    change
        .fields
        .as_ref()
        .map(|f| plan::fingerprint(f, change.groups.as_deref()))
}

/// Turns a unique-constraint violation into something an operator can act on.
///
/// The planner already refuses collisions it can see, so reaching this means the
/// local table changed between the snapshot and the write.
fn unique_violation(e: sqlx::Error, external_id: &str, email: &str) -> AppError {
    match &e {
        sqlx::Error::Database(db) if db.constraint() == Some("users_email_key") => {
            AppError::conflict(format!(
                "email {email} was taken while the sync was running (entry {external_id}); \
                 re-run to re-plan against the current state"
            ))
        }
        sqlx::Error::Database(db) if db.constraint() == Some("users_username_key") => {
            AppError::conflict(format!(
                "username for entry {external_id} was taken while the sync was running; \
                 re-run to re-plan against the current state"
            ))
        }
        _ => AppError::from(e),
    }
}

/// Writes one audit event. Errors are the caller's to interpret; the actor is
/// recorded for manual runs so `audit_logs.actor_user_id` stays meaningful.
async fn audit(
    state: &AppState,
    action: &'static str,
    resource_type: &'static str,
    resource_id: Option<String>,
    actor: Option<&crate::models::User>,
    detail: Value,
) {
    crate::audit::record(
        state,
        event(actor, action, resource_type, resource_id, detail),
    )
    .await;
}

/// Builds an audit event for `actor`.
///
/// A sync's per-entry events all carry the same actor, so the engine resolves it
/// once and passes a reference down. Cloning it into each event costs an
/// allocation; re-reading the row from the database for each event cost a round
/// trip, which is what this replaced.
fn event(
    actor: Option<&crate::models::User>,
    action: &'static str,
    resource_type: &'static str,
    resource_id: Option<String>,
    detail: Value,
) -> AuditEvent {
    AuditEvent {
        actor: actor.cloned(),
        action,
        resource_type,
        resource_id,
        detail,
        ip: None,
        user_agent: None,
        client_id: None,
    }
}

/// Loads the admin who triggered the run, or `None` for a scheduled one.
async fn resolve_actor(state: &AppState, id: Option<Uuid>) -> Option<crate::models::User> {
    let id = id?;
    match crate::models::user_by_id(&state.pool, id).await {
        Ok(user) => Some(user),
        Err(e) => {
            tracing::warn!(error = %e, %id, "sync actor could not be loaded");
            None
        }
    }
}

/// Run history for one source, for the CLI and the admin API.
pub async fn recent_runs(state: &AppState, code: &str, limit: i64) -> AppResult<Vec<RunRow>> {
    let row = source::get_by_code(&state.pool, code).await?;
    model::list_runs(&state.pool, row.id, limit).await
}
