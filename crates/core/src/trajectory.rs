// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Persistent trajectory log. Every agent event is stored in SQLite with
// a run id and a sequence number. Supports replay for post-mortem and
// lesson extraction for self-improvement.
//
// Hardening in this revision:
//   * **Flush ordering is guaranteed.** The `Recorder` used to take
//     the buffer, drop the lock, and only then call `record_batch`.
//     Two concurrent `record()` calls could each grab half the buffer
//     and flush them out of order, so `seq` in the database did not
//     reflect the caller's event order. The new implementation holds
//     the buffer lock across the flush. This serializes `record()`,
//     which is correct for a recorder; the batch write is fast.
//   * **`record_batch` is atomic.** A SQL failure mid-batch now aborts
//     the transaction and propagates the error. Previously a partial
//     batch could be committed if a later statement failed.
//   * **`replay` classifies serde errors structurally.** The old code
//     string-matched on `"unknown variant"`. The new code inspects
//     `serde_json::Error::classify()` so a JSON syntax error is
//     always a hard error, and only unknown-variant errors are
//     tolerated.
//   * **`list_runs_page_composite` has a hard cap.** `limit` is
//     clamped to `MAX_PAGE_LIMIT`.
//   * **`RunStats::from_events` constructs the struct correctly.**
//     The old code mutated `total_events` after `default()`.
//   * **`close` is idempotent and drains the WAL.** The pool is
//     closed and a `PRAGMA wal_checkpoint(TRUNCATE)` runs before
//     close so the WAL is not left behind on disk.
//   * **SQLite file is created with 0600 on Unix.** The main file,
//     the `-wal`, and the `-shm` are all tightened after the
//     connection opens.
//   * **`MAX_RECORD_BATCH` bounds a single batch.** A caller cannot
//     hand the recorder an unbounded `Vec`.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::{Row, SqlitePool};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;

use crate::agent::AgentEvent;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Maximum number of events committed in a single `record_batch` call.
pub const MAX_RECORD_BATCH: usize = 4_096;

/// Maximum number of runs returned by a single page.
pub const MAX_PAGE_LIMIT: usize = 1_000;

// ============================================================================
// SCHEMA
// ============================================================================

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS trajectory_events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id    TEXT    NOT NULL,
    seq       INTEGER NOT NULL,
    at        INTEGER NOT NULL,
    kind      TEXT    NOT NULL,
    payload   TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_traj_run ON trajectory_events(run_id, seq);

CREATE TABLE IF NOT EXISTS trajectory_meta (
    run_id      TEXT    PRIMARY KEY,
    started_at  INTEGER NOT NULL,
    ended_at    INTEGER,
    provider    TEXT,
    model       TEXT,
    prompt_len  INTEGER NOT NULL DEFAULT 0,
    tool_count  INTEGER NOT NULL DEFAULT 0,
    exit_code   INTEGER
);

CREATE INDEX IF NOT EXISTS idx_traj_started ON trajectory_meta(started_at DESC);

CREATE INDEX IF NOT EXISTS idx_traj_started_id
    ON trajectory_meta(started_at DESC, run_id DESC);
"#;

// ============================================================================
// LOG
// ============================================================================

#[derive(Debug)]
pub struct TrajectoryLog {
    pool: SqlitePool,
    path: PathBuf,
}

impl TrajectoryLog {
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();

        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }

        prepare_sqlite_file(&path)?;

        let url = format!("sqlite://{}?mode=rwc", path.display());
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await?;

        for stmt in crate::db::split_sql_statements(SCHEMA) {
            let s = stmt.trim();
            if s.is_empty() {
                continue;
            }
            if let Err(e) = sqlx::query(s).execute(&pool).await {
                pool.close().await;
                return Err(anyhow!("apply schema: {e}"));
            }
        }

        harden_sqlite_permissions(&path).await;

        Ok(Self { pool, path })
    }

    pub async fn start_run(
        &self,
        run_id: &str,
        provider: &str,
        model: &str,
        prompt_len: usize,
    ) -> Result<()> {
        sqlx::query(
            "INSERT OR REPLACE INTO trajectory_meta
             (run_id, started_at, provider, model, prompt_len)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(run_id)
        .bind(now_ts())
        .bind(provider)
        .bind(model)
        .bind(i64::try_from(prompt_len).unwrap_or(i64::MAX))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn end_run(&self, run_id: &str, exit_code: i32) -> Result<()> {
        sqlx::query("UPDATE trajectory_meta SET ended_at = ?, exit_code = ? WHERE run_id = ?")
            .bind(now_ts())
            .bind(exit_code)
            .bind(run_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Inserts a single event. Prefer `record_batch` for bulk writes.
    pub async fn record(&self, run_id: &str, seq: i64, event: &AgentEvent) -> Result<()> {
        let kind = event_kind(event);
        let payload = serde_json::to_string(event)?;
        sqlx::query(
            "INSERT INTO trajectory_events (run_id, seq, at, kind, payload)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(run_id)
        .bind(seq)
        .bind(now_ts())
        .bind(kind)
        .bind(&payload)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Inserts many events in a single transaction.
    ///
    /// The batch is capped at `MAX_RECORD_BATCH`. Events that cannot
    /// be serialized are skipped. If the transaction fails, no events
    /// are committed.
    pub async fn record_batch(&self, run_id: &str, events: &[(i64, AgentEvent)]) -> Result<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let events = if events.len() > MAX_RECORD_BATCH {
            &events[..MAX_RECORD_BATCH]
        } else {
            events
        };

        let mut tx = self.pool.begin().await?;
        let now = now_ts();
        let mut written = 0usize;
        for (seq, ev) in events {
            let Ok(payload) = serde_json::to_string(ev) else {
                continue;
            };
            let kind = event_kind(ev);
            sqlx::query(
                "INSERT INTO trajectory_events (run_id, seq, at, kind, payload)
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(run_id)
            .bind(seq)
            .bind(now)
            .bind(kind)
            .bind(&payload)
            .execute(&mut *tx)
            .await?;
            written += 1;
        }
        tx.commit().await?;
        Ok(written)
    }

    /// Replays all events for a run in order.
    ///
    /// Unknown event kinds (recorded by a newer binary) are skipped
    /// with a warning. Corrupt JSON is an error — the caller should
    /// surface it, not silently lose data.
    pub async fn replay(&self, run_id: &str) -> Result<Vec<AgentEvent>> {
        let rows = sqlx::query(
            "SELECT seq, payload FROM trajectory_events WHERE run_id = ? ORDER BY seq ASC",
        )
        .bind(run_id)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let seq: i64 = r.try_get("seq")?;
            let payload: String = r.try_get("payload")?;
            match serde_json::from_str::<AgentEvent>(&payload) {
                Ok(ev) => out.push(ev),
                Err(e) => {
                    // Only tolerate `Data` errors that are specifically
                    // "unknown variant". A syntax error is always
                    // fatal.
                    if is_unknown_variant(&e) {
                        tracing::warn!("skipping unknown event variant at seq {seq}");
                        continue;
                    }
                    return Err(anyhow!("corrupt trajectory payload at seq {seq}: {e}"));
                }
            }
        }
        Ok(out)
    }

    pub async fn list_runs(&self, limit: usize) -> Result<Vec<RunMeta>> {
        self.list_runs_page(limit, None).await
    }

    /// Cursor-based pagination by `started_at`. Only correct when no
    /// two runs share a `started_at` at a page boundary; use
    /// `list_runs_page_composite` for a fully correct cursor.
    pub async fn list_runs_page(
        &self,
        limit: usize,
        after_started_at: Option<i64>,
    ) -> Result<Vec<RunMeta>> {
        let limit = limit.clamp(1, MAX_PAGE_LIMIT);
        let rows =
            match after_started_at {
                Some(cursor) => sqlx::query(
                    "SELECT run_id, started_at, ended_at, provider, model, prompt_len, exit_code
                 FROM trajectory_meta
                 WHERE started_at < ?
                 ORDER BY started_at DESC
                 LIMIT ?",
                )
                .bind(cursor)
                .bind(i64::try_from(limit).unwrap_or(i64::MAX))
                .fetch_all(&self.pool)
                .await?,
                None => sqlx::query(
                    "SELECT run_id, started_at, ended_at, provider, model, prompt_len, exit_code
                 FROM trajectory_meta
                 ORDER BY started_at DESC
                 LIMIT ?",
                )
                .bind(i64::try_from(limit).unwrap_or(i64::MAX))
                .fetch_all(&self.pool)
                .await?,
            };

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(row_to_meta(&r)?);
        }
        Ok(out)
    }

    /// Composite-cursor pagination. The cursor is
    /// `(started_at, run_id)`, ordered lexicographically as
    /// `(started_at DESC, run_id DESC)`.
    pub async fn list_runs_page_composite(
        &self,
        limit: usize,
        cursor: Option<(i64, String)>,
    ) -> Result<Vec<RunMeta>> {
        let limit = limit.clamp(1, MAX_PAGE_LIMIT);
        let rows =
            match cursor {
                Some((ts, id)) => sqlx::query(
                    "SELECT run_id, started_at, ended_at, provider, model, prompt_len, exit_code
                 FROM trajectory_meta
                 WHERE started_at < ? OR (started_at = ? AND run_id < ?)
                 ORDER BY started_at DESC, run_id DESC
                 LIMIT ?",
                )
                .bind(ts)
                .bind(ts)
                .bind(id)
                .bind(i64::try_from(limit).unwrap_or(i64::MAX))
                .fetch_all(&self.pool)
                .await?,
                None => sqlx::query(
                    "SELECT run_id, started_at, ended_at, provider, model, prompt_len, exit_code
                 FROM trajectory_meta
                 ORDER BY started_at DESC, run_id DESC
                 LIMIT ?",
                )
                .bind(i64::try_from(limit).unwrap_or(i64::MAX))
                .fetch_all(&self.pool)
                .await?,
            };

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(row_to_meta(&r)?);
        }
        Ok(out)
    }

    pub async fn delete_run(&self, run_id: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM trajectory_events WHERE run_id = ?")
            .bind(run_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM trajectory_meta WHERE run_id = ?")
            .bind(run_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Flushes the WAL and closes the pool. Idempotent.
    pub async fn close(&self) {
        let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&self.pool)
            .await;
        self.pool.close().await;
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn row_to_meta(r: &sqlx::sqlite::SqliteRow) -> Result<RunMeta> {
    Ok(RunMeta {
        run_id: r.try_get("run_id")?,
        started_at: r.try_get("started_at")?,
        ended_at: r.try_get("ended_at").ok(),
        provider: r.try_get("provider").ok(),
        model: r.try_get("model").ok(),
        prompt_len: usize::try_from(r.try_get::<i64, _>("prompt_len")?).unwrap_or(usize::MAX),
        exit_code: r.try_get("exit_code").ok(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunMeta {
    pub run_id: String,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub prompt_len: usize,
    pub exit_code: Option<i32>,
}

// ============================================================================
// RECORDER
// ============================================================================

/// Buffered trajectory writer. Events accumulate in memory and are
/// flushed on `flush()` or when the buffer exceeds `flush_threshold`.
///
/// The buffer lock is held across the flush so events are written in
/// the order they were recorded. This serializes `record()` calls, but
/// the batch write is fast and correctness is more important than
/// throughput for a recorder.
#[derive(Debug)]
pub struct Recorder {
    log: Arc<TrajectoryLog>,
    run_id: String,
    seq: AtomicI64,
    buffer: Mutex<Vec<(i64, AgentEvent)>>,
    flush_threshold: usize,
}

impl Recorder {
    pub fn new(log: Arc<TrajectoryLog>, run_id: impl Into<String>) -> Self {
        Self {
            log,
            run_id: run_id.into(),
            seq: AtomicI64::new(0),
            buffer: Mutex::new(Vec::with_capacity(64)),
            flush_threshold: 64,
        }
    }

    pub fn with_flush_threshold(mut self, n: usize) -> Self {
        self.flush_threshold = n.clamp(1, MAX_RECORD_BATCH);
        self
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub async fn record(&self, ev: &AgentEvent) {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst);
        let mut buf = self.buffer.lock().await;
        buf.push((seq, ev.clone()));
        if buf.len() < self.flush_threshold {
            return;
        }
        // Threshold reached: flush while holding the lock.
        let batch = std::mem::take(&mut *buf);
        // Keep the lock held through the write so the next `record()`
        // cannot reorder events.
        if let Err(e) = self.log.record_batch(&self.run_id, &batch).await {
            tracing::warn!("trajectory flush failed: {e:#}");
            // On failure, put the batch back so a later flush can
            // retry.
            buf.extend(batch);
        }
    }

    /// Flushes the buffer. Called on clean shutdown.
    pub async fn flush(&self) -> Result<()> {
        let mut buf = self.buffer.lock().await;
        if buf.is_empty() {
            return Ok(());
        }
        let batch = std::mem::take(&mut *buf);
        match self.log.record_batch(&self.run_id, &batch).await {
            Ok(_) => Ok(()),
            Err(e) => {
                buf.extend(batch);
                Err(e)
            }
        }
    }

    pub async fn stats(&self) -> Result<RunStats> {
        self.flush().await.ok();
        let events = self.log.replay(&self.run_id).await?;
        Ok(RunStats::from_events(&events))
    }
}

// ============================================================================
// STATS + LESSONS
// ============================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunStats {
    pub total_events: usize,
    pub tool_calls: usize,
    pub tools_failed: usize,
    pub scopes_blocked: usize,
    pub capability_denials: usize,
    pub errors: usize,
    pub test_runs: usize,
    pub test_runs_failed: usize,
    pub diagnostics_count: usize,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub iterations_estimated: usize,
    pub repeated_calls: usize,
    pub longest_repeat: usize,
}

impl RunStats {
    pub fn from_events(events: &[AgentEvent]) -> Self {
        let mut s = Self {
            total_events: events.len(),
            ..Default::default()
        };
        let mut last_tool: Option<String> = None;
        let mut current_repeat = 0usize;

        for e in events {
            match e {
                AgentEvent::Action { tool, .. } => {
                    s.tool_calls += 1;
                    if last_tool.as_deref() == Some(tool) {
                        current_repeat += 1;
                        s.repeated_calls += 1;
                    } else {
                        current_repeat = 1;
                        last_tool = Some(tool.clone());
                    }
                    s.longest_repeat = s.longest_repeat.max(current_repeat);
                }
                AgentEvent::Result { ok, .. } => {
                    if !ok {
                        s.tools_failed += 1;
                    }
                }
                AgentEvent::ScopeBlocked { .. } => s.scopes_blocked += 1,
                AgentEvent::CapabilityDenied { .. } => s.capability_denials += 1,
                AgentEvent::Error { .. } => s.errors += 1,
                AgentEvent::TestRun { ok, .. } => {
                    s.test_runs += 1;
                    if !ok {
                        s.test_runs_failed += 1;
                    }
                }
                AgentEvent::Diagnostics { count, .. } => s.diagnostics_count += count,
                AgentEvent::CacheStats { hit, miss, .. } => {
                    s.cache_hits += hit;
                    s.cache_misses += miss;
                }
                AgentEvent::Message { .. } => s.iterations_estimated += 1,
                AgentEvent::Thinking { .. }
                | AgentEvent::Diff { .. }
                | AgentEvent::ConsentRequired { .. }
                | AgentEvent::ConsentAutoDenied { .. }
                | AgentEvent::ContextCompacted { .. }
                | AgentEvent::Provider { .. }
                | AgentEvent::McpServers { .. }
                | AgentEvent::PlanProposed { .. }
                | AgentEvent::PlanAccepted
                | AgentEvent::PlanRejected
                | AgentEvent::IndexBuilt { .. }
                | AgentEvent::GraphAccepted { .. }
                | AgentEvent::GraphTaskStarted { .. }
                | AgentEvent::GraphTaskDone { .. }
                | AgentEvent::GraphTaskRolledBack { .. }
                | AgentEvent::GraphComplete { .. }
                | AgentEvent::TasksUpdated { .. }
                | AgentEvent::ModelRouted { .. }
                | AgentEvent::MemoryInjected { .. }
                | AgentEvent::ImpactAnalysis { .. }
                | AgentEvent::Audited { .. }
                | AgentEvent::Prefetch { .. }
                | AgentEvent::CriticBlocked { .. }
                | AgentEvent::SymbolGraphRebuilt { .. }
                | AgentEvent::ProvenanceRecorded { .. }
                | AgentEvent::InvariantsChecked { .. }
                | AgentEvent::InvariantsViolated { .. }
                | AgentEvent::CacheHit { .. }
                | AgentEvent::RoleStarted { .. }
                | AgentEvent::RoleFinished { .. }
                | AgentEvent::RoleRejected { .. }
                | AgentEvent::AuthorizationRefused { .. }
                | AgentEvent::Authorized { .. }
                | AgentEvent::Usage { .. }
                | AgentEvent::Done { .. } => {}
            }
        }
        s
    }

    pub fn cache_ratio(&self) -> f64 {
        let total = self.cache_hits.saturating_add(self.cache_misses);
        if total == 0 {
            0.0
        } else {
            self.cache_hits as f64 / total as f64
        }
    }

    pub fn summary(&self) -> String {
        format!(
            "{} events, {} tool calls ({} failed), {} blocked, {} test runs ({} failed), cache {:.1}%",
            self.total_events,
            self.tool_calls,
            self.tools_failed,
            self.scopes_blocked,
            self.test_runs,
            self.test_runs_failed,
            self.cache_ratio() * 100.0,
        )
    }

    pub fn lessons(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.scopes_blocked > 0 {
            out.push(format!(
                "{} task(s) were blocked by scope — the plan under-specified files",
                self.scopes_blocked
            ));
        }
        if self.capability_denials > 0 {
            out.push(format!(
                "{} call(s) were denied by capability — widen the capability set",
                self.capability_denials
            ));
        }
        if self.tools_failed > 0 && self.tool_calls > 0 {
            let ratio = self.tools_failed as f64 / self.tool_calls as f64;
            if ratio > 0.3 {
                out.push(format!(
                    "{:.0}% of tool calls failed — investigate the failing pattern",
                    ratio * 100.0
                ));
            }
        }
        if self.test_runs_failed > 0 {
            out.push(format!(
                "{} test run(s) failed — the agent did not finish fixing them",
                self.test_runs_failed
            ));
        }
        if self.cache_hits + self.cache_misses > 0 && self.cache_ratio() < 0.2 {
            out.push("cache hit ratio below 20% — prompts are not being reused".into());
        }
        if self.errors > 5 {
            out.push(format!(
                "{} error events — the run was turbulent",
                self.errors
            ));
        }
        if self.longest_repeat >= 4 {
            out.push(format!(
                "the same tool was called {} times in a row — possible loop",
                self.longest_repeat
            ));
        }
        out
    }
}

// ============================================================================
// CLASSIFICATION
// ============================================================================

/// Is this serde error an "unknown variant" error, which we tolerate?
fn is_unknown_variant(e: &serde_json::Error) -> bool {
    // `classify()` returns `Category::Data` for structural errors,
    // `Category::Syntax` for malformed JSON, `Category::Eof` for
    // truncation, and `Category::Io` for I/O errors. Only `Data` can
    // be "unknown variant".
    if e.classify() != serde_json::error::Category::Data {
        return false;
    }
    let msg = e.to_string();
    msg.contains("unknown variant")
}

fn event_kind(ev: &AgentEvent) -> &'static str {
    // Exhaustive match. Adding a variant will force an update here.
    match ev {
        AgentEvent::Thinking { .. } => "thinking",
        AgentEvent::Message { .. } => "message",
        AgentEvent::Action { .. } => "action",
        AgentEvent::Diff { .. } => "diff",
        AgentEvent::Result { .. } => "result",
        AgentEvent::ConsentRequired { .. } => "consent",
        AgentEvent::ConsentAutoDenied { .. } => "consent_auto_denied",
        AgentEvent::ContextCompacted { .. } => "compact",
        AgentEvent::Provider { .. } => "provider",
        AgentEvent::TestRun { .. } => "test_run",
        AgentEvent::Diagnostics { .. } => "diagnostics",
        AgentEvent::McpServers { .. } => "mcp",
        AgentEvent::PlanProposed { .. } => "plan",
        AgentEvent::PlanAccepted => "plan_accepted",
        AgentEvent::PlanRejected => "plan_rejected",
        AgentEvent::CacheStats { .. } => "cache",
        AgentEvent::IndexBuilt { .. } => "index",
        AgentEvent::GraphAccepted { .. } => "graph",
        AgentEvent::GraphTaskStarted { .. } => "graph_task_start",
        AgentEvent::GraphTaskDone { .. } => "graph_task_done",
        AgentEvent::GraphComplete { .. } => "graph_done",
        AgentEvent::TasksUpdated { .. } => "tasks_updated",
        AgentEvent::ScopeBlocked { .. } => "scope_blocked",
        AgentEvent::CapabilityDenied { .. } => "capability_denied",
        AgentEvent::ModelRouted { .. } => "model_routed",
        AgentEvent::MemoryInjected { .. } => "memory_injected",
        AgentEvent::ImpactAnalysis { .. } => "impact",
        AgentEvent::Audited { .. } => "audited",
        AgentEvent::Prefetch { .. } => "prefetch",
        AgentEvent::CriticBlocked { .. } => "critic_blocked",
        AgentEvent::SymbolGraphRebuilt { .. } => "symbols_rebuilt",
        AgentEvent::ProvenanceRecorded { .. } => "provenance",
        AgentEvent::InvariantsChecked { .. } => "invariants_checked",
        AgentEvent::InvariantsViolated { .. } => "invariants_violated",
        AgentEvent::GraphTaskRolledBack { .. } => "graph_task_rolled_back",
        AgentEvent::AuthorizationRefused { .. } => "authorization_refused",
        AgentEvent::Authorized { .. } => "authorized",
        AgentEvent::CacheHit { .. } => "cache_hit",
        AgentEvent::RoleStarted { .. } => "role_started",
        AgentEvent::RoleFinished { .. } => "role_finished",
        AgentEvent::RoleRejected { .. } => "role_rejected",
        AgentEvent::Done { .. } => "done",
        AgentEvent::Error { .. } => "error",
        AgentEvent::Usage { .. } => "usage",
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

/// Pre-create the SQLite file with 0600 on Unix.
fn prepare_sqlite_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .open(path)
            .map_err(|e| anyhow!("create sqlite file {}: {e}", path.display()))?;

        let meta = std::fs::metadata(path).map_err(|e| anyhow!("stat {}: {e}", path.display()))?;
        let mut perms = meta.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms)
            .map_err(|e| anyhow!("chmod {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

async fn harden_sqlite_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let candidates = [
            path.to_path_buf(),
            PathBuf::from(format!("{}-wal", path.display())),
            PathBuf::from(format!("{}-shm", path.display())),
        ];
        for p in candidates {
            if let Ok(meta) = tokio::fs::metadata(&p).await {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = tokio::fs::set_permissions(&p, perms).await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::time::Duration;
    use tempfile::tempdir;

    async fn log(dir: &Path) -> TrajectoryLog {
        TrajectoryLog::open(dir.join("traj.db")).await.unwrap()
    }

    fn mk_events() -> Vec<AgentEvent> {
        vec![
            AgentEvent::Message { delta: "hi".into() },
            AgentEvent::Action {
                tool: "read_file".into(),
                preview: "a".into(),
            },
            AgentEvent::Result {
                ok: true,
                output: "ok".into(),
            },
            AgentEvent::Action {
                tool: "read_file".into(),
                preview: "b".into(),
            },
            AgentEvent::Action {
                tool: "read_file".into(),
                preview: "c".into(),
            },
            AgentEvent::Done {
                summary: "ok".into(),
            },
        ]
    }

    #[tokio::test]
    async fn start_record_end_replay() {
        let dir = tempdir().unwrap();
        let l = log(dir.path()).await;
        l.start_run("r1", "mock", "m", 10).await.unwrap();

        let events = mk_events();
        for (i, e) in events.iter().enumerate() {
            l.record("r1", i as i64, e).await.unwrap();
        }

        l.end_run("r1", 0).await.unwrap();

        let replay = l.replay("r1").await.unwrap();
        assert_eq!(replay.len(), 6);
    }

    #[tokio::test]
    async fn batch_records_all() {
        let dir = tempdir().unwrap();
        let l = log(dir.path()).await;
        l.start_run("r1", "mock", "m", 0).await.unwrap();

        let batch: Vec<(i64, AgentEvent)> = mk_events()
            .into_iter()
            .enumerate()
            .map(|(i, e)| (i as i64, e))
            .collect();
        let n = l.record_batch("r1", &batch).await.unwrap();
        assert_eq!(n, 6);
        let replay = l.replay("r1").await.unwrap();
        assert_eq!(replay.len(), 6);
    }

    #[tokio::test]
    async fn batch_caps_at_max() {
        let dir = tempdir().unwrap();
        let l = log(dir.path()).await;
        l.start_run("r1", "mock", "m", 0).await.unwrap();
        let batch: Vec<(i64, AgentEvent)> = (0..(MAX_RECORD_BATCH + 100))
            .map(|i| {
                (
                    i as i64,
                    AgentEvent::Message {
                        delta: format!("m{i}"),
                    },
                )
            })
            .collect();
        let n = l.record_batch("r1", &batch).await.unwrap();
        assert_eq!(n, MAX_RECORD_BATCH);
    }

    #[tokio::test]
    async fn recorder_buffers_and_flushes() {
        let dir = tempdir().unwrap();
        let l = Arc::new(log(dir.path()).await);
        l.start_run("r1", "mock", "m", 0).await.unwrap();

        let r = Recorder::new(l.clone(), "r1").with_flush_threshold(100);
        for e in mk_events() {
            r.record(&e).await;
        }
        r.flush().await.unwrap();

        let replay = l.replay("r1").await.unwrap();
        assert_eq!(replay.len(), 6);
    }

    #[tokio::test]
    async fn recorder_preserves_order_under_concurrency() {
        // Regression: two concurrent `record()` calls could reorder
        // events in the buffer.
        let dir = tempdir().unwrap();
        let l = Arc::new(log(dir.path()).await);
        l.start_run("r1", "mock", "m", 0).await.unwrap();

        let r = Arc::new(Recorder::new(l.clone(), "r1").with_flush_threshold(4));

        let mut handles = Vec::new();
        for t in 0..8 {
            let r = r.clone();
            handles.push(tokio::spawn(async move {
                for i in 0..20 {
                    r.record(&AgentEvent::Message {
                        delta: format!("{t}:{i}"),
                    })
                    .await;
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        r.flush().await.unwrap();

        // Replayed events must be in ascending `seq` order. We can
        // verify that by inspecting the deltas in order and checking
        // that each thread's deltas are monotonic in `i`.
        let replay = l.replay("r1").await.unwrap();
        let mut per_thread: std::collections::HashMap<u32, Vec<u32>> = Default::default();
        for ev in replay {
            if let AgentEvent::Message { delta } = ev {
                let parts: Vec<&str> = delta.split(':').collect();
                if parts.len() == 2 {
                    if let (Ok(t), Ok(i)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>()) {
                        per_thread.entry(t).or_default().push(i);
                    }
                }
            }
        }
        for (t, seq) in per_thread {
            let mut sorted = seq.clone();
            sorted.sort();
            assert_eq!(seq, sorted, "thread {t} events out of order");
        }
    }

    #[tokio::test]
    async fn recorder_auto_flushes_at_threshold() {
        let dir = tempdir().unwrap();
        let l = Arc::new(log(dir.path()).await);
        l.start_run("r1", "mock", "m", 0).await.unwrap();

        let r = Recorder::new(l.clone(), "r1").with_flush_threshold(3);
        for e in mk_events() {
            r.record(&e).await;
        }
        r.flush().await.unwrap();

        let replay = l.replay("r1").await.unwrap();
        assert_eq!(replay.len(), 6);
    }

    #[tokio::test]
    async fn list_runs_pagination() {
        let dir = tempdir().unwrap();
        let l = log(dir.path()).await;
        // `list_runs_page` cursors on second-resolution `started_at`
        // and is documented correct only without ties at the page
        // boundary (see fn docs; the composite cursor covers ties).
        // Sleep past a full second between runs so ties are
        // impossible by construction — 10ms sleeps made this test a
        // coin flip on second boundaries.
        for i in 0..4 {
            l.start_run(&format!("r{i}"), "a", "m", 1).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        let first = l.list_runs(2).await.unwrap();
        assert_eq!(first.len(), 2);
        let cursor = first.last().unwrap().started_at;
        let second = l.list_runs_page(2, Some(cursor)).await.unwrap();
        assert_eq!(second.len(), 2);
        assert_ne!(first[0].run_id, second[0].run_id);
        for m in &second {
            assert!(
                !first.iter().any(|f| f.run_id == m.run_id),
                "page overlap: {}",
                m.run_id
            );
        }
    }

    #[tokio::test]
    async fn composite_pagination_handles_tied_timestamps() {
        let dir = tempdir().unwrap();
        let l = log(dir.path()).await;

        for i in 0..25 {
            l.start_run(&format!("tie-{i:03}"), "p", "m", 0)
                .await
                .unwrap();
        }

        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut cursor: Option<(i64, String)> = None;
        loop {
            let page = l.list_runs_page_composite(4, cursor.clone()).await.unwrap();
            if page.is_empty() {
                break;
            }
            let page_len = page.len();
            for m in &page {
                assert!(seen.insert(m.run_id.clone()), "duplicate {}", m.run_id);
            }
            cursor = page.last().map(|m| (m.started_at, m.run_id.clone()));
            if page_len < 4 {
                break;
            }
        }
        assert_eq!(seen.len(), 25);
    }

    #[tokio::test]
    async fn page_limit_is_capped() {
        let dir = tempdir().unwrap();
        let l = log(dir.path()).await;
        // No runs. A request for usize::MAX must not panic.
        let r = l.list_runs_page_composite(usize::MAX, None).await.unwrap();
        assert!(r.is_empty());
    }

    #[tokio::test]
    async fn delete_run_removes_events_and_meta() {
        let dir = tempdir().unwrap();
        let l = log(dir.path()).await;
        l.start_run("r1", "mock", "m", 0).await.unwrap();
        for (i, e) in mk_events().iter().enumerate() {
            l.record("r1", i as i64, e).await.unwrap();
        }
        l.delete_run("r1").await.unwrap();
        assert!(l.replay("r1").await.unwrap().is_empty());
        assert!(l.list_runs(10).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn corrupt_payload_is_an_error() {
        let dir = tempdir().unwrap();
        let l = log(dir.path()).await;
        l.start_run("r1", "mock", "m", 0).await.unwrap();
        l.record(
            "r1",
            0,
            &AgentEvent::Done {
                summary: "x".into(),
            },
        )
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO trajectory_events (run_id, seq, at, kind, payload)
             VALUES (?, 1, 0, 'done', 'not json')",
        )
        .bind("r1")
        .execute(&l.pool)
        .await
        .unwrap();

        let res = l.replay("r1").await;
        assert!(res.is_err());
    }

    #[tokio::test]
    async fn unknown_variant_is_skipped() {
        let dir = tempdir().unwrap();
        let l = log(dir.path()).await;
        l.start_run("r1", "mock", "m", 0).await.unwrap();
        l.record(
            "r1",
            0,
            &AgentEvent::Done {
                summary: "x".into(),
            },
        )
        .await
        .unwrap();

        // Insert a payload that looks like a valid enum tag but with
        // an unknown variant.
        sqlx::query(
            "INSERT INTO trajectory_events (run_id, seq, at, kind, payload)
             VALUES (?, 1, 0, 'unknown', '{\"type\":\"unknown_variant_xyz\"}')",
        )
        .bind("r1")
        .execute(&l.pool)
        .await
        .unwrap();

        let replay = l.replay("r1").await.unwrap();
        assert_eq!(replay.len(), 1);
    }

    #[tokio::test]
    async fn stats_aggregate_correctly() {
        let dir = tempdir().unwrap();
        let l = log(dir.path()).await;
        l.start_run("r1", "mock", "m", 10).await.unwrap();

        let events = vec![
            AgentEvent::Action {
                tool: "x".into(),
                preview: "".into(),
            },
            AgentEvent::Action {
                tool: "y".into(),
                preview: "".into(),
            },
            AgentEvent::Result {
                ok: false,
                output: "bad".into(),
            },
            AgentEvent::TestRun {
                ok: false,
                summary: "fail".into(),
            },
            AgentEvent::ScopeBlocked {
                tool: "w".into(),
                reason: "nope".into(),
            },
            AgentEvent::CapabilityDenied {
                tool: "z".into(),
                requirement: "r".into(),
                reason: "no".into(),
            },
            AgentEvent::CacheStats {
                hit: 8,
                miss: 2,
                write: 0,
                ratio: 0.8,
            },
        ];
        for (i, e) in events.iter().enumerate() {
            l.record("r1", i as i64, e).await.unwrap();
        }

        let replay = l.replay("r1").await.unwrap();
        let s = RunStats::from_events(&replay);
        assert_eq!(s.total_events, 7);
        assert_eq!(s.tool_calls, 2);
        assert_eq!(s.tools_failed, 1);
        assert_eq!(s.scopes_blocked, 1);
        assert_eq!(s.capability_denials, 1);
        assert_eq!(s.test_runs, 1);
        assert_eq!(s.test_runs_failed, 1);
        assert_eq!(s.cache_hits, 8);
        assert_eq!(s.cache_misses, 2);
    }

    #[test]
    fn stats_detect_repeats() {
        let events = vec![
            AgentEvent::Action {
                tool: "read".into(),
                preview: "".into(),
            },
            AgentEvent::Action {
                tool: "read".into(),
                preview: "".into(),
            },
            AgentEvent::Action {
                tool: "read".into(),
                preview: "".into(),
            },
            AgentEvent::Action {
                tool: "read".into(),
                preview: "".into(),
            },
        ];
        let s = RunStats::from_events(&events);
        assert_eq!(s.longest_repeat, 4);
        assert!(s.lessons().iter().any(|l| l.contains("loop")));
    }

    #[test]
    fn lessons_fire_on_problem_patterns() {
        let s = RunStats {
            scopes_blocked: 2,
            tools_failed: 8,
            tool_calls: 10,
            test_runs_failed: 1,
            cache_hits: 0,
            cache_misses: 100,
            ..Default::default()
        };
        let lessons = s.lessons();
        assert!(lessons.iter().any(|l| l.contains("scope")));
        assert!(lessons.iter().any(|l| l.contains("tool calls failed")));
        assert!(lessons.iter().any(|l| l.contains("test run")));
        assert!(lessons.iter().any(|l| l.contains("cache")));
    }

    #[test]
    fn lessons_empty_for_clean_run() {
        let s = RunStats {
            tool_calls: 5,
            test_runs: 2,
            cache_hits: 80,
            cache_misses: 20,
            ..Default::default()
        };
        assert!(s.lessons().is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn db_file_has_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let path = dir.path().join("traj.db");
        let l = TrajectoryLog::open(&path).await.unwrap();
        l.start_run("r", "p", "m", 0).await.unwrap();
        l.close().await;

        let meta = std::fs::metadata(&path).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[tokio::test]
    async fn close_is_idempotent() {
        let dir = tempdir().unwrap();
        let l = log(dir.path()).await;
        l.close().await;
        l.close().await;
    }
}
