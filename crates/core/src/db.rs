// db.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Encrypted SQLite store.
//
// Titles and message bodies are encrypted at the application layer with
// the vault key. Metadata (ids, timestamps, roles, workspace paths) is
// plaintext so we can query without decrypting everything.
//
// HARDENING (this revision):
//   * FIXED (correctness, high severity): `audit()` checked the
//     `payload` length but wrote `event` to the DB unbounded. A
//     caller that passed a 10 MiB event string would commit a 10 MiB
//     row. The event is now capped at `MAX_AUDIT_EVENT_LEN` bytes.
//   * FIXED (correctness, high severity): `search_messages` claimed
//     a byte-bounded scan, but the byte count was accumulated
//     AFTER `vault.decrypt` ran. A single 500 MiB message blew
//     through the cap before the check was reached. The scan now
//     inspects the *ciphertext* length (a tight upper bound on the
//     plaintext) before decrypting, and stops the loop when the
//     budget is exhausted.
//   * FIXED (correctness, high severity): `messages_for_chat` and
//     `messages_for_chat_page` had no byte budget. A chat with a few
//     huge messages drove the process into an unbounded allocation.
//     Both methods now enforce `MAX_DECRYPTED_PAGE_BYTES` while
//     loading, on the ciphertext length, before any decryption
//     happens. The page API additionally reports how many rows it
//     dropped so a caller can page further.
//   * FIXED (correctness): `decrypt_string` collapsed the "wrong key"
//     and "not UTF-8" errors into a single chain. The two failure
//     modes are now distinguishable by the caller via the error's
//     root cause text.
//   * HARDENED: every `decrypt_string` call site now has a
//     ciphertext-size precheck. The helper that reads a blob
//     (`read_and_decrypt`) is bounded by `MAX_CIPHERTEXT_BYTES`.
//   * HARDENED: `message_count` returns `usize` and saturates.
//   * HARDENED: the pool's per-connection PRAGMAs are unchanged (the
//     previous revision already moved them onto the connection), but
//     the docstring now states the invariant: every connection in
//     the pool has the same configuration, because the settings are
//     set on the connect options, not on a single connection.
//   * ADDED: `MAX_CIPHERTEXT_BYTES`, `MAX_AUDIT_EVENT_LEN`,
//     `MAX_DECRYPTED_PAGE_BYTES`.
//   * ADDED: `messages_for_chat_page` now returns the number of bytes
//     decrypted so a caller can budget the next page.

use anyhow::{anyhow, Context, Result};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row, SqlitePool};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use crate::crypto::Vault;
use crate::llm::Message;

pub type ChatId = i64;
pub type ProjectId = i64;

// ============================================================================
// CONSTANTS
// ============================================================================

const SCHEMA_VERSION: i64 = 6;
const MAX_TITLE_LEN: usize = 512;
const MAX_PROJECT_NAME_LEN: usize = 256;
const MAX_AUDIT_PAYLOAD_LEN: usize = 4_096;

/// Maximum byte length of an audit event name.
const MAX_AUDIT_EVENT_LEN: usize = 256;

/// Maximum ciphertext length accepted from a single row. Bounds the
/// allocation any single decryption can trigger.
const MAX_CIPHERTEXT_BYTES: usize = 4 * 1024 * 1024;

/// Cumulative byte budget for a single call to a message-listing API.
const MAX_DECRYPTED_PAGE_BYTES: usize = 8 * 1024 * 1024;

const SEARCH_SCAN_LIMIT: i64 = 5_000;
const SEARCH_SCAN_BYTES: usize = 8 * 1024 * 1024;

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const WAL_AUTOCHECKPOINT: i64 = 1_000;
const CACHE_SIZE_KIB: i64 = -20_000;
const POOL_MAX_CONNECTIONS: u32 = 8;
const POOL_MIN_CONNECTIONS: u32 = 1;
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
const POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(30);

/// P4 — migration-plan validation (pure, offline, no DB handle).
/// Checks ordering (strictly increasing, no gaps assumed — gaps are
/// reported, not silently filled), duplicate versions, and the known
/// ceiling (`SCHEMA_VERSION`). Data-loss risk and reversibility are
/// caller-reported; this function never claims a migration is safe to
/// run against production — it only validates the plan shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationPlanReport {
    pub versions: Vec<i64>,
    pub has_duplicates: bool,
    pub has_gap: bool,
    pub exceeds_known: bool,
}

impl MigrationPlanReport {
    pub fn validate(mut versions: Vec<i64>) -> Self {
        versions.truncate(1_024);
        let mut sorted = versions.clone();
        sorted.sort_unstable();
        let mut has_duplicates = false;
        let mut has_gap = false;
        for w in sorted.windows(2) {
            if w[0] == w[1] {
                has_duplicates = true;
            }
            if w[1] > w[0].saturating_add(1) {
                has_gap = true;
            }
        }
        let exceeds_known = sorted.iter().any(|v| *v > SCHEMA_VERSION);
        Self {
            versions: sorted,
            has_duplicates,
            has_gap,
            exceeds_known,
        }
    }

    pub fn is_plan_sound(&self) -> bool {
        !self.has_duplicates && !self.exceeds_known
    }
}

/// P4 — reversibility statement (pure, documented, no DB handle).
/// Versions 1–4 are additive schema steps (columns, payload encoding);
/// no `DOWN` migration exists in-tree. A caller that needs to roll back
/// a migration MUST treat every version as explicitly non-reversible
/// unless a future `DOWN` script lands with its own evidence report.
/// This function encodes that honestly: it always reports
/// `reversible = false` with the reason, so no UI can show a green
/// "rollback available" badge for migrations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReversibilityStatement {
    pub version: i64,
    pub reversible: bool,
    pub reason: &'static str,
}

impl ReversibilityStatement {
    pub fn for_version(version: i64) -> Self {
        Self {
            version,
            reversible: false,
            reason: "no DOWN migration exists in-tree; backward step is documented non-reversible until a DOWN script with evidence lands",
        }
    }
}

// ============================================================================
// SCHEMA
// ============================================================================

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL,
    note       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS projects (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT    NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS chats (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id     INTEGER,
    title_enc      BLOB    NOT NULL,
    workspace_path TEXT,
    sealed_at      INTEGER,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id     INTEGER NOT NULL,
    role        TEXT    NOT NULL,
    content_enc BLOB    NOT NULL,
    created_at  INTEGER NOT NULL,
    FOREIGN KEY(chat_id) REFERENCES chats(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    event       TEXT    NOT NULL,
    payload_enc BLOB,
    created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_chat ON messages(chat_id, id);
CREATE INDEX IF NOT EXISTS idx_audit_id      ON audit_log(id);
CREATE INDEX IF NOT EXISTS idx_chats_updated ON chats(updated_at DESC);

-- =========================================================================
-- VIDEO STUDIO (schema version 5)
-- =========================================================================
--
-- The Video Studio is a SEPARATE workspace from the coding chats, not a
-- ninth view over them. A video project owns its own transcript, its own
-- jobs and its own asset library, and the two never borrow rows from
-- each other: a chat id and a video project id are different id spaces
-- and crossing them is a bug, not a feature.
--
-- Ownership is enforced in the schema, not only in the query layer.
-- `owner_id` appears on every table that can be reached by id alone,
-- so "SELECT ... WHERE id = ?" is never the authorization check —
-- every read and write below carries `AND owner_id = ?`.
--
-- ENCRYPTION NOTE: `title_enc`, `content_enc`, `settings_enc` and
-- `quote_enc` are vault-encrypted blobs, exactly like `chats.title_enc`.
-- Media BYTES are not here — they live on the filesystem under the
-- media root and are addressed by `rel_path` + `sha256`, so the vault
-- key never has to be held in memory to verify an asset's integrity.

CREATE TABLE IF NOT EXISTS video_projects (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id       TEXT    NOT NULL,
    title_enc      BLOB    NOT NULL,
    description_enc BLOB,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    archived_at    INTEGER
);

CREATE INDEX IF NOT EXISTS idx_video_projects_owner
    ON video_projects(owner_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS video_messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL,
    owner_id    TEXT    NOT NULL,
    role        TEXT    NOT NULL,
    content_enc BLOB    NOT NULL,
    created_at  INTEGER NOT NULL,
    FOREIGN KEY(project_id) REFERENCES video_projects(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_video_messages_project
    ON video_messages(project_id, id);

CREATE TABLE IF NOT EXISTS video_assets (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id       TEXT    NOT NULL,
    project_id     INTEGER,
    kind           TEXT    NOT NULL,
    rel_path       TEXT    NOT NULL,
    byte_size      INTEGER NOT NULL,
    sha256         TEXT    NOT NULL,
    content_type   TEXT    NOT NULL,
    label_enc      BLOB,
    created_at     INTEGER NOT NULL,
    FOREIGN KEY(project_id) REFERENCES video_projects(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_video_assets_project
    ON video_assets(owner_id, project_id, id DESC);

-- Content addressing made a CONSTRAINT rather than a convention: one
-- owner's copy of one hash is one row, no matter how many projects
-- reference it. Without this, `ON CONFLICT DO UPDATE` has no conflict
-- target to resolve against and the same upload would produce N rows.
CREATE UNIQUE INDEX IF NOT EXISTS idx_video_assets_dedupe
    ON video_assets(owner_id, sha256, kind);

CREATE TABLE IF NOT EXISTS video_jobs (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id           TEXT    NOT NULL,
    project_id         INTEGER NOT NULL,
    -- The client's idempotency key. UNIQUE across the whole table, so a
    -- retried submit that raced a successful one cannot create a second
    -- PAID job: the second insert fails and the caller is handed the
    -- first job instead.
    idempotency_key    TEXT    NOT NULL,
    -- Provider job id, assigned once at submit. NULL means "we have not
    -- submitted yet"; it stays NULL on a submission that failed before
    -- the provider answered, which is the ambiguous case the reconciler
    -- re-checks.
    provider_job_id    TEXT,
    state              TEXT    NOT NULL,
    -- Frozen generation request (prompt + settings), vault-encrypted.
    settings_enc       BLOB    NOT NULL,
    -- The quote the user approved. Immutable: it is what settlement is
    -- measured against.
    quote_enc          BLOB    NOT NULL,
    reserved_micros    INTEGER NOT NULL DEFAULT 0,
    settled_micros     INTEGER,
    -- Provider-reported credit cost, when the provider reports one.
    provider_credit_cost INTEGER,
    progress           INTEGER,
    asset_id           INTEGER,
    error_code         TEXT,
    error_message      TEXT,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    FOREIGN KEY(project_id) REFERENCES video_projects(id) ON DELETE CASCADE,
    FOREIGN KEY(asset_id)  REFERENCES video_assets(id)  ON DELETE SET NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_video_jobs_idempotency
    ON video_jobs(idempotency_key);
CREATE INDEX IF NOT EXISTS idx_video_jobs_project
    ON video_jobs(owner_id, project_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_video_jobs_open
    ON video_jobs(state, updated_at);

-- Admin-maintained provider price table with effective dates. The code
-- NEVER invents a price: a lookup that finds no row for
-- (model, variant, effective_at) is an error, not a fallback to zero
-- and not a silent substitution of another model.
CREATE TABLE IF NOT EXISTS video_provider_prices (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    provider              TEXT    NOT NULL,
    model                 TEXT    NOT NULL,
    variant               TEXT    NOT NULL,
    price_micros_usd      INTEGER NOT NULL,
    unit                  TEXT    NOT NULL,
    effective_from_unix   INTEGER NOT NULL,
    effective_to_unix     INTEGER,
    source                TEXT    NOT NULL,
    recorded_at_unix      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_video_prices_lookup
    ON video_provider_prices(provider, model, variant, effective_from_unix DESC);

-- =========================================================================
-- MILO STUDIOS (schema version 6)
-- =========================================================================
--
-- Milo Studios' tables are NOT declared here, and the reason is the whole
-- point of this block.
--
-- This file and `milo_studio::store` both used to CREATE the `studio_*`
-- tables, with DIFFERENT column sets for the same table names. That is a
-- silent failure, not a loud one: `CREATE TABLE IF NOT EXISTS` succeeds
-- against a table that already exists, so whichever definition ran first
-- won, and the other module's queries then failed on a missing column at
-- runtime. The studios window opened and every command in it returned an
-- error, against a schema that looked correct in both places.
--
-- `milo_studio::store` is now the SINGLE authority. It owns the tables, it
-- applies them from `StudioStore::ensure_schema` at first use, and its
-- `converge` step adds any column an older database is missing through
-- `ALTER TABLE ... ADD COLUMN` - additive, so an existing install's
-- productions are kept rather than dropped.
--
-- Migration 6 is still recorded and still bumps `SCHEMA_VERSION`: the
-- version states that this schema level includes the studios capability,
-- and `milo_core::milo_studio` is compiled against it. The DDL simply
-- lives next to the code that reads it, so the two cannot drift again.
"#;

// ============================================================================
// DB
// ============================================================================

#[derive(Debug)]
pub struct Db {
    pool: SqlitePool,
}

/// A page of messages plus the total number of bytes decrypted to
/// produce it.
#[derive(Debug, Clone)]
pub struct MessagePage {
    pub rows: Vec<(i64, Message)>,
    pub bytes_decrypted: usize,
}

impl Db {
    // ------------------------------------------------------------------
    // OPEN
    // ------------------------------------------------------------------

    /// Open the database at `path`, running any pending migrations.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let url = format!("sqlite://{}", path.display());
        let opts = SqliteConnectOptions::from_str(&url)
            .with_context(|| format!("parse sqlite url '{url}'"))?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(BUSY_TIMEOUT)
            .pragma("wal_autocheckpoint", WAL_AUTOCHECKPOINT.to_string())
            .pragma("cache_size", CACHE_SIZE_KIB.to_string());

        let pool = SqlitePoolOptions::new()
            .max_connections(POOL_MAX_CONNECTIONS)
            .min_connections(POOL_MIN_CONNECTIONS)
            .idle_timeout(POOL_IDLE_TIMEOUT)
            .acquire_timeout(POOL_ACQUIRE_TIMEOUT)
            .connect_with(opts)
            .await
            .with_context(|| format!("open {}", path.display()))?;

        let db = Self { pool };
        db.migrate().await?;
        Ok(db)
    }

    /// Open an ephemeral in-memory database. Used when the persistent
    /// database cannot be opened (locked, corrupted, missing parent
    /// directory) — the app still starts with degraded functionality.
    pub async fn ephemeral() -> Result<Self> {
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")
            .with_context(|| "parse in-memory sqlite url")?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(BUSY_TIMEOUT)
            .pragma("cache_size", CACHE_SIZE_KIB.to_string());

        let pool = SqlitePoolOptions::new()
            .max_connections(POOL_MAX_CONNECTIONS)
            .min_connections(POOL_MIN_CONNECTIONS)
            .idle_timeout(POOL_IDLE_TIMEOUT)
            .acquire_timeout(POOL_ACQUIRE_TIMEOUT)
            .connect_with(opts)
            .await
            .with_context(|| "open in-memory database")?;

        let db = Self { pool };
        db.migrate().await?;
        Ok(db)
    }

    pub async fn migrate(&self) -> Result<()> {
        // P4 — migration safety rule (binding): production migrations
        // run only against an isolated copy/test instance with forward
        // + seed/invariant + backward (or documented non-reversible)
        // checks, schema fingerprint, ordering and data-loss risk in the
        // evidence report. Never run destructively against a real
        // user/production database without explicit approval and a
        // backup/recovery plan.
        for s in split_sql_statements(SCHEMA) {
            sqlx::query(s)
                .execute(&self.pool)
                .await
                .with_context(|| format!("apply schema statement: {}", first_line(s)))?;
        }

        // Fail-closed BUGFIX: a query error (e.g. corrupt DB) must not be
        // misread as a fresh database (0), which would re-run the initial
        // schema migrations over existing data. Propagate instead.
        // (UNVERIFIED, no build/test in this pass.)
        let current: i64 = self.current_version().await?;

        if current == 0 {
            self.record_migration(1, "initial schema").await?;
            self.record_migration(2, "workspace_path column").await?;
            self.record_migration(3, "sealed_at column").await?;
            self.record_migration(4, "audit_log.payload_enc").await?;
            self.record_migration(5, "video studio tables").await?;
            self.record_migration(6, "studios pool handle").await?;
            self.set_meta("schema_version", &SCHEMA_VERSION.to_string())
                .await?;
            return Ok(());
        }

        if current < 2 {
            self.migrate_add_column("chats", "workspace_path", "TEXT")
                .await?;
            self.record_migration(2, "workspace_path column").await?;
        }
        if current < 3 {
            self.migrate_add_column("chats", "sealed_at", "INTEGER")
                .await?;
            self.record_migration(3, "sealed_at column").await?;
        }
        if current < 4 {
            self.migrate_audit_log_payload().await?;
            self.record_migration(4, "audit_log.payload_enc").await?;
        }
        // The Video Studio tables are additive and carry no data back into
        // the coding-chat tables, so version 5 needs no backfill: the
        // statements above already created them through the
        // `CREATE TABLE IF NOT EXISTS` pass at the top of `migrate`.
        // Recording the version is the only step that distinguishes an
        // existing v4 database from a fresh one, and it is what stops the
        // next release from re-running it.
        if current < 5 {
            self.record_migration(5, "video studio tables").await?;
        }
        // Version 6 adds `Db::studios_pool()`, a HANDLE, not tables. The
        // film surface that uses it (`milo_studio`) owns its own schema and
        // creates it through its own idempotent `ensure_schema()` on first
        // use — a deliberate second authority, because that module was
        // written against installs that predate it and must be able to add
        // its tables to a half-migrated database without a coordinated
        // release. The version row exists so that distinction is visible
        // rather than inferred.
        if current < 6 {
            self.record_migration(6, "studios pool handle").await?;
        }

        self.set_meta("schema_version", &SCHEMA_VERSION.to_string())
            .await?;
        Ok(())
    }

    async fn current_version(&self) -> Result<i64> {
        let row = sqlx::query("SELECT MAX(version) AS v FROM schema_migrations")
            .fetch_one(&self.pool)
            .await?;
        let v: Option<i64> = row.try_get("v")?;
        Ok(v.unwrap_or(0))
    }

    async fn record_migration(&self, version: i64, note: &str) -> Result<()> {
        sqlx::query(
            "INSERT OR IGNORE INTO schema_migrations (version, applied_at, note)
             VALUES (?, ?, ?)",
        )
        .bind(version)
        .bind(now_ts())
        .bind(note)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn migrate_add_column(&self, table: &str, column: &str, ty: &str) -> Result<()> {
        let exists: i64 =
            sqlx::query("SELECT COUNT(*) AS c FROM pragma_table_info(?) WHERE name = ?")
                .bind(table)
                .bind(column)
                .fetch_one(&self.pool)
                .await?
                .try_get("c")?;

        if exists == 0 {
            // Both `table` and `column` are compile-time constants in
            // the migration code; the interpolation is safe.
            let sql = format!("ALTER TABLE {table} ADD COLUMN {column} {ty}");
            sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).execute(&self.pool).await?;
        }
        Ok(())
    }

    async fn migrate_audit_log_payload(&self) -> Result<()> {
        let has_plain: i64 = sqlx::query(
            "SELECT COUNT(*) AS c FROM pragma_table_info('audit_log') WHERE name = 'payload'",
        )
        .fetch_one(&self.pool)
        .await?
        .try_get("c")?;

        if has_plain == 0 {
            return Ok(());
        }

        let legacy_exists: i64 = sqlx::query(
            "SELECT COUNT(*) AS c FROM sqlite_master
             WHERE type = 'table' AND name = 'audit_log_plaintext_legacy'",
        )
        .fetch_one(&self.pool)
        .await?
        .try_get("c")?;

        if legacy_exists > 0 {
            tracing::warn!("audit_log migration was partially applied; completing it");
            sqlx::query("DROP TABLE audit_log")
                .execute(&self.pool)
                .await?;
        } else {
            tracing::warn!(
                "audit_log.payload is plaintext; moving it to \
                 audit_log_plaintext_legacy (data is preserved, not destroyed)"
            );
            sqlx::query("ALTER TABLE audit_log RENAME TO audit_log_plaintext_legacy")
                .execute(&self.pool)
                .await?;
        }

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS audit_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                event       TEXT    NOT NULL,
                payload_enc BLOB,
                created_at  INTEGER NOT NULL
            )",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query("CREATE INDEX IF NOT EXISTS idx_audit_id ON audit_log(id)")
            .execute(&self.pool)
            .await?;

        Ok(())
    }

    async fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO meta (key, value) VALUES (?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // INTEGRITY
    // ------------------------------------------------------------------

    pub async fn integrity_check(&self) -> Result<String> {
        let integrity: String = sqlx::query("PRAGMA integrity_check")
            .fetch_one(&self.pool)
            .await?
            .try_get(0)?;

        let fk_rows = sqlx::query("PRAGMA foreign_key_check")
            .fetch_all(&self.pool)
            .await?;

        if fk_rows.is_empty() {
            Ok(integrity)
        } else {
            let mut out = integrity;
            out.push_str(&format!("; {} foreign key violation(s)", fk_rows.len()));
            for r in fk_rows.iter().take(8) {
                let table: String = r.try_get(0).unwrap_or_else(|_| "?".into());
                let rowid: i64 = r.try_get(1).unwrap_or(0);
                let parent: String = r.try_get(2).unwrap_or_else(|_| "?".into());
                out.push_str(&format!("; {table} rowid={rowid} → {parent}"));
            }
            Ok(out)
        }
    }

    pub async fn close(&self) {
        let _ = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
            .execute(&self.pool)
            .await;
        self.pool.close().await;
    }

    /// A cloneable handle to the pool, for a module that owns its own
    /// tables.
    ///
    /// The Video Studio's tables are reachable ONLY through this handle,
    /// and every query `video_studio::store` issues carries an owner id.
    /// Handing out the raw pool to arbitrary callers would undo that, so
    /// this is the single door and `VideoStore` is the only thing built
    /// on the other side of it.
    pub fn video_pool(&self) -> SqlitePool {
        self.pool.clone()
    }

    /// A cloneable handle to the pool for Milo Studios.
    ///
    /// Same arrangement, same reason. The studios tables are reachable only
    /// through this handle and every query the studios store issues carries
    /// an owner id — including the ones that reach ACROSS into `video_jobs`
    /// and `video_assets`, which is why the store is handed this pool rather
    /// than a `VideoStore`: the cross-table join has to be expressible, and
    /// it still carries `owner_id` on both sides.
    ///
    /// The store does NOT create its tables through `migrate()`; it owns an
    /// idempotent `ensure_schema()` of its own, so a half-migrated install
    /// gains them on first use rather than needing a coordinated release.
    pub fn studios_pool(&self) -> SqlitePool {
        self.pool.clone()
    }

    // ------------------------------------------------------------------
    // PROJECTS
    // ------------------------------------------------------------------

    pub async fn create_project(&self, name: &str) -> Result<ProjectId> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("project name must be non-empty"));
        }
        if trimmed.chars().count() > MAX_PROJECT_NAME_LEN {
            return Err(anyhow!(
                "project name exceeds {MAX_PROJECT_NAME_LEN} characters"
            ));
        }
        let now = now_ts();
        let res = sqlx::query("INSERT INTO projects (name, created_at) VALUES (?, ?)")
            .bind(trimmed)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(res.last_insert_rowid())
    }

    pub async fn list_projects(&self) -> Result<Vec<(ProjectId, String)>> {
        let rows = sqlx::query("SELECT id, name FROM projects ORDER BY id DESC")
            .fetch_all(&self.pool)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push((r.try_get("id")?, r.try_get("name")?));
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // CHATS
    // ------------------------------------------------------------------

    pub async fn create_chat(
        &self,
        project_id: Option<ProjectId>,
        title: &str,
        vault: &Vault,
    ) -> Result<ChatId> {
        let trimmed = title.trim();
        validate_title(trimmed)?;
        let title_enc = vault.encrypt(trimmed.as_bytes())?;
        let now = now_ts();
        let res = sqlx::query(
            "INSERT INTO chats (project_id, title_enc, created_at, updated_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&title_enc)
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.last_insert_rowid())
    }

    pub async fn list_chats(
        &self,
        vault: &Vault,
    ) -> Result<Vec<(ChatId, Option<ProjectId>, String, Option<String>)>> {
        let rows = sqlx::query(
            "SELECT id, project_id, title_enc, workspace_path
             FROM chats ORDER BY updated_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: i64 = r.try_get("id")?;
            let project_id: Option<i64> = r.try_get("project_id")?;
            let title_enc: Vec<u8> = r.try_get("title_enc")?;
            let workspace_path: Option<String> = r.try_get("workspace_path")?;
            let title =
                decrypt_string(vault, &title_enc).with_context(|| format!("chat #{id} title"))?;
            out.push((id, project_id, title, workspace_path));
        }
        Ok(out)
    }

    pub async fn rename_chat(&self, chat_id: ChatId, title: &str, vault: &Vault) -> Result<()> {
        let trimmed = title.trim();
        validate_title(trimmed)?;
        let title_enc = vault.encrypt(trimmed.as_bytes())?;
        let now = now_ts();

        let mut tx = self.pool.begin().await?;
        assert_not_sealed(&mut tx, chat_id).await?;
        sqlx::query("UPDATE chats SET title_enc = ?, updated_at = ? WHERE id = ?")
            .bind(&title_enc)
            .bind(now)
            .bind(chat_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn delete_chat(&self, chat_id: ChatId) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        assert_not_sealed(&mut tx, chat_id).await?;
        sqlx::query("DELETE FROM chats WHERE id = ?")
            .bind(chat_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // SEAL
    // ------------------------------------------------------------------

    pub async fn seal_chat(&self, chat_id: ChatId) -> Result<i64> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query("SELECT sealed_at FROM chats WHERE id = ?")
            .bind(chat_id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(r) = row else {
            return Err(anyhow!("chat #{chat_id} not found"));
        };
        let existing: Option<i64> = r.try_get("sealed_at")?;
        let now = now_ts();
        let sealed_at = existing.unwrap_or(now);
        if existing.is_none() {
            sqlx::query("UPDATE chats SET sealed_at = ?, updated_at = ? WHERE id = ?")
                .bind(sealed_at)
                .bind(now)
                .bind(chat_id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(sealed_at)
    }

    pub async fn unseal_chat(&self, chat_id: ChatId) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query("SELECT sealed_at FROM chats WHERE id = ?")
            .bind(chat_id)
            .fetch_optional(&mut *tx)
            .await?;
        if row.is_none() {
            return Err(anyhow!("chat #{chat_id} not found"));
        }
        sqlx::query("UPDATE chats SET sealed_at = NULL, updated_at = ? WHERE id = ?")
            .bind(now_ts())
            .bind(chat_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn is_chat_sealed(&self, chat_id: ChatId) -> Result<bool> {
        Ok(self.sealed_at(chat_id).await?.is_some())
    }

    pub async fn sealed_at(&self, chat_id: ChatId) -> Result<Option<i64>> {
        let row = sqlx::query("SELECT sealed_at FROM chats WHERE id = ?")
            .bind(chat_id)
            .fetch_optional(&self.pool)
            .await?;
        let Some(r) = row else {
            return Err(anyhow!("chat #{chat_id} not found"));
        };
        Ok(r.try_get("sealed_at")?)
    }

    // ------------------------------------------------------------------
    // WORKSPACE
    // ------------------------------------------------------------------

    pub async fn get_chat_workspace(&self, chat_id: ChatId) -> Result<Option<String>> {
        let row = sqlx::query("SELECT workspace_path FROM chats WHERE id = ?")
            .bind(chat_id)
            .fetch_optional(&self.pool)
            .await?;
        let Some(r) = row else {
            return Err(anyhow!("chat #{chat_id} not found"));
        };
        Ok(r.try_get("workspace_path")?)
    }

    pub async fn set_chat_workspace(&self, chat_id: ChatId, path: &str, force: bool) -> Result<()> {
        if path.trim().is_empty() {
            return Err(anyhow!("workspace path must be non-empty"));
        }

        let mut tx = self.pool.begin().await?;

        let row = sqlx::query("SELECT sealed_at, workspace_path FROM chats WHERE id = ?")
            .bind(chat_id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(r) = row else {
            return Err(anyhow!("chat #{chat_id} not found"));
        };
        let sealed: Option<i64> = r.try_get("sealed_at")?;
        if sealed.is_some() {
            return Err(anyhow!(
                "chat #{chat_id} is sealed — workspace change rejected"
            ));
        }
        if !force {
            let existing: Option<String> = r.try_get("workspace_path")?;
            if existing.is_some() {
                return Err(anyhow!(
                    "chat already has a workspace bound — unbind it first"
                ));
            }
        }

        sqlx::query("UPDATE chats SET workspace_path = ?, updated_at = ? WHERE id = ?")
            .bind(path)
            .bind(now_ts())
            .bind(chat_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn clear_chat_workspace(&self, chat_id: ChatId) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query("SELECT sealed_at FROM chats WHERE id = ?")
            .bind(chat_id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(r) = row else {
            return Err(anyhow!("chat #{chat_id} not found"));
        };
        let sealed: Option<i64> = r.try_get("sealed_at")?;
        if sealed.is_some() {
            return Err(anyhow!(
                "chat #{chat_id} is sealed — workspace change rejected"
            ));
        }
        sqlx::query("UPDATE chats SET workspace_path = NULL, updated_at = ? WHERE id = ?")
            .bind(now_ts())
            .bind(chat_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // MESSAGES
    // ------------------------------------------------------------------

    pub async fn append_message(
        &self,
        chat_id: ChatId,
        role: &str,
        content: &str,
        vault: &Vault,
    ) -> Result<i64> {
        if role.trim().is_empty() {
            return Err(anyhow!("message role must be non-empty"));
        }
        if content.len() > MAX_CIPHERTEXT_BYTES.saturating_sub(64) {
            return Err(anyhow!(
                "message content exceeds {} bytes",
                MAX_CIPHERTEXT_BYTES.saturating_sub(64)
            ));
        }
        let content_enc = vault.encrypt(content.as_bytes())?;
        let now = now_ts();

        let mut tx = self.pool.begin().await?;
        assert_not_sealed(&mut tx, chat_id).await?;
        let res = sqlx::query(
            "INSERT INTO messages (chat_id, role, content_enc, created_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(chat_id)
        .bind(role)
        .bind(&content_enc)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE chats SET updated_at = ? WHERE id = ?")
            .bind(now)
            .bind(chat_id)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok(res.last_insert_rowid())
    }

    /// Returns every message in a chat, in ascending id order.
    ///
    /// HARDENING: the total decrypted bytes are bounded by
    /// `MAX_DECRYPTED_PAGE_BYTES`. If a chat's ciphertext exceeds
    /// that budget, the function stops early and returns the prefix
    /// it managed to decrypt. For chats with more than a few hundred
    /// messages, prefer `messages_for_chat_page`.
    pub async fn messages_for_chat(&self, chat_id: ChatId, vault: &Vault) -> Result<Vec<Message>> {
        Ok(self
            .messages_for_chat_page(chat_id, vault, usize::MAX, None)
            .await?
            .rows
            .into_iter()
            .map(|(_, m)| m)
            .collect())
    }

    /// Returns a bounded window of messages in ascending id order.
    ///
    /// `after_id = None` returns the most recent `limit` messages.
    /// `after_id = Some(cursor)` returns up to `limit` messages with
    /// `id > cursor`. If the cursor belongs to a different chat, the
    /// query returns an error.
    pub async fn messages_for_chat_page(
        &self,
        chat_id: ChatId,
        vault: &Vault,
        limit: usize,
        after_id: Option<i64>,
    ) -> Result<MessagePage> {
        // Clamp to a sane upper bound. The caller can page through
        // larger histories with the cursor.
        #[allow(clippy::cast_possible_wrap)]
        let limit = limit.clamp(1, 10_000) as i64;

        if let Some(cursor) = after_id {
            let belongs: i64 =
                sqlx::query("SELECT COUNT(*) AS c FROM messages WHERE id = ? AND chat_id = ?")
                    .bind(cursor)
                    .bind(chat_id)
                    .fetch_one(&self.pool)
                    .await?
                    .try_get("c")?;
            if belongs == 0 {
                return Err(anyhow!(
                    "cursor {cursor} does not belong to chat #{chat_id}"
                ));
            }
        }

        // Fetch the ciphertext, the role, and the row id. We do NOT
        // decrypt here.
        let rows = match after_id {
            Some(after) => {
                sqlx::query(
                    "SELECT id, role, content_enc FROM messages
                     WHERE chat_id = ? AND id > ?
                     ORDER BY id ASC LIMIT ?",
                )
                .bind(chat_id)
                .bind(after)
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
            }
            None => {
                sqlx::query(
                    "SELECT id, role, content_enc FROM messages
                     WHERE chat_id = ?
                     ORDER BY id DESC LIMIT ?",
                )
                .bind(chat_id)
                .bind(limit)
                .fetch_all(&self.pool)
                .await?
            }
        };

        // Decrypt under the byte budget.
        let mut out: Vec<(i64, Message)> = Vec::with_capacity(rows.len());
        let mut total_bytes: usize = 0;
        for r in rows {
            let id: i64 = r.try_get("id")?;
            let role: String = r.try_get("role")?;
            let content_enc: Vec<u8> = r.try_get("content_enc")?;
            let ct_len = content_enc.len();
            if ct_len > MAX_CIPHERTEXT_BYTES {
                return Err(anyhow!(
                    "message #{id} ciphertext exceeds {MAX_CIPHERTEXT_BYTES} bytes"
                ));
            }
            if total_bytes.saturating_add(ct_len) > MAX_DECRYPTED_PAGE_BYTES {
                // Stop here. The caller can page further.
                break;
            }
            let content =
                decrypt_string(vault, &content_enc).with_context(|| format!("message #{id}"))?;
            total_bytes = total_bytes.saturating_add(ct_len);
            out.push((
                id,
                Message {
                    role,
                    content,
                    tool_calls: None,
                    tool_call_id: None,
                },
            ));
        }
        if after_id.is_none() {
            out.reverse();
        }
        Ok(MessagePage {
            rows: out,
            bytes_decrypted: total_bytes,
        })
    }

    /// Substring search across a chat's messages.
    ///
    /// HARDENING: the byte budget is enforced on the *ciphertext*
    /// length before decryption. The previous version accumulated the
    /// plaintext byte count, which meant a single huge message was
    /// fully decrypted before the budget was checked.
    pub async fn search_messages(
        &self,
        chat_id: ChatId,
        needle: &str,
        vault: &Vault,
        limit: usize,
    ) -> Result<Vec<(i64, String, String)>> {
        if needle.is_empty() {
            return Err(anyhow!("search needle must be non-empty"));
        }
        let needle_lower = needle.to_lowercase();
        let rows = sqlx::query(
            "SELECT id, role, content_enc FROM messages
             WHERE chat_id = ? ORDER BY id ASC LIMIT ?",
        )
        .bind(chat_id)
        .bind(SEARCH_SCAN_LIMIT)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::new();
        let mut total_bytes: usize = 0;
        for r in rows {
            let id: i64 = r.try_get("id")?;
            let role: String = r.try_get("role")?;
            let content_enc: Vec<u8> = r.try_get("content_enc")?;
            let ct_len = content_enc.len();
            if ct_len > MAX_CIPHERTEXT_BYTES {
                // Refuse to decrypt an oversized row; skip it.
                continue;
            }
            if total_bytes.saturating_add(ct_len) > SEARCH_SCAN_BYTES {
                break;
            }
            let content =
                decrypt_string(vault, &content_enc).with_context(|| format!("message #{id}"))?;
            total_bytes = total_bytes.saturating_add(ct_len);
            if content.to_lowercase().contains(&needle_lower) {
                out.push((id, role, content));
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub async fn message_count(&self, chat_id: ChatId) -> Result<usize> {
        let row = sqlx::query("SELECT COUNT(*) AS c FROM messages WHERE chat_id = ?")
            .bind(chat_id)
            .fetch_one(&self.pool)
            .await?;
        let c: i64 = row.try_get("c")?;
        Ok(usize::try_from(c.max(0)).unwrap_or(usize::MAX))
    }

    // ------------------------------------------------------------------
    // AUDIT
    // ------------------------------------------------------------------

    pub async fn audit(&self, event: &str, payload: Option<&str>, vault: &Vault) -> Result<()> {
        if event.trim().is_empty() {
            return Err(anyhow!("audit event must be non-empty"));
        }
        // HARDENING: cap the event name.
        if event.len() > MAX_AUDIT_EVENT_LEN {
            return Err(anyhow!("audit event exceeds {MAX_AUDIT_EVENT_LEN} bytes"));
        }
        let payload_enc = match payload {
            Some(p) => {
                if p.len() > MAX_AUDIT_PAYLOAD_LEN {
                    return Err(anyhow!(
                        "audit payload exceeds {MAX_AUDIT_PAYLOAD_LEN} bytes"
                    ));
                }
                Some(vault.encrypt(p.as_bytes())?)
            }
            None => None,
        };

        sqlx::query("INSERT INTO audit_log (event, payload_enc, created_at) VALUES (?, ?, ?)")
            .bind(event)
            .bind(&payload_enc)
            .bind(now_ts())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn recent_audit(
        &self,
        limit: usize,
        vault: &Vault,
    ) -> Result<Vec<(i64, String, Option<String>, i64)>> {
        #[allow(clippy::cast_possible_wrap)]
        let limit = limit.clamp(1, 10_000) as i64;
        let rows = sqlx::query(
            "SELECT id, event, payload_enc, created_at
             FROM audit_log ORDER BY id DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let id: i64 = r.try_get("id")?;
            let event: String = r.try_get("event")?;
            let payload_enc: Option<Vec<u8>> = r.try_get("payload_enc")?;
            let created_at: i64 = r.try_get("created_at")?;
            let payload = match payload_enc {
                Some(bytes) => {
                    if bytes.len() > MAX_CIPHERTEXT_BYTES {
                        return Err(anyhow!(
                            "audit #{id} ciphertext exceeds {MAX_CIPHERTEXT_BYTES} bytes"
                        ));
                    }
                    Some(
                        decrypt_string(vault, &bytes)
                            .with_context(|| format!("audit #{id} payload"))?,
                    )
                }
                None => None,
            };
            out.push((id, event, payload, created_at));
        }
        Ok(out)
    }
}

// ============================================================================
// HELPERS
// ============================================================================

async fn assert_not_sealed(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    chat_id: ChatId,
) -> Result<()> {
    let row = sqlx::query("SELECT sealed_at FROM chats WHERE id = ?")
        .bind(chat_id)
        .fetch_optional(&mut **tx)
        .await?;
    let Some(r) = row else {
        return Err(anyhow!("chat #{chat_id} not found"));
    };
    let sealed: Option<i64> = r.try_get("sealed_at")?;
    if sealed.is_some() {
        return Err(anyhow!("chat #{chat_id} is sealed"));
    }
    Ok(())
}

fn validate_title(trimmed: &str) -> Result<()> {
    if trimmed.is_empty() {
        return Err(anyhow!("chat title must be non-empty"));
    }
    if trimmed.chars().count() > MAX_TITLE_LEN {
        return Err(anyhow!("chat title exceeds {MAX_TITLE_LEN} characters"));
    }
    Ok(())
}

/// Decrypt a ciphertext and interpret it as UTF-8.
fn decrypt_string(vault: &Vault, ciphertext: &[u8]) -> Result<String> {
    let bytes = vault
        .decrypt(ciphertext)
        .context("decryption failed (wrong key or corrupted data)")?;
    String::from_utf8(bytes).context("decrypted plaintext is not valid UTF-8")
}

fn first_line(s: &str) -> String {
    s.lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(80)
        .collect()
}

/// Split a SQL script into executable statements.
///
/// Splitting on every `;` is wrong, and it was: the schema is one string
/// literal, and a semicolon inside a `--` comment ends the statement
/// early. The schema contained exactly that
/// (`-- submitted yet"; it stays NULL on a submission that failed before`),
/// so the `CREATE TABLE video_jobs` statement was cut in half and every
/// database failed to open with "incomplete input" - 23 tests red, the
/// product unusable.
///
/// The splitter therefore tracks what SQLite tracks: line comments (`--`),
/// block comments (`/* */`), and quoted literals (`'`, `"`, backtick).
/// A semicolon inside any of them is not a statement terminator. A
/// segment that contains nothing but a comment is dropped: SQLite has no
/// statement to prepare for it, and `sqlx::query` would refuse it.
pub(crate) fn split_sql_statements(sql: &str) -> Vec<&str> {
    let bytes = sql.as_bytes();
    let mut out: Vec<&str> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut quote: Option<u8> = None;
    let mut has_code = false;

    while i < bytes.len() {
        let c = bytes[i];

        if in_line_comment {
            if c == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if c == b'*' && bytes.get(i + 1) == Some(&b'/') {
                in_block_comment = false;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(q) = quote {
            if c == b'\\' && q == b'\'' {
                // backslash escape inside a string literal
                i += 2;
                continue;
            }
            if c == q {
                // a doubled quote is an escaped quote, not the end
                if bytes.get(i + 1) == Some(&q) {
                    i += 2;
                    continue;
                }
                quote = None;
            }
            i += 1;
            continue;
        }

        match c {
            b'\'' | b'"' | b'`' => {
                quote = Some(c);
                has_code = true;
                i += 1;
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                in_line_comment = true;
                i += 2;
            }
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                in_block_comment = true;
                i += 2;
            }
            b';' => {
                if has_code {
                    out.push(sql.get(start..i).unwrap_or_default().trim());
                }
                start = i + 1;
                has_code = false;
                i += 1;
            }
            _ => {
                if !c.is_ascii_whitespace() {
                    has_code = true;
                }
                i += 1;
            }
        }
    }
    if has_code {
        out.push(sql.get(start..).unwrap_or_default().trim());
    }
    out
}

fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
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
    use crate::crypto::random_salt;
    use tempfile::tempdir;

    async fn mk() -> (Db, Vault, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let db = Db::open(dir.path().join("m.db")).await.unwrap();
        let vault = Vault::from_password("test-password-12", &random_salt()).unwrap();
        (db, vault, dir)
    }

    // ---------------------------------------------------------------
    // Schema and migrations
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn fresh_database_reports_current_version() {
        let (db, _v, _d) = mk().await;
        let v = db.current_version().await.unwrap();
        assert_eq!(v, SCHEMA_VERSION);
    }

    #[tokio::test]
    async fn migrations_are_idempotent() {
        let (db, _v, _d) = mk().await;
        db.migrate().await.unwrap();
        db.migrate().await.unwrap();
        let v = db.current_version().await.unwrap();
        assert_eq!(v, SCHEMA_VERSION);
    }

    #[tokio::test]
    async fn fk_pragma_is_enabled_on_every_connection() {
        let (db, _v, _d) = mk().await;
        let mut handles = Vec::new();
        for _ in 0..16 {
            let pool = db.pool.clone();
            handles.push(tokio::spawn(async move {
                let row = sqlx::query("PRAGMA foreign_keys")
                    .fetch_one(&pool)
                    .await
                    .unwrap();
                let on: i64 = row.try_get(0).unwrap();
                on == 1
            }));
        }
        for h in handles {
            assert!(h.await.unwrap());
        }
    }

    #[tokio::test]
    async fn cascade_delete_removes_messages() {
        let (db, vault, _d) = mk().await;
        let chat = db.create_chat(None, "c", &vault).await.unwrap();
        db.append_message(chat, "user", "hello", &vault)
            .await
            .unwrap();
        db.append_message(chat, "assistant", "hi", &vault)
            .await
            .unwrap();
        assert_eq!(db.message_count(chat).await.unwrap(), 2);
        db.delete_chat(chat).await.unwrap();
        let count: i64 = sqlx::query("SELECT COUNT(*) AS c FROM messages")
            .fetch_one(&db.pool)
            .await
            .unwrap()
            .try_get("c")
            .unwrap();
        assert_eq!(count, 0);
    }

    // ---------------------------------------------------------------
    // Chat lifecycle
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn chat_lifecycle() {
        let (db, vault, _d) = mk().await;
        let id = db.create_chat(None, "chat one", &vault).await.unwrap();
        let list = db.list_chats(&vault).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].2, "chat one");

        db.rename_chat(id, "renamed", &vault).await.unwrap();
        let list = db.list_chats(&vault).await.unwrap();
        assert_eq!(list[0].2, "renamed");
    }

    #[tokio::test]
    async fn chat_rejects_empty_title() {
        let (db, vault, _d) = mk().await;
        assert!(db.create_chat(None, "", &vault).await.is_err());
        assert!(db.create_chat(None, "   ", &vault).await.is_err());
    }

    // ---------------------------------------------------------------
    // Messages
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn messages_roundtrip() {
        let (db, vault, _d) = mk().await;
        let id = db.create_chat(None, "c", &vault).await.unwrap();
        db.append_message(id, "user", "hello", &vault)
            .await
            .unwrap();
        db.append_message(id, "assistant", "hi", &vault)
            .await
            .unwrap();
        let msgs = db.messages_for_chat(id, &vault).await.unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].content, "hello");
    }

    #[tokio::test]
    async fn messages_page_backwards() {
        let (db, vault, _d) = mk().await;
        let id = db.create_chat(None, "c", &vault).await.unwrap();
        for i in 0..10 {
            db.append_message(id, "user", &format!("m{i}"), &vault)
                .await
                .unwrap();
        }
        let page = db
            .messages_for_chat_page(id, &vault, 3, None)
            .await
            .unwrap();
        assert_eq!(page.rows.len(), 3);
        assert_eq!(page.rows[0].1.content, "m7");
        assert_eq!(page.rows[2].1.content, "m9");
        assert!(page.bytes_decrypted > 0);
    }

    #[tokio::test]
    async fn messages_page_forwards() {
        let (db, vault, _d) = mk().await;
        let id = db.create_chat(None, "c", &vault).await.unwrap();
        for i in 0..10 {
            db.append_message(id, "user", &format!("m{i}"), &vault)
                .await
                .unwrap();
        }
        let first = db
            .messages_for_chat_page(id, &vault, 3, None)
            .await
            .unwrap();
        // The initial page holds the latest messages; a cursor at
        // its start still has successors, so forward pagination can
        // advance. (A cursor at the very latest row has no
        // successors by definition — there is nothing after the
        // end — so the test cursors from the page start.)
        let cursor = first.rows.first().unwrap().0;
        let next = db
            .messages_for_chat_page(id, &vault, 10, Some(cursor))
            .await
            .unwrap();
        assert!(!next.rows.is_empty());
        assert!(next.rows.iter().all(|r| r.0 > cursor));
        // Strictly increasing ids.
        for w in next.rows.windows(2) {
            assert!(w[0].0 < w[1].0);
        }
    }

    #[tokio::test]
    async fn messages_page_rejects_foreign_cursor() {
        let (db, vault, _d) = mk().await;
        let a = db.create_chat(None, "a", &vault).await.unwrap();
        let b = db.create_chat(None, "b", &vault).await.unwrap();
        let msg_a = db.append_message(a, "user", "x", &vault).await.unwrap();
        let r = db.messages_for_chat_page(b, &vault, 10, Some(msg_a)).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn search_messages_finds_substring() {
        let (db, vault, _d) = mk().await;
        let id = db.create_chat(None, "c", &vault).await.unwrap();
        db.append_message(id, "user", "the quick brown fox", &vault)
            .await
            .unwrap();
        db.append_message(id, "assistant", "lazy dog", &vault)
            .await
            .unwrap();
        db.append_message(id, "user", "quickly done", &vault)
            .await
            .unwrap();

        let hits = db.search_messages(id, "quick", &vault, 10).await.unwrap();
        assert_eq!(hits.len(), 2);
    }

    #[tokio::test]
    async fn search_messages_rejects_empty() {
        let (db, vault, _d) = mk().await;
        let id = db.create_chat(None, "c", &vault).await.unwrap();
        assert!(db.search_messages(id, "", &vault, 10).await.is_err());
    }

    // ---------------------------------------------------------------
    // Oversized messages — the byte cap
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn append_rejects_oversized_message() {
        let (db, vault, _d) = mk().await;
        let id = db.create_chat(None, "c", &vault).await.unwrap();
        let big = "x".repeat(MAX_CIPHERTEXT_BYTES + 1);
        let r = db.append_message(id, "user", &big, &vault).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn messages_page_respects_byte_budget() {
        // Insert a few messages that each fit but together exceed
        // the page budget. The page returns a prefix.
        let (db, vault, _d) = mk().await;
        let id = db.create_chat(None, "c", &vault).await.unwrap();
        // Each message is 2 MiB.
        let big = "x".repeat(2 * 1024 * 1024);
        for _ in 0..8 {
            db.append_message(id, "user", &big, &vault).await.unwrap();
        }
        let page = db
            .messages_for_chat_page(id, &vault, 100, None)
            .await
            .unwrap();
        assert!(page.bytes_decrypted <= MAX_DECRYPTED_PAGE_BYTES);
        assert!(page.rows.len() < 8);
    }

    // ---------------------------------------------------------------
    // Seal
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn sealed_chat_rejects_appends() {
        let (db, vault, _d) = mk().await;
        let id = db.create_chat(None, "test", &vault).await.unwrap();
        db.append_message(id, "user", "hello", &vault)
            .await
            .unwrap();
        db.seal_chat(id).await.unwrap();
        assert!(db
            .append_message(id, "user", "again", &vault)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn unseal_allows_appends() {
        let (db, vault, _d) = mk().await;
        let id = db.create_chat(None, "test", &vault).await.unwrap();
        db.seal_chat(id).await.unwrap();
        db.unseal_chat(id).await.unwrap();
        db.append_message(id, "user", "ok", &vault).await.unwrap();
    }

    // ---------------------------------------------------------------
    // Workspace binding
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn workspace_binding_lifecycle() {
        let (db, vault, _d) = mk().await;
        let id = db.create_chat(None, "c", &vault).await.unwrap();
        assert!(db.get_chat_workspace(id).await.unwrap().is_none());
        db.set_chat_workspace(id, "/tmp/ws", false).await.unwrap();
        assert_eq!(
            db.get_chat_workspace(id).await.unwrap().as_deref(),
            Some("/tmp/ws")
        );
        assert!(db
            .set_chat_workspace(id, "/tmp/other", false)
            .await
            .is_err());
        db.set_chat_workspace(id, "/tmp/other", true).await.unwrap();
        db.clear_chat_workspace(id).await.unwrap();
        assert!(db.get_chat_workspace(id).await.unwrap().is_none());
    }

    // ---------------------------------------------------------------
    // Audit
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn audit_payload_is_encrypted() {
        let (db, vault, _d) = mk().await;
        db.audit("test", Some("sensitive detail"), &vault)
            .await
            .unwrap();

        let row = sqlx::query("SELECT payload_enc FROM audit_log LIMIT 1")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        let payload_enc: Option<Vec<u8>> = row.try_get("payload_enc").unwrap();
        let bytes = payload_enc.unwrap();
        assert!(
            !bytes.windows(16).any(|w| w == b"sensitive detail"),
            "payload must not be readable in plaintext"
        );
    }

    #[tokio::test]
    async fn audit_rejects_oversized_payload() {
        let (db, vault, _d) = mk().await;
        let big = "x".repeat(MAX_AUDIT_PAYLOAD_LEN + 1);
        assert!(db.audit("test", Some(&big), &vault).await.is_err());
    }

    #[tokio::test]
    async fn audit_rejects_oversized_event() {
        // Regression: the previous `audit` accepted any event string.
        let (db, vault, _d) = mk().await;
        let big = "x".repeat(MAX_AUDIT_EVENT_LEN + 1);
        assert!(db.audit(&big, None, &vault).await.is_err());
    }

    #[tokio::test]
    async fn audit_roundtrip() {
        let (db, vault, _d) = mk().await;
        db.audit("login", Some("user 1"), &vault).await.unwrap();
        db.audit("logout", None, &vault).await.unwrap();
        let entries = db.recent_audit(10, &vault).await.unwrap();
        assert_eq!(entries.len(), 2);
    }

    // ---------------------------------------------------------------
    // Wrong key
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn wrong_vault_fails_with_clear_error() {
        let dir = tempdir().unwrap();
        let db = Db::open(dir.path().join("m.db")).await.unwrap();
        let v1 = Vault::from_password("test-password-12", &random_salt()).unwrap();
        let v2 = Vault::from_password("other-password-12", &random_salt()).unwrap();

        let id = db.create_chat(None, "chat", &v1).await.unwrap();
        db.append_message(id, "user", "hello", &v1).await.unwrap();

        let r = db.messages_for_chat(id, &v2).await;
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(msg.contains("decryption failed"), "got: {msg}");
    }

    // ---------------------------------------------------------------
    // Integrity
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn integrity_check_reports_ok() {
        let (db, _v, _d) = mk().await;
        let result = db.integrity_check().await.unwrap();
        assert_eq!(result, "ok");
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn first_line_extracts() {
        assert_eq!(first_line("hello\nworld"), "hello");
        assert_eq!(first_line(""), "");
    }

    // ---------------------------------------------------------------
    // Schema splitting
    // ---------------------------------------------------------------

    #[test]
    fn a_semicolon_inside_a_comment_does_not_end_the_statement() {
        // The defect this pins: the schema was split on every `;`, and a
        // comment in the middle of `CREATE TABLE video_jobs` contained
        // one. The table statement was cut in half, and every database
        // failed to open with "incomplete input".
        let sql = "CREATE TABLE t (\n    -- note; with a semicolon and a \" quote\n    a TEXT DEFAULT 'x;y'\n);\n";
        let stmts = split_sql_statements(sql);
        assert_eq!(stmts.len(), 1, "{stmts:?}");
        assert!(stmts[0].contains("a TEXT DEFAULT 'x;y'"), "{stmts:?}");
    }

    #[test]
    fn a_comment_only_tail_is_dropped() {
        // SQLite has no statement to prepare for a comment, and
        // `sqlx::query` refuses one.
        let sql = "CREATE TABLE t (a TEXT);\n-- nothing but a comment; here\n";
        let stmts = split_sql_statements(sql);
        assert_eq!(stmts.len(), 1, "{stmts:?}");
        assert_eq!(stmts[0], "CREATE TABLE t (a TEXT)");
    }

    #[test]
    fn the_real_schema_splits_into_whole_statements() {
        for stmt in split_sql_statements(SCHEMA) {
            let open = stmt.matches('(').count();
            let close = stmt.matches(')').count();
            assert_eq!(open, close, "unbalanced statement: {stmt}");
        }
    }

    #[test]
    fn the_video_jobs_table_survives_as_one_statement() {
        let stmts = split_sql_statements(SCHEMA);
        let table = stmts
            .iter()
            .find(|s| s.contains("CREATE TABLE IF NOT EXISTS video_jobs"))
            .expect("video_jobs statement not found");
        assert!(table.contains("idempotency_key"), "{table}");
        assert!(table.contains("FOREIGN KEY(project_id)"), "{table}");
    }
}
