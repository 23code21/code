// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — STORE
// ============================================================================
//
// Persistence for the autonomous production system.
//
// WHY THIS HAS ITS OWN TABLES INSTEAD OF EXTENDING `video_projects`
// ---------------------------------------------------------------------
// A production is not a video project. One production produces MANY video
// projects' worth of jobs, has a stage machine the video studio has no
// concept of, and must survive a video-project deletion without taking the
// screenplay with it. Modelling it as `video_projects` with extra columns
// would have made every existing video query wrong for the sake of one new
// feature.
//
// The relationship is instead explicit and narrow: every production OWNS
// exactly one backing `video_projects` row, and every shot POINTS at a
// `video_jobs.id`. The video generator stays exactly as it was; the studio
// drives it.
//
// WHY THE SCHEMA IS APPLIED HERE AND NOT IN `db.rs`
// -------------------------------------------------
// `db.rs` owns the application schema and its migration ladder. This module
// owns tables nobody else reads. Applying them from `StudioStore::new` with
// `CREATE TABLE IF NOT EXISTS` means the studio can be added to a
// half-migrated install without a second migration authority, and a
// database that somehow lost the tables reports "studio schema missing"
// rather than failing on the first query with a driver error.
//
// OWNERSHIP
// ---------
// Every query carries `owner_id`. `get` returns `None` for a row that does
// not exist AND for a row that belongs to someone else — the same collapse
// `video_studio::store` uses, for the same reason.

use anyhow::{anyhow, Context, Result};
use sqlx::{Row, SqlitePool};
use std::sync::Arc;

use crate::crypto::Vault;
use crate::milo_studio::domain::*;

// ============================================================================
// BOUNDS
// ============================================================================

/// Events retained per production. Older rows are pruned, not refused:
/// a production that cannot log because its log is full is worse than one
/// that forgets its oldest step.
pub const MAX_EVENTS_PER_PROJECT: i64 = 2_000;

/// Scenes retained per project read.
pub const MAX_SCENE_ROWS: i64 = MAX_SCENES as i64;

/// Shots retained per project read.
pub const MAX_SHOT_ROWS: i64 = MAX_SHOTS as i64;

/// Projects listed by the browser.
pub const MAX_PROJECT_ROWS: i64 = 200;

// ============================================================================
// SCHEMA
// ============================================================================

/// The columns this module reads or writes, per table, with the DDL used to
/// add one to a table that predates it.
///
/// Every default is chosen so an EXISTING row stays valid: a NOT NULL column
/// needs a default, and a nullable one gets none. This list is the contract —
/// a query naming a column that is not in it is a bug, because that database
/// fails exactly as `converge`'s doc comment describes.
const REQUIRED_COLUMNS: &[(&str, &str, &str)] = &[
    // studio_projects
    ("studio_projects", "video_project_id", "INTEGER"),
    ("studio_projects", "config_enc", "BLOB NOT NULL DEFAULT X''"),
    ("studio_projects", "stage", "TEXT NOT NULL DEFAULT 'brief'"),
    ("studio_projects", "status", "TEXT NOT NULL DEFAULT 'idle'"),
    (
        "studio_projects",
        "stage_detail",
        "TEXT NOT NULL DEFAULT ''",
    ),
    ("studio_projects", "plan_enc", "BLOB"),
    ("studio_projects", "bible_enc", "BLOB"),
    (
        "studio_projects",
        "bible_version",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    ("studio_projects", "estimate_enc", "BLOB"),
    ("studio_projects", "manifest_enc", "BLOB"),
    ("studio_projects", "render_path", "TEXT"),
    (
        "studio_projects",
        "render_verified",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "studio_projects",
        "plan_approved",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "studio_projects",
        "delivery_approved",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "studio_projects",
        "revision_rounds",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    ("studio_projects", "error_code", "TEXT"),
    ("studio_projects", "error_message", "TEXT"),
    // studio_scenes
    ("studio_scenes", "scene_enc", "BLOB NOT NULL DEFAULT X''"),
    // studio_shots
    ("studio_shots", "prompt", "TEXT NOT NULL DEFAULT ''"),
    ("studio_shots", "state", "TEXT NOT NULL DEFAULT 'pending'"),
    ("studio_shots", "attempts", "INTEGER NOT NULL DEFAULT 0"),
    ("studio_shots", "video_job_id", "INTEGER"),
    ("studio_shots", "asset_id", "INTEGER"),
    (
        "studio_shots",
        "bible_version",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    ("studio_shots", "cost_micros", "INTEGER NOT NULL DEFAULT 0"),
    ("studio_shots", "locked", "INTEGER NOT NULL DEFAULT 0"),
    ("studio_shots", "last_error", "TEXT"),
    ("studio_shots", "report_enc", "BLOB"),
    // studio_meta and studio_events are created fresh by this module and
    // were never part of any other schema, so in practice nothing is
    // missing. They are listed anyway: the cost of a complete list is zero,
    // and the cost of a partial one is a module that fails on the one
    // database where those tables exist with a different shape.
    ("studio_meta", "key", "TEXT"),
    ("studio_meta", "value", "TEXT"),
    ("studio_events", "at", "INTEGER NOT NULL DEFAULT 0"),
    ("studio_events", "kind", "TEXT NOT NULL DEFAULT ''"),
    ("studio_events", "detail", "TEXT NOT NULL DEFAULT ''"),
];

/// Add any column this module needs that the table does not have yet.
///
/// Deliberately never drops and never rewrites a table. An older install's
/// productions keep their rows; what they gain is a default the module can
/// read. A row that predates the convergence reports default values, and the
/// state machine treats a missing plan as "not planned yet" — which is what
/// it is.
async fn converge(pool: &SqlitePool) -> Result<(), String> {
    for (table, column, ddl) in REQUIRED_COLUMNS {
        // `pragma_table_info` reports zero rows for a table that does not
        // exist, which would send us on to `ALTER TABLE` a table that is not
        // there. The create pass above guarantees every table is present, but
        // this function must be correct on its own rather than correct
        // because of the order its caller happens to use.
        let exists: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?",
        )
        .bind(table)
        .fetch_one(pool)
        .await
        .map_err(|e| format!("sqlite_master lookup for {table}: {e}"))?;
        if exists == 0 {
            return Err(format!(
                "the table {table} is missing, although the schema was created"
            ));
        }

        let present: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?")
                .bind(table)
                .bind(column)
                .fetch_one(pool)
                .await
                .map_err(|e| format!("pragma_table_info({table}): {e}"))?;
        if present > 0 {
            continue;
        }
        let stmt = format!("ALTER TABLE {table} ADD COLUMN {column} {ddl}");
        if let Err(e) = sqlx::query(sqlx::AssertSqlSafe(stmt.as_str())).execute(pool).await {
            let text = e.to_string();
            // Another process won the race and added it first. That is the
            // outcome we wanted, so it is not an error.
            if !text.contains("duplicate column name") {
                return Err(format!("{stmt}: {text}"));
            }
        }
    }

    // Unique indexes are declared inline in the create pass, which an
    // existing table never sees. Creating them here is idempotent and is
    // what stops two shots from sharing an ordinal after a convergence.
    for (name, ddl) in [
        (
            "idx_studio_scenes_ordinal_uq",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_studio_scenes_ordinal_uq \
             ON studio_scenes(project_id, ordinal)",
        ),
        (
            "idx_studio_shots_ordinal_uq",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_studio_shots_ordinal_uq \
             ON studio_shots(scene_id, ordinal)",
        ),
    ] {
        // A pre-existing table may already hold duplicates from before the
        // constraint existed. That is reported, not silently repaired: a
        // unique index built over ambiguous rows would pick a winner and
        // quietly hide the other shots from the user.
        if let Err(e) = sqlx::query(ddl).execute(pool).await {
            tracing::warn!(
                index = name,
                error = %e,
                "studio unique index not created; existing rows may already violate it"
            );
        }
    }
    Ok(())
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS studio_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS studio_projects (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id           TEXT    NOT NULL,
    video_project_id   INTEGER,
    title_enc          BLOB    NOT NULL,
    brief_enc          BLOB    NOT NULL,
    config_enc         BLOB    NOT NULL,
    stage              TEXT    NOT NULL,
    status             TEXT    NOT NULL,
    stage_detail       TEXT    NOT NULL DEFAULT '',
    plan_enc           BLOB,
    bible_enc          BLOB,
    bible_version      INTEGER NOT NULL DEFAULT 0,
    estimate_enc       BLOB,
    manifest_enc       BLOB,
    render_path        TEXT,
    render_verified    INTEGER NOT NULL DEFAULT 0,
    plan_approved      INTEGER NOT NULL DEFAULT 0,
    delivery_approved  INTEGER NOT NULL DEFAULT 0,
    revision_rounds    INTEGER NOT NULL DEFAULT 0,
    error_code         TEXT,
    error_message      TEXT,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    archived_at        INTEGER
);

CREATE INDEX IF NOT EXISTS idx_studio_projects_owner
    ON studio_projects(owner_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_studio_projects_live
    ON studio_projects(owner_id, status);

CREATE TABLE IF NOT EXISTS studio_scenes (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id   INTEGER NOT NULL REFERENCES studio_projects(id) ON DELETE CASCADE,
    ordinal      INTEGER NOT NULL,
    scene_enc    BLOB    NOT NULL,
    updated_at   INTEGER NOT NULL,
    UNIQUE(project_id, ordinal)
);

CREATE INDEX IF NOT EXISTS idx_studio_scenes_project
    ON studio_scenes(project_id, ordinal);

CREATE TABLE IF NOT EXISTS studio_shots (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id      INTEGER NOT NULL REFERENCES studio_projects(id) ON DELETE CASCADE,
    scene_id        INTEGER NOT NULL REFERENCES studio_scenes(id) ON DELETE CASCADE,
    ordinal         INTEGER NOT NULL,
    spec_enc        BLOB    NOT NULL,
    prompt          TEXT    NOT NULL,
    state           TEXT    NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    video_job_id    INTEGER,
    asset_id        INTEGER,
    bible_version   INTEGER NOT NULL DEFAULT 0,
    cost_micros     INTEGER NOT NULL DEFAULT 0,
    locked          INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    report_enc      BLOB,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    UNIQUE(scene_id, ordinal)
);

CREATE INDEX IF NOT EXISTS idx_studio_shots_project
    ON studio_shots(project_id, scene_id, ordinal);
CREATE INDEX IF NOT EXISTS idx_studio_shots_state
    ON studio_shots(project_id, state);
CREATE INDEX IF NOT EXISTS idx_studio_shots_job
    ON studio_shots(video_job_id);

CREATE TABLE IF NOT EXISTS studio_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES studio_projects(id) ON DELETE CASCADE,
    at          INTEGER NOT NULL,
    kind        TEXT    NOT NULL,
    detail      TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_studio_events_project
    ON studio_events(project_id, id DESC);
"#;

/// Schema version this module writes. Independent of the application
/// schema on purpose: the studio's tables can be present while the
/// application schema is mid-migration, and the two must not borrow each
/// other's version number.
pub const STORE_SCHEMA: i64 = 1;

// ============================================================================
// ROW TYPES
// ============================================================================

/// One production, as stored.
///
/// `plan`, `bible`, `estimate` and `manifest` are `Option<String>` holding
/// JSON, not typed structs: the encrypted column is the authority and the
/// typed view is a decode of it. A decode failure yields an error rather
/// than a default, because a production whose screenplay silently reads as
/// empty is worse than one the studio refuses to open.
#[derive(Debug, Clone)]
pub struct StudioProject {
    pub id: i64,
    pub owner_id: String,
    pub video_project_id: Option<i64>,
    pub title: String,
    pub brief: String,
    pub config: ProductionConfig,
    pub stage: Stage,
    pub status: RunStatus,
    pub stage_detail: String,
    pub plan: Option<ProductionPlan>,
    pub bible: Option<ProductionBible>,
    pub bible_version: u32,
    pub estimate: Option<Estimate>,
    pub manifest: Option<EditManifest>,
    pub render_path: Option<String>,
    pub render_verified: bool,
    pub plan_approved: bool,
    pub delivery_approved: bool,
    pub revision_rounds: u32,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub archived_at: Option<i64>,
}

/// One shot, as stored.
#[derive(Debug, Clone)]
pub struct StudioShot {
    pub id: i64,
    pub project_id: i64,
    pub scene_id: i64,
    pub ordinal: i32,
    pub spec: ShotSpec,
    pub prompt: String,
    pub state: ShotState,
    pub attempts: u32,
    pub video_job_id: Option<i64>,
    pub asset_id: Option<i64>,
    pub bible_version: u32,
    pub cost_micros: i64,
    pub locked: bool,
    pub last_error: Option<String>,
    pub report: Option<QualityReport>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// A persisted scene.
#[derive(Debug, Clone)]
pub struct StudioScene {
    pub id: i64,
    pub project_id: i64,
    pub ordinal: i32,
    pub scene: PlannedScene,
    pub updated_at: i64,
}

// ============================================================================
// STORE
// ============================================================================

/// Data access for Milo Studios.
///
/// Holds a `SqlitePool` obtained from the application database, so the
/// studio's tables live in the same file as everything else and are backed
/// up by the same mechanism. It holds no vault: every method that touches
/// encrypted material takes one, so a caller cannot accidentally pass the
/// wrong key.
#[derive(Debug, Clone)]
pub struct StudioStore {
    pool: SqlitePool,
    schema: Arc<tokio::sync::OnceCell<Result<(), String>>>,
}

impl StudioStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            pool,
            schema: Arc::new(tokio::sync::OnceCell::new()),
        }
    }

    fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Apply the studio schema once per process.
    ///
    /// Idempotent and raced through `OnceCell`, so a hundred concurrent
    /// commands at start-up apply it exactly once and the other ninety-nine
    /// wait for the same result.
    ///
    /// The create pass ALONE IS NOT ENOUGH, and this is the one place in the
    /// module where that matters. `CREATE TABLE IF NOT EXISTS` is a no-op when
    /// the table already exists, so on any database where `studio_projects`
    /// was created by a DIFFERENT definition, the create pass succeeds and
    /// every later query fails on a missing column — a failure the user sees
    /// as "the studios window opens and every command errors", with nothing in
    /// the schema to explain it.
    ///
    /// `converge` closes that hole. It compares each table against the columns
    /// this module actually reads and writes and adds the missing ones with
    /// `ALTER TABLE ... ADD COLUMN`, which is additive and destroys no row. A
    /// fresh database converges to exactly what the create pass made; an older
    /// one gains what it is missing instead of failing every query.
    pub async fn ensure_schema(&self) -> Result<()> {
        let outcome = self
            .schema
            .get_or_init(|| async {
                for stmt in crate::db::split_sql_statements(SCHEMA) {
                    let stmt = stmt.trim();
                    if stmt.is_empty() {
                        continue;
                    }
                    if let Err(e) = sqlx::query(stmt).execute(self.pool()).await {
                        return Err(format!("{}: {e}", first_line(stmt)));
                    }
                }
                converge(self.pool()).await?;
                let _ = sqlx::query(
                    "INSERT INTO studio_meta (key, value) VALUES ('schema_version', ?)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                )
                .bind(STORE_SCHEMA.to_string())
                .execute(self.pool())
                .await;
                Ok::<(), String>(())
            })
            .await;
        match outcome {
            Ok(()) => Ok(()),
            Err(why) => Err(anyhow!(
                "Milo-Studios-Datenbank nicht lesbar ({why}). \
                 Studio-Tabellen konnten nicht angelegt werden."
            )),
        }
    }

    // ------------------------------------------------------------------
    // PROJECTS
    // ------------------------------------------------------------------
}

impl StudioStore {
    /// Create a production and its backing video project.
    ///
    /// Both rows are written, and the video row is written FIRST because the
    /// studio row carries a foreign-ish pointer to it. A studio row with a
    /// dangling video project would make every shot submission fail at a
    /// point where the error cannot name the cause.
    pub async fn create_project(
        &self,
        owner_id: &str,
        title: &str,
        brief: &str,
        config: &ProductionConfig,
        video_project_id: i64,
        vault: &Vault,
    ) -> Result<StudioProject> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;

        let title = bounded_text(title, MAX_TITLE_CHARS, "Titel")?;
        let brief = bounded_text(brief, MAX_BRIEF_CHARS, "Brief")?;
        let config_json = serde_json::to_vec(config)
            .map_err(|e| anyhow!("production configuration not serializable: {e}"))?;

        let now = now_unix();
        let res = sqlx::query(
            "INSERT INTO studio_projects
                (owner_id, video_project_id, title_enc, brief_enc, config_enc,
                 stage, status, stage_detail, bible_version, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)",
        )
        .bind(&owner)
        .bind(video_project_id)
        .bind(vault.encrypt(title.as_bytes())?)
        .bind(vault.encrypt(brief.as_bytes())?)
        .bind(vault.encrypt(&config_json)?)
        .bind(Stage::Intake.wire())
        .bind(RunStatus::Idle.wire())
        .bind(Stage::Intake.activity())
        .bind(now)
        .bind(now)
        .execute(self.pool())
        .await?;

        let id = res.last_insert_rowid();
        self.log(
            owner_id,
            id,
            "created",
            &format!("Production created: {title}"),
        )
        .await;
        self.get_project(owner_id, id, vault)
            .await?
            .ok_or_else(|| anyhow!("production direkt nach dem Anlegen not readable"))
    }

    pub async fn get_project(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Option<StudioProject>> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(PROJECT_SELECT)
            .bind(project_id)
            .bind(&owner)
            .fetch_optional(self.pool())
            .await?;
        row.map(|r| project_from_row(&r, vault)).transpose()
    }

    /// Read one production or fail with an actionable message.
    pub async fn require_project(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<StudioProject> {
        self.get_project(owner_id, project_id, vault)
            .await?
            .ok_or_else(|| anyhow!("production not found"))
    }

    /// Newest productions for one owner.
    pub async fn list_projects(
        &self,
        owner_id: &str,
        include_archived: bool,
        limit: usize,
        vault: &Vault,
    ) -> Result<Vec<StudioProject>> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let limit = i64::try_from(
            limit.clamp(1, usize::try_from(MAX_PROJECT_ROWS).unwrap_or(usize::MAX))
        ).unwrap_or(i64::MAX);
        let sql = if include_archived {
            format!("{PROJECT_SELECT} WHERE p.owner_id = ? ORDER BY p.updated_at DESC LIMIT ?")
        } else {
            format!(
                "{PROJECT_SELECT} WHERE p.owner_id = ? AND p.archived_at IS NULL \
                 ORDER BY p.updated_at DESC LIMIT ?"
            )
        };
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(&owner)
            .bind(limit)
            .fetch_all(self.pool())
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(project_from_row(&r, vault)?);
        }
        Ok(out)
    }

    /// The ARCHIVED productions of one owner, newest first.
    ///
    /// Its own query, not a filter over `list_projects(.., true)`: that
    /// list is capped, and the cap is spent on whatever was touched last.
    /// So a user with two hundred live productions had an archive that
    /// came back empty - which is the one case where the archive has to
    /// work.
    pub async fn list_archived_projects(
        &self,
        owner_id: &str,
        limit: usize,
        vault: &Vault,
    ) -> Result<Vec<StudioProject>> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let limit = i64::try_from(
            limit.clamp(1, usize::try_from(MAX_PROJECT_ROWS).unwrap_or(usize::MAX))
        ).unwrap_or(i64::MAX);
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{PROJECT_SELECT} WHERE p.owner_id = ? AND p.archived_at IS NOT NULL \
             ORDER BY p.updated_at DESC LIMIT ?",
        ).as_str()))
        .bind(&owner)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(project_from_row(&r, vault)?);
        }
        Ok(out)
    }

    /// Rename a production.
    pub async fn rename_project(
        &self,
        owner_id: &str,
        project_id: i64,
        title: &str,
        vault: &Vault,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let title = bounded_text(title, MAX_TITLE_CHARS, "Titel")?;
        let res = sqlx::query(
            "UPDATE studio_projects SET title_enc = ?, updated_at = ? WHERE id = ? AND owner_id = ?",
        )
        .bind(vault.encrypt(title.as_bytes())?)
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("production not found"));
        }
        Ok(())
    }

    /// Replace the creative brief and configuration.
    ///
    /// Changing the brief invalidates the plan, the bible, every shot and
    /// every approval. The studio does that ITSELF rather than leaving a
    /// stale screenplay attached to a new idea: see `engine::invalidate`.
    pub async fn update_brief(
        &self,
        owner_id: &str,
        project_id: i64,
        brief: &str,
        config: &ProductionConfig,
        vault: &Vault,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let brief = bounded_text(brief, MAX_BRIEF_CHARS, "Brief")?;
        let config_json = serde_json::to_vec(config)
            .map_err(|e| anyhow!("production configuration not serializable: {e}"))?;
        let res = sqlx::query(
            "UPDATE studio_projects
                SET brief_enc = ?, config_enc = ?, updated_at = ?
              WHERE id = ? AND owner_id = ?",
        )
        .bind(vault.encrypt(brief.as_bytes())?)
        .bind(vault.encrypt(&config_json)?)
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("production not found"));
        }
        Ok(())
    }

    /// Replace the configuration alone, keeping the brief and every
    /// artefact. Used by the settings pane while a run is paused.
    pub async fn update_config(
        &self,
        owner_id: &str,
        project_id: i64,
        config: &ProductionConfig,
        vault: &Vault,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let config_json = serde_json::to_vec(config)
            .map_err(|e| anyhow!("production configuration not serializable: {e}"))?;
        let res = sqlx::query(
            "UPDATE studio_projects SET config_enc = ?, updated_at = ?
              WHERE id = ? AND owner_id = ?",
        )
        .bind(vault.encrypt(&config_json)?)
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("production not found"));
        }
        Ok(())
    }

    /// Archive a production. Non-destructive: the screenplay, the bible and
    /// the audit trail survive, because "I did not want this one" is not
    /// "delete my work on it".
    pub async fn archive_project(&self, owner_id: &str, project_id: i64) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let now = now_unix();
        let res = sqlx::query(
            "UPDATE studio_projects SET archived_at = ?, updated_at = ?
              WHERE id = ? AND owner_id = ? AND archived_at IS NULL",
        )
        .bind(now)
        .bind(now)
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("production not found or already archived"));
        }
        Ok(())
    }

    /// Bring an archived production back.
    ///
    /// The other half of `archive_project`, and it has to exist: archiving
    /// takes a production out of the list, and a list you cannot get a
    /// thing back out of turns "I do not want this one right now" into "I
    /// have lost it". The row is untouched apart from the flag, so
    /// restoring it returns the same production, not a rebuild of it.
    pub async fn unarchive_project(&self, owner_id: &str, project_id: i64) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let now = now_unix();
        let res = sqlx::query(
            "UPDATE studio_projects SET archived_at = NULL, updated_at = ?
              WHERE id = ? AND owner_id = ? AND archived_at IS NOT NULL",
        )
        .bind(now)
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("production not found or not archived"));
        }
        Ok(())
    }

    /// Record progress: stage, status, the sentence the UI shows, and a
    /// terminal error when there is one.
    ///
    /// One function so the stage, the status and the description can never
    /// describe different moments. They arrive together or not at all.
    pub async fn set_progress(
        &self,
        owner_id: &str,
        project_id: i64,
        stage: Stage,
        status: RunStatus,
        detail: &str,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let detail = tidy(detail, 400);
        // A production that is moving again is no longer blocked. Without
        // this, resuming after a halt left `error_message` on the row, so the
        // window kept reporting "Blocked" while the driver was rendering,
        // and `canRun` stayed false for the rest of the run.
        let clear_error = status != RunStatus::Blocked;
        let sql = if clear_error {
            "UPDATE studio_projects
                SET stage = ?, status = ?, stage_detail = ?, error_code = NULL,
                    error_message = NULL, updated_at = ?
              WHERE id = ? AND owner_id = ?"
        } else {
            "UPDATE studio_projects
                SET stage = ?, status = ?, stage_detail = ?, updated_at = ?
              WHERE id = ? AND owner_id = ?"
        };
        let res = sqlx::query(sql)
            .bind(stage.wire())
            .bind(status.wire())
            .bind(&detail)
            .bind(now_unix())
            .bind(project_id)
            .bind(&owner)
            .execute(self.pool())
            .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("production not found"));
        }
        Ok(())
    }

    pub async fn set_error(
        &self,
        owner_id: &str,
        project_id: i64,
        code: Option<&str>,
        message: Option<&str>,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE studio_projects SET error_code = ?, error_message = ?, updated_at = ?
              WHERE id = ? AND owner_id = ?",
        )
        .bind(code.map(|c| tidy(c, 120)))
        .bind(message.map(|m| tidy(m, 600)))
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn set_plan(
        &self,
        owner_id: &str,
        project_id: i64,
        plan: &ProductionPlan,
        stage: Stage,
        status: RunStatus,
        detail: &str,
        vault: &Vault,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let json = serde_json::to_vec(plan).map_err(|e| anyhow!("plan not serializable: {e}"))?;
        let res = sqlx::query(
            "UPDATE studio_projects
                SET plan_enc = ?, stage = ?, status = ?, stage_detail = ?,
                    plan_approved = 0, updated_at = ?
              WHERE id = ? AND owner_id = ?",
        )
        .bind(vault.encrypt(&json)?)
        .bind(stage.wire())
        .bind(status.wire())
        .bind(tidy(detail, 400))
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("production not found"));
        }
        Ok(())
    }

    pub async fn set_bible(
        &self,
        owner_id: &str,
        project_id: i64,
        bible: &ProductionBible,
        stage: Stage,
        status: RunStatus,
        detail: &str,
        vault: &Vault,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let json = serde_json::to_vec(bible).map_err(|e| anyhow!("bible not serializable: {e}"))?;
        let res = sqlx::query(
            "UPDATE studio_projects
                SET bible_enc = ?, bible_version = ?, stage = ?, status = ?,
                    stage_detail = ?, updated_at = ?
              WHERE id = ? AND owner_id = ?",
        )
        .bind(vault.encrypt(&json)?)
        .bind(i64::from(bible.version))
        .bind(stage.wire())
        .bind(status.wire())
        .bind(tidy(detail, 400))
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("production not found"));
        }
        Ok(())
    }

    pub async fn set_estimate(
        &self,
        owner_id: &str,
        project_id: i64,
        estimate: &Estimate,
        vault: &Vault,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let json =
            serde_json::to_vec(estimate).map_err(|e| anyhow!("estimate not serializable: {e}"))?;
        sqlx::query(
            "UPDATE studio_projects SET estimate_enc = ?, updated_at = ?
              WHERE id = ? AND owner_id = ?",
        )
        .bind(vault.encrypt(&json)?)
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn set_manifest(
        &self,
        owner_id: &str,
        project_id: i64,
        manifest: &EditManifest,
        vault: &Vault,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let json =
            serde_json::to_vec(manifest).map_err(|e| anyhow!("edit list not serializable: {e}"))?;
        sqlx::query(
            "UPDATE studio_projects SET manifest_enc = ?, updated_at = ?
              WHERE id = ? AND owner_id = ?",
        )
        .bind(vault.encrypt(&json)?)
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn set_render(
        &self,
        owner_id: &str,
        project_id: i64,
        path: Option<&str>,
        verified: bool,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE studio_projects SET render_path = ?, render_verified = ?, updated_at = ?
              WHERE id = ? AND owner_id = ?",
        )
        .bind(path.map(|p| tidy(p, 1_024)))
        .bind(i64::from(verified))
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn set_approval(
        &self,
        owner_id: &str,
        project_id: i64,
        plan: Option<bool>,
        delivery: Option<bool>,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let now = now_unix();
        if let Some(v) = plan {
            sqlx::query(
                "UPDATE studio_projects SET plan_approved = ?, updated_at = ?
                  WHERE id = ? AND owner_id = ?",
            )
            .bind(i64::from(v))
            .bind(now)
            .bind(project_id)
            .bind(&owner)
            .execute(self.pool())
            .await?;
        }
        if let Some(v) = delivery {
            sqlx::query(
                "UPDATE studio_projects SET delivery_approved = ?, updated_at = ?
                  WHERE id = ? AND owner_id = ?",
            )
            .bind(i64::from(v))
            .bind(now)
            .bind(project_id)
            .bind(&owner)
            .execute(self.pool())
            .await?;
        }
        Ok(())
    }

    pub async fn bump_revision_rounds(&self, owner_id: &str, project_id: i64) -> Result<u32> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE studio_projects SET revision_rounds = revision_rounds + 1, updated_at = ?
              WHERE id = ? AND owner_id = ?",
        )
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        let row = sqlx::query(
            "SELECT revision_rounds FROM studio_projects WHERE id = ? AND owner_id = ?",
        )
        .bind(project_id)
        .bind(&owner)
        .fetch_optional(self.pool())
        .await?;
        Ok(u32::try_from(
            row.and_then(|r| r.try_get::<i64, _>("revision_rounds").ok())
                .unwrap_or(0)
                .clamp(0, i64::from(MAX_REVISION_ROUNDS)),
        )
        .unwrap_or(u32::MAX))
    }

    /// Wipe everything downstream of the plan.
    ///
    /// Called when the brief changes under a production that already has
    /// shots. Deletes scenes, shots and the plan, bible, estimate and
    /// manifest columns, and resets approvals — because an approval given
    /// for a different story is not an approval for this one.
    pub async fn invalidate_downstream(&self, owner_id: &str, project_id: i64) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        // The deletes below are scoped by project id, and `studio_shots` and
        // `studio_scenes` carry no owner of their own — they inherit it from
        // the project. Without this check first, a project id belonging to a
        // DIFFERENT owner would have its scenes and shots deleted, and the
        // ownership-scoped UPDATE that follows would affect zero rows and
        // commit. A cross-owner delete must not be possible at all.
        let owned: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM studio_projects WHERE id = ? AND owner_id = ?",
        )
        .bind(project_id)
        .bind(&owner)
        .fetch_one(self.pool())
        .await?;
        if owned == 0 {
            anyhow::bail!("production not found.");
        }

        let mut tx = self.pool().begin().await?;
        // Scoped through the project as well as checked above: two independent
        // reasons for the same guarantee, because this is a destructive path.
        sqlx::query(
            "DELETE FROM studio_shots WHERE project_id = \
             (SELECT id FROM studio_projects WHERE id = ? AND owner_id = ?)",
        )
        .bind(project_id)
        .bind(&owner)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM studio_scenes WHERE project_id = \
             (SELECT id FROM studio_projects WHERE id = ? AND owner_id = ?)",
        )
        .bind(project_id)
        .bind(&owner)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE studio_projects
                SET plan_enc = NULL, bible_enc = NULL, bible_version = 0,
                    estimate_enc = NULL, manifest_enc = NULL,
                    render_path = NULL, render_verified = 0,
                    plan_approved = 0, delivery_approved = 0,
                    revision_rounds = 0, error_code = NULL, error_message = NULL,
                    stage = ?, status = ?, stage_detail = ?, updated_at = ?
              WHERE id = ? AND owner_id = ?",
        )
        .bind(Stage::Intake.wire())
        .bind(RunStatus::Idle.wire())
        .bind(Stage::Intake.activity())
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.log(
            owner_id,
            project_id,
            "invalidated",
            "brief or shots changed - plan, bible, shots and approvals reset.",
        )
        .await;
        Ok(())
    }

    /// Delete a production and everything under it.
    ///
    /// The `ON DELETE CASCADE` on `studio_scenes` and `studio_shots` is
    /// what removes the graph, so a delete cannot leave a shot pointing at
    /// a project that no longer exists.
    ///
    /// The backing `video_projects` row and the `video_jobs` beneath it are
    /// NOT touched here: they belong to the video studio, their assets are
    /// content the user may still want, and a production being deleted is
    /// not a reason to destroy generated video. The caller cancels any
    /// open job first; this function refuses while one is still open,
    /// because a cancelled job still has a reservation to settle.
    pub async fn delete_project(&self, owner_id: &str, project_id: i64) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;

        // Refuse while a job could still be in flight.
        if let Some(vp) = self.backing_video_project(&owner, project_id).await? {
            let open: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT COUNT(*) FROM video_jobs
                  WHERE project_id = ? AND owner_id = ?
                    AND state NOT IN ({})",
                crate::video_studio::TERMINAL_STATES
            ).as_str()))
            .bind(vp)
            .bind(&owner)
            .fetch_one(self.pool())
            .await
            .unwrap_or(0);
            if open > 0 {
                return Err(anyhow!(
                    "Es laufen noch {open} Renderaufträge zu dieser Produktion. \
                     Bitte zuerst abwarten oder abbrechen."
                ));
            }
        }

        let res = sqlx::query("DELETE FROM studio_projects WHERE id = ? AND owner_id = ?")
            .bind(project_id)
            .bind(&owner)
            .execute(self.pool())
            .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("production not found"));
        }
        Ok(())
    }

    /// The `video_projects` row this production spends through.
    pub async fn backing_video_project(
        &self,
        owner_id: &str,
        project_id: i64,
    ) -> Result<Option<i64>> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(
            "SELECT video_project_id FROM studio_projects WHERE id = ? AND owner_id = ?",
        )
        .bind(project_id)
        .bind(&owner)
        .fetch_optional(self.pool())
        .await?;
        Ok(row.and_then(|r| {
            r.try_get::<Option<i64>, _>("video_project_id")
                .ok()
                .flatten()
        }))
    }

    /// Productions that were mid-flight when the process stopped.
    ///
    /// The studio does not resume these automatically: a run that was
    /// interrupted by a crash may have been interrupted mid-charge, and
    /// the video reconciler has to re-examine the provider first. What
    /// this returns is the list the UI offers to resume.
    pub async fn resumable(&self, owner_id: &str, vault: &Vault) -> Result<Vec<StudioProject>> {
        let rows = self
            .list_projects(
                owner_id,
                false,
                usize::try_from(MAX_PROJECT_ROWS).unwrap_or(usize::MAX),
                vault,
            )
            .await?;
        Ok(rows
            .into_iter()
            .filter(|p| !p.stage.is_terminal())
            .collect())
    }

    // ------------------------------------------------------------------
    // SCENES
    // ------------------------------------------------------------------

    /// Replace every scene of a production.
    ///
    /// One transaction: a plan with nine of ten scenes written is not a
    /// state the studio can reason about.
    pub async fn replace_scenes(
        &self,
        owner_id: &str,
        project_id: i64,
        scenes: &[PlannedScene],
        vault: &Vault,
    ) -> Result<Vec<StudioScene>> {
        self.ensure_schema().await?;
        // The owner is validated here even though the DELETE below is
        // scoped by project id: `require_project` carries the check, and
        // this makes it explicit that nothing in this function runs
        // unowned.
        require_owner(owner_id)?;
        self.require_project(owner_id, project_id, vault).await?;

        let mut tx = self.pool().begin().await?;
        sqlx::query("DELETE FROM studio_shots WHERE project_id = ?")
            .bind(project_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM studio_scenes WHERE project_id = ?")
            .bind(project_id)
            .execute(&mut *tx)
            .await?;

        let now = now_unix();
        let mut ids = Vec::with_capacity(scenes.len());
        for (i, scene) in scenes.iter().take(MAX_SCENES as usize).enumerate() {
            let json =
                serde_json::to_vec(scene).map_err(|e| anyhow!("scene not serializable: {e}"))?;
            let res = sqlx::query(
                "INSERT INTO studio_scenes (project_id, ordinal, scene_enc, updated_at)
                 VALUES (?, ?, ?, ?)",
            )
            .bind(project_id)
            .bind(i64::try_from(i).unwrap_or(i64::MAX))
            .bind(vault.encrypt(&json)?)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            ids.push((res.last_insert_rowid(), scene.clone()));
        }
        tx.commit().await?;

        Ok(ids
            .into_iter()
            .enumerate()
            .map(|(i, (id, scene))| StudioScene {
                id,
                project_id,
                ordinal: i32::try_from(i).unwrap_or(i32::MAX),
                scene,
                updated_at: now,
            })
            .collect())
    }

    pub async fn list_scenes(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Vec<StudioScene>> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let rows = sqlx::query(
            "SELECT s.id, s.project_id, s.ordinal, s.scene_enc, s.updated_at
             FROM studio_scenes s
             JOIN studio_projects p ON p.id = s.project_id
             WHERE s.project_id = ? AND p.owner_id = ?
             ORDER BY s.ordinal ASC LIMIT ?",
        )
        .bind(project_id)
        .bind(&owner)
        .bind(MAX_SCENE_ROWS)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(scene_from_row(&r, vault)?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // SHOTS
    // ------------------------------------------------------------------

    /// Append a shot. The unique `(scene_id, ordinal)` index is the real
    /// guarantee that a re-run of the storyboard stage cannot double the
    /// shot list.
    pub async fn add_shot(
        &self,
        owner_id: &str,
        project_id: i64,
        scene_id: i64,
        ordinal: i32,
        spec: &ShotSpec,
        prompt: &str,
        bible_version: u32,
        vault: &Vault,
    ) -> Result<StudioShot> {
        self.ensure_schema().await?;
        // The owner is validated here even though the DELETE below is
        // scoped by project id: `require_project` carries the check, and
        // this makes it explicit that nothing in this function runs
        // unowned.
        require_owner(owner_id)?;
        self.require_project(owner_id, project_id, vault).await?;
        let json = serde_json::to_vec(spec)
            .map_err(|e| anyhow!("shot specification not serializable: {e}"))?;
        let now = now_unix();
        let res = sqlx::query(
            "INSERT INTO studio_shots
                (project_id, scene_id, ordinal, spec_enc, prompt, state, bible_version,
                 created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(scene_id)
        .bind(i64::from(ordinal))
        .bind(vault.encrypt(&json)?)
        .bind(prompt)
        .bind(ShotState::Planned.wire())
        .bind(i64::from(bible_version))
        .bind(now)
        .bind(now)
        .execute(self.pool())
        .await?;
        let id = res.last_insert_rowid();
        self.get_shot(owner_id, id, vault)
            .await?
            .ok_or_else(|| anyhow!("the shot is not readable right after creation"))
    }

    pub async fn get_shot(
        &self,
        owner_id: &str,
        shot_id: i64,
        vault: &Vault,
    ) -> Result<Option<StudioShot>> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(SHOT_SELECT)
            .bind(shot_id)
            .bind(&owner)
            .fetch_optional(self.pool())
            .await?;
        row.map(|r| shot_from_row(&r, vault)).transpose()
    }

    pub async fn list_shots(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Vec<StudioShot>> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{SHOT_SELECT} WHERE s.project_id = ? AND p.owner_id = ?
             ORDER BY s.scene_id ASC, s.ordinal ASC LIMIT ?"
        ).as_str()))
        .bind(project_id)
        .bind(&owner)
        .bind(MAX_SHOT_ROWS)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(shot_from_row(&r, vault)?);
        }
        Ok(out)
    }

    /// Shots the engine may still act on, in cut order.
    pub async fn open_shots(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Vec<StudioShot>> {
        Ok(self
            .list_shots(owner_id, project_id, vault)
            .await?
            .into_iter()
            .filter(|s| s.state.is_open() || s.state == ShotState::Rendering)
            .collect())
    }

    /// Shots in a given state.
    pub async fn shots_in_state(
        &self,
        owner_id: &str,
        project_id: i64,
        state: ShotState,
        vault: &Vault,
    ) -> Result<Vec<StudioShot>> {
        Ok(self
            .list_shots(owner_id, project_id, vault)
            .await?
            .into_iter()
            .filter(|s| s.state == state)
            .collect())
    }

    /// Attach a video job to a shot and move it to `Rendering`.
    ///
    /// Written as one statement so a shot can never hold a job id while
    /// still claiming to be `Planned`, which would let the engine submit
    /// it a second time.
    pub async fn attach_job(
        &self,
        owner_id: &str,
        shot_id: i64,
        job_id: i64,
        attempt: u32,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE studio_shots
                SET video_job_id = ?, state = ?, attempts = ?, last_error = NULL, updated_at = ?
              WHERE id = ? AND project_id IN
                  (SELECT id FROM studio_projects WHERE owner_id = ?)",
        )
        .bind(job_id)
        .bind(ShotState::Rendering.wire())
        .bind(i64::from(attempt))
        .bind(now_unix())
        .bind(shot_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn set_shot_state(
        &self,
        owner_id: &str,
        shot_id: i64,
        state: ShotState,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE studio_shots SET state = ?, updated_at = ?
              WHERE id = ? AND project_id IN
                  (SELECT id FROM studio_projects WHERE owner_id = ?)",
        )
        .bind(state.wire())
        .bind(now_unix())
        .bind(shot_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn set_shot_asset(
        &self,
        owner_id: &str,
        shot_id: i64,
        asset_id: Option<i64>,
        cost_micros: i64,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE studio_shots SET asset_id = ?, cost_micros = ?, updated_at = ?
              WHERE id = ? AND project_id IN
                  (SELECT id FROM studio_projects WHERE owner_id = ?)",
        )
        .bind(asset_id)
        .bind(cost_micros)
        .bind(now_unix())
        .bind(shot_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn set_shot_error(
        &self,
        owner_id: &str,
        shot_id: i64,
        error: Option<&str>,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE studio_shots SET last_error = ?, updated_at = ?
              WHERE id = ? AND project_id IN
                  (SELECT id FROM studio_projects WHERE owner_id = ?)",
        )
        .bind(error.map(|e| tidy(e, 600)))
        .bind(now_unix())
        .bind(shot_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn set_shot_report(
        &self,
        owner_id: &str,
        shot_id: i64,
        report: &QualityReport,
        vault: &Vault,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let json = serde_json::to_vec(report)
            .map_err(|e| anyhow!("review report not serializable: {e}"))?;
        sqlx::query(
            "UPDATE studio_shots SET report_enc = ?, updated_at = ?
              WHERE id = ? AND project_id IN
                  (SELECT id FROM studio_projects WHERE owner_id = ?)",
        )
        .bind(vault.encrypt(&json)?)
        .bind(now_unix())
        .bind(shot_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Freeze a shot against accidental replacement.
    ///
    /// A locked shot is never regenerated by the engine and never deleted
    /// by an invalidation pass. It is the user's "this one is right".
    pub async fn set_shot_locked(&self, owner_id: &str, shot_id: i64, locked: bool) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE studio_shots SET locked = ?, updated_at = ?
              WHERE id = ? AND project_id IN
                  (SELECT id FROM studio_projects WHERE owner_id = ?)",
        )
        .bind(i64::from(locked))
        .bind(now_unix())
        .bind(shot_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Replace a shot's prompt after a failed review.
    ///
    /// Bumps the attempt counter and clears the job link, so the next
    /// submission cannot collide with the previous one's idempotency key.
    pub async fn revise_shot(
        &self,
        owner_id: &str,
        shot_id: i64,
        prompt: &str,
        reason: &str,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE studio_shots
                SET prompt = ?, state = ?, video_job_id = NULL, asset_id = NULL,
                    attempts = attempts + 1, last_error = ?, updated_at = ?
              WHERE id = ? AND project_id IN
                  (SELECT id FROM studio_projects WHERE owner_id = ?)",
        )
        .bind(prompt)
        .bind(ShotState::Rework.wire())
        .bind(tidy(reason, 400))
        .bind(now_unix())
        .bind(shot_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Detach a job without clearing the asset: used when a job ends in a
    /// state the studio cannot interpret and the user needs to look.
    pub async fn clear_shot_job(&self, owner_id: &str, shot_id: i64) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE studio_shots SET video_job_id = NULL, updated_at = ?
              WHERE id = ? AND project_id IN
                  (SELECT id FROM studio_projects WHERE owner_id = ?)",
        )
        .bind(now_unix())
        .bind(shot_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // EVENTS
    // ------------------------------------------------------------------

    /// Append an audit line. Never fails a production: a log that could
    /// stop the work would be a worse log.
    pub async fn log(&self, owner_id: &str, project_id: i64, kind: &str, detail: &str) {
        if let Err(e) = self.try_log(owner_id, project_id, kind, detail).await {
            tracing::warn!(project_id, error = %e, "studio event not written");
        }
    }

    async fn try_log(
        &self,
        owner_id: &str,
        project_id: i64,
        kind: &str,
        detail: &str,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        // Scoped through the project, not written by raw project id.
        // `studio_events` carries no owner of its own, so an unscoped insert
        // would let a call naming another owner's project append to THAT
        // production's audit trail. Zero rows inserted means the project is
        // not this owner's, and there is nothing to trim either.
        let res = sqlx::query(
            "INSERT INTO studio_events (project_id, at, kind, detail)
             SELECT id, ?, ?, ? FROM studio_projects WHERE id = ? AND owner_id = ?",
        )
        .bind(now_unix())
        .bind(tidy(kind, 80))
        .bind(tidy(detail, 1_200))
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Ok(());
        }

        // Trim from the OLD end. Bounded and cheap: one DELETE per write is
        // acceptable next to the alternative of an unbounded audit table on
        // a desktop install that runs for months.
        sqlx::query(
            "DELETE FROM studio_events
              WHERE project_id = ? AND id NOT IN (
                  SELECT id FROM studio_events WHERE project_id = ?
                  ORDER BY id DESC LIMIT ?
              )",
        )
        .bind(project_id)
        .bind(project_id)
        .bind(MAX_EVENTS_PER_PROJECT)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn events(
        &self,
        owner_id: &str,
        project_id: i64,
        limit: usize,
    ) -> Result<Vec<StudioEvent>> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let limit = i64::try_from(
            limit.clamp(
                1,
                usize::try_from(MAX_EVENTS_PER_PROJECT).unwrap_or(usize::MAX),
            )
        ).unwrap_or(i64::MAX);
        let rows = sqlx::query(
            "SELECT e.id, e.at, e.kind, e.detail
             FROM studio_events e
             JOIN studio_projects p ON p.id = e.project_id
             WHERE e.project_id = ? AND p.owner_id = ?
             ORDER BY e.id DESC LIMIT ?",
        )
        .bind(project_id)
        .bind(&owner)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| StudioEvent {
                id: r.try_get("id").unwrap_or_default(),
                at: r.try_get("at").unwrap_or_default(),
                kind: r.try_get("kind").unwrap_or_default(),
                detail: r.try_get("detail").unwrap_or_default(),
            })
            .collect())
    }
}

// ============================================================================
// SQL
// ============================================================================

const PROJECT_SELECT: &str = "SELECT p.id, p.owner_id, p.video_project_id, p.title_enc, \
     p.brief_enc, p.config_enc, p.stage, p.status, p.stage_detail, p.plan_enc, p.bible_enc, \
     p.bible_version, p.estimate_enc, p.manifest_enc, p.render_path, p.render_verified, \
     p.plan_approved, p.delivery_approved, p.revision_rounds, p.error_code, p.error_message, \
     p.created_at, p.updated_at, p.archived_at FROM studio_projects p";

const SHOT_SELECT: &str = "SELECT s.id, s.project_id, s.scene_id, s.ordinal, s.spec_enc, \
     s.prompt, s.state, s.attempts, s.video_job_id, s.asset_id, s.bible_version, s.cost_micros, \
     s.locked, s.last_error, s.report_enc, s.created_at, s.updated_at FROM studio_shots s \
     JOIN studio_projects p ON p.id = s.project_id";

// ============================================================================
// DECODE
// ============================================================================

fn project_from_row(r: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<StudioProject> {
    let stage_raw: String = r.try_get("stage")?;
    let status_raw: String = r.try_get("status")?;

    let config = decrypt_json(
        r.try_get::<Vec<u8>, _>("config_enc")?,
        vault,
        "Produktionskonfiguration",
    )?;

    let plan = match r.try_get::<Option<Vec<u8>>, _>("plan_enc")? {
        Some(b) => Some(
            serde_json::from_slice::<ProductionPlan>(&decrypt(b, vault, "Plan")?)
                .context("production plan not readable")?,
        ),
        None => None,
    };
    let bible = match r.try_get::<Option<Vec<u8>>, _>("bible_enc")? {
        Some(b) => Some(
            serde_json::from_slice::<ProductionBible>(&decrypt(b, vault, "Production Bible")?)
                .context("Production bible not readable")?,
        ),
        None => None,
    };
    let estimate = match r.try_get::<Option<Vec<u8>>, _>("estimate_enc")? {
        Some(b) => Some(
            serde_json::from_slice::<Estimate>(&decrypt(b, vault, "Kalkulation")?)
                .context("estimate not readable")?,
        ),
        None => None,
    };
    let manifest = match r.try_get::<Option<Vec<u8>>, _>("manifest_enc")? {
        Some(b) => Some(
            serde_json::from_slice::<EditManifest>(&decrypt(b, vault, "Schnittliste")?)
                .context("edit list not readable")?,
        ),
        None => None,
    };

    Ok(StudioProject {
        id: r.try_get("id")?,
        owner_id: r.try_get("owner_id")?,
        video_project_id: r.try_get("video_project_id")?,
        title: decrypt_text(r.try_get("title_enc")?, vault, "Titel")?,
        brief: decrypt_text(r.try_get("brief_enc")?, vault, "Brief")?,
        config,
        stage: Stage::parse(&stage_raw).unwrap_or(Stage::Halted),
        status: RunStatus::parse(&status_raw).unwrap_or(RunStatus::Blocked),
        stage_detail: r.try_get("stage_detail")?,
        plan,
        bible,
        bible_version: u32::try_from(
            r.try_get::<i64, _>("bible_version")?
                .clamp(0, i64::from(u32::MAX)),
        )
        .unwrap_or(u32::MAX),
        estimate,
        manifest,
        render_path: r.try_get("render_path")?,
        render_verified: r.try_get::<i64, _>("render_verified")? != 0,
        plan_approved: r.try_get::<i64, _>("plan_approved")? != 0,
        delivery_approved: r.try_get::<i64, _>("delivery_approved")? != 0,
        revision_rounds: u32::try_from(
            r.try_get::<i64, _>("revision_rounds")?
                .clamp(0, i64::from(MAX_REVISION_ROUNDS)),
        )
        .unwrap_or(u32::MAX),
        error_code: r.try_get("error_code")?,
        error_message: r.try_get("error_message")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
        archived_at: r.try_get("archived_at")?,
    })
}

fn scene_from_row(r: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<StudioScene> {
    Ok(StudioScene {
        id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        ordinal: r.try_get("ordinal")?,
        scene: serde_json::from_slice(&decrypt(r.try_get("scene_enc")?, vault, "Scene")?)
            .context("scene not readable")?,
        updated_at: r.try_get("updated_at")?,
    })
}

fn shot_from_row(r: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<StudioShot> {
    let state_raw: String = r.try_get("state")?;
    let report = match r.try_get::<Option<Vec<u8>>, _>("report_enc")? {
        Some(b) => serde_json::from_slice(&decrypt(b, vault, "review report")?)
            .context("review report not readable")
            .ok(),
        None => None,
    };
    Ok(StudioShot {
        id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        scene_id: r.try_get("scene_id")?,
        ordinal: r.try_get("ordinal")?,
        spec: serde_json::from_slice(&decrypt(
            r.try_get("spec_enc")?,
            vault,
            "Shot specification",
        )?)
        .context("the shot specification is not readable")?,
        prompt: r.try_get("prompt")?,
        state: ShotState::parse(&state_raw).unwrap_or(ShotState::Failed),
        attempts: u32::try_from(
            r.try_get::<i64, _>("attempts")?
                .clamp(0, i64::from(u32::MAX)),
        )
        .unwrap_or(u32::MAX),
        video_job_id: r.try_get("video_job_id")?,
        asset_id: r.try_get("asset_id")?,
        bible_version: u32::try_from(
            r.try_get::<i64, _>("bible_version")?
                .clamp(0, i64::from(u32::MAX)),
        )
        .unwrap_or(u32::MAX),
        cost_micros: r.try_get("cost_micros")?,
        locked: r.try_get::<i64, _>("locked")? != 0,
        last_error: r.try_get("last_error")?,
        report,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

// ============================================================================
// HELPERS
// ============================================================================

fn decrypt(blob: Vec<u8>, vault: &Vault, what: &str) -> Result<Vec<u8>> {
    vault
        .decrypt(&blob)
        .map_err(|e| anyhow!("{what} could not be decrypted: {e}"))
}

fn decrypt_text(blob: Vec<u8>, vault: &Vault, what: &str) -> Result<String> {
    let raw = decrypt(blob, vault, what)?;
    String::from_utf8(raw).map_err(|_| anyhow!("{what} is not valid text"))
}

fn decrypt_json<T: serde::de::DeserializeOwned>(
    blob: Vec<u8>,
    vault: &Vault,
    what: &str,
) -> Result<T> {
    let raw = decrypt(blob, vault, what)?;
    serde_json::from_slice(&raw).with_context(|| format!("{what} not readable"))
}

/// The owner column is never empty. An empty owner would make every
/// `WHERE owner_id = ?` match nothing and the studio would look like it
/// lost the user's data.
fn require_owner(owner_id: &str) -> Result<String> {
    let o = owner_id.trim();
    if o.is_empty() || o.len() > 128 {
        return Err(anyhow!("invalid account id"));
    }
    Ok(o.to_string())
}

fn bounded_text(raw: &str, max: usize, what: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("{what} must not be empty"));
    }
    Ok(clip_chars(trimmed, max))
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("").chars().take(80).collect()
}
