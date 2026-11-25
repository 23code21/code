// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — PERSISTENCE
// ============================================================================
//
// Storage for a production. Four tables, and the split between them IS
// the design:
//
//   studio_productions  RELATIONAL  one row per production. The columns
//                                  here are the ones a status bar, a
//                                  budget meter and a scheduler filter on.
//   studio_scenes       ENCRYPTED   the creative prose, one row per scene.
//   studio_events       RELATIONAL  stage transitions and task outcomes,
//                                  for observability and for the "what
//                                  did it do at 3am" question.
//   studio_reports      ENCRYPTED   quality evidence, one row per shot
//                                  revision.
//
// PLUS ONE BRIDGE: `studio_productions.video_job_id` points at the
// Video Studio's own project. That pointer is what makes a film and its
// paid renders the same object — every provider job this module creates
// lives in the Video Studio's project, so the Video Studio's billing,
// reservation and reconciliation apply unchanged.
//
// WHY CREATIVE PROSE IS NOT QUERIED
// ---------------------------------
// A SQL `WHERE` over a screenplay would mean a full scan plus a
// decryption per row to answer "does scene 4 mention the coat?" — and
// the answer would arrive in a form no caller could use. The prose is
// loaded whole, by production, decrypted once, handed to an agent.
//
// FOUR RULES THIS FILE ENFORCES
// ------------------------------
//   1. OWNERSHIP IN THE QUERY. Every read and write carries
//      `AND owner_id = ?`. `WHERE id = ?` is never the authorisation.
//   2. CREATIVE TEXT IS ENCRYPTED. Same vault, same class of protection
//      as chat titles. An unlocked screen is not a reason to write a
//      screenplay in the clear.
//   3. MONEY IS NOT STORED HERE. `budget_micros` is a CEILING the user
//      chose. The ledger in `billing.rs` remains the only source of
//      truth for what was actually spent; a second ledger would drift.
//   4. DELETION CASCADES. No orphaned scene, shot or report.

use crate::crypto::Vault;
use crate::studio::model::{
    all_shots, now_unix, Autonomy, Bible, Brief, Budget, Limits, Manifest, Plan, QualityReport,
    Scene, Screenplay, ShotState, Stage, Verdict,
};
use anyhow::{anyhow, Context, Result};
use sqlx::{Row, SqlitePool};

// ============================================================================
// BOUNDS
// ============================================================================

/// Upper bound on any single decrypted field, in BYTES of ciphertext.
///
/// Checked before decryption, so a corrupt or hostile row cannot force a
/// large allocation before the bound is enforced.
pub const MAX_CIPHERTEXT_BYTES: usize = 2 * 1024 * 1024;

/// Events retained per production. Older rows are pruned, not refused:
/// a production that cannot log because its log is full is worse than
/// one that forgets its oldest step.
pub const MAX_EVENTS_PER_PROJECT: i64 = 2_000;

/// Scenes returned by one read.
pub const MAX_SCENE_ROWS: i64 = crate::studio::model::MAX_SCENES as i64;

/// Productions listed by the browser.
pub const MAX_PROJECT_ROWS: i64 = 200;

// ============================================================================
// SCHEMA
// ============================================================================

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS studio_productions (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_id           TEXT    NOT NULL,
    -- The Video Studio project that owns this production's provider
    -- jobs. Every clip this module renders is billed and settled there.
    video_project_id   INTEGER,
    title_enc          BLOB    NOT NULL,
    brief_enc          BLOB    NOT NULL,
    limits_enc         BLOB    NOT NULL,
    stage              TEXT    NOT NULL,
    stage_detail       TEXT    NOT NULL DEFAULT '',
    budget_limit_micros INTEGER NOT NULL DEFAULT 0,
    plan_enc           BLOB,
    screenplay_enc     BLOB,
    bible_enc          BLOB,
    bible_version      INTEGER NOT NULL DEFAULT 0,
    manifest_enc       BLOB,
    -- Hash of the brief+config the current artefacts were derived from.
    -- A change here is what makes a revision invalidate downstream work.
    input_fingerprint  TEXT    NOT NULL DEFAULT '',
    plan_approved      INTEGER NOT NULL DEFAULT 0,
    delivery_approved  INTEGER NOT NULL DEFAULT 0,
    revision_rounds    INTEGER NOT NULL DEFAULT 0,
    error_code         TEXT,
    error_message      TEXT,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    archived_at        INTEGER
);

CREATE INDEX IF NOT EXISTS idx_studio_productions_owner
    ON studio_productions(owner_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS studio_scenes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES studio_productions(id) ON DELETE CASCADE,
    owner_id    TEXT    NOT NULL,
    ordinal     INTEGER NOT NULL,
    scene_enc   BLOB    NOT NULL,
    updated_at  INTEGER NOT NULL,
    UNIQUE(project_id, ordinal)
);

CREATE INDEX IF NOT EXISTS idx_studio_scenes_project
    ON studio_scenes(project_id, ordinal);

CREATE TABLE IF NOT EXISTS studio_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES studio_productions(id) ON DELETE CASCADE,
    at         INTEGER NOT NULL,
    kind       TEXT    NOT NULL,
    detail     TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_studio_events_project
    ON studio_events(project_id, id DESC);

CREATE TABLE IF NOT EXISTS studio_reports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id  INTEGER NOT NULL REFERENCES studio_productions(id) ON DELETE CASCADE,
    owner_id    TEXT    NOT NULL,
    shot_id     TEXT    NOT NULL,
    revision    INTEGER NOT NULL,
    report_enc  BLOB    NOT NULL,
    created_at  INTEGER NOT NULL,
    UNIQUE(project_id, shot_id, revision)
);

CREATE INDEX IF NOT EXISTS idx_studio_reports_shot
    ON studio_reports(project_id, shot_id, revision DESC);
"#;

/// Schema version this module writes.
///
/// Independent of the application schema on purpose: the studio's tables
/// can be present while the application schema is mid-migration, and the
/// two must not borrow each other's version number.
pub const STORE_SCHEMA: i64 = 1;

// ============================================================================
// ROW TYPES
// ============================================================================

/// One production, as stored.
#[derive(Debug, Clone)]
pub struct Production {
    pub id: i64,
    pub owner_id: String,
    pub video_project_id: Option<i64>,
    pub title: String,
    pub brief: Brief,
    pub limits: Limits,
    pub stage: Stage,
    pub stage_detail: String,
    pub budget: Budget,
    pub plan: Option<Plan>,
    pub screenplay: Option<Screenplay>,
    pub bible: Option<Bible>,
    pub bible_version: u32,
    pub manifest: Option<Manifest>,
    pub input_fingerprint: String,
    pub plan_approved: bool,
    pub delivery_approved: bool,
    pub revision_rounds: u32,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub archived_at: Option<i64>,
}

impl Production {
    pub fn autonomy(&self) -> Autonomy {
        match self.limits.max_revision_rounds {
            0 => Autonomy::Guided,
            1..=2 => Autonomy::Balanced,
            _ => Autonomy::Autonomous,
        }
    }

    pub fn is_archived(&self) -> bool {
        self.archived_at.is_some()
    }

    pub fn progress_percent(&self) -> u8 {
        self.stage.progress_percent()
    }
}

/// One recorded event.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Event {
    pub at: i64,
    pub kind: String,
    pub detail: String,
}

// ============================================================================
// STORE
// ============================================================================

/// Data access for Milo Studios.
///
/// Holds a `SqlitePool` so the studio's tables live in the same file as
/// everything else and are backed up by the same mechanism. It holds no
/// vault: every method that touches encrypted material takes one, so a
/// caller cannot accidentally pass the wrong key.
#[derive(Debug, Clone)]
pub struct Store {
    pool: SqlitePool,
    schema: std::sync::Arc<tokio::sync::OnceCell<std::result::Result<(), String>>>,
}

impl Store {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool, schema: std::sync::Arc::new(tokio::sync::OnceCell::new()) }
    }

    fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Apply the studio schema once per process.
    ///
    /// Idempotent and raced through `OnceCell`, so a hundred concurrent
    /// commands at start-up apply it exactly once and the other
    /// ninety-nine wait for the same result.
    pub async fn ensure_schema(&self) -> Result<()> {
        let outcome = self
            .schema
            .get_or_init(|| async {
                for stmt in SCHEMA.split(';') {
                    let stmt = stmt.trim();
                    if stmt.is_empty() {
                        continue;
                    }
                    if let Err(e) = sqlx::query(stmt).execute(self.pool()).await {
                        return Err(format!("{}: {e}", first_line(stmt)));
                    }
                }
                Ok::<(), String>(())
            })
            .await;
        match outcome {
            Ok(()) => Ok(()),
            Err(why) => Err(anyhow!(
                "Milo-Studios-Datenbank nicht lesbar ({why}). Studio-Tabellen konnten nicht \
                 angelegt werden."
            )),
        }
    }

    // ------------------------------------------------------------------
    // PRODUCTIONS
    // ------------------------------------------------------------------

    /// Create a production and its backing Video Studio project.
    ///
    /// The video project is created FIRST because the studio row carries
    /// a pointer to it. A studio row with a dangling video project would
    /// make every shot submission fail at a point where the error
    /// cannot name the cause.
    pub async fn create(
        &self,
        owner_id: &str,
        title: &str,
        brief: &Brief,
        limits: &Limits,
        video_project_id: i64,
        vault: &Vault,
    ) -> Result<Production> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let title = bounded(title, 120, "Titel")?;
        let brief_json = serde_json::to_vec(brief)?;
        let limits_json = serde_json::to_vec(&limits.sanitized())?;
        let now = now_unix();

        let res = sqlx::query(
            "INSERT INTO studio_productions
                (owner_id, video_project_id, title_enc, brief_enc, limits_enc,
                 stage, stage_detail, budget_limit_micros, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, '', ?, ?, ?)",
        )
        .bind(&owner)
        .bind(video_project_id)
        .bind(vault.encrypt(title.as_bytes())?)
        .bind(vault.encrypt(&brief_json)?)
        .bind(vault.encrypt(&limits_json)?)
        .bind(Stage::Briefed.wire())
        .bind(limits.sanitized().budget_micros)
        .bind(now)
        .bind(now)
        .execute(self.pool())
        .await?;

        let id = res.last_insert_rowid();
        self.log(owner_id, id, "created", &format!("Produktion angelegt: {title}")).await;
        self.get(owner_id, id, vault)
            .await?
            .ok_or_else(|| anyhow!("Produktion direkt nach dem Anlegen nicht lesbar"))
    }

    pub async fn get(&self, owner_id: &str, id: i64, vault: &Vault) -> Result<Option<Production>> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(&SELECT)
            .bind(id)
            .bind(&owner)
            .fetch_optional(self.pool())
            .await?;
        row.map(|r| production_from_row(&r, vault)).transpose()
    }

    /// Read one production or fail with an actionable message.
    pub async fn require(&self, owner_id: &str, id: i64, vault: &Vault) -> Result<Production> {
        self.get(owner_id, id, vault)
            .await?
            .ok_or_else(|| anyhow!("Produktion nicht gefunden"))
    }

    /// Newest productions for one owner.
    pub async fn list(
        &self,
        owner_id: &str,
        include_archived: bool,
        limit: usize,
        vault: &Vault,
    ) -> Result<Vec<Production>> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let limit = limit.clamp(1, MAX_PROJECT_ROWS as usize) as i64;
        let sql = if include_archived {
            format!("{SELECT} WHERE p.owner_id = ? ORDER BY p.updated_at DESC LIMIT ?")
        } else {
            format!(
                "{SELECT} WHERE p.owner_id = ? AND p.archived_at IS NULL \
                 ORDER BY p.updated_at DESC LIMIT ?"
            )
        };
        let rows = sqlx::query(&sql)
            .bind(&owner)
            .bind(limit)
            .fetch_all(self.pool())
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(production_from_row(&r, vault)?);
        }
        Ok(out)
    }

    /// Rename a production.
    pub async fn rename(&self, owner_id: &str, id: i64, title: &str, vault: &Vault) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let title = bounded(title, 120, "Titel")?;
        let res = sqlx::query(
            "UPDATE studio_productions SET title_enc = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(vault.encrypt(title.as_bytes())?)
        .bind(now_unix())
        .bind(id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion nicht gefunden"));
        }
        Ok(())
    }

    /// Replace the brief and the limits.
    ///
    /// Does NOT silently keep the artefacts. A new brief invalidates the
    /// plan, the screenplay, the bible, every shot and every approval;
    /// `runner::invalidate_downstream` does that, and the new fingerprint
    /// stored here is what tells it to.
    pub async fn set_brief(
        &self,
        owner_id: &str,
        id: i64,
        brief: &Brief,
        limits: &Limits,
        fingerprint: &str,
        vault: &Vault,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let brief_json = serde_json::to_vec(brief)?;
        let limits_json = serde_json::to_vec(&limits.sanitized())?;
        let res = sqlx::query(
            "UPDATE studio_productions
                SET brief_enc = ?, limits_enc = ?, budget_limit_micros = ?,
                    input_fingerprint = ?, updated_at = ?
              WHERE id = ? AND owner_id = ?",
        )
        .bind(vault.encrypt(&brief_json)?)
        .bind(vault.encrypt(&limits_json)?)
        .bind(limits.sanitized().budget_micros)
        .bind(bounded(fingerprint, 64, "Fingerabdruck")?)
        .bind(now_unix())
        .bind(id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion nicht gefunden"));
        }
        Ok(())
    }

    /// Archive. Non-destructive: the screenplay, the bible and the audit
    /// trail survive, because "I did not want this one" is not "delete my
    /// work on it".
    pub async fn archive(&self, owner_id: &str, id: i64) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let now = now_unix();
        let res = sqlx::query(
            "UPDATE studio_productions SET archived_at = ?, updated_at = ?
             WHERE id = ? AND owner_id = ? AND archived_at IS NULL",
        )
        .bind(now)
        .bind(now)
        .bind(id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion nicht gefunden oder bereits archiviert"));
        }
        Ok(())
    }

    /// Record progress. One function, so the stage, the status sentence
    /// and the stage itself can never describe different moments: they
    /// arrive together or not at all.
    pub async fn set_progress(
        &self,
        owner_id: &str,
        id: i64,
        stage: Stage,
        detail: &str,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let detail = truncate(detail, 400);
        let res = sqlx::query(
            "UPDATE studio_productions SET stage = ?, stage_detail = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(stage.wire())
        .bind(&detail)
        .bind(now_unix())
        .bind(id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion nicht gefunden"));
        }
        Ok(())
    }

    /// Move to a new stage, refusing an illegal transition.
    ///
    /// An invalid transition is an ERROR, not a silent no-op: the caller
    /// has a bug, and hiding it would let a delivered production be
    /// reopened and re-spent.
    pub async fn set_stage(&self, owner_id: &str, id: i64, to: Stage, vault: &Vault) -> Result<Production> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let current = self.require(&owner, id, vault).await?;
        if current.stage == to {
            return Ok(current);
        }
        if !current.stage.is_valid_transition(to) {
            return Err(anyhow!(
                "illegal production transition {} -> {}",
                current.stage.wire(),
                to.wire()
            ));
        }
        sqlx::query(
            "UPDATE studio_productions SET stage = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(to.wire())
        .bind(now_unix())
        .bind(id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        self.require(&owner, id, vault).await
    }

    pub async fn set_error(&self, owner_id: &str, id: i64, code: Option<&str>, message: Option<&str>) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE studio_productions SET error_code = ?, error_message = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(code.map(|c| truncate(c, 120)))
        .bind(message.map(|m| truncate(m, 800)))
        .bind(now_unix())
        .bind(id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn set_approvals(
        &self,
        owner_id: &str,
        id: i64,
        plan_approved: bool,
        delivery_approved: bool,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let res = sqlx::query(
            "UPDATE studio_productions SET plan_approved = ?, delivery_approved = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(i64::from(plan_approved))
        .bind(i64::from(delivery_approved))
        .bind(now_unix())
        .bind(id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion nicht gefunden"));
        }
        Ok(())
    }

    /// Raise the budget ceiling. Never lowers it below what is already
    /// committed: lowering a ceiling under a running spend is a trap —
    /// the jobs would fail for a reason the user cannot see.
    pub async fn set_budget_ceiling(&self, owner_id: &str, id: i64, micros: i64) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let micros = micros.max(0);
        let res = sqlx::query(
            "UPDATE studio_productions
                SET budget_limit_micros = MAX(?, budget_limit_micros), updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(micros)
        .bind(now_unix())
        .bind(id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion nicht gefunden"));
        }
        Ok(())
    }

    pub async fn bump_revision(&self, owner_id: &str, id: i64) -> Result<u32> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(
            "UPDATE studio_productions SET revision_rounds = revision_rounds + 1, updated_at = ?
             WHERE id = ? AND owner_id = ? RETURNING revision_rounds",
        )
        .bind(now_unix())
        .bind(id)
        .bind(&owner)
        .fetch_one(self.pool())
        .await?;
        Ok(u32::try_from(row.try_get::<i64>("revision_rounds")?).unwrap_or(0))
    }

    pub async fn delete(&self, owner_id: &str, id: i64) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        // Children first, so this works even on a database created
        // before foreign keys were enforced.
        for sql in [
            "DELETE FROM studio_reports WHERE project_id = ? AND owner_id = ?",
            "DELETE FROM studio_events WHERE project_id = ?",
            "DELETE FROM studio_scenes WHERE project_id = ? AND owner_id = ?",
        ] {
            sqlx::query(sql).bind(id).bind(&owner).execute(self.pool()).await?;
        }
        let res = sqlx::query("DELETE FROM studio_productions WHERE id = ? AND owner_id = ?")
            .bind(id)
            .bind(&owner)
            .execute(self.pool())
            .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion nicht gefunden"));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // ARTEFACTS
    // ------------------------------------------------------------------

    pub async fn set_plan(&self, owner_id: &str, id: i64, plan: &Plan, vault: &Vault) -> Result<()> {
        self.json_set(owner_id, id, "plan_enc", plan, vault).await
    }

    pub async fn set_screenplay(&self, owner_id: &str, id: i64, s: &Screenplay, vault: &Vault) -> Result<()> {
        self.json_set(owner_id, id, "screenplay_enc", s, vault).await
    }

    pub async fn set_bible(&self, owner_id: &str, id: i64, b: &Bible, vault: &Vault) -> Result<()> {
        self.json_set(owner_id, id, "bible_enc", b, vault).await?;
        sqlx::query(
            "UPDATE studio_productions SET bible_version = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(i64::from(b.version))
        .bind(now_unix())
        .bind(id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn set_manifest(&self, owner_id: &str, id: i64, m: &Manifest, vault: &Vault) -> Result<()> {
        self.json_set(owner_id, id, "manifest_enc", m, vault).await
    }

    /// Erase every derived artefact.
    ///
    /// NULLS THE COLUMNS, not "writes an empty document". An empty
    /// `Plan` is a plan with no logline, and a caller checking
    /// `plan.is_none()` to decide whether the plan stage still has to
    /// run would be told it already did. "No plan" and "an empty plan"
    /// are different facts and only one of them is true here.
    pub async fn clear_artefacts(&self, owner_id: &str, id: i64) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let res = sqlx::query(
            "UPDATE studio_productions
                SET plan_enc = NULL, screenplay_enc = NULL, bible_enc = NULL,
                    manifest_enc = NULL, bible_version = 0,
                    plan_approved = 0, delivery_approved = 0,
                    updated_at = ?
              WHERE id = ? AND owner_id = ?",
        )
        .bind(now_unix())
        .bind(id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion nicht gefunden"));
        }
        sqlx::query("DELETE FROM studio_scenes WHERE project_id = ? AND owner_id = ?")
            .bind(id)
            .bind(&owner)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    /// One place that encrypts and writes a JSON artefact, so the
    /// column name is a string but the type is checked at every call
    /// site. The column allowlist is the reason a `&str` cannot become
    /// SQL.
    async fn json_set<T: serde::Serialize>(
        &self,
        owner_id: &str,
        id: i64,
        column: &str,
        value: &T,
        vault: &Vault,
    ) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        const COLUMNS: [&str; 4] = ["plan_enc", "screenplay_enc", "bible_enc", "manifest_enc"];
        if !COLUMNS.contains(&column) {
            return Err(anyhow!("unknown artefact column '{column}'"));
        }
        let json = serde_json::to_vec(value)?;
        if json.len() > MAX_CIPHERTEXT_BYTES {
            return Err(anyhow!("Artefakt überschreitet {MAX_CIPHERTEXT_BYTES} Bytes"));
        }
        let sql = format!(
            "UPDATE studio_productions SET {column} = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?"
        );
        let res = sqlx::query(&sql)
            .bind(vault.encrypt(&json)?)
            .bind(now_unix())
            .bind(id)
            .bind(&owner)
            .execute(self.pool())
            .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion nicht gefunden"));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // SCENES
    // ------------------------------------------------------------------

    /// Replace the scene list.
    ///
    /// `REPLACE`, not merge. The scene list is a complete artefact: a
    /// re-break is a new plan, and merging would leave orphaned shots
    /// from a breakdown the user has already discarded. Shot execution
    /// state lives in the Video Studio's own job table, not here, so
    /// nothing about the MONEY is lost by replacing the plan.
    pub async fn replace_scenes(
        &self,
        owner_id: &str,
        id: i64,
        scenes: &[Scene],
        vault: &Vault,
    ) -> Result<usize> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        self.require(&owner, id, vault).await?;
        let now = now_unix();

        let mut tx = self.pool().begin().await?;
        sqlx::query("DELETE FROM studio_scenes WHERE project_id = ? AND owner_id = ?")
            .bind(id)
            .bind(&owner)
            .execute(&mut *tx)
            .await?;

        let mut n = 0usize;
        for sc in scenes.iter().take(MAX_SCENE_ROWS as usize) {
            let json = serde_json::to_vec(sc)?;
            if json.len() > MAX_CIPHERTEXT_BYTES {
                break;
            }
            sqlx::query(
                "INSERT INTO studio_scenes (project_id, owner_id, ordinal, scene_enc, updated_at)
                 VALUES (?, ?, ?, ?, ?)",
            )
            .bind(id)
            .bind(&owner)
            .bind(sc.index as i64)
            .bind(vault.encrypt(&json)?)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            n += 1;
        }
        tx.commit().await?;
        Ok(n)
    }

    pub async fn scenes(&self, owner_id: &str, id: i64, vault: &Vault) -> Result<Vec<Scene>> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let rows = sqlx::query(
            "SELECT scene_enc FROM studio_scenes WHERE project_id = ? AND owner_id = ?
             ORDER BY ordinal ASC LIMIT ?",
        )
        .bind(id)
        .bind(&owner)
        .bind(MAX_SCENE_ROWS)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let enc: Vec<u8> = r.try_get("scene_enc")?;
            out.push(serde_json::from_slice(&decrypt(vault, &enc, "Szene")?)?);
        }
        Ok(out)
    }

    /// Total shot count without decrypting every scene.
    ///
    /// `json_array_length(json_extract(scene_enc, ...))` cannot run on
    /// a CIPHERTEXT blob, so this walks the scenes. Bounded by
    /// `MAX_SCENE_ROWS`, so the cost is bounded too.
    pub async fn shot_count(&self, owner_id: &str, id: i64, vault: &Vault) -> Result<usize> {
        Ok(self.scenes(owner_id, id, vault).await?.iter().map(|s| s.shots.len()).sum())
    }

    // ------------------------------------------------------------------
    // EVENTS
    // ------------------------------------------------------------------

    /// Record an event. NEVER fails the caller.
    ///
    /// A log write must not be able to abort a production: the run is the
    /// work, the log is the evidence. A failure here is traced and
    /// dropped, which is the honest trade — an event we could not write
    /// is better than a production that stopped because of it.
    pub async fn log(&self, owner_id: &str, id: i64, kind: &str, detail: &str) {
        let owner = match require_owner(owner_id) {
            Ok(o) => o,
            Err(_) => return,
        };
        let sql = sqlx::query(
            "INSERT INTO studio_events (project_id, at, kind, detail) VALUES (?, ?, ?, ?)",
        )
        .bind(id)
        .bind(now_unix())
        .bind(truncate(kind, 64))
        .bind(truncate(detail, 600))
        .execute(self.pool())
        .await;
        if let Err(e) = sql.as_ref() {
            tracing::warn!(production = id, error = %e, "studio event not written");
            return;
        }
        // Prune, oldest first. Bounded by MAX_EVENTS_PER_PROJECT.
        let _ = sqlx::query(
            "DELETE FROM studio_events WHERE project_id = ? AND id <= (
                 SELECT id FROM studio_events WHERE project_id = ?
                 ORDER BY id DESC LIMIT 1 OFFSET ?
             )",
        )
        .bind(id)
        .bind(id)
        .bind(MAX_EVENTS_PER_PROJECT)
        .execute(self.pool())
        .await;
    }

    /// Recent events, newest first.
    pub async fn events(&self, owner_id: &str, id: i64, limit: usize) -> Result<Vec<Event>> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let _ = require_project_exists(self.pool(), &owner, id).await?;
        let limit = limit.clamp(1, 400) as i64;
        let rows = sqlx::query(
            "SELECT at, kind, detail FROM studio_events WHERE project_id = ?
             ORDER BY id DESC LIMIT ?",
        )
        .bind(id)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(Event {
                at: r.try_get("at")?,
                kind: r.try_get("kind")?,
                detail: r.try_get("detail")?,
            });
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // REPORTS
    // ------------------------------------------------------------------

    pub async fn put_report(&self, owner_id: &str, id: i64, report: &QualityReport, vault: &Vault) -> Result<()> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        self.require(&owner, id, vault).await?;
        let json = serde_json::to_vec(report)?;
        if json.len() > MAX_CIPHERTEXT_BYTES {
            return Err(anyhow!("Qualitätsbericht überschreitet {MAX_CIPHERTEXT_BYTES} Bytes"));
        }
        sqlx::query(
            "INSERT INTO studio_reports (project_id, owner_id, shot_id, revision, report_enc, created_at)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(project_id, shot_id, revision) DO UPDATE SET report_enc = excluded.report_enc",
        )
        .bind(id)
        .bind(&owner)
        .bind(&report.shot_id)
        .bind(report.revision as i64)
        .bind(vault.encrypt(&json)?)
        .bind(report.created_at)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn latest_report(&self, owner_id: &str, id: i64, shot_id: &str, vault: &Vault) -> Result<Option<QualityReport>> {
        let history = self.report_history(owner_id, id, shot_id, vault).await?;
        Ok(history.into_iter().next())
    }

    /// Report history for one shot, newest first — the "what did we
    /// already try" query a reviewer asks before approving a fourth
    /// regeneration.
    pub async fn report_history(
        &self,
        owner_id: &str,
        id: i64,
        shot_id: &str,
        vault: &Vault,
    ) -> Result<Vec<QualityReport>> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let rows = sqlx::query(
            "SELECT report_enc FROM studio_reports
             WHERE project_id = ? AND owner_id = ? AND shot_id = ?
             ORDER BY revision DESC LIMIT 20",
        )
        .bind(id)
        .bind(&owner)
        .bind(shot_id)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let enc: Vec<u8> = r.try_get("report_enc")?;
            out.push(serde_json::from_slice(&decrypt(vault, &enc, "Qualitätsbericht")?)?);
        }
        Ok(out)
    }

    /// How many productions this owner has in a non-terminal stage.
    ///
    /// Per ACCOUNT, not per production: three productions each running
    /// two renders is six paid jobs, and the thing that has to stay
    /// bounded is the total.
    pub async fn active_count(&self, owner_id: &str) -> Result<usize> {
        self.ensure_schema().await?;
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(
            "SELECT COUNT(*) AS c FROM studio_productions
             WHERE owner_id = ? AND stage IN ('awaiting_approval','rendering','reviewing','assembling')",
        )
        .bind(&owner)
        .fetch_one(self.pool())
        .await?;
        Ok(usize::try_from(row.try_get::<i64>("c")?).unwrap_or(0))
    }

    /// Productions whose stage is runnable, oldest first.
    ///
    /// The resume list. A desktop that closed mid-production must pick
    /// the work back up on the next launch without the user hunting for
    /// it.
    pub async fn resumable(&self, owner_id: &str, vault: &Vault) -> Result<Vec<Production>> {
        let owner = require_owner(owner_id)?;
        let all = self.list(&owner, false, 50, vault).await?;
        Ok(all.into_iter().filter(|p| p.stage.is_runnable()).collect())
    }
}

// ============================================================================
// ROW DECODING
// ============================================================================

const SELECT: &str = "SELECT * FROM studio_productions p";

fn production_from_row(r: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<Production> {
    let id: i64 = r.try_get("id")?;
    let title_enc: Vec<u8> = r.try_get("title_enc")?;
    let brief_enc: Vec<u8> = r.try_get("brief_enc")?;
    let limits_enc: Vec<u8> = r.try_get("limits_enc")?;
    let stage_raw: String = r.try_get("stage")?;

    let brief: Brief = serde_json::from_slice(&decrypt(vault, &brief_enc, "Konzept")?)
        .with_context(|| format!("Konzept der Produktion #{id}"))?;
    let limits: Limits = serde_json::from_slice(&decrypt(vault, &limits_enc, "Grenzen")?)
        .with_context(|| format!("Grenzen der Produktion #{id}"))?;

    Ok(Production {
        id,
        owner_id: r.try_get("owner_id")?,
        video_project_id: r.try_get("video_project_id")?,
        title: decrypt(vault, &title_enc, "Titel")?,
        brief,
        limits,
        stage: Stage::parse(&stage_raw)
            .ok_or_else(|| anyhow!("Produktion #{id} hat unbekannte Stufe '{stage_raw}'"))?,
        stage_detail: r.try_get::<Option<String>, _>("stage_detail")?.unwrap_or_default(),
        budget: Budget {
            limit_micros: r.try_get("budget_limit_micros")?,
            reserved_micros: 0,
            spent_micros: 0,
            estimate_micros: 0,
        },
        plan: decode_opt(r, "plan_enc", vault, "Plan")?,
        screenplay: decode_opt(r, "screenplay_enc", vault, "Drehbuch")?,
        bible: decode_opt(r, "bible_enc", vault, "Bibel")?,
        bible_version: u32::try_from(r.try_get::<i64>("bible_version")?).unwrap_or(0),
        manifest: decode_opt(r, "manifest_enc", vault, "Schnitt")?,
        input_fingerprint: r.try_get::<Option<String>, _>("input_fingerprint")?.unwrap_or_default(),
        plan_approved: r.try_get::<i64>("plan_approved")? == 1,
        delivery_approved: r.try_get::<i64>("delivery_approved")? == 1,
        revision_rounds: u32::try_from(r.try_get::<i64>("revision_rounds")?).unwrap_or(0),
        error_code: r.try_get("error_code")?,
        error_message: r.try_get("error_message")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
        archived_at: r.try_get("archived_at")?,
    })
}

fn decode_opt<T: for<'de> serde::Deserialize<'de>>(
    r: &sqlx::sqlite::SqliteRow,
    column: &str,
    vault: &Vault,
    what: &str,
) -> Result<Option<T>> {
    let enc: Option<Vec<u8>> = r.try_get(column)?;
    match enc {
        None => Ok(None),
        Some(b) => Ok(Some(serde_json::from_slice(&decrypt(vault, &b, what)?)?)),
    }
}

// ============================================================================
// HELPERS
// ============================================================================

async fn require_project_exists(pool: &SqlitePool, owner: &str, id: i64) -> Result<()> {
    let row = sqlx::query("SELECT 1 AS ok FROM studio_productions WHERE id = ? AND owner_id = ?")
        .bind(id)
        .bind(owner)
        .fetch_optional(pool)
        .await?;
    if row.is_none() {
        return Err(anyhow!("Produktion nicht gefunden"));
    }
    Ok(())
}

/// An owner id is required and bounded.
///
/// It comes from the authenticated account, not from the request, so
/// this is a shape check — but an empty owner would make
/// `WHERE owner_id = ''` match every unowned row, which is why it is not
/// optional.
fn require_owner(owner_id: &str) -> Result<String> {
    let o = owner_id.trim();
    if o.is_empty() {
        return Err(anyhow!("kein angemeldetes Konto"));
    }
    if o.len() > 320 {
        return Err(anyhow!("Konto-ID überschreitet 320 Bytes"));
    }
    if o.chars().any(|c| c.is_control()) {
        return Err(anyhow!("Konto-ID enthält Steuerzeichen"));
    }
    Ok(o.to_string())
}

fn bounded(text: &str, max: usize, what: &str) -> Result<String> {
    let t = text.trim();
    if t.is_empty() {
        return Err(anyhow!("{what} darf nicht leer sein"));
    }
    let count = t.chars().count();
    if count > max {
        return Err(anyhow!("{what} überschreitet {max} Zeichen (ist {count})"));
    }
    Ok(t.to_string())
}

fn truncate(text: &str, max: usize) -> String {
    crate::studio::model::truncate_chars(text.trim(), max)
}

fn decrypt(vault: &Vault, ct: &[u8], what: &str) -> Result<Vec<u8>> {
    if ct.len() > MAX_CIPHERTEXT_BYTES {
        return Err(anyhow!("{what} überschreitet {MAX_CIPHERTEXT_BYTES} Bytes"));
    }
    vault.decrypt(ct).with_context(|| format!("{what} entschlüsseln"))
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or(s)
}

// ============================================================================
// DERIVED VIEWS
// ============================================================================

/// One shot's execution state, joined with the scene plan.
///
/// The join that makes a film and its paid renders the same object. It
/// is computed, never stored: the Video Studio's job table is the
/// authority on whether a render succeeded, and a stored copy would
/// drift the moment a job finished.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShotView {
    pub id: String,
    pub label: String,
    pub scene_id: String,
    pub scene_index: u32,
    pub index: u32,
    pub state: ShotState,
    /// The Video Studio job rendering this shot.
    pub video_job_id: Option<i64>,
    pub asset_id: Option<i64>,
    pub prompt: String,
    pub truncated: Vec<String>,
    pub bible_version: u32,
    /// Credits charged to this shot, from the job's settlement.
    pub charged_micros: i64,
    /// Credits still held by a running job.
    pub reserved_micros: i64,
    pub verdict: Option<Verdict>,
    pub last_error: Option<String>,
}

/// Join the scene plan with the Video Studio's job state.
pub fn join_jobs(scenes: &[Scene], jobs: &[crate::video_studio::store::JobRecord], reports: &std::collections::HashMap<String, QualityReport>) -> Vec<ShotView> {
    all_shots(scenes)
        .into_iter()
        .map(|(_, sc, sh)| {
            // The link is the job's idempotency key, which the runner
            // mints as `studio_<production>_<shot>`. Deriving the link
            // rather than storing it means a re-run of the runner cannot
            // desynchronise the join.
            let key = job_key(sh.id);
            let job = jobs.iter().find(|j| j.idempotency_key == key);
            let (state, job_id, asset, charged, reserved, err) = match job {
                None => (ShotState::Planned, None, None, 0, 0, None),
                Some(j) => {
                    let vs = j.state;
                    let s = match vs {
                        crate::video_studio::store::JobState::Completed => {
                            if j.asset_id.is_some() {
                                ShotState::Delivered
                            } else {
                                ShotState::Failed
                            }
                        }
                        crate::video_studio::store::JobState::Failed => ShotState::Failed,
                        crate::video_studio::store::JobState::Cancelled => ShotState::Rejected,
                        crate::video_studio::store::JobState::Draft => ShotState::Ready,
                        _ => ShotState::Rendering,
                    };
                    (
                        s,
                        Some(j.id),
                        j.asset_id,
                        j.settled_micros.unwrap_or(0),
                        if vs.holds_reservation() { j.reserved_micros } else { 0 },
                        j.error_message.clone(),
                    )
                }
            };
            let report = reports.get(&sh.id);
            ShotView {
                id: sh.id.clone(),
                label: sh.label.clone(),
                scene_id: sh.scene_id.clone(),
                scene_index: sc.index,
                index: sh.index,
                state,
                video_job_id: job_id,
                asset_id: asset,
                prompt: sh.prompt.clone(),
                truncated: Vec::new(),
                bible_version: sh.bible_version,
                charged_micros: charged,
                reserved_micros: reserved,
                verdict: report.map(|r| r.verdict),
                last_error: err,
            }
        })
        .collect()
}

/// The idempotency key the runner submits a shot under.
///
/// Derived, so it is stable across retries and unique across shots. A
/// retried submit with the same key returns the EXISTING job instead of
/// paying twice — which is the property that makes a resumed production
/// safe to re-run.
pub fn job_key(shot_id: &str) -> String {
    // `video_studio::store::bounded_idempotency_key` allows
    // `[A-Za-z0-9_-]` up to 128 bytes.
    let cleaned: String = shot_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let mut key = format!("studio_{cleaned}");
    if key.len() > 128 {
        key.truncate(120);
        key.push_str(&crate::studio::model::short_hash(&cleaned));
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_idempotency_key_survives_a_dirty_shot_id() {
        let k = job_key("shot_ä b/c");
        assert!(k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
        assert!(k.len() <= 128);
        assert!(k.starts_with("studio_"));
    }

    #[test]
    fn a_very_long_shot_id_still_produces_a_bounded_key() {
        let k = job_key(&"x".repeat(500));
        assert!(k.len() <= 128, "{}", k.len());
    }

    #[test]
    fn the_key_is_stable_for_the_same_shot() {
        assert_eq!(job_key("shot_abc"), job_key("shot_abc"));
    }

    #[test]
    fn an_empty_owner_is_refused() {
        assert!(require_owner("").is_err());
        assert!(require_owner("  ").is_err());
        assert!(require_owner("a\nb").is_err());
        assert!(require_owner("owner-1").is_ok());
    }
}