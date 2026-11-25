// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// AUTOFILM — PERSISTENCE (Milo Studios)
// ============================================================================
//
// Named `autofilm` rather than `milo_studios` because a parallel agent is
// concurrently writing a module under the latter name in the same crate,
// and two owners editing one directory is a losing race for both. The
// module is the Milo Studios backend either way; the name is internal.
//
// THE SAME RULE AS THE VIDEO STUDIO, AND FOR THE SAME REASON
// --------------------------------------------------------
// Every read and every write carries `owner_id`. A row id is a small
// integer; nothing about `WHERE id = 42` says whose row 42 is.
//
// THE CROSS-TABLE QUESTION
// ------------------------
// Milo Studios does not own its media and does not own its money. Both
// live in `video_jobs` and `video_assets`, which the Video Studio owns.
// Two facts follow and both are enforced here:
//
//   1. A shot's generation is a POINTER, never a copy. `studio_shots`
//      carries `generation_job_id` and `asset_id` as foreign keys, so the
//      settlement, the refund and the reservation all happen exactly once,
//      in the subsystem that owns them.
//   2. Reading across the boundary requires BOTH owner ids to match. A
//      query that joined `studio_shots` to `video_jobs` on id alone would
//      let a stale rowid leak another account's job. Every cross-table read
//      below therefore pins `s.owner_id = ?` AND `j.owner_id = ?`.
//
// MONEY IS DERIVED, NOT INCREMENTED
// ---------------------------------
// `spent_micros` and `held_micros` on the project row are a CACHE, and
// [`StudioStore::recount_money`] rebuilds them from the settled and open
// `video_jobs` rows. They are never the authority. A counter that is
// incremented optimistically is a counter that is wrong after the first
// crash, and a budget computed from it is a budget that can be overrun.

use crate::crypto::Vault;
use crate::autofilm::domain::*;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

/// Most rows any single list read returns.
pub const MAX_LIST_ROWS: i64 = 500;

/// Upper bound on any single decrypted column.
const MAX_FIELD_CIPHERTEXT_BYTES: usize = 2 * 1024 * 1024;

// ============================================================================
// RECORD TYPES
// ============================================================================

/// A scene, as read back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SceneRecord {
    pub id: i64,
    pub project_id: i64,
    pub ordinal: u32,
    pub slug: String,
    pub title: String,
    pub synopsis: String,
    pub location: String,
    pub time_of_day: String,
    pub objective: String,
    pub duration_secs: u32,
    pub created_at: i64,
    pub updated_at: i64,
}

/// A shot, as read back.
///
/// Both the normalized specification and the compiled prompt are kept. The
/// spec is what the user may edit; the prompt is what was actually sent.
/// Keeping only one of them makes it impossible to answer "why does this
/// shot look like this?".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShotRecord {
    pub id: i64,
    pub project_id: i64,
    pub scene_id: i64,
    pub ordinal: u32,
    pub spec: ShotSpec,
    /// The exact text handed to the provider.
    pub prompt: String,
    pub bible_version: i64,
    pub duration_secs: u32,
    pub state: ShotState,
    pub generation_job_id: Option<i64>,
    pub asset_id: Option<i64>,
    pub quoted_micros: i64,
    pub charged_micros: i64,
    pub attempts: u32,
    pub locked: bool,
    pub approved: bool,
    pub qa_state: QaVerdict,
    pub qa_score: Option<f64>,
    pub qa_note: Option<String>,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ShotRecord {
    /// Whether the orchestrator may spend a revision on this shot.
    ///
    /// Four conditions, all of which must hold. The precedence is spelled
    /// out rather than left to `&&` binding against `||`:
    ///
    ///   * locked     — a locked shot is never touched, full stop;
    ///   * approved   — an approved shot is never regenerated because a
    ///                  later stage would prefer another;
    ///   * needs work — only `Rejected` and `Failed` qualify;
    ///   * budget     — `attempts` below the caller's bounds.
    pub fn allows_revision(&self, max_retries: u32, max_rounds: u32) -> bool {
        if self.locked || self.approved {
            return false;
        }
        if !self.state.needs_retry() {
            return false;
        }
        self.attempts < max_retries && self.attempts < max_rounds
    }
}

/// An append-only bible version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BibleRecord {
    pub id: i64,
    pub project_id: i64,
    pub version: i64,
    pub body: ProductionBible,
    pub content_hash: String,
    pub reason: String,
    pub created_at: i64,
}

/// An editing manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EditRecord {
    pub id: i64,
    pub project_id: i64,
    pub manifest: EditManifest,
    pub content_hash: String,
    /// "draft" | "rendering" | "complete" | "failed"
    pub state: String,
    pub output_rel_path: Option<String>,
    pub output_sha256: Option<String>,
    pub output_bytes: Option<u64>,
    pub output_duration_secs: Option<f64>,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

// ============================================================================
// STORE
// ============================================================================

/// Data access for Milo Studios.
///
/// Holds a `SqlitePool` handle rather than the whole `Db`, for the same
/// reason `VideoStore` does: the studios tables are reachable only through
/// this type, obtained from `Db::studios_pool()`.
#[derive(Debug, Clone)]
pub struct StudioStore {
    pool: SqlitePool,
}

impl StudioStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    // ------------------------------------------------------------------
    // PROJECTS
    // ------------------------------------------------------------------

    /// Create a production project.
    pub async fn create_project(
        &self,
        owner_id: &str,
        title: &str,
        brief: &CreativeBrief,
        vault: &Vault,
    ) -> Result<ProductionProject> {
        let owner = require_owner(owner_id)?;
        let title = clean_title(title).map_err(|e| anyhow!("{e}"))?;
        let title_enc = vault.encrypt(title.as_bytes())?;
        let brief_enc = vault.encrypt(serde_json::to_vec(brief)?.as_slice())?;
        let now = now_unix();

        let res = sqlx::query(
            "INSERT INTO studio_projects
                (owner_id, title_enc, brief_enc, language, target_duration_secs,
                 aspect_ratio, resolution, frame_rate, autonomy, stage, run_state,
                 budget_ceiling_micros, max_concurrent_jobs, max_retries_per_shot,
                 max_revision_rounds, created_at, updated_at)
             VALUES (?, ?, ?, ?, 0, 'adaptive', '720p', 24, 'guided', 'brief', 'idle',
                     0, 2, 2, 3, ?, ?)",
        )
        .bind(&owner)
        .bind(&title_enc)
        .bind(&brief_enc)
        .bind(&brief.language)
        .bind(now)
        .bind(now)
        .execute(self.pool())
        .await?;

        Ok(ProductionProject {
            id: res.last_insert_rowid(),
            owner,
            title,
            brief: brief.clone(),
            language: brief.language.clone(),
            target_duration_secs: 0,
            aspect_ratio: "adaptive".into(),
            resolution: "720p".into(),
            frame_rate: 24,
            autonomy: Autonomy::Guided,
            stage: Stage::Brief,
            run_state: RunState::Idle,
            bible_version: 0,
            budget_ceiling_micros: 0,
            spent_micros: 0,
            held_micros: 0,
            max_concurrent_jobs: 2,
            max_retries_per_shot: 2,
            max_revision_rounds: 3,
            checkpoint_stage: None,
            blocked_reason: None,
            error_message: None,
            created_at: now,
            updated_at: now,
            finished_at: None,
            archived_at: None,
        })
    }

    /// Recent projects for one owner, newest first.
    pub async fn list_projects(
        &self,
        owner_id: &str,
        include_archived: bool,
        limit: usize,
        vault: &Vault,
    ) -> Result<Vec<ProductionProject>> {
        let owner = require_owner(owner_id)?;
        let limit = limit.clamp(1, 200) as i64;
        let sql = if include_archived {
            "SELECT * FROM studio_projects WHERE owner_id = ? ORDER BY updated_at DESC LIMIT ?"
        } else {
            "SELECT * FROM studio_projects WHERE owner_id = ? AND archived_at IS NULL
             ORDER BY updated_at DESC LIMIT ?"
        };
        let rows = sqlx::query(sql)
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

    /// Fetch one project, or `None` when it does not exist FOR THIS OWNER.
    ///
    /// `None` covers both "no such row" and "row belongs to someone else",
    /// deliberately: distinguishing them would let a caller enumerate which
    /// project ids exist on the installation.
    pub async fn get_project(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Option<ProductionProject>> {
        let owner = require_owner(owner_id)?;
        let row = sqlx::query("SELECT * FROM studio_projects WHERE id = ? AND owner_id = ?")
            .bind(project_id)
            .bind(&owner)
            .fetch_optional(self.pool())
            .await?;
        match row {
            None => Ok(None),
            Some(r) => Ok(Some(project_from_row(&r, vault)?)),
        }
    }

    /// Assert that a project exists for this owner, before any write into
    /// it. A shot can therefore never be attached to somebody else's
    /// project id.
    pub async fn require_project(&self, owner_id: &str, project_id: i64) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let row = sqlx::query("SELECT 1 AS ok FROM studio_projects WHERE id = ? AND owner_id = ?")
            .bind(project_id)
            .bind(&owner)
            .fetch_optional(self.pool())
            .await?;
        if row.is_none() {
            return Err(anyhow!("Produktion nicht gefunden"));
        }
        Ok(())
    }

    /// Update the project settings a user can change mid-production.
    ///
    /// Every field is optional so the UI sends only what changed. `None`
    /// leaves a field alone — which is why this cannot be used to clear a
    /// value; see [`Self::set_blocked`] for the one case where clearing is
    /// the point.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_settings(
        &self,
        owner_id: &str,
        project_id: i64,
        title: Option<&str>,
        brief: Option<&CreativeBrief>,
        target_duration_secs: Option<u32>,
        aspect_ratio: Option<&str>,
        resolution: Option<&str>,
        frame_rate: Option<u32>,
        autonomy: Option<Autonomy>,
        budget_ceiling_micros: Option<i64>,
        max_concurrent_jobs: Option<u32>,
        max_retries_per_shot: Option<u32>,
        max_revision_rounds: Option<u32>,
        vault: &Vault,
    ) -> Result<ProductionProject> {
        let owner = require_owner(owner_id)?;
        self.require_project(&owner, project_id).await?;

        if let Some(d) = target_duration_secs {
            if d > MAX_TARGET_DURATION_SECS {
                return Err(anyhow!(
                    "Die Ziellänge von {d} s überschreitet das Maximum von {MAX_TARGET_DURATION_SECS} s."
                ));
            }
        }
        if let Some(c) = max_concurrent_jobs {
            if c == 0 || c > HARD_MAX_CONCURRENT_JOBS {
                return Err(anyhow!(
                    "Es sind höchstens {HARD_MAX_CONCURRENT_JOBS} gleichzeitige Generationen erlaubt."
                ));
            }
        }
        if let Some(r) = max_retries_per_shot {
            if r > HARD_MAX_RETRIES_PER_SHOT {
                return Err(anyhow!(
                    "Es sind höchstens {HARD_MAX_RETRIES_PER_SHOT} Versuche pro Shot erlaubt."
                ));
            }
        }
        if let Some(r) = max_revision_rounds {
            if r > HARD_MAX_REVISION_ROUNDS {
                return Err(anyhow!(
                    "Es sind höchstens {HARD_MAX_REVISION_ROUNDS} Revisionsrunden erlaubt."
                ));
            }
        }
        if let Some(b) = budget_ceiling_micros {
            if b < 0 || b > MAX_PROJECT_BUDGET_MICROS {
                return Err(anyhow!(
                    "Das Budgetlimit muss zwischen 0 und {} Credits liegen.",
                    MAX_PROJECT_BUDGET_MICROS
                ));
            }
        }

        let title_enc = match title {
            Some(t) => {
                Some(vault.encrypt(clean_title(t).map_err(|e| anyhow!("{e}"))?.as_bytes())?)
            }
            None => None,
        };
        let brief_enc = match brief {
            Some(b) => Some(vault.encrypt(serde_json::to_vec(b)?.as_slice())?),
            None => None,
        };

        sqlx::query(
            "UPDATE studio_projects SET
                title_enc             = COALESCE(?, title_enc),
                brief_enc             = COALESCE(?, brief_enc),
                target_duration_secs  = COALESCE(?, target_duration_secs),
                aspect_ratio          = COALESCE(?, aspect_ratio),
                resolution            = COALESCE(?, resolution),
                frame_rate            = COALESCE(?, frame_rate),
                autonomy              = COALESCE(?, autonomy),
                budget_ceiling_micros = COALESCE(?, budget_ceiling_micros),
                max_concurrent_jobs   = COALESCE(?, max_concurrent_jobs),
                max_retries_per_shot  = COALESCE(?, max_retries_per_shot),
                max_revision_rounds   = COALESCE(?, max_revision_rounds),
                updated_at            = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(title_enc)
        .bind(brief_enc)
        .bind(target_duration_secs.map(i64::from))
        .bind(aspect_ratio)
        .bind(resolution)
        .bind(frame_rate.map(i64::from))
        .bind(autonomy.map(|a| a.as_str()))
        .bind(budget_ceiling_micros)
        .bind(max_concurrent_jobs.map(i64::from))
        .bind(max_retries_per_shot.map(i64::from))
        .bind(max_revision_rounds.map(i64::from))
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;

        self.get_project(&owner, project_id, vault)
            .await?
            .ok_or_else(|| anyhow!("Produktion verschwunden beim Speichern"))
    }

    /// Move the orchestrator's run state without changing stage. Used by
    /// the pause path.
    pub async fn set_run_state(
        &self,
        owner_id: &str,
        project_id: i64,
        run_state: RunState,
        stage: Stage,
        checkpoint: Option<Stage>,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let res = sqlx::query(
            "UPDATE studio_projects SET run_state = ?, stage = ?, checkpoint_stage = ?,
                updated_at = ? WHERE id = ? AND owner_id = ?",
        )
        .bind(run_state.as_str())
        .bind(stage.as_str())
        .bind(checkpoint.map(|s| s.as_str()))
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion nicht gefunden"));
        }
        Ok(())
    }

    /// Record that the project cannot proceed, and why.
    ///
    /// `reason` is `Option` so clearing and setting are the same function —
    /// a second "unblock" query is a second place to forget the owner
    /// predicate.
    pub async fn set_blocked(
        &self,
        owner_id: &str,
        project_id: i64,
        reason: Option<&str>,
        error: Option<&str>,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let res = sqlx::query(
            "UPDATE studio_projects SET blocked_reason = ?, error_message = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(reason.map(bounded_text_row))
        .bind(error.map(bounded_text_row))
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion nicht gefunden"));
        }
        Ok(())
    }

    /// Advance the production by exactly one stage, writing the checkpoint
    /// in the same statement.
    ///
    /// Moving backwards is permitted — a rejected approval returns the
    /// production to `Shots` — but the checkpoint records where a restart
    /// should begin, and it is the checkpoint, not the stage, that a resume
    /// reads. Writing both from one call is what keeps them from
    /// disagreeing after a crash between two updates.
    pub async fn advance(
        &self,
        owner_id: &str,
        project_id: i64,
        to: Stage,
        run_state: RunState,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let checkpoint = to.resume_into().map(|s| s.as_str());
        let now = now_unix();
        let finished = if to == Stage::Delivered { Some(now) } else { None };
        let res = sqlx::query(
            "UPDATE studio_projects SET stage = ?, run_state = ?, checkpoint_stage = ?,
                finished_at = ?, blocked_reason = ?, error_message = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(to.as_str())
        .bind(run_state.as_str())
        .bind(checkpoint)
        .bind(finished)
        .bind(now)
        .bind(now)
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion nicht gefunden"));
        }
        Ok(())
    }

    /// Rebuild `spent_micros` and `held_micros` from the video jobs.
    ///
    /// The authority is the job table: `settled_micros` on a completed job
    /// is what the user was actually charged, and `reserved_micros` on an
    /// open job is what is actually held. The project row's counters are a
    /// cache of those two sums, and this is the function that rebuilds it.
    ///
    /// Both sides of the join are owner-scoped. A project row whose
    /// `generation_job_id` pointed at another account's job would otherwise
    /// show that job's cost.
    pub async fn recount_money(&self, owner_id: &str, project_id: i64) -> Result<(i64, i64)> {
        let owner = require_owner(owner_id)?;
        self.require_project(&owner, project_id).await?;

        let row = sqlx::query(
            "SELECT
                 COALESCE(SUM(CASE WHEN j.state = 'completed' THEN j.settled_micros ELSE 0 END), 0) AS spent,
                 COALESCE(SUM(CASE WHEN j.state NOT IN ('completed','failed','cancelled')
                                   THEN j.reserved_micros ELSE 0 END), 0) AS held
             FROM studio_shots s
             JOIN video_jobs j ON j.id = s.generation_job_id
             WHERE s.project_id = ? AND s.owner_id = ? AND j.owner_id = ?",
        )
        .bind(project_id)
        .bind(&owner)
        .bind(&owner)
        .fetch_one(self.pool())
        .await?;

        let spent: i64 = row.try_get("spent")?;
        let held: i64 = row.try_get("held")?;

        sqlx::query(
            "UPDATE studio_projects SET spent_micros = ?, held_micros = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(spent)
        .bind(held)
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;

        Ok((spent, held))
    }

    pub async fn archive_project(&self, owner_id: &str, project_id: i64) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let res = sqlx::query(
            "UPDATE studio_projects SET archived_at = ?, updated_at = ?
             WHERE id = ? AND owner_id = ? AND archived_at IS NULL",
        )
        .bind(now_unix())
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion nicht gefunden oder bereits archiviert"));
        }
        Ok(())
    }

    /// Permanently delete a production. Video jobs and assets are LEFT
    /// ALONE: they are the user's paid work, they are owned by the Video
    /// Studio, and a studio project row is not a licence to destroy them.
    pub async fn delete_project(&self, owner_id: &str, project_id: i64) -> Result<()> {
        let owner = require_owner(owner_id)?;
        self.require_project(&owner, project_id).await?;
        sqlx::query("DELETE FROM studio_projects WHERE id = ? AND owner_id = ?")
            .bind(project_id)
            .bind(&owner)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // BIBLE
    // ------------------------------------------------------------------

    /// Append a new bible version.
    ///
    /// The version number is derived inside the transaction from
    /// `MAX(version) + 1` rather than passed in, so two concurrent
    /// revisions cannot both claim version 4. The UNIQUE index on
    /// `(project_id, version)` is the backstop; deriving it is what makes
    /// the index something that rarely has to fire.
    pub async fn append_bible(
        &self,
        owner_id: &str,
        project_id: i64,
        body: &ProductionBible,
        reason: &str,
        vault: &Vault,
    ) -> Result<BibleRecord> {
        let owner = require_owner(owner_id)?;
        self.require_project(&owner, project_id).await?;

        let body_norm = normalize_bible(body);
        let body_enc = vault.encrypt(serde_json::to_vec(&body_norm)?.as_slice())?;
        let hash = content_hash(&serde_json::to_vec(&body_norm)?);
        let now = now_unix();

        let mut tx = self.pool().begin().await?;
        let row = sqlx::query(
            "SELECT COALESCE(MAX(version), 0) AS v FROM studio_bibles
             WHERE project_id = ? AND owner_id = ?",
        )
        .bind(project_id)
        .bind(&owner)
        .fetch_one(&mut *tx)
        .await?;
        let version: i64 = row.try_get::<i64>("v")? + 1;

        let res = sqlx::query(
            "INSERT INTO studio_bibles
                (project_id, owner_id, version, body_enc, content_hash, reason, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&owner)
        .bind(version)
        .bind(&body_enc)
        .bind(&hash)
        .bind(reason)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        let id = res.last_insert_rowid();

        sqlx::query("UPDATE studio_projects SET bible_version = ?, updated_at = ?
                     WHERE id = ? AND owner_id = ?")
            .bind(version)
            .bind(now)
            .bind(project_id)
            .bind(&owner)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        let mut stored = body_norm;
        stored.version = version;
        Ok(BibleRecord {
            id,
            project_id,
            version,
            body: stored,
            content_hash: hash,
            reason: reason.to_string(),
            created_at: now,
        })
    }

    /// The current bible version, or `None` when the project has none yet.
    pub async fn current_bible(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Option<BibleRecord>> {
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(
            "SELECT id, project_id, version, body_enc, content_hash, reason, created_at
             FROM studio_bibles WHERE project_id = ? AND owner_id = ?
             ORDER BY version DESC LIMIT 1",
        )
        .bind(project_id)
        .bind(&owner)
        .fetch_optional(self.pool())
        .await?;
        match row {
            None => Ok(None),
            Some(r) => Ok(Some(bible_from_row(&r, vault)?)),
        }
    }

    /// Every bible version, oldest first.
    pub async fn bible_history(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Vec<BibleRecord>> {
        let owner = require_owner(owner_id)?;
        let rows = sqlx::query(
            "SELECT id, project_id, version, body_enc, content_hash, reason, created_at
             FROM studio_bibles WHERE project_id = ? AND owner_id = ? ORDER BY version ASC",
        )
        .bind(project_id)
        .bind(&owner)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(bible_from_row(&r, vault)?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // SCENES
    // ------------------------------------------------------------------

    /// Replace a project's whole scene list in one transaction.
    ///
    /// Replace rather than append: the director's output is the
    /// authoritative scene list, and reconciling an append against a
    /// previous draft is more code than re-deriving it. Shots are
    /// DETACHED first, not cascaded — they carry the money, so a re-plan
    /// must not take a paid shot with it.
    pub async fn replace_scenes(
        &self,
        owner_id: &str,
        project_id: i64,
        scenes: &[(u32, String, String, String, String, String, String, u32)],
        vault: &Vault,
    ) -> Result<Vec<SceneRecord>> {
        let owner = require_owner(owner_id)?;
        self.require_project(&owner, project_id).await?;
        if scenes.len() > MAX_SCENES_PER_PROJECT as usize {
            return Err(anyhow!(
                "{} Szenen; erlaubt sind höchstens {MAX_SCENES_PER_PROJECT}.",
                scenes.len()
            ));
        }
        let now = now_unix();

        let mut tx = self.pool().begin().await?;

        sqlx::query(
            "UPDATE studio_shots SET scene_id = 0 WHERE project_id = ? AND owner_id = ?",
        )
        .bind(project_id)
        .bind(&owner)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM studio_scenes WHERE project_id = ? AND owner_id = ?")
            .bind(project_id)
            .bind(&owner)
            .execute(&mut *tx)
            .await?;

        for (ordinal, slug, title, synopsis, location, time_of_day, objective, secs) in scenes {
            sqlx::query(
                "INSERT INTO studio_scenes
                    (project_id, owner_id, ordinal, slug, title_enc, synopsis_enc,
                     location_enc, time_of_day, objective_enc, duration_secs, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(project_id)
            .bind(&owner)
            .bind(i64::from(*ordinal))
            .bind(slug)
            .bind(vault.encrypt(title.as_bytes())?)
            .bind(vault.encrypt(synopsis.as_bytes())?)
            .bind(vault.encrypt(location.as_bytes())?)
            .bind(time_of_day)
            .bind(vault.encrypt(objective.as_bytes())?)
            .bind(i64::from(*secs))
            .bind(now)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("UPDATE studio_projects SET updated_at = ? WHERE id = ? AND owner_id = ?")
            .bind(now)
            .bind(project_id)
            .bind(&owner)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        // Read back so the returned records carry real row ids.
        self.list_scenes(&owner, project_id, vault).await
    }

    pub async fn list_scenes(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Vec<SceneRecord>> {
        let owner = require_owner(owner_id)?;
        let rows = sqlx::query(
            "SELECT id, project_id, ordinal, slug, title_enc, synopsis_enc, location_enc,
                    time_of_day, objective_enc, duration_secs, created_at, updated_at
             FROM studio_scenes WHERE project_id = ? AND owner_id = ? ORDER BY ordinal ASC",
        )
        .bind(project_id)
        .bind(&owner)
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

    /// Insert a shot, or return the existing one for this ordinal.
    ///
    /// Idempotent on `(scene_id, ordinal)`, which is what makes the
    /// cinematography stage safely re-runnable: a resumed orchestrator
    /// re-planning scene 2 does not create a second copy of shot 3. A shot
    /// that already carries a `generation_job_id` keeps it — the plan may
    /// be revised, the paid work may not.
    pub async fn upsert_shot(
        &self,
        owner_id: &str,
        project_id: i64,
        scene_id: i64,
        ordinal: u32,
        plan: &ShotPlan,
        prompt: &str,
        bible_version: i64,
        vault: &Vault,
    ) -> Result<ShotRecord> {
        let owner = require_owner(owner_id)?;
        self.require_project(&owner, project_id).await?;
        assert_scene_owned(self.pool(), &owner, project_id, scene_id).await?;

        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM studio_shots WHERE project_id = ? AND owner_id = ?",
        )
        .bind(project_id)
        .bind(&owner)
        .fetch_one(self.pool())
        .await?;
        if total >= MAX_SHOTS_PER_PROJECT as i64 {
            return Err(anyhow!(
                "Dieses Projekt hat bereits {MAX_SHOTS_PER_PROJECT} Shots."
            ));
        }

        let spec_enc = vault.encrypt(serde_json::to_vec(&plan.spec)?.as_slice())?;
        let prompt_enc = vault.encrypt(prompt.as_bytes())?;
        let now = now_unix();

        sqlx::query(
            "INSERT INTO studio_shots
                (project_id, scene_id, owner_id, ordinal, spec_enc, prompt_enc, bible_version,
                 duration_secs, state, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
             ON CONFLICT(scene_id, ordinal) DO NOTHING",
        )
        .bind(project_id)
        .bind(scene_id)
        .bind(&owner)
        .bind(i64::from(ordinal))
        .bind(&spec_enc)
        .bind(&prompt_enc)
        .bind(bible_version)
        .bind(i64::from(plan.duration_secs))
        .bind(now)
        .bind(now)
        .execute(self.pool())
        .await?;

        self.get_shot_by_ordinal(&owner, scene_id, ordinal, vault)
            .await?
            .ok_or_else(|| anyhow!("Shot verschwunden unmittelbar nach dem Anlegen"))
    }

    pub async fn get_shot(
        &self,
        owner_id: &str,
        shot_id: i64,
        vault: &Vault,
    ) -> Result<Option<ShotRecord>> {
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(&SHOT_SELECT)
            .bind(shot_id)
            .bind(&owner)
            .fetch_optional(self.pool())
            .await?;
        match row {
            None => Ok(None),
            Some(r) => Ok(Some(shot_from_row(&r, vault)?)),
        }
    }

    async fn get_shot_by_ordinal(
        &self,
        owner_id: &str,
        scene_id: i64,
        ordinal: u32,
        vault: &Vault,
    ) -> Result<Option<ShotRecord>> {
        let row = sqlx::query(&format!(
            "{SHOT_SELECT} WHERE s.scene_id = ? AND s.ordinal = ? AND s.owner_id = ? LIMIT 1"
        ))
        .bind(scene_id)
        .bind(i64::from(ordinal))
        .bind(owner_id)
        .fetch_optional(self.pool())
        .await?;
        match row {
            None => Ok(None),
            Some(r) => Ok(Some(shot_from_row(&r, vault)?)),
        }
    }

    /// Every shot in a project, in cut order.
    pub async fn list_shots(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Vec<ShotRecord>> {
        let owner = require_owner(owner_id)?;
        let rows = sqlx::query(&format!(
            "{SHOT_SELECT} WHERE s.project_id = ? AND s.owner_id = ?
             ORDER BY sc.ordinal ASC, s.ordinal ASC"
        ))
        .bind(project_id)
        .bind(&owner)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(shot_from_row(&r, vault)?);
        }
        Ok(out)
    }

    /// Shots in a state, for the orchestrator's next-work query.
    pub async fn shots_in_states(
        &self,
        owner_id: &str,
        project_id: i64,
        states: &[ShotState],
        limit: usize,
        vault: &Vault,
    ) -> Result<Vec<ShotRecord>> {
        let owner = require_owner(owner_id)?;
        if states.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = std::iter::repeat("?")
            .take(states.len())
            .collect::<Vec<_>>()
            .join(",");
        let mut q = sqlx::query(&format!(
            "{SHOT_SELECT} WHERE s.project_id = ? AND s.owner_id = ? AND s.state IN ({placeholders})
             ORDER BY sc.ordinal ASC, s.ordinal ASC LIMIT ?"
        ))
        .bind(project_id)
        .bind(&owner);
        for s in states {
            q = q.bind(s.as_str());
        }
        let rows = q
            .bind(limit.clamp(1, 500) as i64)
            .fetch_all(self.pool())
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(shot_from_row(&r, vault)?);
        }
        Ok(out)
    }

    /// Attach a real video job to a shot.
    ///
    /// Refuses a shot that is locked, and refuses to REBIND a shot that
    /// already points at a different job. The second condition is the
    /// double-charge guard at the shot level: a retried submit that somehow
    /// produced a second `video_jobs` row cannot silently re-point the shot
    /// at it, because the earlier job holds a credit reservation that would
    /// then have no owner.
    pub async fn bind_generation(
        &self,
        owner_id: &str,
        shot_id: i64,
        job_id: i64,
        quoted_micros: i64,
        vault: &Vault,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let existing = self
            .get_shot(&owner, shot_id, vault)
            .await?
            .ok_or_else(|| anyhow!("Shot nicht gefunden"))?;
        if existing.locked {
            return Err(anyhow!(
                "Shot {} ist gesperrt und wird nicht neu erzeugt.",
                existing.id
            ));
        }
        if let Some(prev) = existing.generation_job_id {
            if prev != job_id {
                return Err(anyhow!(
                    "Shot {} hängt bereits an Generation {prev}; die neue Generation {job_id} \
                     wurde nicht übernommen.",
                    existing.id
                ));
            }
        }
        let res = sqlx::query(
            "UPDATE studio_shots SET generation_job_id = ?, state = 'queued',
                quoted_micros = ?, attempts = attempts + 1, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(job_id)
        .bind(quoted_micros)
        .bind(now_unix())
        .bind(shot_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Shot nicht gefunden"));
        }
        Ok(())
    }

    /// Reconcile shots against their live `video_jobs` rows.
    ///
    /// This is the function that makes a rendered clip appear. It reads the
    /// OWNED job — both sides pinned — and maps the generator's transport
    /// state onto the shot's creative state. Nothing here invents an asset
    /// or an approval: a completed job yields `Review`, never `Approved`.
    pub async fn reconcile_shots(&self, owner_id: &str, project_id: i64) -> Result<u32> {
        let owner = require_owner(owner_id)?;
        self.require_project(&owner, project_id).await?;

        let rows = sqlx::query(
            "SELECT s.id AS shot_id, s.state AS shot_state, s.locked AS locked,
                    j.state AS job_state, j.asset_id AS asset_id,
                    j.settled_micros AS settled,
                    j.error_code AS error_code, j.error_message AS error_message
             FROM studio_shots s
             JOIN video_jobs j ON j.id = s.generation_job_id
             WHERE s.project_id = ? AND s.owner_id = ? AND j.owner_id = ?
               AND s.state IN ('queued','running')",
        )
        .bind(project_id)
        .bind(&owner)
        .bind(&owner)
        .fetch_all(self.pool())
        .await?;

        let mut changed = 0u32;
        for r in rows {
            let shot_id: i64 = r.try_get("shot_id")?;
            let shot_state: String = r.try_get("shot_state")?;
            let locked: i64 = r.try_get("locked")?;
            let job_state: String = r.try_get("job_state")?;
            let asset_id: Option<i64> = r.try_get("asset_id")?;
            let settled: Option<i64> = r.try_get("settled")?;
            let error_code: Option<String> = r.try_get("error_code")?;
            let error_message: Option<String> = r.try_get("error_message")?;

            // A locked shot is a user's decision and is never overwritten
            // by a reconciliation pass.
            if locked != 0 {
                continue;
            }

            let (new_state, new_asset, charged, err): (
                ShotState,
                Option<i64>,
                i64,
                Option<String>,
            ) = match job_state.as_str() {
                "queued" | "draft" => (ShotState::Queued, None, 0, None),
                "submitting" | "processing" | "downloading" => {
                    (ShotState::Running, None, 0, None)
                }
                "completed" => (ShotState::Review, asset_id, settled.unwrap_or(0), None),
                "failed" => (
                    ShotState::Failed,
                    None,
                    0,
                    Some(
                        error_message
                            .or(error_code)
                            .unwrap_or_else(|| "Die Generierung ist fehlgeschlagen.".into()),
                    ),
                ),
                "cancelled" => (
                    ShotState::Failed,
                    None,
                    0,
                    Some("Die Generierung wurde abgebrochen.".into()),
                ),
                other => (
                    ShotState::Running,
                    None,
                    0,
                    Some(format!("Unbekannter Generatorstatus '{other}'.")),
                ),
            };

            let cur = ShotState::parse(&shot_state).unwrap_or(ShotState::Running);
            if cur == new_state && new_asset.is_none() {
                continue;
            }

            sqlx::query(
                "UPDATE studio_shots SET state = ?, asset_id = COALESCE(?, asset_id),
                    charged_micros = CASE WHEN ? > 0 THEN ? ELSE charged_micros END,
                    error_message = ?, updated_at = ?
                 WHERE id = ? AND owner_id = ?",
            )
            .bind(new_state.as_str())
            .bind(new_asset)
            .bind(charged)
            .bind(charged)
            .bind(err)
            .bind(now_unix())
            .bind(shot_id)
            .bind(&owner)
            .execute(self.pool())
            .await?;
            changed += 1;
        }
        Ok(changed)
    }

    /// Record a user's decision on a shot.
    ///
    /// `approve` locks the shot at the same time. That is deliberate and is
    /// what makes "lock approved assets against accidental replacement" a
    /// single click rather than two: an approved shot that could still be
    /// replaced by the next orchestration pass is not locked, it is only
    /// labelled.
    pub async fn decide_shot(
        &self,
        owner_id: &str,
        shot_id: i64,
        approve: bool,
        vault: &Vault,
    ) -> Result<ShotRecord> {
        let owner = require_owner(owner_id)?;
        let shot = self
            .get_shot(&owner, shot_id, vault)
            .await?
            .ok_or_else(|| anyhow!("Shot nicht gefunden"))?;

        if approve {
            if shot.asset_id.is_none() {
                return Err(anyhow!(
                    "Shot {} hat noch keinen Clip und kann nicht freigegeben werden.",
                    shot.id
                ));
            }
            sqlx::query(
                "UPDATE studio_shots SET state = 'approved', approved = 1, locked = 1,
                    updated_at = ? WHERE id = ? AND owner_id = ?",
            )
            .bind(now_unix())
            .bind(shot_id)
            .bind(&owner)
            .execute(self.pool())
            .await?;
        } else {
            // Rejecting unlocks, otherwise a rejected shot could never be
            // regenerated — the retry path needs to be able to replace it.
            sqlx::query(
                "UPDATE studio_shots SET state = 'rejected', approved = 0, locked = 0,
                    updated_at = ? WHERE id = ? AND owner_id = ?",
            )
            .bind(now_unix())
            .bind(shot_id)
            .bind(&owner)
            .execute(self.pool())
            .await?;
        }

        self.get_shot(&owner, shot_id, vault)
            .await?
            .ok_or_else(|| anyhow!("Shot verschwunden nach der Entscheidung"))
    }

    /// Lock or unlock a shot without changing its state.
    pub async fn set_shot_locked(
        &self,
        owner_id: &str,
        shot_id: i64,
        locked: bool,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let res = sqlx::query(
            "UPDATE studio_shots SET locked = ?, updated_at = ? WHERE id = ? AND owner_id = ?",
        )
        .bind(i64::from(locked))
        .bind(now_unix())
        .bind(shot_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Shot nicht gefunden"));
        }
        Ok(())
    }

    /// Store the QA verdict for a shot's current attempt.
    ///
    /// A verdict that is `Pass` never sets `approved`: quality approval and
    /// human approval are different decisions with different consequences,
    /// and collapsing them would let a language model's opinion lock a clip
    /// into the film.
    pub async fn set_qa(
        &self,
        owner_id: &str,
        shot_id: i64,
        verdict: QaVerdict,
        score: Option<f64>,
        note: Option<&str>,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let s = match score {
            Some(v) if v.is_finite() => v.clamp(0.0, 1.0),
            _ => 0.0,
        };
        let res = sqlx::query(
            "UPDATE studio_shots SET qa_state = ?, qa_score = ?, qa_note = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(verdict.as_str())
        .bind(if verdict == QaVerdict::Pending {
            None
        } else {
            Some(s)
        })
        .bind(note.map(bounded_text_row))
        .bind(now_unix())
        .bind(shot_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Shot nicht gefunden"));
        }
        Ok(())
    }

    /// Remove shots no scene claims.
    ///
    /// Only ever removes shots with no generation and no approval. A shot
    /// that has been paid for is never deleted by a re-plan.
    pub async fn prune_orphan_shots(&self, owner_id: &str, project_id: i64) -> Result<u32> {
        let owner = require_owner(owner_id)?;
        let res = sqlx::query(
            "DELETE FROM studio_shots
             WHERE project_id = ? AND owner_id = ? AND scene_id = 0
               AND generation_job_id IS NULL AND approved = 0 AND locked = 0",
        )
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(res.rows_affected() as u32)
    }

    // ------------------------------------------------------------------
    // EDITS
    // ------------------------------------------------------------------

    pub async fn put_edit(
        &self,
        owner_id: &str,
        project_id: i64,
        manifest: &EditManifest,
        vault: &Vault,
    ) -> Result<EditRecord> {
        let owner = require_owner(owner_id)?;
        self.require_project(&owner, project_id).await?;
        let body_enc = vault.encrypt(serde_json::to_vec(manifest)?.as_slice())?;
        let hash = content_hash(&serde_json::to_vec(manifest)?);
        let now = now_unix();

        let res = sqlx::query(
            "INSERT INTO studio_edits (project_id, owner_id, edl_enc, content_hash, state,
                created_at, updated_at)
             VALUES (?, ?, ?, ?, 'draft', ?, ?)",
        )
        .bind(project_id)
        .bind(&owner)
        .bind(&body_enc)
        .bind(&hash)
        .bind(now)
        .bind(now)
        .execute(self.pool())
        .await?;
        let id = res.last_insert_rowid();

        let mut stored = manifest.clone();
        stored.version = id;
        Ok(EditRecord {
            id,
            project_id,
            manifest: stored,
            content_hash: hash,
            state: "draft".into(),
            output_rel_path: None,
            output_sha256: None,
            output_bytes: None,
            output_duration_secs: None,
            error_message: None,
            created_at: now,
            updated_at: now,
        })
    }

    pub async fn latest_edit(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Option<EditRecord>> {
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(
            "SELECT id, project_id, edl_enc, content_hash, state, output_rel_path, output_sha256,
                    output_bytes, output_duration_secs, error_message, created_at, updated_at
             FROM studio_edits WHERE project_id = ? AND owner_id = ? ORDER BY id DESC LIMIT 1",
        )
        .bind(project_id)
        .bind(&owner)
        .fetch_optional(self.pool())
        .await?;
        match row {
            None => Ok(None),
            Some(r) => Ok(Some(edit_from_row(&r, vault)?)),
        }
    }

    pub async fn set_edit_result(
        &self,
        owner_id: &str,
        edit_id: i64,
        state: &str,
        rel_path: Option<&str>,
        sha256: Option<&str>,
        bytes: Option<u64>,
        duration_secs: Option<f64>,
        error: Option<&str>,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE studio_edits SET state = ?, output_rel_path = ?, output_sha256 = ?,
                output_bytes = ?, output_duration_secs = ?, error_message = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(state)
        .bind(rel_path)
        .bind(sha256)
        .bind(bytes.map(|b| b as i64))
        .bind(duration_secs)
        .bind(error.map(bounded_text_row))
        .bind(now_unix())
        .bind(edit_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // AGENT RUNS
    // ------------------------------------------------------------------

    /// Append an agent decision to the audit trail.
    pub async fn record_agent_run(&self, owner_id: &str, run: &AgentRun) -> Result<i64> {
        let owner = require_owner(owner_id)?;
        self.require_project(&owner, run.project_id).await?;
        let res = sqlx::query(
            "INSERT INTO studio_agent_runs
                (project_id, owner_id, agent, stage, task, outcome, detail, duration_ms,
                 billed_chars, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(run.project_id)
        .bind(&owner)
        .bind(&run.agent)
        .bind(&run.stage)
        .bind(&run.task)
        .bind(&run.outcome)
        .bind(bounded_text_row(&run.detail))
        .bind(run.duration_ms)
        .bind(run.billed_chars)
        .bind(run.created_at)
        .execute(self.pool())
        .await?;
        Ok(res.last_insert_rowid())
    }

    pub async fn list_agent_runs(
        &self,
        owner_id: &str,
        project_id: i64,
        limit: usize,
    ) -> Result<Vec<AgentRun>> {
        let owner = require_owner(owner_id)?;
        let rows = sqlx::query(
            "SELECT id, project_id, agent, stage, task, outcome, detail, duration_ms,
                    billed_chars, created_at
             FROM studio_agent_runs WHERE project_id = ? AND owner_id = ?
             ORDER BY id DESC LIMIT ?",
        )
        .bind(project_id)
        .bind(&owner)
        .bind(limit.clamp(1, MAX_LIST_ROWS) as i64)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(AgentRun {
                id: r.try_get("id")?,
                project_id: r.try_get("project_id")?,
                agent: r.try_get("agent")?,
                stage: r.try_get("stage")?,
                task: r.try_get("task")?,
                outcome: r.try_get("outcome")?,
                detail: r.try_get::<Option<String>, _>("detail")?.unwrap_or_default(),
                duration_ms: r.try_get("duration_ms")?,
                billed_chars: r.try_get("billed_chars")?,
                created_at: r.try_get("created_at")?,
            });
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // AGGREGATES
    // ------------------------------------------------------------------

    /// Progress counters for one project.
    pub async fn progress(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<ProductionProgress> {
        let shots = self.list_shots(owner_id, project_id, vault).await?;
        let mut total = 0u32;
        let mut approved = 0u32;
        let mut failed = 0u32;
        let mut running = 0u32;
        let mut planned_secs = 0u32;
        let mut approved_secs = 0u32;
        for s in &shots {
            total += 1;
            planned_secs = planned_secs.saturating_add(s.duration_secs);
            match s.state {
                ShotState::Approved => {
                    approved += 1;
                    approved_secs = approved_secs.saturating_add(s.duration_secs);
                }
                ShotState::Failed | ShotState::Rejected => failed += 1,
                ShotState::Queued | ShotState::Running => running += 1,
                _ => {}
            }
        }
        Ok(ProductionProgress::compute(
            total,
            approved,
            failed,
            running,
            planned_secs,
            approved_secs,
        ))
    }

    /// Approved shots in assembly order.
    pub async fn assemblable_shots(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Vec<ShotRecord>> {
        let shots = self.list_shots(owner_id, project_id, vault).await?;
        Ok(shots.into_iter().filter(|s| s.state.is_assemblable()).collect())
    }
}

// ============================================================================
// ROW DECODING
// ============================================================================

const SHOT_SELECT: &str = "SELECT s.id, s.project_id, s.scene_id, s.ordinal, s.spec_enc,
       s.prompt_enc, s.bible_version, s.duration_secs, s.state, s.generation_job_id,
       s.asset_id, s.quoted_micros, s.charged_micros, s.attempts, s.locked, s.approved,
       s.qa_state, s.qa_score, s.qa_note, s.error_message, s.created_at, s.updated_at
FROM studio_shots s
LEFT JOIN studio_scenes sc ON sc.id = s.scene_id";

fn project_from_row(r: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<ProductionProject> {
    let id: i64 = r.try_get("id")?;
    let brief_enc: Vec<u8> = r.try_get("brief_enc")?;
    let brief: CreativeBrief =
        serde_json::from_slice(&decrypt_bounded(vault, &brief_enc, "brief")?)
            .with_context(|| format!("project {id} brief"))?;
    let stage_raw: String = r.try_get("stage")?;
    let run_raw: String = r.try_get("run_state")?;
    let autonomy_raw: String = r.try_get("autonomy")?;
    let checkpoint_raw: Option<String> = r.try_get("checkpoint_stage")?;

    Ok(ProductionProject {
        id,
        owner: r.try_get("owner_id")?,
        title: decrypt_bounded(
            vault,
            &r.try_get::<Vec<u8>, _>("title_enc")?,
            "project title",
        )?,
        brief,
        language: r.try_get("language")?,
        target_duration_secs: u32::try_from(r.try_get::<i64, _>("target_duration_secs")?)
            .unwrap_or(0),
        aspect_ratio: r.try_get("aspect_ratio")?,
        resolution: r.try_get("resolution")?,
        frame_rate: u32::try_from(r.try_get::<i64, _>("frame_rate")?).unwrap_or(24),
        autonomy: Autonomy::parse(&autonomy_raw).unwrap_or(Autonomy::Guided),
        stage: Stage::parse(&stage_raw)
            .ok_or_else(|| anyhow!("project {id} has unknown stage '{stage_raw}'"))?,
        run_state: RunState::parse(&run_raw)
            .ok_or_else(|| anyhow!("project {id} has unknown run state '{run_raw}'"))?,
        bible_version: r.try_get("bible_version")?,
        budget_ceiling_micros: r.try_get("budget_ceiling_micros")?,
        spent_micros: r.try_get("spent_micros")?,
        held_micros: r.try_get("held_micros")?,
        max_concurrent_jobs: u32::try_from(r.try_get::<i64, _>("max_concurrent_jobs")?)
            .unwrap_or(2),
        max_retries_per_shot: u32::try_from(r.try_get::<i64, _>("max_retries_per_shot")?)
            .unwrap_or(2),
        max_revision_rounds: u32::try_from(r.try_get::<i64, _>("max_revision_rounds")?)
            .unwrap_or(3),
        checkpoint_stage: checkpoint_raw.as_deref().and_then(Stage::parse),
        blocked_reason: r.try_get("blocked_reason")?,
        error_message: r.try_get("error_message")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
        finished_at: r.try_get("finished_at")?,
        archived_at: r.try_get("archived_at")?,
    })
}

fn bible_from_row(r: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<BibleRecord> {
    let enc: Vec<u8> = r.try_get("body_enc")?;
    let mut body: ProductionBible =
        serde_json::from_slice(&decrypt_bounded(vault, &enc, "production bible")?)
            .context("production bible")?;
    let version: i64 = r.try_get("version")?;
    // The column is what the UNIQUE index is on. A mismatch means a corrupt
    // row; the column wins and the body is corrected, and the mismatch is
    // logged rather than swallowed.
    if body.version != version {
        tracing::warn!(
            column = version,
            body = body.version,
            "production bible version mismatch between column and body"
        );
        body.version = version;
    }
    Ok(BibleRecord {
        id: r.try_get("id")?,
        project_id: r.try_get("project_id")?,
        version,
        body,
        content_hash: r.try_get("content_hash")?,
        reason: r.try_get("reason")?,
        created_at: r.try_get("created_at")?,
    })
}

fn scene_from_row(r: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<SceneRecord> {
    let id: i64 = r.try_get("id")?;
    Ok(SceneRecord {
        id,
        project_id: r.try_get("project_id")?,
        ordinal: u32::try_from(r.try_get::<i64, _>("ordinal")?).unwrap_or(0),
        slug: r.try_get("slug")?,
        title: decrypt_bounded(
            vault,
            &r.try_get::<Vec<u8>, _>("title_enc")?,
            "scene title",
        )?,
        synopsis: decrypt_bounded(
            vault,
            &r.try_get::<Vec<u8>, _>("synopsis_enc")?,
            "scene synopsis",
        )?,
        location: decrypt_bounded(
            vault,
            &r.try_get::<Vec<u8>, _>("location_enc")?,
            "scene location",
        )?,
        time_of_day: r
            .try_get::<Option<String>, _>("time_of_day")?
            .unwrap_or_default(),
        objective: decrypt_bounded(
            vault,
            &r.try_get::<Vec<u8>, _>("objective_enc")?,
            "scene objective",
        )?,
        duration_secs: u32::try_from(r.try_get::<i64, _>("duration_secs")?).unwrap_or(0),
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

fn shot_from_row(r: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<ShotRecord> {
    let id: i64 = r.try_get("id")?;
    let spec_enc: Vec<u8> = r.try_get("spec_enc")?;
    let spec: ShotSpec = serde_json::from_slice(&decrypt_bounded(vault, &spec_enc, "shot spec")?)
        .with_context(|| format!("shot {id} spec"))?;
    let state_raw: String = r.try_get("state")?;
    let qa_raw: String = r.try_get("qa_state")?;
    let locked: i64 = r.try_get("locked")?;
    let approved: i64 = r.try_get("approved")?;

    Ok(ShotRecord {
        id,
        project_id: r.try_get("project_id")?,
        scene_id: r.try_get("scene_id")?,
        ordinal: u32::try_from(r.try_get::<i64, _>("ordinal")?).unwrap_or(0),
        spec,
        prompt: decrypt_bounded(vault, &r.try_get::<Vec<u8>, _>("prompt_enc")?, "shot prompt")?,
        bible_version: r.try_get("bible_version")?,
        duration_secs: u32::try_from(r.try_get::<i64, _>("duration_secs")?).unwrap_or(0),
        state: ShotState::parse(&state_raw)
            .ok_or_else(|| anyhow!("shot {id} has unknown state '{state_raw}'"))?,
        generation_job_id: r.try_get("generation_job_id")?,
        asset_id: r.try_get("asset_id")?,
        quoted_micros: r.try_get("quoted_micros")?,
        charged_micros: r.try_get("charged_micros")?,
        attempts: u32::try_from(r.try_get::<i64, _>("attempts")?).unwrap_or(0),
        locked: locked != 0,
        approved: approved != 0,
        qa_state: QaVerdict::parse(&qa_raw)
            .ok_or_else(|| anyhow!("shot {id} has unknown qa state '{qa_raw}'"))?,
        qa_score: r.try_get("qa_score")?,
        qa_note: r.try_get("qa_note")?,
        error_message: r.try_get("error_message")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

fn edit_from_row(r: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<EditRecord> {
    let id: i64 = r.try_get("id")?;
    let enc: Vec<u8> = r.try_get("edl_enc")?;
    let manifest: EditManifest =
        serde_json::from_slice(&decrypt_bounded(vault, &enc, "edit manifest")?)
            .with_context(|| format!("edit {id} manifest"))?;
    Ok(EditRecord {
        id,
        project_id: r.try_get("project_id")?,
        manifest,
        content_hash: r.try_get("content_hash")?,
        state: r.try_get("state")?,
        output_rel_path: r.try_get("output_rel_path")?,
        output_sha256: r.try_get("output_sha256")?,
        output_bytes: u64::try_from(r.try_get::<Option<i64>, _>("output_bytes")?)
            .ok()
            .flatten(),
        output_duration_secs: r.try_get("output_duration_secs")?,
        error_message: r.try_get("error_message")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

// ============================================================================
// HELPERS
// ============================================================================

async fn assert_scene_owned(
    pool: &SqlitePool,
    owner_id: &str,
    project_id: i64,
    scene_id: i64,
) -> Result<()> {
    let row = sqlx::query(
        "SELECT 1 AS ok FROM studio_scenes WHERE id = ? AND project_id = ? AND owner_id = ?",
    )
    .bind(scene_id)
    .bind(project_id)
    .bind(owner_id)
    .fetch_optional(pool)
    .await?;
    if row.is_none() {
        return Err(anyhow!("Szene nicht gefunden"));
    }
    Ok(())
}

/// An owner id is required and bounded.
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

/// Bound a free-text column before it reaches the ledger.
fn bounded_text_row(text: &str) -> String {
    const MAX: usize = 2_000;
    if text.chars().count() <= MAX {
        return text.to_string();
    }
    let mut out: String = text.chars().take(MAX).collect();
    out.push(0x2026u32 as char);
    out
}

/// Trim and order a bible so two logically identical bibles hash the same.
///
/// Without this, a whitespace-only edit produces a new version with the
/// same meaning, and the version history fills with noise a reader cannot
/// tell apart.
fn normalize_bible(b: &ProductionBible) -> ProductionBible {
    fn t(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }
    ProductionBible {
        version: b.version,
        logline: t(&b.logline),
        synopsis: t(&b.synopsis),
        themes: b.themes.iter().map(|s| t(s)).collect(),
        characters: b
            .characters
            .iter()
            .map(|c| CharacterSheet {
                name: t(&c.name),
                appearance: t(&c.appearance),
                wardrobe: t(&c.wardrobe),
                props: t(&c.props),
                voice: t(&c.voice),
                reference_assets: c.reference_assets.clone(),
            })
            .collect(),
        locations: b
            .locations
            .iter()
            .map(|l| LocationSheet {
                name: t(&l.name),
                description: t(&l.description),
                time_of_day: t(&l.time_of_day),
                weather: t(&l.weather),
                reference_assets: l.reference_assets.clone(),
            })
            .collect(),
        timeline: b.timeline.iter().map(|s| t(s)).collect(),
        relationships: b.relationships.iter().map(|s| t(s)).collect(),
        palette: t(&b.palette),
        lighting: t(&b.lighting),
        camera_language: t(&b.camera_language),
        sound: t(&b.sound),
        dialogue: t(&b.dialogue),
        prohibitions: b.prohibitions.iter().map(|s| t(s)).collect(),
        format: t(&b.format),
    }
}

/// A stable content hash for a serialized document.
pub fn content_hash(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(&h.finalize())
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn decrypt_bounded(vault: &Vault, ct: &[u8], what: &str) -> Result<Vec<u8>> {
    if ct.len() > MAX_FIELD_CIPHERTEXT_BYTES {
        return Err(anyhow!(
            "{what} überschreitet {MAX_FIELD_CIPHERTEXT_BYTES} Bytes"
        ));
    }
    vault
        .decrypt(ct)
        .with_context(|| format!("entschlüsseln: {what}"))
}
