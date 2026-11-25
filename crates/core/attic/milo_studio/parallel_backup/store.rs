// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — STORE
// ============================================================================
//
// Persistence for the autonomous production tables (`studio_*` in `db.rs`).
//
// WHAT IS ENCRYPTED AND WHY
// ------------------------
// The brief, the production bible, scene titles and synopses, shot specs,
// compiled prompts and the editing manifest are CUSTOMER CREATIVE WORK and
// are vault-encrypted exactly like `chats.title_enc` and
// `messages.content_enc`. The vault key is never needed to read a control
// column.
//
// The split is deliberate and load-bearing: `stage`, `state`, `spent_micros`
// and `attempts` stay plaintext so the orchestrator can query "what is
// running and what does it cost" without unlocking anything. A production
// queue you can only read after entering the master password is a queue that
// cannot enforce its own budget.
//
// OWNERSHIP
// ---------
// `owner_id` is on every table reachable by id alone. Every statement below
// that takes a project id ALSO takes the owner. `get_project` collapses
// "no such row" and "belongs to someone else" into `None` on purpose:
// distinguishing them would let an attacker enumerate which project ids
// exist on the installation.
//
// IDEMPOTENCY
// -----------
// A shot's generation is identified by a deterministic idempotency key
// derived from (project, shot, attempt). The video generator's unique index
// on `video_jobs.idempotency_key` then guarantees that a retried authorize
// can never create a second PAID job.

use crate::crypto::Vault;
use crate::milo_studios::domain::{
    clamp_chars, hash_str, Autonomy, Bounds, PlanIssue, ProductionBible, QaState, RunState,
    SceneSpec, ShotSpec, Stage,
};
use anyhow::{anyhow, Result};
use sqlx::SqlitePool;

// ============================================================================
// LIMITS
// ============================================================================

const MAX_ROWS_PROJECTS: i64 = 200;
const MAX_ROWS_SCENES: i64 = 120;
const MAX_ROWS_SHOTS: i64 = 600;
const MAX_ROWS_AGENT_RUNS: i64 = 400;
const MAX_ROWS_BIBLES: i64 = 200;
const MAX_IDEMPOTENCY_BYTES: usize = 128;

// ============================================================================
// RECORDS
// ============================================================================

#[derive(Debug, Clone)]
pub struct StudioProject {
    pub id: i64,
    pub title: String,
    pub brief: String,
    pub logline: Option<String>,
    pub genre: Option<String>,
    pub tone: Option<String>,
    pub audience: Option<String>,
    pub language: String,
    pub target_duration_secs: i64,
    pub aspect_ratio: String,
    pub resolution: String,
    pub frame_rate: i64,
    pub autonomy: Autonomy,
    pub stage: Stage,
    pub run_state: RunState,
    pub bible_version: i64,
    pub bounds: Bounds,
    pub spent_micros: i64,
    pub held_micros: i64,
    pub checkpoint_stage: Option<String>,
    pub blocked_reason: Option<String>,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub finished_at: Option<i64>,
    pub archived_at: Option<i64>,
}

impl StudioProject {
    /// Money still available to this project.
    ///
    /// `budget_ceiling_micros == 0` means "the account balance is the only
    /// limit", and this returns `None` — NOT `i64::MAX`. A ceiling of zero
    /// must never be read as an unbounded budget by the authorize path.
    pub fn remaining_micros(&self) -> Option<i64> {
        if self.bounds.budget_ceiling_micros <= 0 {
            return None;
        }
        Some(
            (self.bounds.budget_ceiling_micros - self.spent_micros - self.held_micros).max(0),
        )
    }
}

#[derive(Debug, Clone)]
pub struct StudioScene {
    pub id: i64,
    pub project_id: i64,
    pub ordinal: i64,
    pub slug: String,
    pub title: String,
    pub synopsis: String,
    pub location: Option<String>,
    pub time_of_day: Option<String>,
    pub objective: String,
    pub duration_secs: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

impl StudioScene {
    pub fn spec(&self, shots: Vec<ShotSpec>) -> SceneSpec {
        SceneSpec {
            slug: self.slug.clone(),
            title: self.title.clone(),
            synopsis: self.synopsis.clone(),
            location: self.location.clone(),
            time_of_day: self.time_of_day.clone().unwrap_or_default(),
            objective: self.objective.clone(),
            duration_secs: u32::try_from(self.duration_secs).unwrap_or(0),
            shots,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StudioShot {
    pub id: i64,
    pub project_id: i64,
    pub scene_id: i64,
    pub ordinal: i64,
    pub spec: ShotSpec,
    /// The exact text submitted to the provider. Kept verbatim so a finished
    /// render can always be traced back to the text that produced it.
    pub prompt: String,
    pub bible_version: i64,
    pub duration_secs: i64,
    pub state: crate::milo_studios::domain::ShotState,
    pub generation_job_id: Option<i64>,
    pub asset_id: Option<i64>,
    pub quoted_micros: i64,
    pub charged_micros: i64,
    pub attempts: i64,
    pub locked: bool,
    pub approved: bool,
    pub qa_state: QaState,
    pub qa_score: Option<f64>,
    pub qa_note: Option<String>,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct StudioBibleVersion {
    pub id: i64,
    pub project_id: i64,
    pub version: i64,
    pub bible: ProductionBible,
    pub content_hash: String,
    pub reason: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct StudioEdit {
    pub id: i64,
    pub project_id: i64,
    pub manifest: crate::milo_studios::assembly::EditManifest,
    pub content_hash: String,
    pub state: String,
    pub output_rel_path: Option<String>,
    pub output_sha256: Option<String>,
    pub output_bytes: Option<i64>,
    pub output_duration_secs: Option<f64>,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct StudioAgentRun {
    pub id: i64,
    pub project_id: i64,
    pub agent: String,
    pub stage: String,
    pub task: String,
    pub outcome: String,
    pub detail: Option<String>,
    pub duration_ms: i64,
    pub billed_chars: i64,
    pub created_at: i64,
}

// ============================================================================
// STORE
// ============================================================================

#[derive(Debug, Clone)]
pub struct StudioStore {
    pool: SqlitePool,
}

impl StudioStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    /// The pool, for the handful of owner-scoped control-column updates the
    /// orchestrator owns. Creative columns go through the typed methods
    /// above, which is what keeps the encryption in one place.
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    // ------------------------------------------------------------------
    // PROJECTS
    // ------------------------------------------------------------------

    pub async fn create_project(
        &self,
        owner_id: &str,
        title: &str,
        brief: &str,
        bounds: Bounds,
        autonomy: Autonomy,
        vault: &Vault,
    ) -> Result<StudioProject> {
        let owner = require_owner(owner_id)?;
        let title = bounded_text(title, crate::milo_studios::domain::MAX_TITLE_CHARS, "title")?;
        let brief = bounded_text(brief, crate::milo_studios::domain::MAX_BRIEF_CHARS, "brief")?;
        let title_enc = vault.encrypt(title.as_bytes())?;
        let brief_enc = vault.encrypt(brief.as_bytes())?;
        let now = now_unix();

        let res = sqlx::query(
            "INSERT INTO studio_projects
               (owner_id, title_enc, brief_enc, language, autonomy, stage, run_state,
                bible_version, budget_ceiling_micros, max_concurrent_jobs,
                max_retries_per_shot, max_revision_rounds, created_at, updated_at)
             VALUES (?, ?, ?, 'de', ?, 'brief', 'idle', 0, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&owner)
        .bind(&title_enc)
        .bind(&brief_enc)
        .bind(autonomy.as_str())
        .bind(bounds.budget_ceiling_micros)
        .bind(bounds.max_concurrent_jobs)
        .bind(bounds.max_retries_per_shot)
        .bind(bounds.max_revision_rounds)
        .bind(now)
        .bind(now)
        .execute(self.pool())
        .await?;

        Ok(self
            .get_project(&owner, res.last_insert_rowid(), vault)
            .await?
            .ok_or_else(|| anyhow!("project vanished immediately after insert"))?)
    }

    pub async fn list_projects(
        &self,
        owner_id: &str,
        include_archived: bool,
        limit: usize,
        vault: &Vault,
    ) -> Result<Vec<StudioProject>> {
        let owner = require_owner(owner_id)?;
        let limit = limit.clamp(1, 200) as i64;
        let sql = if include_archived {
            "SELECT * FROM studio_projects WHERE owner_id = ? ORDER BY updated_at DESC LIMIT ?"
        } else {
            "SELECT * FROM studio_projects WHERE owner_id = ? AND archived_at IS NULL \
             ORDER BY updated_at DESC LIMIT ?"
        };
        let rows = sqlx::query(sql)
            .bind(&owner)
            .bind(limit)
            .fetch_all(self.pool())
            .await?;
        rows.iter().map(|r| project_from_row(r, vault)).collect()
    }

    /// `None` for both "no such row" and "not yours".
    pub async fn get_project(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Option<StudioProject>> {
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

    /// Like `get_project`, but a miss is an ERROR.
    ///
    /// Used by every mutating path, so "not yours" and "gone" produce the
    /// same refusal the caller already handles for a deleted project.
    pub async fn require_project(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<StudioProject> {
        self.get_project(owner_id, project_id, vault)
            .await?
            .ok_or_else(|| anyhow!("Produktion {project_id} existiert nicht."))
    }

    pub async fn rename_project(
        &self,
        owner_id: &str,
        project_id: i64,
        title: &str,
        vault: &Vault,
    ) -> Result<()> {
        self.require_project(owner_id, project_id, vault).await?;
        let enc = vault.encrypt(
            bounded_text(title, crate::milo_studios::domain::MAX_TITLE_CHARS, "title")?.as_bytes(),
        )?;
        sqlx::query(
            "UPDATE studio_projects SET title_enc = ?, updated_at = ? WHERE id = ? AND owner_id = ?",
        )
        .bind(enc)
        .bind(now_unix())
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Update the creative brief and everything derived from it that the
    /// user can change directly.
    ///
    /// Does NOT silently rewind the production. An edited brief leaves the
    /// existing plan in place; the user decides whether to re-plan, which
    /// discards downstream work deliberately (see `delete_plan`).
    #[allow(clippy::too_many_arguments)]
    pub async fn update_brief(
        &self,
        owner_id: &str,
        project_id: i64,
        brief: &str,
        title: Option<&str>,
        logline: Option<&str>,
        genre: Option<&str>,
        tone: Option<&str>,
        audience: Option<&str>,
        target_duration_secs: Option<i64>,
        vault: &Vault,
    ) -> Result<()> {
        self.require_project(owner_id, project_id, vault).await?;
        let owner = require_owner(owner_id)?;
        let brief_enc =
            vault.encrypt(bounded_text(brief, crate::milo_studios::domain::MAX_BRIEF_CHARS, "brief")?.as_bytes())?;
        let title_enc = match title {
            Some(t) => Some(vault.encrypt(
                bounded_text(t, crate::milo_studios::domain::MAX_TITLE_CHARS, "title")?.as_bytes(),
            )?),
            None => None,
        };
        let limit = target_duration_secs.map(|d| {
            d.clamp(0, i64::from(crate::milo_studios::domain::MAX_PROJECT_DURATION_SECS))
        });
        sqlx::query(
            "UPDATE studio_projects SET
               brief_enc = ?,
               title_enc  = COALESCE(?, title_enc),
               logline    = COALESCE(?, logline),
               genre      = COALESCE(?, genre),
               tone       = COALESCE(?, tone),
               audience   = COALESCE(?, audience),
               target_duration_secs = COALESCE(?, target_duration_secs),
               updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(brief_enc)
        .bind(title_enc)
        .bind(logline.map(clamp_brief_field))
        .bind(genre.map(clamp_brief_field))
        .bind(tone.map(clamp_brief_field))
        .bind(audience.map(clamp_brief_field))
        .bind(limit)
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Set the stage and run state, refusing an illegal stage transition.
    ///
    /// The transition check lives HERE, not in the caller, because every
    /// caller is a different agent and one of them forgetting the check is
    /// exactly how a production ends up skipping the assembly stage and
    /// claiming delivery.
    pub async fn set_stage(
        &self,
        owner_id: &str,
        project_id: i64,
        to: Stage,
        run_state: Option<RunState>,
        blocked_reason: Option<&str>,
        error_message: Option<&str>,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let current: Option<String> = sqlx::query_scalar(
            "SELECT stage FROM studio_projects WHERE id = ? AND owner_id = ?",
        )
        .bind(project_id)
        .bind(&owner)
        .fetch_optional(self.pool())
        .await?;
        let from = current
            .as_deref()
            .and_then(Stage::parse)
            .ok_or_else(|| anyhow!("Produktion {project_id} existiert nicht."))?;
        if !from.can_advance_to(to) {
            return Err(anyhow!(
                "Der Produktionsschritt kann nicht von '{}' auf '{}' wechseln.",
                from.label(),
                to.label()
            ));
        }
        let now = now_unix();
        sqlx::query(
            "UPDATE studio_projects SET
               stage = ?,
               run_state = COALESCE(?, run_state),
               blocked_reason = ?,
               error_message = ?,
               checkpoint_stage = ?,
               updated_at = ?,
               finished_at = CASE
                   WHEN ? IN ('delivered','failed') THEN ?
                   ELSE finished_at END
             WHERE id = ? AND owner_id = ?",
        )
        .bind(to.as_str())
        .bind(run_state.map(|r| r.as_str()))
        .bind(blocked_reason.map(clamp_brief_field))
        .bind(error_message.map(clamp_brief_field))
        .bind(to.as_str())
        .bind(now)
        .bind(to.as_str())
        .bind(now)
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Set the run state alone — pause, resume, halt. No stage change.
    pub async fn set_run_state(
        &self,
        owner_id: &str,
        project_id: i64,
        run_state: RunState,
    ) -> Result<()> {
        let res = sqlx::query(
            "UPDATE studio_projects SET run_state = ?, updated_at = ? WHERE id = ? AND owner_id = ?",
        )
        .bind(run_state.as_str())
        .bind(now_unix())
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion {project_id} existiert nicht."));
        }
        Ok(())
    }

    pub async fn set_bounds(
        &self,
        owner_id: &str,
        project_id: i64,
        bounds: Bounds,
        autonomy: Autonomy,
    ) -> Result<()> {
        let res = sqlx::query(
            "UPDATE studio_projects SET
               budget_ceiling_micros = ?, max_concurrent_jobs = ?,
               max_retries_per_shot = ?, max_revision_rounds = ?,
               autonomy = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(bounds.budget_ceiling_micros)
        .bind(bounds.max_concurrent_jobs)
        .bind(bounds.max_retries_per_shot)
        .bind(bounds.max_revision_rounds)
        .bind(autonomy.as_str())
        .bind(now_unix())
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion {project_id} existiert nicht."));
        }
        Ok(())
    }

    /// Record what a shot actually cost.
    ///
    /// `held_micros` moves down and `spent_micros` moves up by the SETTLED
    /// amount, in one statement, so a crash between the two cannot leave a
    /// shot that is both held and spent.
    pub async fn settle_shot_money(
        &self,
        owner_id: &str,
        project_id: i64,
        charged_micros: i64,
        reserved_micros: i64,
    ) -> Result<()> {
        let res = sqlx::query(
            "UPDATE studio_projects SET
               held_micros  = MAX(0, held_micros - ?),
               spent_micros = spent_micros + ?,
               updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(reserved_micros.max(0))
        .bind(charged_micros.max(0))
        .bind(now_unix())
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion {project_id} existiert nicht."));
        }
        Ok(())
    }

    pub async fn set_bible_version(&self, owner_id: &str, project_id: i64, version: i64) -> Result<()> {
        sqlx::query("UPDATE studio_projects SET bible_version = ?, updated_at = ? WHERE id = ? AND owner_id = ?")
            .bind(version)
            .bind(now_unix())
            .bind(project_id)
            .bind(require_owner(owner_id)?)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    pub async fn archive_project(&self, owner_id: &str, project_id: i64) -> Result<()> {
        let now = now_unix();
        let res = sqlx::query(
            "UPDATE studio_projects SET archived_at = ?, updated_at = ? WHERE id = ? AND owner_id = ?",
        )
        .bind(now)
        .bind(now)
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Produktion {project_id} existiert nicht."));
        }
        Ok(())
    }

    /// Projects whose run state claims to be running.
    ///
    /// The reconciler uses this after a restart: a project left in `running`
    /// when the process died is resumed or halted, never assumed healthy.
    pub async fn live_projects(&self, owner_id: &str) -> Result<Vec<(i64, Stage, String)>> {
        let rows = sqlx::query(
            "SELECT id, stage, checkpoint_stage FROM studio_projects
             WHERE owner_id = ? AND run_state = 'running' AND archived_at IS NULL",
        )
        .bind(require_owner(owner_id)?)
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .iter()
            .map(|r| {
                (
                    r.get::<i64, _>("id"),
                    r.get::<String, _>("stage")
                        .as_str()
                        .and_then(Stage::parse)
                        .unwrap_or(Stage::Brief),
                    r.get::<Option<String>, _>("checkpoint_stage").unwrap_or_default(),
                )
            })
            .collect())
    }

    // ------------------------------------------------------------------
    // BIBLES — append only
    // ------------------------------------------------------------------

    /// Append a new bible version.
    ///
    /// Append-only, never an UPDATE: that is what lets a shot keep saying
    /// "compiled against bible v3" and have that remain true after the user
    /// edits a character. An identical body is not written twice — the
    /// caller gets the existing version back instead.
    pub async fn put_bible(
        &self,
        owner_id: &str,
        project_id: i64,
        bible: &ProductionBible,
        reason: &str,
        vault: &Vault,
    ) -> Result<StudioBibleVersion> {
        let owner = require_owner(owner_id)?;
        let hash = bible.content_hash();
        if let Some(existing) = self
            .current_bible(owner_id, project_id, vault)
            .await?
            .filter(|b| b.content_hash == hash)
        {
            return Ok(existing);
        }
        let body_enc = vault.encrypt(
            serde_json::to_vec(bible)
                .map_err(|e| anyhow!("Produktionsbibel nicht serialisierbar: {e}"))?
                .as_slice(),
        )?;
        let next: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(version), 0) + 1 FROM studio_bibles WHERE project_id = ? AND owner_id = ?",
        )
        .bind(project_id)
        .bind(&owner)
        .fetch_one(self.pool())
        .await?;
        let now = now_unix();
        let reason = clamp_brief_field(reason);
        sqlx::query(
            "INSERT INTO studio_bibles
               (project_id, owner_id, version, body_enc, content_hash, reason, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&owner)
        .bind(next)
        .bind(&body_enc)
        .bind(&hash)
        .bind(&reason)
        .bind(now)
        .execute(self.pool())
        .await?;
        self.bible_version(owner_id, project_id, next, vault)
            .await?
            .ok_or_else(|| anyhow!("Bibelversion {next} konnte nicht gelesen werden"))
    }

    pub async fn bible_version(
        &self,
        owner_id: &str,
        project_id: i64,
        version: i64,
        vault: &Vault,
    ) -> Result<Option<StudioBibleVersion>> {
        let row = sqlx::query(
            "SELECT * FROM studio_bibles WHERE project_id = ? AND owner_id = ? AND version = ?",
        )
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .bind(version)
        .fetch_optional(self.pool())
        .await?;
        row.map(|r| bible_from_row(&r, vault)).transpose()
    }

    pub async fn current_bible(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Option<StudioBibleVersion>> {
        let version: Option<i64> = sqlx::query_scalar(
            "SELECT MAX(version) FROM studio_bibles WHERE project_id = ? AND owner_id = ?",
        )
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .fetch_optional(self.pool())
        .await?
        .flatten();
        match version {
            None => Ok(None),
            Some(v) => self.bible_version(owner_id, project_id, v, vault).await,
        }
    }

    pub async fn list_bibles(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Vec<StudioBibleVersion>> {
        let rows = sqlx::query(
            "SELECT * FROM studio_bibles WHERE project_id = ? AND owner_id = ?
             ORDER BY version DESC LIMIT ?",
        )
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .bind(MAX_ROWS_BIBLES)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(|r| bible_from_row(r, vault)).collect()
    }

    // ------------------------------------------------------------------
    // SCENES
    // ------------------------------------------------------------------

    /// Replace the scene list for a project.
    ///
    /// One transaction. The old scenes are deleted FIRST (cascading their
    /// shots), so a re-plan can never leave an orphaned shot pointing at a
    /// scene that no longer exists, and can never half-apply: either the new
    /// plan is complete or the old one is still there.
    pub async fn replace_scenes(
        &self,
        owner_id: &str,
        project_id: i64,
        scenes: &[SceneSpec],
        vault: &Vault,
    ) -> Result<Vec<StudioScene>> {
        let owner = require_owner(owner_id)?;
        let mut tx = self.pool().begin().await?;
        sqlx::query("DELETE FROM studio_scenes WHERE project_id = ? AND owner_id = ?")
            .bind(project_id)
            .bind(&owner)
            .execute(&mut *tx)
            .await?;
        let now = now_unix();
        let mut ids = Vec::with_capacity(scenes.len());
        for (i, scene) in scenes.iter().take(MAX_ROWS_SCENES as usize).enumerate() {
            let title_enc = vault.encrypt(scene.title.as_bytes())?;
            let synopsis_enc = vault.encrypt(scene.synopsis.as_bytes())?;
            let location_enc = match &scene.location {
                Some(l) => Some(vault.encrypt(l.as_bytes())?),
                None => None,
            };
            let objective_enc = vault.encrypt(scene.objective.as_bytes())?;
            let tod = if scene.time_of_day.trim().is_empty() {
                None
            } else {
                Some(scene.time_of_day.trim().to_string())
            };
            let res = sqlx::query(
                "INSERT INTO studio_scenes
                   (project_id, owner_id, ordinal, slug, title_enc, synopsis_enc,
                    location_enc, time_of_day, objective_enc, duration_secs,
                    created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(project_id)
            .bind(&owner)
            .bind(i as i64 + 1)
            .bind(&scene.slug)
            .bind(&title_enc)
            .bind(&synopsis_enc)
            .bind(&location_enc)
            .bind(&tod)
            .bind(&objective_enc)
            .bind(i64::from(scene.duration_secs))
            .bind(now)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            ids.push(res.last_insert_rowid());
        }
        tx.commit().await?;
        self.scenes(owner_id, project_id, vault).await
    }

    pub async fn scenes(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Vec<StudioScene>> {
        let rows = sqlx::query(
            "SELECT * FROM studio_scenes WHERE project_id = ? AND owner_id = ? ORDER BY ordinal ASC",
        )
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(|r| scene_from_row(r, vault)).collect()
    }

    /// Remove the plan: scenes, shots and bibles.
    ///
    /// Deliberately destructive and deliberately explicit. A brief edit
    /// invalidates the downstream work; a user who re-plans is asking for
    /// that, and a half-invalidated production is worse than a cleared one.
    pub async fn delete_plan(&self, owner_id: &str, project_id: i64) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let mut tx = self.pool().begin().await?;
        sqlx::query("DELETE FROM studio_scenes WHERE project_id = ? AND owner_id = ?")
            .bind(project_id)
            .bind(&owner)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM studio_bibles WHERE project_id = ? AND owner_id = ?")
            .bind(project_id)
            .bind(&owner)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE studio_projects SET bible_version = 0, checkpoint_stage = 'brief',
                    held_micros = 0, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // SHOTS
    // ------------------------------------------------------------------

    /// Insert the shots for one freshly-written scene.
    pub async fn insert_shots(
        &self,
        owner_id: &str,
        project_id: i64,
        scene_id: i64,
        shots: &[ShotSpec],
        prompts: &[String],
        bible_version: i64,
        vault: &Vault,
    ) -> Result<Vec<i64>> {
        let owner = require_owner(owner_id)?;
        let mut tx = self.pool().begin().await?;
        let now = now_unix();
        let mut ids = Vec::with_capacity(shots.len());
        for (i, shot) in shots.iter().enumerate().take(MAX_ROWS_SHOTS as usize) {
            let spec_enc = vault.encrypt(
                serde_json::to_vec(shot)
                    .map_err(|e| anyhow!("Shot nicht serialisierbar: {e}"))?
                    .as_slice(),
            )?;
            let prompt = prompts.get(i).cloned().unwrap_or_default();
            let prompt_enc = vault.encrypt(prompt.as_bytes())?;
            let res = sqlx::query(
                "INSERT INTO studio_shots
                   (project_id, scene_id, owner_id, ordinal, spec_enc, prompt_enc,
                    bible_version, duration_secs, state, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)",
            )
            .bind(project_id)
            .bind(scene_id)
            .bind(&owner)
            .bind(i as i64 + 1)
            .bind(&spec_enc)
            .bind(&prompt_enc)
            .bind(bible_version)
            .bind(i64::from(shot.duration_secs))
            .bind(now)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            ids.push(res.last_insert_rowid());
        }
        tx.commit().await?;
        Ok(ids)
    }

    pub async fn shots(&self, owner_id: &str, project_id: i64, vault: &Vault) -> Result<Vec<StudioShot>> {
        let rows = sqlx::query(
            "SELECT * FROM studio_shots WHERE project_id = ? AND owner_id = ?
             ORDER BY id ASC LIMIT ?",
        )
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .bind(MAX_ROWS_SHOTS)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(|r| shot_from_row(r, vault)).collect()
    }

    pub async fn get_shot(&self, owner_id: &str, shot_id: i64, vault: &Vault) -> Result<Option<StudioShot>> {
        let row = sqlx::query("SELECT * FROM studio_shots WHERE id = ? AND owner_id = ?")
            .bind(shot_id)
            .bind(require_owner(owner_id)?)
            .fetch_optional(self.pool())
            .await?;
        row.map(|r| shot_from_row(&r, vault)).transpose()
    }

    /// Update a shot's plan-level fields. Generation state is NOT touched —
    /// that has its own transitions, so a planning edit cannot resurrect a
    /// failed shot by accident.
    pub async fn update_shot_plan(
        &self,
        owner_id: &str,
        shot_id: i64,
        spec: &ShotSpec,
        prompt: &str,
        vault: &Vault,
    ) -> Result<()> {
        let spec_enc = vault.encrypt(
            serde_json::to_vec(spec)
                .map_err(|e| anyhow!("Shot nicht serialisierbar: {e}"))?
                .as_slice(),
        )?;
        let prompt_enc = vault.encrypt(prompt.as_bytes())?;
        let res = sqlx::query(
            "UPDATE studio_shots SET spec_enc = ?, prompt_enc = ?, duration_secs = ?,
                    updated_at = ? WHERE id = ? AND owner_id = ?",
        )
        .bind(&spec_enc)
        .bind(&prompt_enc)
        .bind(i64::from(spec.duration_secs))
        .bind(now_unix())
        .bind(shot_id)
        .bind(require_owner(owner_id)?)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Shot {shot_id} existiert nicht."));
        }
        Ok(())
    }

    /// Mark a shot as authorized: quote taken, job accepted, hold taken.
    ///
    /// The single statement that must not be split. Setting the generation
    /// job id, the quoted money and the held money together is what stops a
    /// crash between them from leaving a shot that says "queued" with no job
    /// behind it, or a hold with nothing holding it.
    pub async fn mark_authorized(
        &self,
        owner_id: &str,
        project_id: i64,
        shot_id: i64,
        generation_job_id: i64,
        quoted_micros: i64,
        held_micros: i64,
        attempt: i64,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let mut tx = self.pool().begin().await?;
        let res = sqlx::query(
            "UPDATE studio_shots SET
                 generation_job_id = ?, state = 'queued', quoted_micros = ?,
                 attempts = ?, error_message = NULL, updated_at = ?
             WHERE id = ? AND owner_id = ? AND project_id = ?",
        )
        .bind(generation_job_id)
        .bind(quoted_micros)
        .bind(attempt)
        .bind(now_unix())
        .bind(shot_id)
        .bind(&owner)
        .bind(project_id)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() == 0 {
            tx.rollback().await.ok();
            return Err(anyhow!("Shot {shot_id} existiert nicht in Produktion {project_id}."));
        }
        sqlx::query("UPDATE studio_projects SET held_micros = held_micros + ?, updated_at = ? WHERE id = ? AND owner_id = ?")
            .bind(held_micros.max(0))
            .bind(now_unix())
            .bind(project_id)
            .bind(&owner)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The attempt number for a shot, one-based.
    pub async fn next_attempt(&self, owner_id: &str, shot_id: i64) -> Result<i64> {
        let cur: Option<i64> =
            sqlx::query_scalar("SELECT attempts FROM studio_shots WHERE id = ? AND owner_id = ?")
                .bind(shot_id)
                .bind(require_owner(owner_id)?)
                .fetch_optional(self.pool())
                .await?
                .flatten();
        Ok(cur.unwrap_or(0) + 1)
    }

    pub async fn set_shot_state(
        &self,
        owner_id: &str,
        shot_id: i64,
        state: crate::milo_studios::domain::ShotState,
        error_message: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE studio_shots SET state = ?, error_message = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(state.as_str())
        .bind(error_message.map(clamp_brief_field))
        .bind(now_unix())
        .bind(shot_id)
        .bind(require_owner(owner_id)?)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Attach the finished asset and move the shot into review.
    pub async fn attach_asset(
        &self,
        owner_id: &str,
        shot_id: i64,
        asset_id: i64,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE studio_shots SET asset_id = ?, state = 'review', updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(asset_id)
        .bind(now_unix())
        .bind(shot_id)
        .bind(require_owner(owner_id)?)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn record_qa(
        &self,
        owner_id: &str,
        shot_id: i64,
        qa_state: QaState,
        score: Option<f64>,
        note: &str,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE studio_shots SET qa_state = ?, qa_score = ?, qa_note = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(qa_state.as_str())
        .bind(score)
        .bind(clamp_chars(note, crate::milo_studios::domain::MAX_QA_NOTE_CHARS))
        .bind(now_unix())
        .bind(shot_id)
        .bind(require_owner(owner_id)?)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// The user's decision on a shot.
    ///
    /// Approving also LOCKS: a shot a human signed off on must not be
    /// replaced by an autonomous revision. Releasing the lock is a separate,
    /// explicit call — see `set_locked`.
    pub async fn set_decision(
        &self,
        owner_id: &str,
        shot_id: i64,
        approved: bool,
        locked: Option<bool>,
    ) -> Result<()> {
        let lock = locked.map(|l| i64::from(l));
        sqlx::query(
            "UPDATE studio_shots SET
               approved = ?,
               state = CASE WHEN ? = 1 THEN 'approved' ELSE 'rejected' END,
               locked = COALESCE(?, locked),
               updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(i64::from(approved))
        .bind(i64::from(approved))
        .bind(lock)
        .bind(now_unix())
        .bind(shot_id)
        .bind(require_owner(owner_id)?)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn set_locked(&self, owner_id: &str, shot_id: i64, locked: bool) -> Result<()> {
        let res = sqlx::query(
            "UPDATE studio_shots SET locked = ?, updated_at = ? WHERE id = ? AND owner_id = ?",
        )
        .bind(i64::from(locked))
        .bind(now_unix())
        .bind(shot_id)
        .bind(require_owner(owner_id)?)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("Shot {shot_id} existiert nicht."));
        }
        Ok(())
    }

    /// Shots ready to be authorized: planned, not live, not decided.
    pub async fn claimable_shots(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Vec<StudioShot>> {
        let rows = sqlx::query(
            "SELECT * FROM studio_shots
             WHERE project_id = ? AND owner_id = ?
               AND state IN ('pending','quoted','failed','rejected')
               AND approved = 0 AND locked = 0
             ORDER BY id ASC LIMIT ?",
        )
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .bind(MAX_ROWS_SHOTS)
        .fetch_all(self.pool())
        .await?;
        rows.iter().map(|r| shot_from_row(r, vault)).collect()
    }

    // ------------------------------------------------------------------
    // AGENT RUNS — the decision log
    // ------------------------------------------------------------------

    pub async fn record_agent_run(
        &self,
        owner_id: &str,
        project_id: i64,
        agent: &str,
        stage: &str,
        task: &str,
        outcome: &str,
        detail: Option<&str>,
        duration_ms: i64,
        billed_chars: i64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO studio_agent_runs
               (project_id, owner_id, agent, stage, task, outcome, detail,
                duration_ms, billed_chars, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .bind(clamp_brief_field(agent))
        .bind(clamp_brief_field(stage))
        .bind(clamp_chars(task, 400))
        .bind(clamp_brief_field(outcome))
        .bind(detail.map(clamp_chars))
        .bind(duration_ms.max(0))
        .bind(billed_chars.max(0))
        .bind(now_unix())
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn agent_runs(
        &self,
        owner_id: &str,
        project_id: i64,
        limit: usize,
    ) -> Result<Vec<StudioAgentRun>> {
        let rows = sqlx::query(
            "SELECT * FROM studio_agent_runs WHERE project_id = ? AND owner_id = ?
             ORDER BY id DESC LIMIT ?",
        )
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .bind(limit.clamp(1, 200) as i64)
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .iter()
            .map(|r| StudioAgentRun {
                id: r.get("id"),
                project_id: r.get("project_id"),
                agent: r.get("agent"),
                stage: r.get("stage"),
                task: r.get("task"),
                outcome: r.get("outcome"),
                detail: r.get("detail"),
                duration_ms: r.get("duration_ms"),
                billed_chars: r.get("billed_chars"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    // ------------------------------------------------------------------
    // EDITS
    // ------------------------------------------------------------------

    pub async fn put_edit(
        &self,
        owner_id: &str,
        project_id: i64,
        manifest: &crate::milo_studios::assembly::EditManifest,
        state: &str,
        vault: &Vault,
    ) -> Result<StudioEdit> {
        let owner = require_owner(owner_id)?;
        let json = serde_json::to_vec(manifest)
            .map_err(|e| anyhow!("Schnittliste nicht serialisierbar: {e}"))?;
        let enc = vault.encrypt(json.as_slice())?;
        let hash = hash_str("edit-manifest", &String::from_utf8_lossy(&json));
        let now = now_unix();
        sqlx::query(
            "INSERT INTO studio_edits
               (project_id, owner_id, edl_enc, content_hash, state, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&owner)
        .bind(&enc)
        .bind(&hash)
        .bind(clamp_brief_field(state))
        .bind(now)
        .bind(now)
        .execute(self.pool())
        .await?;
        let id: i64 = sqlx::query_scalar("SELECT last_insert_rowid()")
            .fetch_one(self.pool())
            .await?;
        self.get_edit(owner_id, id, vault)
            .await?
            .ok_or_else(|| anyhow!("Schnittliste konnte nicht gelesen werden"))
    }

    pub async fn get_edit(
        &self,
        owner_id: &str,
        edit_id: i64,
        vault: &Vault,
    ) -> Result<Option<StudioEdit>> {
        let row = sqlx::query("SELECT * FROM studio_edits WHERE id = ? AND owner_id = ?")
            .bind(edit_id)
            .bind(require_owner(owner_id)?)
            .fetch_optional(self.pool())
            .await?;
        row.map(|r| edit_from_row(&r, vault)).transpose()
    }

    pub async fn latest_edit(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Option<StudioEdit>> {
        let id: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM studio_edits WHERE project_id = ? AND owner_id = ? ORDER BY id DESC LIMIT 1",
        )
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .fetch_optional(self.pool())
        .await?
        .flatten();
        match id {
            None => Ok(None),
            Some(id) => self.get_edit(owner_id, id, vault).await,
        }
    }

    pub async fn finish_edit(
        &self,
        owner_id: &str,
        edit_id: i64,
        state: &str,
        output_rel_path: Option<&str>,
        output_sha256: Option<&str>,
        output_bytes: Option<i64>,
        output_duration_secs: Option<f64>,
        error_message: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE studio_edits SET state = ?, output_rel_path = ?, output_sha256 = ?,
                    output_bytes = ?, output_duration_secs = ?, error_message = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(clamp_brief_field(state))
        .bind(output_rel_path.map(clamp_brief_field))
        .bind(output_sha256.map(clamp_brief_field))
        .bind(output_bytes)
        .bind(output_duration_secs)
        .bind(error_message.map(clamp_chars))
        .bind(now_unix())
        .bind(edit_id)
        .bind(require_owner(owner_id)?)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // PROGRESS
    // ------------------------------------------------------------------

    /// The counts the workspace header shows.
    ///
    /// One grouped query, so the header can never display a total that
    /// disagrees with the shot list underneath it.
    pub async fn progress(&self, owner_id: &str, project_id: i64) -> Result<Progress> {
        let rows = sqlx::query(
            "SELECT state, COUNT(*) AS n FROM studio_shots
             WHERE project_id = ? AND owner_id = ? GROUP BY state",
        )
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .fetch_all(self.pool())
        .await?;
        let mut p = Progress::default();
        for r in rows {
            let n: i64 = r.get("n");
            match r.get::<String, _>("state").as_str() {
                Some("pending") => p.pending = n,
                Some("quoted") => p.quoted = n,
                Some("queued") => p.queued = n,
                Some("running") => p.running = n,
                Some("review") => p.review = n,
                Some("approved") => p.approved = n,
                Some("rejected") => p.rejected = n,
                Some("failed") => p.failed = n,
                _ => {}
            }
        }
        p.total = rows.iter().map(|r| r.get::<i64, _>("n")).sum();
        p.live = p.queued + p.running;
        Ok(p)
    }

    /// Sum of every shot's settled charge, micro-EUR.
    ///
    /// Read from the SHOTS, not accumulated optimistically on the project.
    /// A project total that drifts upward because a retried update ran twice
    /// is a budget control that does not control anything.
    pub async fn settled_total(&self, owner_id: &str, project_id: i64) -> Result<i64> {
        let total: Option<i64> = sqlx::query_scalar(
            "SELECT COALESCE(SUM(charged_micros), 0) FROM studio_shots
             WHERE project_id = ? AND owner_id = ?",
        )
        .bind(project_id)
        .bind(require_owner(owner_id)?)
        .fetch_optional(self.pool())
        .await?
        .flatten();
        Ok(total.unwrap_or(0))
    }
}

/// Per-state shot counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Progress {
    pub total: i64,
    pub pending: i64,
    pub quoted: i64,
    pub queued: i64,
    pub running: i64,
    pub review: i64,
    pub approved: i64,
    pub rejected: i64,
    pub failed: i64,
}

impl Progress {
    pub fn is_complete(&self) -> bool {
        self.total > 0 && self.approved >= self.total
    }
    /// 0..=100, or `None` when there are no shots yet. Never 100 for an
    /// empty production: a progress bar at full on zero work is a lie.
    pub fn percent(&self) -> Option<u8> {
        if self.total <= 0 {
            return None;
        }
        let pct = (self.approved * 100) / self.total;
        Some(pct.clamp(0, 100) as u8)
    }
}

// ============================================================================
// ROW → RECORD
// ============================================================================

fn project_from_row(row: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<StudioProject> {
    use sqlx::Row;
    let title_enc: Vec<u8> = row.get("title_enc");
    let brief_enc: Vec<u8> = row.get("brief_enc");
    Ok(StudioProject {
        id: row.get("id"),
        title: decrypt_text(vault, &title_enc)?,
        brief: decrypt_text(vault, &brief_enc)?,
        logline: row.get("logline"),
        genre: row.get("genre"),
        tone: row.get("tone"),
        audience: row.get("audience"),
        language: row.get("language"),
        target_duration_secs: row.get("target_duration_secs"),
        aspect_ratio: row.get("aspect_ratio"),
        resolution: row.get("resolution"),
        frame_rate: row.get("frame_rate"),
        autonomy: row
            .get::<String, _>("autonomy")
            .as_str()
            .and_then(Autonomy::parse)
            .unwrap_or(Autonomy::Guided),
        stage: row
            .get::<String, _>("stage")
            .as_str()
            .and_then(Stage::parse)
            .unwrap_or(Stage::Brief),
        run_state: row
            .get::<String, _>("run_state")
            .as_str()
            .and_then(RunState::parse)
            .unwrap_or(RunState::Idle),
        bible_version: row.get("bible_version"),
        bounds: Bounds {
            budget_ceiling_micros: row.get("budget_ceiling_micros"),
            max_concurrent_jobs: row.get("max_concurrent_jobs"),
            max_retries_per_shot: row.get("max_retries_per_shot"),
            max_revision_rounds: row.get("max_revision_rounds"),
        },
        spent_micros: row.get("spent_micros"),
        held_micros: row.get("held_micros"),
        checkpoint_stage: row.get("checkpoint_stage"),
        blocked_reason: row.get("blocked_reason"),
        error_message: row.get("error_message"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        finished_at: row.get("finished_at"),
        archived_at: row.get("archived_at"),
    })
}

fn scene_from_row(row: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<StudioScene> {
    use sqlx::Row;
    let title_enc: Vec<u8> = row.get("title_enc");
    let synopsis_enc: Vec<u8> = row.get("synopsis_enc");
    let location_enc: Option<Vec<u8>> = row.get("location_enc");
    let objective_enc: Vec<u8> = row.get("objective_enc");
    Ok(StudioScene {
        id: row.get("id"),
        project_id: row.get("project_id"),
        ordinal: row.get("ordinal"),
        slug: row.get("slug"),
        title: decrypt_text(vault, &title_enc)?,
        synopsis: decrypt_text(vault, &synopsis_enc)?,
        location: location_enc.map(|b| decrypt_text(vault, &b)).transpose()?,
        time_of_day: row.get("time_of_day"),
        objective: decrypt_text(vault, &objective_enc)?,
        duration_secs: row.get("duration_secs"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

fn shot_from_row(row: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<StudioShot> {
    use sqlx::Row;
    let spec_enc: Vec<u8> = row.get("spec_enc");
    let prompt_enc: Vec<u8> = row.get("prompt_enc");
    let spec: ShotSpec = serde_json::from_slice(&vault.decrypt(&spec_enc)?)
        .map_err(|e| anyhow!("Shot-Spezifikation nicht lesbar: {e}"))?;
    Ok(StudioShot {
        id: row.get("id"),
        project_id: row.get("project_id"),
        scene_id: row.get("scene_id"),
        ordinal: row.get("ordinal"),
        spec,
        prompt: decrypt_text(vault, &prompt_enc)?,
        bible_version: row.get("bible_version"),
        duration_secs: row.get("duration_secs"),
        state: row
            .get::<String, _>("state")
            .as_str()
            .and_then(crate::milo_studios::domain::ShotState::parse)
            .unwrap_or(crate::milo_studios::domain::ShotState::Pending),
        generation_job_id: row.get("generation_job_id"),
        asset_id: row.get("asset_id"),
        quoted_micros: row.get("quoted_micros"),
        charged_micros: row.get("charged_micros"),
        attempts: row.get("attempts"),
        locked: row.get::<i64, _>("locked") != 0,
        approved: row.get::<i64, _>("approved") != 0,
        qa_state: row
            .get::<String, _>("qa_state")
            .as_str()
            .and_then(QaState::parse)
            .unwrap_or(QaState::Pending),
        qa_score: row.get("qa_score"),
        qa_note: row.get("qa_note"),
        error_message: row.get("error_message"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

fn bible_from_row(row: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<StudioBibleVersion> {
    use sqlx::Row;
    let body_enc: Vec<u8> = row.get("body_enc");
    let bible: ProductionBible = serde_json::from_slice(&vault.decrypt(&body_enc)?)
        .map_err(|e| anyhow!("Produktionsbibel nicht lesbar: {e}"))?;
    Ok(StudioBibleVersion {
        id: row.get("id"),
        project_id: row.get("project_id"),
        version: row.get("version"),
        bible,
        content_hash: row.get("content_hash"),
        reason: row.get("reason"),
        created_at: row.get("created_at"),
    })
}

fn edit_from_row(row: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<StudioEdit> {
    use sqlx::Row;
    let edl_enc: Vec<u8> = row.get("edl_enc");
    let manifest: crate::milo_studios::assembly::EditManifest =
        serde_json::from_slice(&vault.decrypt(&edl_enc)?)
            .map_err(|e| anyhow!("Schnittliste nicht lesbar: {e}"))?;
    Ok(StudioEdit {
        id: row.get("id"),
        project_id: row.get("project_id"),
        manifest,
        content_hash: row.get("content_hash"),
        state: row.get("state"),
        output_rel_path: row.get("output_rel_path"),
        output_sha256: row.get("output_sha256"),
        output_bytes: row.get("output_bytes"),
        output_duration_secs: row.get("output_duration_secs"),
        error_message: row.get("error_message"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

// ============================================================================
// HELPERS
// ============================================================================

fn decrypt_text(vault: &Vault, blob: &[u8]) -> Result<String> {
    let bytes = vault.decrypt(blob)?;
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

fn require_owner(owner_id: &str) -> Result<String> {
    let o = owner_id.trim();
    if o.is_empty() {
        return Err(anyhow!("kein angemeldetes Konto"));
    }
    if o.len() > 320 {
        return Err(anyhow!("Kontokennung überschreitet 320 Bytes"));
    }
    if o.chars().any(|c| c.is_control()) {
        return Err(anyhow!("Kontokennung enthält Steuerzeichen"));
    }
    Ok(o.to_string())
}

fn bounded_text(text: &str, max: usize, what: &str) -> Result<String> {
    let t = text.trim();
    if t.is_empty() {
        return Err(anyhow!("{what} darf nicht leer sein"));
    }
    let count = t.chars().count();
    if count > max {
        return Err(anyhow!("{what} überschreitet {max} Zeichen (hat {count})"));
    }
    Ok(t.to_string())
}

fn clamp_brief_field(s: &str) -> String {
    clamp_chars(s, crate::milo_studios::domain::MAX_ITEM_CHARS)
}

/// Deterministic idempotency key for one shot attempt.
///
/// Includes the attempt number ON PURPOSE: a retry must be a NEW paid job,
/// while a re-sent request for the SAME attempt must find the existing one.
/// Without the attempt in the key, a legitimate retry would collide with the
/// failed job and silently reuse it — the user would pay twice for nothing.
pub fn shot_idempotency_key(project_id: i64, shot_id: i64, attempt: i64) -> String {
    let raw = format!("studio-{project_id}-shot-{shot_id}-try-{attempt}");
    let mut k: String = raw.chars().take(MAX_IDEMPOTENCY_BYTES).collect();
    if k.is_empty() {
        k = "studio-unknown".into();
    }
    k
}

/// A plan-issue rendering for the UI.
pub fn issues_to_strings(issues: &[PlanIssue]) -> Vec<String> {
    issues.iter().map(|i| format!("{}: {}", i.field, i.message)).collect()
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}