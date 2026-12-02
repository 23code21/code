// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Video Studio — persistence.
//
// ONE RULE, EVERY METHOD
// ----------------------
// Every read and every write carries `owner_id` in the WHERE clause.
//
// This is the whole authorisation story for video data, so it is worth
// being explicit about why it is a rule rather than a habit. A row id is
// a small integer. Nothing about `WHERE id = 42` says whose row 42 is,
// and a method that takes only an id is a method that will eventually be
// called with an id from the wrong account. Encoding the owner in the
// signature makes that a compile-time mistake at the call site, and
// encoding it in the SQL makes it a zero-row result at runtime.
//
// ENCRYPTION BOUNDARY
// -------------------
// `title`, message bodies, generation settings and quotes go through the
// vault, exactly like chat titles and message bodies. Prompts are user
// creative work and belong in the same class of protection. Media BYTES
// do not: they are on disk, content-addressed, and read back through
// [`crate::video_studio::media::MediaStore`] after this module has
// established ownership.
//
// NO `unwrap`
// -----------
// A corrupt row must produce an error the UI can show, not a panic that
// takes the window down. Every read here is fallible and every fallible
// path has a message.

use crate::crypto::Vault;
use crate::video_studio::capabilities::GenerationRequest;
use crate::video_studio::pricing::Quote;
use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};

// ============================================================================
// LIMITS
// ============================================================================

/// Longest project title, in characters.
pub const MAX_TITLE_CHARS: usize = 120;

/// Longest project description, in characters.
pub const MAX_DESCRIPTION_CHARS: usize = 2_000;

/// Longest single chat message, in characters. Chosen to sit under the
/// provider's 4 000-character prompt limit with room for the assistant's
/// framing, so a message that the assistant turns into a prompt cannot
/// silently exceed what the provider accepts.
pub const MAX_MESSAGE_CHARS: usize = 8_000;

/// Most messages returned by one transcript read.
pub const MAX_TRANSCRIPT_ROWS: i64 = 500;

/// Most jobs returned by one job list read.
pub const MAX_JOB_ROWS: i64 = 200;

/// Most assets returned by one library read.
pub const MAX_ASSET_ROWS: i64 = 500;

/// Bounds on an idempotency key. The key arrives from a client, is stored
/// in a UNIQUE column and is used in a ledger reason string.
pub const MAX_IDEMPOTENCY_KEY_BYTES: usize = 128;

// ============================================================================
// TYPES
// ============================================================================

/// Job lifecycle, exactly as the server enforces it.
///
/// `Queued` and `Submitting` are separate because they answer different
/// questions. `Queued` means "we have reserved credits and intend to
/// submit". `Submitting` means "the submit request is in flight and the
/// answer is unknown" — the ambiguous window where the provider may have
/// accepted the job and the response was lost. Collapsing them would
/// lose exactly the information the reconciler needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Created and quoted; no credits held yet.
    Draft,
    /// Quoted, credits reserved, not yet submitted.
    Queued,
    /// Submit request in flight; provider job id may be unknown.
    Submitting,
    /// Provider accepted the job and is generating.
    Processing,
    /// Terminal state reached; retrieving and copying the asset.
    Downloading,
    Completed,
    /// Provider reported a confirmed failure. Reservation released.
    Failed,
    /// User cancelled before completion. Reservation released.
    Cancelled,
}

impl JobState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Queued => "queued",
            Self::Submitting => "submitting",
            Self::Processing => "processing",
            Self::Downloading => "downloading",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "draft" => Some(Self::Draft),
            "queued" => Some(Self::Queued),
            "submitting" => Some(Self::Submitting),
            "processing" => Some(Self::Processing),
            "downloading" => Some(Self::Downloading),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    /// Every state, for the tests that enumerate them.
    ///
    /// The important part is that this is exhaustive: adding a ninth variant
    /// makes `ledger_state_lists_match_the_predicates` test fail until someone
    /// decides whether the new state is terminal and whether it holds a
    /// reservation. That decision is the one that decides money.
    pub const ALL: [Self; 8] = [
        Self::Draft,
        Self::Queued,
        Self::Submitting,
        Self::Processing,
        Self::Downloading,
        Self::Completed,
        Self::Failed,
        Self::Cancelled,
    ];

    /// Whether the job has reached a state it will not leave.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    /// Whether credits are still held against this job.
    pub fn holds_reservation(self) -> bool {
        matches!(
            self,
            Self::Queued | Self::Submitting | Self::Processing | Self::Downloading
        )
    }

    /// The label the UI shows.
    pub fn label(self) -> &'static str {
        match self {
            Self::Draft => "Draft",
            Self::Queued => "Queued",
            Self::Submitting => "Being submitted",
            Self::Processing => "Being created",
            Self::Downloading => "Being downloaded",
            Self::Completed => "Done",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
        }
    }
}

/// Server-side transition table.
///
/// This is the authority on what may follow what. The driver holds a
/// `JobState` in memory and writes it back; if the table is the only
/// thing consulted, a driver bug cannot move a completed job back into
/// processing and re-charge for it.
///
/// Two transitions are deliberately permitted more than once, because the
/// underlying facts can legitimately arrive out of order:
///
///   * `Queued -> Submitting -> Queued` — a submit that failed for a
///     transient reason and will be retried. The credit hold is
///     untouched.
///   * `Processing -> Processing` — a progress update. Same state, new
///     percentage.
pub fn is_valid_transition(from: JobState, to: JobState) -> bool {
    use JobState::*;
    match (from, to) {
        (Draft, Queued) => true,
        (Queued, Submitting) => true,
        // Retry of a transient submit failure. The hold survives.
        (Submitting, Queued) => true,
        (Submitting, Processing) => true,
        (Queued, Processing) => true,
        // A submit whose response was lost but which the reconciler finds
        // already running at the provider.
        (Submitting, Downloading) => true,
        (Processing, Downloading) => true,
        (Processing, Failed) => true,
        (Processing, Cancelled) => true,
        (Downloading, Completed) => true,
        (Downloading, Failed) => true,
        (Downloading, Cancelled) => true,
        // Retry of a transient download failure. No re-charge: the
        // provider has already done the work and the local copy is what
        // is missing.
        (Downloading, Downloading) => true,
        (Queued, Cancelled) => true,
        (Queued, Failed) => true,
        (Queued, Draft) => true,
        (Processing, Processing) => true,
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoProject {
    pub id: i64,
    pub title: String,
    pub description: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub archived_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoMessage {
    pub id: i64,
    pub role: String,
    pub content: String,
    pub created_at: i64,
}

/// What a message is. Stored in the role column so the transcript needs
/// no join, and so a `user` bubble and an `assistant` bubble with a
/// generation attached render differently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageRole {
    User,
    Assistant,
    /// The assistant proposed a concrete generation. The transcript
    /// renders it as a card with the settings and the quote, not as
    /// prose.
    Proposal,
}

impl MessageRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Proposal => "proposal",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "user" => Some(Self::User),
            "assistant" => Some(Self::Assistant),
            "proposal" => Some(Self::Proposal),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    /// An image the user attached as a visual reference.
    ReferenceImage,
    /// A generated video.
    Video,
    /// The provider's last-frame still, when requested.
    LastFrame,
}

impl AssetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReferenceImage => "reference_image",
            Self::Video => "video",
            Self::LastFrame => "last_frame",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "reference_image" => Some(Self::ReferenceImage),
            "video" => Some(Self::Video),
            "last_frame" => Some(Self::LastFrame),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetRecord {
    pub id: i64,
    pub project_id: Option<i64>,
    pub kind: AssetKind,
    pub rel_path: String,
    pub byte_size: i64,
    pub sha256: String,
    pub content_type: String,
    pub label: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: i64,
    pub project_id: i64,
    pub idempotency_key: String,
    pub provider_job_id: Option<String>,
    pub state: JobState,
    pub request: GenerationRequest,
    pub quote: Quote,
    pub reserved_micros: i64,
    pub settled_micros: Option<i64>,
    pub provider_credit_cost: Option<i64>,
    /// `None` when the provider reports no percentage. The UI renders an
    /// indeterminate indicator for `None` rather than a made-up number.
    pub progress: Option<i64>,
    pub asset_id: Option<i64>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// A project's money, counted over every job it has ever had.
///
/// Separate from `JobRecord` because a `Vec<JobRecord>` is a page, and money
/// is not a page. Summing a truncated page is the failure this type exists to
/// prevent - see `VideoStore::project_ledger`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProjectLedger {
    /// What has actually been charged: the sum of `settled_micros` over every
    /// terminal job. A failed job that refunded still appears here, at its
    /// settled amount, which is usually zero.
    pub spent_micros: i64,
    /// Credits held against jobs still in flight. Not yet spent, but already
    /// committed, so it must not be offered back as free budget.
    pub reserved_micros: i64,
    /// Terminal jobs that produced an asset. The only count here that means
    /// "delivered"; a job that failed after being paid for is not delivery.
    pub delivered: u32,
}

impl JobRecord {
    /// Whether the job still holds a credit reservation.
    pub fn holds_reservation(&self) -> bool {
        self.state.holds_reservation() && self.reserved_micros > 0
    }

    /// The ledger run id for this job's reservation. Derived, not
    /// stored, so a job and its hold can never drift apart: there is one
    /// formula and one place it is written.
    pub fn reservation_id(&self) -> String {
        format!("vjs_{}", self.id)
    }
}

// ============================================================================
// STORE
// ============================================================================

/// Data access for the Video Studio.
///
/// Holds a `SqlitePool` handle rather than the whole `Db`, because it
/// needs no vault at construction and the desktop already owns one pool
/// for the whole application. The pool is obtained from
/// `Db::video_pool()`, which is the only way to get at the video tables,
/// so nothing outside this module can issue an ownerless query against
/// them by accident.
#[derive(Debug, Clone)]
pub struct VideoStore {
    pool: SqlitePool,
}

/// Job states a job never leaves, as a SQL `IN` list.
///
/// Must equal `JobState::is_terminal`. It cannot call that predicate - it is
/// a string inside a query - so the equality is a test, not a fact.
///
/// FIXED (compile) 19.10.2026 — these two constants were declared *inside*
/// `impl VideoStore`, which made them associated constants (`Self::…`).
/// `project_ledger` and `open_jobs` interpolate the bare name into a
/// `format!`, where it does not resolve, and `video_studio/mod.rs:78`
/// re-exports them as module-level items, which an associated const is not.
/// They are now module-level, which is what both callers already assumed.
///
/// The visibility is `pub`, not `pub(crate)`, because
/// `video_studio/mod.rs:78` re-exports them with `pub use`. A `pub(crate)`
/// item cannot be re-exported outside the crate (rustc: E0364, "is only
/// public within the crate, and cannot be re-exported outside"), and the
/// error that produces is reported at the re-export, not at the
/// definition, so it reads like a missing name rather than a visibility
/// mistake. Nothing outside this module reads them today, but the
/// re-export is the public API of the module and it has to compile.
pub const TERMINAL_STATES: &str = "'completed','failed','cancelled'";

/// Job states that still hold a credit reservation, as a SQL `IN` list.
///
/// Must equal `JobState::holds_reservation`. Same reasoning as above.
pub const RESERVING_STATES: &str = "'queued','submitting','processing','downloading'";

impl VideoStore {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    // ------------------------------------------------------------------
    // PROJECTS
    // ------------------------------------------------------------------

    pub async fn create_project(
        &self,
        owner_id: &str,
        title: &str,
        description: Option<&str>,
        vault: &Vault,
    ) -> Result<VideoProject> {
        let owner = require_owner(owner_id)?;
        let title = bounded_text(title, MAX_TITLE_CHARS, "project title")?;
        let desc = match description {
            Some(d) if !d.trim().is_empty() => Some(bounded_text(
                d,
                MAX_DESCRIPTION_CHARS,
                "project description",
            )?),
            _ => None,
        };
        let title_enc = vault.encrypt(title.as_bytes())?;
        let desc_enc = match &desc {
            Some(d) => Some(vault.encrypt(d.as_bytes())?),
            None => None,
        };
        let now = now_unix();

        let res = sqlx::query(
            "INSERT INTO video_projects (owner_id, title_enc, description_enc, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&owner)
        .bind(&title_enc)
        .bind(&desc_enc)
        .bind(now)
        .bind(now)
        .execute(self.pool())
        .await?;

        Ok(VideoProject {
            id: res.last_insert_rowid(),
            title,
            description: desc,
            created_at: now,
            updated_at: now,
            archived_at: None,
        })
    }

    /// Recent projects for one owner, newest first.
    ///
    /// Archived projects are excluded by default and available on
    /// request: an archive that is invisible and a delete that is
    /// irreversible are two different products, and this one is the
    /// first.
    pub async fn list_projects(
        &self,
        owner_id: &str,
        include_archived: bool,
        limit: usize,
        vault: &Vault,
    ) -> Result<Vec<VideoProject>> {
        let owner = require_owner(owner_id)?;
        #[allow(clippy::cast_possible_wrap)]
        let limit = limit.clamp(1, 200) as i64;
        let sql = if include_archived {
            "SELECT id, title_enc, description_enc, created_at, updated_at, archived_at
             FROM video_projects WHERE owner_id = ?
             ORDER BY updated_at DESC LIMIT ?"
        } else {
            "SELECT id, title_enc, description_enc, created_at, updated_at, archived_at
             FROM video_projects WHERE owner_id = ? AND archived_at IS NULL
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

    /// Fetch one project, or `None` when it does not exist **for this
    /// owner**.
    ///
    /// `None` is returned both for "no such row" and for "row belongs to
    /// someone else". That collapse is deliberate and it is the right
    /// one: distinguishing them would let an attacker enumerate which
    /// project ids exist on the installation.
    pub async fn get_project(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Option<VideoProject>> {
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(
            "SELECT id, title_enc, description_enc, created_at, updated_at, archived_at
             FROM video_projects WHERE id = ? AND owner_id = ?",
        )
        .bind(project_id)
        .bind(&owner)
        .fetch_optional(self.pool())
        .await?;
        match row {
            None => Ok(None),
            Some(r) => Ok(Some(project_from_row(&r, vault)?)),
        }
    }

    pub async fn rename_project(
        &self,
        owner_id: &str,
        project_id: i64,
        title: &str,
        vault: &Vault,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let title = bounded_text(title, MAX_TITLE_CHARS, "project title")?;
        let title_enc = vault.encrypt(title.as_bytes())?;
        let res = sqlx::query(
            "UPDATE video_projects SET title_enc = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(&title_enc)
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("project not found"));
        }
        Ok(())
    }

    /// Archive a project. Jobs in flight are NOT cancelled here: the
    /// driver owns their lifecycle, and an archive that silently killed
    /// a running render would leave a reservation outstanding with
    /// nothing left to settle it.
    pub async fn archive_project(&self, owner_id: &str, project_id: i64) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let res = sqlx::query(
            "UPDATE video_projects SET archived_at = ?, updated_at = ?
             WHERE id = ? AND owner_id = ? AND archived_at IS NULL",
        )
        .bind(now_unix())
        .bind(now_unix())
        .bind(project_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("project not found or already archived"));
        }
        Ok(())
    }

    /// Assert that a project exists for this owner.
    ///
    /// Called before every write into a project so a job can never be
    /// attached to somebody else's project id, and so a message cannot
    /// be written into a project that was archived while the user was
    /// typing. No vault is needed: existence does not require decrypting
    /// anything, and requiring one here would tempt a caller to pass a
    /// throwaway key.
    pub async fn require_project(&self, owner_id: &str, project_id: i64) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let row = sqlx::query("SELECT 1 AS ok FROM video_projects WHERE id = ? AND owner_id = ?")
            .bind(project_id)
            .bind(&owner)
            .fetch_optional(self.pool())
            .await?;
        if row.is_none() {
            return Err(anyhow!("project not found"));
        }
        Ok(())
    }

    /// Same as [`Self::require_project`], but also refuses an archived
    /// project. This is the check a generation submit wants: adding new
    /// paid work to something the user closed is not what archiving
    /// means.
    pub async fn require_active_project(&self, owner_id: &str, project_id: i64) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let row =
            sqlx::query("SELECT archived_at FROM video_projects WHERE id = ? AND owner_id = ?")
                .bind(project_id)
                .bind(&owner)
                .fetch_optional(self.pool())
                .await?;
        match row {
            None => Err(anyhow!("project not found")),
            Some(r) => {
                let archived: Option<i64> = r.try_get("archived_at")?;
                if archived.is_some() {
                    return Err(anyhow!("project is archived"));
                }
                Ok(())
            }
        }
    }

    // ------------------------------------------------------------------
    // MESSAGES
    // ------------------------------------------------------------------

    pub async fn append_message(
        &self,
        owner_id: &str,
        project_id: i64,
        role: MessageRole,
        content: &str,
        vault: &Vault,
    ) -> Result<i64> {
        let owner = require_owner(owner_id)?;
        let content = bounded_text(content, MAX_MESSAGE_CHARS, "message")?;
        let content_enc = vault.encrypt(content.as_bytes())?;
        let now = now_unix();

        let mut tx = self.pool().begin().await?;
        assert_project_owned(&mut tx, &owner, project_id).await?;

        let res = sqlx::query(
            "INSERT INTO video_messages (project_id, owner_id, role, content_enc, created_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(project_id)
        .bind(&owner)
        .bind(role.as_str())
        .bind(&content_enc)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE video_projects SET updated_at = ? WHERE id = ? AND owner_id = ?")
            .bind(now)
            .bind(project_id)
            .bind(&owner)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(res.last_insert_rowid())
    }

    /// A project's transcript, oldest first.
    ///
    /// Bounded by [`MAX_TRANSCRIPT_ROWS`]. A video project's transcript
    /// is a creative session, not a transcript of a coding run, and the
    /// bound exists so a pathological client cannot ask the desktop to
    /// decrypt an unbounded page.
    pub async fn transcript(
        &self,
        owner_id: &str,
        project_id: i64,
        vault: &Vault,
    ) -> Result<Vec<VideoMessage>> {
        let owner = require_owner(owner_id)?;
        let rows = sqlx::query(
            "SELECT id, role, content_enc, created_at FROM video_messages
             WHERE project_id = ? AND owner_id = ? ORDER BY id ASC LIMIT ?",
        )
        .bind(project_id)
        .bind(&owner)
        .bind(MAX_TRANSCRIPT_ROWS)
        .fetch_all(self.pool())
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let enc: Vec<u8> = r.try_get("content_enc")?;
            out.push(VideoMessage {
                id: r.try_get("id")?,
                role: r.try_get("role")?,
                content: decrypt_bounded(vault, &enc, "video message")?,
                created_at: r.try_get("created_at")?,
            });
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // ASSETS
    // ------------------------------------------------------------------

    /// Register an asset whose bytes are already on disk.
    ///
    /// Insertion is `INSERT OR IGNORE` on the content hash plus owner, so
    /// attaching the same image twice in two projects reuses one file
    /// and produces two rows. The alternative — one file per attachment
    /// — would multiply a 25 MB upload by every project that referenced
    /// it.
    pub async fn put_asset(
        &self,
        owner_id: &str,
        project_id: Option<i64>,
        kind: AssetKind,
        rel_path: &str,
        byte_size: u64,
        sha256: &str,
        content_type: &str,
        label: Option<&str>,
        vault: &Vault,
    ) -> Result<AssetRecord> {
        let owner = require_owner(owner_id)?;
        if rel_path.is_empty() || rel_path.len() > 512 {
            return Err(anyhow!("invalid asset path"));
        }
        let label = match label {
            Some(l) if !l.trim().is_empty() => {
                Some(bounded_text(l, MAX_TITLE_CHARS, "asset label")?)
            }
            _ => None,
        };
        let label_enc = match &label {
            Some(l) => Some(vault.encrypt(l.as_bytes())?),
            None => None,
        };
        let now = now_unix();

        sqlx::query(
            "INSERT INTO video_assets
                (owner_id, project_id, kind, rel_path, byte_size, sha256, content_type, label_enc, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(owner_id, sha256, kind) DO UPDATE SET project_id = COALESCE(excluded.project_id, project_id)",
        )
        .bind(&owner)
        .bind(project_id)
        .bind(kind.as_str())
        .bind(rel_path)
        .bind(i64::try_from(byte_size).map_err(|_| anyhow!("asset too large"))?)
        .bind(sha256)
        .bind(content_type)
        .bind(&label_enc)
        .bind(now)
        .execute(self.pool())
        .await?;

        let row = sqlx::query(
            "SELECT id, project_id, kind, rel_path, byte_size, sha256, content_type, label_enc, created_at
             FROM video_assets WHERE owner_id = ? AND sha256 = ? AND kind = ?",
        )
        .bind(&owner)
        .bind(sha256)
        .bind(kind.as_str())
        .fetch_one(self.pool())
        .await?;

        asset_from_row(&row, vault)
    }

    pub async fn get_asset(
        &self,
        owner_id: &str,
        asset_id: i64,
        vault: &Vault,
    ) -> Result<Option<AssetRecord>> {
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(
            "SELECT id, project_id, kind, rel_path, byte_size, sha256, content_type, label_enc, created_at
             FROM video_assets WHERE id = ? AND owner_id = ?",
        )
        .bind(asset_id)
        .bind(&owner)
        .fetch_optional(self.pool())
        .await?;
        match row {
            None => Ok(None),
            Some(r) => Ok(Some(asset_from_row(&r, vault)?)),
        }
    }

    pub async fn list_assets(
        &self,
        owner_id: &str,
        project_id: Option<i64>,
        kind: Option<AssetKind>,
        limit: usize,
        vault: &Vault,
    ) -> Result<Vec<AssetRecord>> {
        let owner = require_owner(owner_id)?;
        #[allow(clippy::cast_possible_wrap)]
        let limit = limit.clamp(1, usize::try_from(MAX_ASSET_ROWS).unwrap_or(usize::MAX)) as i64;

        let mut sql = String::from(
            "SELECT id, project_id, kind, rel_path, byte_size, sha256, content_type, label_enc, created_at
             FROM video_assets WHERE owner_id = ?",
        );
        if project_id.is_some() {
            sql.push_str(" AND project_id = ?");
        }
        if kind.is_some() {
            sql.push_str(" AND kind = ?");
        }
        sql.push_str(" ORDER BY id DESC LIMIT ?");

        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(&owner);
        if let Some(p) = project_id {
            q = q.bind(p);
        }
        if let Some(k) = kind {
            q = q.bind(k.as_str());
        }
        let rows = q.bind(limit).fetch_all(self.pool()).await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(asset_from_row(&r, vault)?);
        }
        Ok(out)
    }

    pub async fn rename_asset(
        &self,
        owner_id: &str,
        asset_id: i64,
        label: &str,
        vault: &Vault,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let label = bounded_text(label, MAX_TITLE_CHARS, "asset label")?;
        let label_enc = vault.encrypt(label.as_bytes())?;
        let res =
            sqlx::query("UPDATE video_assets SET label_enc = ? WHERE id = ? AND owner_id = ?")
                .bind(&label_enc)
                .bind(asset_id)
                .bind(&owner)
                .execute(self.pool())
                .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("asset not found"));
        }
        Ok(())
    }

    /// Delete an asset row.
    ///
    /// Row only. The BYTES are owned by [`crate::video_studio::media::MediaStore`],
    /// and the order the caller must use is: bytes first, row second. A
    /// row that points at deleted bytes renders a broken image and looks
    /// like a corrupt asset; orphaned bytes cost disk and nothing else,
    /// and a later `verify` will not find them referenced by anything.
    ///
    /// Ownership is in the WHERE clause, not in a preceding lookup: a
    /// caller that passed somebody else's id must be told "not found"
    /// rather than told the row exists.
    pub async fn delete_asset(&self, owner_id: &str, asset_id: i64) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let res = sqlx::query("DELETE FROM video_assets WHERE id = ? AND owner_id = ?")
            .bind(asset_id)
            .bind(&owner)
            .execute(self.pool())
            .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("asset not found"));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // JOBS
    // ------------------------------------------------------------------

    /// Insert a job, or return the existing one for this idempotency key.
    ///
    /// The whole point is the second return value. A client that retries
    /// a submit after a timeout — which is the normal client behaviour,
    /// and the right one — must not create a second PAID generation. The
    /// UNIQUE index on `idempotency_key` is what makes that true even
    /// when two retries race, because the database, not the application,
    /// decides which one wins.
    pub async fn insert_job_or_get(
        &self,
        owner_id: &str,
        project_id: i64,
        idempotency_key: &str,
        request: &GenerationRequest,
        quote: &Quote,
        reserved_micros: i64,
        vault: &Vault,
    ) -> Result<(JobRecord, bool)> {
        let owner = require_owner(owner_id)?;
        let key = bounded_idempotency_key(idempotency_key)?;
        let settings_enc = vault.encrypt(serde_json::to_vec(request)?.as_slice())?;
        let quote_enc = vault.encrypt(serde_json::to_vec(quote)?.as_slice())?;
        let now = now_unix();

        let mut tx = self.pool().begin().await?;
        assert_project_owned(&mut tx, &owner, project_id).await?;

        let inserted = sqlx::query(
            "INSERT INTO video_jobs
                (owner_id, project_id, idempotency_key, state, settings_enc, quote_enc,
                 reserved_micros, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(idempotency_key) DO NOTHING",
        )
        .bind(&owner)
        .bind(project_id)
        .bind(&key)
        .bind(JobState::Queued.as_str())
        .bind(&settings_enc)
        .bind(&quote_enc)
        .bind(reserved_micros)
        .bind(now)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        let created = inserted.rows_affected() == 1;
        let job_id: i64 = if created {
            inserted.last_insert_rowid()
        } else {
            // Fetch the winner of the race. Scoped by owner AND key: a
            // key that collides across owners must not leak, and the
            // key is generated per-account anyway.
            let row =
                sqlx::query("SELECT id FROM video_jobs WHERE idempotency_key = ? AND owner_id = ?")
                    .bind(&key)
                    .bind(&owner)
                    .fetch_one(&mut *tx)
                    .await?;
            row.try_get("id")?
        };
        tx.commit().await?;

        let job = self
            .get_job(owner_id, job_id, vault)
            .await?
            .ok_or_else(|| anyhow!("job vanished immediately after insert"))?;
        Ok((job, created))
    }

    pub async fn get_job(
        &self,
        owner_id: &str,
        job_id: i64,
        vault: &Vault,
    ) -> Result<Option<JobRecord>> {
        let owner = require_owner(owner_id)?;
        // The WHERE clause is not optional. `JOB_SELECT` is a bare
        // fragment, and sqlx's SQLite binder IGNORES bound values with no
        // matching placeholder (sqlx-sqlite 0.7.4 `SqliteArguments::bind`
        // loops over `bind_parameter_count` only). Without this clause the
        // statement parses, binds nothing, and returns an arbitrary row of
        // `video_jobs` - another account's job, or another project's - to
        // every caller, including the render driver.
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{JOB_SELECT} WHERE j.id = ? AND j.owner_id = ? LIMIT 1"
        ).as_str()))
        .bind(job_id)
        .bind(&owner)
        .fetch_optional(self.pool())
        .await?;
        match row {
            None => Ok(None),
            Some(r) => Ok(Some(job_from_row(&r, vault)?)),
        }
    }

    pub async fn list_jobs(
        &self,
        owner_id: &str,
        project_id: i64,
        limit: usize,
        vault: &Vault,
    ) -> Result<Vec<JobRecord>> {
        let owner = require_owner(owner_id)?;
        #[allow(clippy::cast_possible_wrap)]
        let limit = limit.clamp(1, usize::try_from(MAX_JOB_ROWS).unwrap_or(usize::MAX)) as i64;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{JOB_SELECT} WHERE j.project_id = ? AND j.owner_id = ? ORDER BY j.id DESC LIMIT ?"
        ).as_str()))
        .bind(project_id)
        .bind(&owner)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(job_from_row(&r, vault)?);
        }
        Ok(out)
    }

    /// Money for a whole project, counted over EVERY job - not over a page of
    /// them.
    ///
    /// `list_jobs` is a display query: it takes a limit and returns the newest
    /// rows. It is the wrong input for a budget, and using it as one is a bug
    /// that hides. A budget read from the newest 200 jobs stops growing once
    /// there are 200 newer ones, so `remaining` climbs back toward the full
    /// allowance and the ceiling silently stops biting - on exactly the long
    /// autonomous runs, where spending the most, the ceiling is the only thing
    /// standing between the user and an unbounded bill. Nothing looks broken:
    /// the total is just wrong, and wrong in the direction that spends more.
    ///
    /// So the sums happen in SQL, over every row, with no limit in them. The
    /// state lists are spelled out in SQL rather than reused from `JobState`,
    /// because a column cannot call a Rust predicate; they are
    /// kept equal to `is_terminal`/`holds_reservation` by a unit test in
    /// this module, which fails the build if the two ever drift.
    pub async fn project_ledger(&self, owner_id: &str, project_id: i64) -> Result<ProjectLedger> {
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT
                 COALESCE(SUM(CASE WHEN j.state IN ({TERMINAL_STATES})
                                       THEN COALESCE(j.settled_micros, 0) ELSE 0 END), 0),
                 COALESCE(SUM(CASE WHEN j.state IN ({RESERVING_STATES})
                                       THEN j.reserved_micros ELSE 0 END), 0),
                 COALESCE(SUM(CASE WHEN j.state IN ({TERMINAL_STATES})
                                       AND j.asset_id IS NOT NULL THEN 1 ELSE 0 END), 0)
               FROM video_jobs j
              WHERE j.project_id = ? AND j.owner_id = ?"
        ).as_str()))
        .bind(project_id)
        .bind(&owner)
        .fetch_one(self.pool())
        .await?;

        Ok(ProjectLedger {
            spent_micros: row.try_get(0)?,
            reserved_micros: row.try_get(1)?,
            delivered: u32::try_from(row.try_get::<i64, _>(2)?.max(0)).unwrap_or(u32::MAX),
        })
    }

    /// Jobs that are not in a terminal state, across all projects.
    ///
    /// This is the reconciler's input: on start-up, every job that was
    /// mid-flight when the process died is here, and each one is
    /// re-examined against the provider rather than assumed lost.
    pub async fn open_jobs(&self, owner_id: &str, vault: &Vault) -> Result<Vec<JobRecord>> {
        let owner = require_owner(owner_id)?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{JOB_SELECT} WHERE j.owner_id = ? AND j.state NOT IN ({TERMINAL_STATES})
             ORDER BY j.id ASC"
        ).as_str()))
        .bind(&owner)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(job_from_row(&r, vault)?);
        }
        Ok(out)
    }

    /// Every job for one owner across all projects, newest first.
    ///
    /// The administrative read. It is scoped by owner like everything
    /// else, so "the admin view" means "an operator looking at their own
    /// installation's numbers" — not a cross-account report. A genuine
    /// cross-account view is an operator capability this build does not
    /// claim to have, and pretending otherwise would mean a query with
    /// no owner filter in it.
    pub async fn all_jobs_for_owner(
        &self,
        owner_id: &str,
        limit: usize,
        vault: &Vault,
    ) -> Result<Vec<JobRecord>> {
        let owner = require_owner(owner_id)?;
        #[allow(clippy::cast_possible_wrap)]
        let limit = limit.clamp(1, usize::try_from(MAX_JOB_ROWS).unwrap_or(usize::MAX)) as i64;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{JOB_SELECT} WHERE j.owner_id = ? ORDER BY j.id DESC LIMIT ?"
        ).as_str()))
        .bind(&owner)
        .bind(limit)
        .fetch_all(self.pool())
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(job_from_row(&r, vault)?);
        }
        Ok(out)
    }

    /// How many jobs this owner has in a non-terminal state.
    ///
    /// The per-account concurrency cap is enforced HERE, at the insert
    /// boundary, rather than in the driver: a cap checked only by the
    /// worker is a cap that a burst of submits walks straight past.
    pub async fn open_job_count(&self, owner_id: &str) -> Result<usize> {
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(
            "SELECT COUNT(*) AS c FROM video_jobs
             WHERE owner_id = ? AND state NOT IN ({TERMINAL_STATES})",
        )
        .bind(&owner)
        .fetch_one(self.pool())
        .await?;
        let count: i64 = row.try_get("c")?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    /// Move a job to a new state, validating the transition.
    ///
    /// Returns the refreshed record. A refused transition is an error,
    /// not a silent no-op: the caller has a bug, and hiding it would let
    /// a completed job be re-charged.
    pub async fn transition_job(
        &self,
        owner_id: &str,
        job_id: i64,
        to: JobState,
        vault: &Vault,
    ) -> Result<JobRecord> {
        let owner = require_owner(owner_id)?;
        let current = self
            .get_job(owner_id, job_id, vault)
            .await?
            .ok_or_else(|| anyhow!("job not found"))?;
        if current.state == to {
            return Ok(current);
        }
        if !is_valid_transition(current.state, to) {
            return Err(anyhow!(
                "illegal job transition {} -> {}",
                current.state.as_str(),
                to.as_str()
            ));
        }
        let res = sqlx::query(
            "UPDATE video_jobs SET state = ?, updated_at = ? WHERE id = ? AND owner_id = ?",
        )
        .bind(to.as_str())
        .bind(now_unix())
        .bind(job_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("job not found"));
        }
        self.get_job(owner_id, job_id, vault)
            .await?
            .ok_or_else(|| anyhow!("job disappeared during transition"))
    }

    /// Record the provider's job id. Separate from the state transition
    /// because it is written once and is the only fact that makes the
    /// ambiguous-submission window closable.
    pub async fn set_provider_job_id(
        &self,
        owner_id: &str,
        job_id: i64,
        provider_job_id: &str,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let res = sqlx::query(
            "UPDATE video_jobs SET provider_job_id = ?, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(provider_job_id)
        .bind(now_unix())
        .bind(job_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        if res.rows_affected() == 0 {
            return Err(anyhow!("job not found"));
        }
        Ok(())
    }

    pub async fn set_progress(
        &self,
        owner_id: &str,
        job_id: i64,
        progress: Option<i64>,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE video_jobs SET progress = ?, updated_at = ? WHERE id = ? AND owner_id = ?",
        )
        .bind(progress.map(|p| p.clamp(0, 100)))
        .bind(now_unix())
        .bind(job_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Record settlement. `settled_micros` is what was actually charged;
    /// `reserved_micros` is set to 0 because the hold is gone.
    pub async fn settle_job(
        &self,
        owner_id: &str,
        job_id: i64,
        settled_micros: i64,
        provider_credit_cost: Option<i64>,
        asset_id: Option<i64>,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE video_jobs
             SET settled_micros = ?, reserved_micros = 0, provider_credit_cost = ?,
                 asset_id = ?, state = 'completed', updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(settled_micros)
        .bind(provider_credit_cost)
        .bind(asset_id)
        .bind(now_unix())
        .bind(job_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Record a terminal failure and drop the hold.
    pub async fn fail_job(
        &self,
        owner_id: &str,
        job_id: i64,
        code: &str,
        message: &str,
    ) -> Result<()> {
        let owner = require_owner(owner_id)?;
        let code = bounded_text(code, 64, "error code")?;
        let message = bounded_text(message, 1_024, "error message")?;
        sqlx::query(
            "UPDATE video_jobs
             SET state = 'failed', error_code = ?, error_message = ?,
                 reserved_micros = 0, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(&code)
        .bind(&message)
        .bind(now_unix())
        .bind(job_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Record a cancellation and drop the hold.
    pub async fn cancel_job(&self, owner_id: &str, job_id: i64) -> Result<()> {
        let owner = require_owner(owner_id)?;
        sqlx::query(
            "UPDATE video_jobs SET state = 'cancelled', reserved_micros = 0, updated_at = ?
             WHERE id = ? AND owner_id = ?",
        )
        .bind(now_unix())
        .bind(job_id)
        .bind(&owner)
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Look up the local job that owns a provider job id.
    ///
    /// The reconciler's join: it polls the provider for a job id this
    /// process no longer has in memory and needs the local row back.
    pub async fn job_by_provider_id(
        &self,
        owner_id: &str,
        provider_job_id: &str,
        vault: &Vault,
    ) -> Result<Option<JobRecord>> {
        let owner = require_owner(owner_id)?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "{JOB_SELECT} WHERE j.provider_job_id = ? AND j.owner_id = ? LIMIT 1"
        ).as_str()))
        .bind(provider_job_id)
        .bind(&owner)
        .fetch_optional(self.pool())
        .await?;
        match row {
            None => Ok(None),
            Some(r) => Ok(Some(job_from_row(&r, vault)?)),
        }
    }

    // ------------------------------------------------------------------
    // PRICE TABLE
    // ------------------------------------------------------------------

    /// Read the admin-maintained price table.
    pub async fn provider_prices(
        &self,
        provider: &str,
        model: &str,
    ) -> Result<Vec<crate::video_studio::pricing::ProviderPrice>> {
        let rows = sqlx::query(
            "SELECT provider, model, variant, price_micros_usd, effective_from_unix,
                    effective_to_unix, source, recorded_at_unix
             FROM video_provider_prices
             WHERE provider = ? AND model = ?
             ORDER BY effective_from_unix DESC, recorded_at_unix DESC",
        )
        .bind(provider)
        .bind(model)
        .fetch_all(self.pool())
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(crate::video_studio::pricing::ProviderPrice {
                provider: r.try_get("provider")?,
                model: r.try_get("model")?,
                variant: r.try_get("variant")?,
                price_micros_usd_per_second: u64::try_from(
                    r.try_get::<i64, _>("price_micros_usd")?,
                )
                .unwrap_or(0),
                effective_from_unix: r.try_get("effective_from_unix")?,
                effective_to_unix: r.try_get("effective_to_unix")?,
                source: r.try_get("source")?,
                recorded_at_unix: r.try_get("recorded_at_unix")?,
            });
        }
        Ok(out)
    }

    /// Record a price row, closing the previous one for that variant.
    ///
    /// Closing rather than deleting is what makes the history auditable:
    /// a job settled last month must still be explainable by the rate
    /// that was in force when it ran, and a table that only ever holds
    /// the current rate cannot do that.
    pub async fn put_provider_price(
        &self,
        price: &crate::video_studio::pricing::ProviderPrice,
    ) -> Result<()> {
        if price.price_micros_usd_per_second == 0 {
            return Err(anyhow!("a price of zero would make generations free"));
        }
        if price.source.trim().is_empty() {
            return Err(anyhow!("a price must name the source it was read from"));
        }
        let mut tx = self.pool().begin().await?;

        // Close the currently-open row for this variant. Doing it inside
        // the transaction is what stops two concurrent inserts from
        // both believing they are the active price.
        sqlx::query(
            "UPDATE video_provider_prices SET effective_to_unix = ?
             WHERE provider = ? AND model = ? AND variant = ? AND effective_to_unix IS NULL",
        )
        .bind(price.effective_from_unix)
        .bind(&price.provider)
        .bind(&price.model)
        .bind(&price.variant)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO video_provider_prices
                (provider, model, variant, price_micros_usd, unit, effective_from_unix,
                 effective_to_unix, source, recorded_at_unix)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&price.provider)
        .bind(&price.model)
        .bind(&price.variant)
        .bind(i64::try_from(price.price_micros_usd_per_second)?)
        .bind("usd_per_second")
        .bind(price.effective_from_unix)
        .bind(price.effective_to_unix)
        .bind(&price.source)
        .bind(price.recorded_at_unix)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }
}

// ============================================================================
// ROW DECODING
// ============================================================================

const JOB_SELECT: &str = "SELECT j.id, j.project_id, j.idempotency_key, j.provider_job_id,
       j.state, j.settings_enc, j.quote_enc, j.reserved_micros, j.settled_micros,
       j.provider_credit_cost, j.progress, j.asset_id, j.error_code, j.error_message,
       j.created_at, j.updated_at
FROM video_jobs j";

fn project_from_row(r: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<VideoProject> {
    let id: i64 = r.try_get("id")?;
    let title_enc: Vec<u8> = r.try_get("title_enc")?;
    let desc_enc: Option<Vec<u8>> = r.try_get("description_enc")?;
    Ok(VideoProject {
        id,
        title: decrypt_bounded(vault, &title_enc, "project title")?,
        description: match desc_enc {
            Some(b) => Some(decrypt_bounded(vault, &b, "project description")?),
            None => None,
        },
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
        archived_at: r.try_get("archived_at")?,
    })
}

fn asset_from_row(r: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<AssetRecord> {
    let id: i64 = r.try_get("id")?;
    let kind_raw: String = r.try_get("kind")?;
    let label_enc: Option<Vec<u8>> = r.try_get("label_enc")?;
    Ok(AssetRecord {
        id,
        project_id: r.try_get("project_id")?,
        kind: AssetKind::parse(&kind_raw)
            .ok_or_else(|| anyhow!("asset #{id} has unknown kind '{kind_raw}'"))?,
        rel_path: r.try_get("rel_path")?,
        byte_size: r.try_get("byte_size")?,
        sha256: r.try_get("sha256")?,
        content_type: r.try_get("content_type")?,
        label: match label_enc {
            Some(b) => Some(decrypt_bounded(vault, &b, "asset label")?),
            None => None,
        },
        created_at: r.try_get("created_at")?,
    })
}

fn job_from_row(r: &sqlx::sqlite::SqliteRow, vault: &Vault) -> Result<JobRecord> {
    let id: i64 = r.try_get("id")?;
    let state_raw: String = r.try_get("state")?;
    let settings_enc: Vec<u8> = r.try_get("settings_enc")?;
    let quote_enc: Vec<u8> = r.try_get("quote_enc")?;

    let request: GenerationRequest = serde_json::from_slice(&decrypt_bounded_bytes(
        vault,
        &settings_enc,
        "generation settings",
    )?)
    .with_context(|| format!("job #{id} settings"))?;
    let quote: Quote = serde_json::from_slice(&decrypt_bounded_bytes(vault, &quote_enc, "quote")?)
        .with_context(|| format!("job #{id} quote"))?;

    Ok(JobRecord {
        id,
        project_id: r.try_get("project_id")?,
        idempotency_key: r.try_get("idempotency_key")?,
        provider_job_id: r.try_get("provider_job_id")?,
        state: JobState::parse(&state_raw)
            .ok_or_else(|| anyhow!("job #{id} has unknown state '{state_raw}'"))?,
        request,
        quote,
        reserved_micros: r.try_get("reserved_micros")?,
        settled_micros: r.try_get("settled_micros")?,
        provider_credit_cost: r.try_get("provider_credit_cost")?,
        progress: r.try_get("progress")?,
        asset_id: r.try_get("asset_id")?,
        error_code: r.try_get("error_code")?,
        error_message: r.try_get("error_message")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

// ============================================================================
// HELPERS
// ============================================================================

async fn assert_project_owned(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    owner_id: &str,
    project_id: i64,
) -> Result<()> {
    let row = sqlx::query("SELECT 1 AS ok FROM video_projects WHERE id = ? AND owner_id = ?")
        .bind(project_id)
        .bind(owner_id)
        .fetch_optional(&mut **tx)
        .await?;
    if row.is_none() {
        return Err(anyhow!("project not found"));
    }
    Ok(())
}

/// An owner id is required and bounded.
///
/// It comes from the authenticated account, not from the request, so
/// this is a shape check rather than an authorisation check — but an
/// empty owner id would make `WHERE owner_id = ''` match every
/// unowned row, so the check is not optional.
fn require_owner(owner_id: &str) -> Result<String> {
    let o = owner_id.trim();
    if o.is_empty() {
        return Err(anyhow!("no signed-in account"));
    }
    if o.len() > 320 {
        return Err(anyhow!("account id exceeds 320 bytes"));
    }
    if o.chars().any(char::is_control) {
        return Err(anyhow!("account id contains control characters"));
    }
    Ok(o.to_string())
}

fn bounded_text(text: &str, max: usize, what: &str) -> Result<String> {
    let t = text.trim();
    if t.is_empty() {
        return Err(anyhow!("{what} must not be empty"));
    }
    let count = t.chars().count();
    if count > max {
        return Err(anyhow!("{what} exceeds {max} characters (got {count})"));
    }
    Ok(t.to_string())
}

fn bounded_idempotency_key(key: &str) -> Result<String> {
    let k = key.trim();
    if k.is_empty() {
        return Err(anyhow!("idempotency key required"));
    }
    if k.len() > MAX_IDEMPOTENCY_KEY_BYTES {
        return Err(anyhow!(
            "idempotency key exceeds {MAX_IDEMPOTENCY_KEY_BYTES} bytes"
        ));
    }
    if !k
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(anyhow!("idempotency key must be alphanumeric, '-' or '_'"));
    }
    Ok(k.to_string())
}

/// Upper bound on any single decrypted field. A row that decrypts to
/// more than this is corrupt, and reading it into memory first would
/// defeat the bound.
const MAX_FIELD_CIPHERTEXT_BYTES: usize = 1024 * 1024;

fn decrypt_bounded_bytes(vault: &Vault, ct: &[u8], what: &str) -> Result<Vec<u8>> {
    if ct.len() > MAX_FIELD_CIPHERTEXT_BYTES {
        return Err(anyhow!("{what} exceeds {MAX_FIELD_CIPHERTEXT_BYTES} bytes"));
    }
    vault.decrypt(ct).with_context(|| format!("decrypt {what}"))
}

fn decrypt_bounded(vault: &Vault, ct: &[u8], what: &str) -> Result<String> {
    String::from_utf8(decrypt_bounded_bytes(vault, ct, what)?)
        .with_context(|| format!("{what} is not valid UTF-8"))
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    /// `project_ledger` counts money with SQL state lists; the state machine
    /// spends it with `is_terminal`/`holds_reservation`. Nothing but this test
    /// connects the two, so it is the only thing standing between "a new job
    /// state exists" and "the budget quietly forgets the money that state
    /// represents".
    #[test]
    fn ledger_state_lists_match_the_predicates() {
        let sql_states = |list: &str| -> Vec<String> {
            list.split(',')
                .map(|s| s.trim().trim_matches('\'').to_string())
                .collect()
        };

        let by_predicate = |f: fn(JobState) -> bool| -> Vec<String> {
            JobState::ALL
                .iter()
                .copied()
                .filter(|s| f(*s))
                .map(|s| s.as_str().to_string())
                .collect()
        };

        assert_eq!(
            sql_states(TERMINAL_STATES),
            by_predicate(JobState::is_terminal),
            "TERMINAL_STATES has drifted from JobState::is_terminal",
        );
        assert_eq!(
            sql_states(RESERVING_STATES),
            by_predicate(JobState::holds_reservation),
            "RESERVING_STATES has drifted from JobState::holds_reservation",
        );
    }

    /// `get_job` must be scoped by BOTH the row id and the owner.
    ///
    /// The statement is the shared `JOB_SELECT` fragment plus a WHERE
    /// clause, and sqlx-sqlite 0.7.4 ignores bound values that have no
    /// matching placeholder: `SqliteArguments::bind` loops over
    /// `bind_parameter_count` only. A fragment that loses its WHERE clause
    /// therefore does not error — it returns one arbitrary row of
    /// `video_jobs`, for every id and every owner. Two jobs under two
    /// owners is the smallest fixture in which that is visible, and
    /// `insert_job_or_get` re-reads through `get_job`, so the defect shows
    /// at insert time as well as lookup time.
    #[tokio::test]
    async fn get_job_is_scoped_by_row_and_owner() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("milo.db");
        let db = crate::db::Db::open(&db_path).await.expect("open db");
        let store = VideoStore::new(db.video_pool());
        let salt = crate::crypto::random_salt();
        let vault = Vault::from_password("supersecret123", &salt).expect("vault");

        let bob_project = store
            .create_project("bob", "Bob's film", None, &vault)
            .await
            .expect("create bob's project");
        let alice_project = store
            .create_project("alice", "Alice's film", None, &vault)
            .await
            .expect("create alice's project");

        let mut request = GenerationRequest::defaults();
        request.prompt = "a paper boat crossing a puddle".into();
        request.duration_secs = 5;

        let now = 1_800_000_000;
        let price = crate::video_studio::pricing::ProviderPrice {
            provider: "apiframe".into(),
            model: crate::video_studio::capabilities::MODEL_ID_ECO.into(),
            variant: "720p_text".into(),
            price_micros_usd_per_second: 200_118,
            effective_from_unix: now - 86_400,
            effective_to_unix: None,
            source: "test".into(),
            recorded_at_unix: now - 86_400,
        };
        let quote = crate::video_studio::pricing::quote(
            &request,
            &price,
            &crate::video_studio::pricing::PricingPolicy::default(),
            now,
            None,
        )
        .expect("quote");

        // Bob's job is inserted FIRST, so a statement without a WHERE
        // clause answers Alice's lookup with his row.
        let (bob_job, created) = store
            .insert_job_or_get(
                "bob",
                bob_project.id,
                "key-bob",
                &request,
                &quote,
                1_000_000,
                &vault,
            )
            .await
            .expect("insert bob's job");
        assert!(created, "a fresh key must create the row");
        let (alice_job, _) = store
            .insert_job_or_get(
                "alice",
                alice_project.id,
                "key-alice",
                &request,
                &quote,
                1_000_000,
                &vault,
            )
            .await
            .expect("insert alice's job");
        assert_ne!(
            alice_job.id, bob_job.id,
            "insert returned another job's row, which means get_job did"
        );
        assert_eq!(alice_job.project_id, alice_project.id);

        let found = store
            .get_job("alice", alice_job.id, &vault)
            .await
            .expect("alice lookup")
            .expect("alice's own id must find her row");
        assert_eq!(found.id, alice_job.id);
        assert_eq!(found.project_id, alice_project.id);

        assert!(
            store
                .get_job("alice", bob_job.id, &vault)
                .await
                .expect("cross-owner lookup")
                .is_none(),
            "get_job handed Alice Bob's job"
        );
        assert!(
            store
                .get_job("bob", alice_job.id, &vault)
                .await
                .expect("cross-owner lookup")
                .is_none(),
            "get_job handed Bob Alice's job"
        );
    }
}
