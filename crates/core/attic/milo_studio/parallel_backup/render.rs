// Milo — Milo Studios, render adapter.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// THE ONE PLACE A FILM MEETS THE VIDEO GENERATOR
// ============================================================================
//
// Everything in `milo_studios` that renders goes through this file and
// through this trait. That is not tidiness, it is the safety property:
//
//   * Milo Studios has no HTTP client, no API key, no provider model and
//     no knowledge of Seedance's wire format. It cannot render, because
//     it has nothing to render with.
//   * `video_studio` has no idea a film exists. It never sees a scene, a
//     bible, a budget or an agent. It is handed a `GenerationRequest`
//     that is already validated against the provider's published
//     capability table and a quote that already passed the project's
//     ceiling, and it does exactly what the standalone video tab makes it
//     do.
//
// The seam is one trait, [`ClipRenderer`], with three implementations in
// this file's history: the real one, and - only behind an explicit
// constructor that nothing in production calls - nothing else. There is no
// mock renderer, because a mock renderer in a product that spends money is
// a way to ship a screenshot of a film.
//
// THE MIRROR PROJECT
// ------------------
// `video_jobs.project_id` is a foreign key into `video_projects`, which is
// the video tab's own workspace: it owns a transcript, an asset library
// and a name the user typed. Milo Studios does not want any of that, and
// cannot use it anyway - a film and a coding chat and a single clip are
// three different things.
//
// So each production gets ONE mirror row in `video_projects`, created on
// first use, carrying a deterministic marker in its description. It holds
// nothing but a container for this production's jobs; the transcript is
// never written to, because the film's own decision log lives in
// `studio_agent_runs` where it can be read without the provider.
//
// The alternative - a `video_project_id` column on `studio_projects` -
// would be tidier, and is deliberately NOT done here: adding a column to
// a shipped SQLite schema needs a migration this module has no business
// owning, and the marker costs one bounded query per production.
//
// WHY REFUSAL IS A VALUE AND NOT A PANIC
// --------------------------------------
// A user without a provider key can still write a brief, get a plan, read
// a screenplay, see what the film WOULD cost and export the plan as a
// document. Every one of those is a real product surface, and every one of
// them must survive the absence of an API key. So `submit` returns
// [`RenderRefusal`], which carries a sentence a human can act on and a
// machine-readable code the UI can branch on. It never returns a ticket
// for a job that was not created.

use std::sync::Arc;

use anyhow::Result;

use crate::video_studio::capabilities::{validate, GenerationRequest, ModelCapabilities};
use crate::video_studio::jobs::{self, JobContext};
use crate::video_studio::store::JobRecord;
use crate::video_studio::{full_quote, VideoSession};

/// Description marker written into the mirror `video_projects` row.
///
/// `milo-studios:production:<id>` — deliberately not a display string.
/// A user renaming their production in Milo Studios must not orphan the
/// container that holds its job history, and a marker that is derived
/// from the primary key cannot drift from it.
pub const MIRROR_MARKER_PREFIX: &str = "milo-studios:production:";

/// How many of an owner's video projects are scanned when resolving a
/// mirror container.
///
/// Bounded on purpose: this runs inside the render path, and a lookup
/// that grows with the account's history is a lookup that eventually
/// stalls a film. Beyond this window a production gets a second
/// container, which costs a row and changes nothing an observer can see —
/// the jobs are still listed per production through `studio_shots`.
const MIRROR_SCAN_LIMIT: i64 = 200;

/// Why a shot was not submitted.
///
/// Every arm is actionable. There is no `Unknown`: an adapter that cannot
/// explain its refusal must not be allowed to refuse.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum RenderRefusal {
    /// No provider key in the environment.
    NotConfigured { reason: String },
    /// The pricing policy is invalid. Carries the policy's own sentence.
    Misconfigured { reason: String },
    /// The request does not satisfy the provider's published capabilities.
    Invalid { issues: Vec<String> },
    /// No rate-card row applies to this model and variant.
    Unpriceable { reason: String },
    /// The request was refused by the store: ownership, archive state,
    /// concurrency cap, or the ledger.
    Refused { reason: String },
}

impl RenderRefusal {
    /// Stable code for the UI and the decision log.
    pub fn code(&self) -> &'static str {
        match self {
            RenderRefusal::NotConfigured { .. } => "not_configured",
            RenderRefusal::Misconfigured { .. } => "misconfigured",
            RenderRefusal::Invalid { .. } => "invalid",
            RenderRefusal::Unpriceable { .. } => "unpriceable",
            RenderRefusal::Refused { .. } => "refused",
        }
    }

    /// One sentence a human can act on.
    ///
    /// The provider adapter already writes refusal sentences in German for
    /// the same reason the video tab does: this is the user's software.
    pub fn reason(&self) -> String {
        match self {
            RenderRefusal::NotConfigured { reason } => reason.clone(),
            RenderRefusal::Misconfigured { reason } => reason.clone(),
            RenderRefusal::Invalid { issues } => issues.join("; "),
            RenderRefusal::Unpriceable { reason } => reason.clone(),
            RenderRefusal::Refused { reason } => reason.clone(),
        }
    }

    /// Whether retrying the SAME request could ever succeed.
    ///
    /// The orchestrator reads this to decide between a bounded retry and
    /// an escalation. A missing key does not fix itself; a full disk
    /// might.
    pub fn is_retryable(&self) -> bool {
        matches!(self, RenderRefusal::Refused { .. })
    }
}

impl std::fmt::Display for RenderRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.reason())
    }
}

impl std::error::Error for RenderRefusal {}

/// Proof that a render was authorized and handed to the real generator.
///
/// `job_id` is a row in `video_jobs`. It is the ONLY thing Milo Studios
/// ever holds that means "this shot is being generated", and it is
/// meaningful to every other surface in the product: the video tab can
/// list it, the ledger can settle it, the reconciler can find it after a
/// restart.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RenderTicket {
    /// The mirror `video_projects` row that holds the job.
    pub container_id: i64,
    /// The `video_jobs` row. This is `studio_shots.generation_job_id`.
    pub job_id: i64,
    /// What the user is being charged at most, micro-EUR. Copied from the
    /// quote, never recomputed — the job row stores its own copy and the
    /// two must agree.
    pub quoted_micros: i64,
    /// `false` when an existing job came back for a repeated idempotency
    /// key. The caller shows "already submitted" instead of a second
    /// card, because a second card for one shot is a double charge
    /// waiting to be explained.
    pub newly_created: bool,
}

/// The one capability Milo Studios needs from the outside world.
///
/// A trait so the orchestrator can be exercised without a provider, and
/// so that the dependency is stated once. It is NOT a seam for a mock:
/// there is no mock implementation in this crate, and
/// `video_studio` is the only implementor.
pub trait ClipRenderer: Send + Sync {
    /// Validate and price a request without reserving anything.
    ///
    /// Free and side-effect free, so the UI can call it on every change
    /// of the settings panel.
    async fn quote(&self, request: &GenerationRequest) -> Result<i64, RenderRefusal>;

    /// Authorize and submit one shot.
    ///
    /// The implementation reserves credits BEFORE it inserts a job and
    /// spawns the driver AFTER the insert has succeeded, so a crash
    /// between the two leaves an orphan hold the crash reaper reclaims
    /// rather than a job that renders for free.
    async fn submit(
        &self,
        container_id: i64,
        request: &GenerationRequest,
        idempotency_key: &str,
    ) -> Result<RenderTicket, RenderRefusal>;

    /// Whether a render can start at all, and if not, why.
    fn readiness(&self) -> crate::video_studio::Readiness;

    /// The provider's published capabilities, so the planner clamps a
    /// shot to what the model can actually do.
    fn capabilities(&self) -> ModelCapabilities;
}

/// The real renderer. Wraps the desktop's `VideoSession`.
#[derive(Debug, Clone)]
pub struct SeedanceRenderer {
    session: VideoSession,
}

impl SeedanceRenderer {
    pub fn new(session: VideoSession) -> Self {
        Self { session }
    }

    pub fn session(&self) -> &VideoSession {
        &self.session
    }

    fn ctx(&self) -> Result<JobContext, RenderRefusal> {
        self.session.job_context().map_err(|e| match e.to_string().as_str() {
            s if s.contains("nicht konfiguriert") => RenderRefusal::NotConfigured { reason: e.to_string() },
            _ => RenderRefusal::Refused { reason: e.to_string() },
        })
    }

    /// The deterministic idempotency key for one shot attempt.
    ///
    /// Derived from `(production, scene, shot, attempt)` rather than from
    /// a clock or a random value, which is what makes a retried submit
    /// free: `video_jobs.idempotency_key` is UNIQUE, the second insert
    /// fails, the fresh reservation taken on the way in is released, and
    /// the first job comes back.
    ///
    /// `attempt` is what makes a REGENERATION a new job rather than a
    /// collision with the one it replaces — and it is bounded by
    /// `Bounds::max_retries_per_shot`, so the number of distinct keys a
    /// shot can ever have is finite.
    pub fn idempotency_key(project_id: i64, scene_id: i64, shot_id: i64, attempt: i64) -> String {
        format!("milo-studio/{project_id}/{scene_id}/{shot_id}/a{attempt}")
    }

    /// Find — or create — the mirror `video_projects` row for a
    /// production.
    ///
    /// Idempotent within a process for free (the runtime caches it) and
    /// across processes through the marker scan. Returns the row id.
    pub async fn container_for(&self, production_id: i64) -> Result<i64, RenderRefusal> {
        let marker = format!("{MIRROR_MARKER_PREFIX}{production_id}");
        let store = &self.session.store;

        let existing = store
            .list_projects(&self.session.owner_id, false, MIRROR_SCAN_LIMIT, &self.session.vault)
            .await
            .map_err(|e| RenderRefusal::Refused { reason: e.to_string() })?;
        if let Some(hit) = existing
            .iter()
            .find(|p| p.description.as_deref() == Some(marker.as_str()))
        {
            return Ok(hit.id);
        }

        let created = store
            .create_project(
                &self.session.owner_id,
                &format!("Milo Studios — Produktion {production_id}"),
                Some(marker.as_str()),
                &self.session.vault,
            )
            .await
            .map_err(|e| RenderRefusal::Refused { reason: e.to_string() })?;
        Ok(created.id)
    }
}

impl ClipRenderer for SeedanceRenderer {
    async fn quote(&self, request: &GenerationRequest) -> Result<i64, RenderRefusal> {
        let caps = self.session.capabilities();

        if let Some(reason) = self.session.readiness().reason() {
            return Err(match self.session.readiness() {
                crate::video_studio::Readiness::NotConfigured => {
                    RenderRefusal::NotConfigured { reason }
                }
                _ => RenderRefusal::Misconfigured { reason },
            });
        }

        let issues = validate(request, &caps);
        if !issues.is_empty() {
            return Err(RenderRefusal::Invalid {
                issues: issues.iter().map(|i| i.display()).collect(),
            });
        }

        let now = now_unix();
        let quoted = full_quote(&self.session, request, now)
            .await
            .map_err(|e| RenderRefusal::Unpriceable {
                reason: e.to_string(),
            })?;

        i64::try_from(quoted.customer_micros_eur).map_err(|_| RenderRefusal::Unpriceable {
            reason: "Der Preis liegt außerhalb des darstellbaren Bereichs.".into(),
        })
    }

    async fn submit(
        &self,
        container_id: i64,
        request: &GenerationRequest,
        idempotency_key: &str,
    ) -> Result<RenderTicket, RenderRefusal> {
        // 1. Price it from the real rate card. No quote, no job — this is
        //    the rule that keeps a missing price row an error instead of
        //    a generation given away.
        let now = now_unix();
        let quote = full_quote(&self.session, request, now)
            .await
            .map_err(|e| RenderRefusal::Unpriceable {
                reason: e.to_string(),
            })?;

        let quoted_micros = i64::try_from(quote.customer_micros_eur).map_err(|_| {
            RenderRefusal::Unpriceable {
                reason: "Der Preis liegt außerhalb des darstellbaren Bereichs.".into(),
            }
        })?;

        // 2. Take the context. This is where a missing provider key is
        //    caught — AFTER a price was shown to the user and BEFORE a
        //    reservation exists, so nothing is held by a job that cannot
        //    run.
        let ctx = self.ctx()?;

        // 3. Validate, quote, reserve, insert, in that order. The order
        //    is the video studio's, not this module's, and re-implementing
        //    it here would be a second place to get the money rules
        //    wrong.
        let accepted = jobs::accept_job(
            &ctx,
            container_id,
            request,
            &quote,
            idempotency_key,
            &self.session.vault,
        )
        .await
        .map_err(|e| RenderRefusal::Refused { reason: e.to_string() })?;

        // 4. Only now, with a durable row to drive, start the worker.
        //    The worker is spawned, never awaited: the film continues
        //    planning while this shot renders.
        if accepted.newly_created {
            jobs::spawn_driver(
                Arc::new(ctx),
                accepted.job.id,
                Arc::clone(&self.session.vault),
            );
        }

        Ok(RenderTicket {
            container_id,
            job_id: accepted.job.id,
            quoted_micros,
            newly_created: accepted.newly_created,
        })
    }

    fn readiness(&self) -> crate::video_studio::Readiness {
        self.session.readiness()
    }

    fn capabilities(&self) -> ModelCapabilities {
        self.session.capabilities()
    }
}

/// Read the live state of a shot's job, for the studio's reconciler.
///
/// Deliberately a free function rather than a trait method: reading a job
/// back is not rendering, it is looking, and a studio that could not look
/// at its own jobs would have to poll the video tab instead.
pub async fn job_state(
    session: &VideoSession,
    job_id: i64,
) -> Result<Option<JobRecord>, RenderRefusal> {
    session
        .store
        .get_job(&session.owner_id, job_id, &session.vault)
        .await
        .map_err(|e| RenderRefusal::Refused { reason: e.to_string() })
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}