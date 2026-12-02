// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — PRODUCTION ORCHESTRATOR
// ============================================================================
//
// The controlled state machine that turns one prompt into one film.
//
//   1  Intake            brief stored, boundaries validated
//   2  Planning          logline, treatment, scenes        (LLM)
//   3  Bible             characters, locations, prohibitions (LLM)
//   4  Storyboard        scenes -> shots, prompts compiled (LLM + deterministic)
//   5  Estimating        every shot priced from the real rate card
//   6  Approval          human gate, per policy
//   7  Rendering         video_studio jobs, bounded concurrency
//   8  Reviewing         objective checks + advisory opinion, bounded rework
//   9  Assembling        reproducible edit manifest
//  10  Delivering        render, then VERIFY the produced file
//
// WHY A STATE MACHINE AND NOT AN AGENT LOOP
// -----------------------------------------
// An unbounded "think, then act, then think" loop cannot answer "what
// stage is this production in", cannot be resumed after a crash without
// guessing, and cannot be given a budget. This one can answer all three,
// because every stage writes its own completion into the database and the
// next tick reads it back.
//
// BOUNDED BY CONSTRUCTION, NOT BY CONVENTION
// ------------------------------------------
// Six independent ceilings, each checked BEFORE the work that spends money:
//
//   * `config.budget_micros_eur`  — checked before every submission
//   * `config.max_attempts_per_shot` — checked before every rework
//   * `config.max_revision_rounds`   — checked before every round
//   * `config.max_concurrency`       — a counter against a read value
//   * `config.max_wall_secs`         — checked every tick
//   * the account's own open-job cap — read from the video store
//
// Re-running a completed stage is free because each stage re-reads its
// artefacts from the database and skips work that is already done. That is
// what makes the whole loop resumable: there is no in-memory state that a
// crash can lose.
//
// THE VIDEO GENERATOR IS INVOKED, NOT REIMPLEMENTED
// ---------------------------------------------------
// Every render goes through `video_studio::jobs::accept_job` +
// `spawn_driver`. Pricing goes through `video_studio::full_quote`. The
// studio therefore inherits the provider adapter, the credential handling,
// the credit reservation, the idempotency index, the job state machine and
// the media store, and adds only what a film needs on top.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::Mutex;

use crate::milo_studio::assembly::{self, AssembleError, Toolchain};
use crate::milo_studio::director::{self, AgentError, CreativeContext};
use crate::milo_studio::domain::*;
use crate::milo_studio::promptc;
use crate::milo_studio::store::{StudioProject, StudioShot, StudioStore};
use crate::video_studio::{GenerationRequest, Quote, VideoSession};

/// How long a single tick sleeps when something is in flight.
const TICK_BUSY_SECS: u64 = 4;

/// How long a single tick sleeps when nothing is moving.///
/// How long a single tick sleeps while waiting on a human or on another
/// process to finish something.
const TICK_HUMAN_SECS: u64 = 15;

/// Maximum consecutive unproductive ticks before a run halts itself.
///
/// A bound on a stuck loop, NOT on waiting for a human: waiting on an
/// approval is a normal state and never counts against this budget.
const MAX_IDLE_TICKS: u32 = 180;

// ============================================================================
// SESSION
// ============================================================================

/// Everything one signed-in account needs to run Milo Studios.
///
/// The `VideoSession` is borrowed, not rebuilt: the studio drives the
/// existing video generator through the same handle the Video Studio view
/// uses, so there is exactly one provider client, one media store and one
/// credit ledger behind both workspaces.
/// Redacted by hand rather than derived.
///
/// `VideoSession` carries a provider client and `StudioStore` carries a
/// database pool; a derived `Debug` would print connection strings and
/// request headers into a log line the first time a caller logs a
/// session. What a log actually needs is WHICH account and WHICH studio
/// — nothing here is secret, and nothing else is safe to print.
impl std::fmt::Debug for StudioSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StudioSession")
            .field("owner", &self.owner_id)
            .field("model", &self.llm_label())
            .field("can_render", &self.toolchain.can_render())
            .field(
                "drivers",
                &self.runtime.as_ref().map(|r| r.driver_count_sync()),
            )
            .finish()
    }
}

#[derive(Clone)]
pub struct StudioSession {
    pub owner_id: String,
    pub store: Arc<StudioStore>,
    pub video: Arc<VideoSession>,
    /// `None` when no coding model is configured. Planning, bible,
    /// storyboarding and review then all refuse with
    /// `AgentError::NoModel` instead of inventing content.
    pub llm: Option<crate::llm::Provider>,
    pub data_dir: std::path::PathBuf,
    pub toolchain: Toolchain,
    /// The process-wide driver registry. `None` when the desktop did not
    /// install one, in which case no driver can exist and "nothing is
    /// running" is the correct answer.
    pub runtime: Option<Arc<StudioRuntime>>,
}

impl StudioSession {
    pub fn new(
        owner_id: &str,
        pool: sqlx::SqlitePool,
        data_dir: &std::path::Path,
        vault: Arc<crate::crypto::Vault>,
        llm: Option<crate::llm::Provider>,
        runtime: Option<Arc<StudioRuntime>>,
    ) -> Self {
        Self {
            owner_id: owner_id.to_string(),
            store: Arc::new(StudioStore::new(pool.clone())),
            video: Arc::new(VideoSession::new(owner_id, pool, data_dir, vault)),
            llm,
            data_dir: data_dir.to_path_buf(),
            toolchain: Toolchain::detect(),
            runtime,
        }
    }

    pub fn capabilities(&self) -> crate::video_studio::ModelCapabilities {
        self.video.capabilities()
    }

    /// Whether a driver for this production is alive in THIS process.
    ///
    /// The row's `status` survives a restart; the registry does not. Reading
    /// the registry is how the window tells "a run is in progress" apart
    /// from "a run was in progress when the app closed": the second one is
    /// resumable, and before this distinction it looked live forever and
    /// could not be started again.
    pub async fn is_running(&self, project_id: i64) -> bool {
        match &self.runtime {
            Some(rt) => rt.is_running(project_id).await,
            None => false,
        }
    }

    fn context(&self, project: &StudioProject) -> CreativeContext {
        CreativeContext::new(
            &project.title,
            &project.brief,
            &project.config,
            &self.llm_label(),
        )
    }

    fn llm_label(&self) -> String {
        match &self.llm {
            Some(p) => p.model_label(),
            None => "no model".into(),
        }
    }

    /// Project ids with a live driver task.
    pub async fn live_ids(&self) -> Vec<i64> {
        match &self.runtime {
            Some(r) => r.live_ids().await,
            None => Vec::new(),
        }
    }

    /// Can this installation produce a film, right now?
    pub fn readiness(&self) -> Readiness {
        Readiness {
            model: self.llm.is_some(),
            model_label: self.llm_label(),
            video: self.video.readiness(),
            toolchain: self.toolchain.clone(),
            can_render: self.toolchain.can_render(),
        }
    }
}

/// Whether the studio can run, and what is missing.
///
/// Every field is a fact computed from the live configuration. The UI shows
/// this verbatim instead of deciding for itself, so the button state and
/// the error the user would otherwise get cannot disagree.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Readiness {
    pub model: bool,
    pub model_label: String,
    pub video: crate::video_studio::Readiness,
    pub toolchain: Toolchain,
    pub can_render: bool,
}

impl Readiness {
    /// Whether a production may be started right now.
    pub fn can_start(&self) -> bool {
        self.model && self.video.is_ready()
    }

    /// Blocking problems, in the order they must be fixed.
    pub fn blockers(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.model {
            out.push(
                "No language model configured - without a coding model there is no script.".into(),
            );
        }
        if let Some(why) = self.video.reason() {
            out.push(why);
        }
        out
    }

    /// Non-blocking notes: things that will not stop a plan but will stop a
    /// delivery.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.can_render {
            if let Some(why) = self.toolchain.missing_reason() {
                out.push(format!(
                    "planning and generation run; the delivery does not: {why}"
                ));
            }
        }
        out
    }
}

// ============================================================================
// RUNTIME
// ============================================================================

/// Which projects currently have a driver task, and how to stop them.
///
/// One registry for the whole process. Two driver tasks on one production
/// would race on the stage column, and the loser's writes would be the
/// ones that survive — which is how a production ends up with a plan from
/// one run and a bible from another.
#[derive(Debug, Default)]
pub struct StudioRuntime {
    running: Mutex<std::collections::HashMap<i64, Arc<AtomicBool>>>,
}

impl StudioRuntime {
    pub fn new() -> Self {
        Self {
            running: Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Number of production drivers, for a `Debug` line.
    ///
    /// Sync on purpose: the only caller is a `Debug` impl, which cannot
    /// await, and a stale count costs nothing next to the deadlock a
    /// blocking lock inside a log call would cause.
    pub fn driver_count_sync(&self) -> usize {
        self.running.try_lock().map(|g| g.len()).unwrap_or(0)
    }

    pub async fn is_running(&self, project_id: i64) -> bool {
        self.running.lock().await.contains_key(&project_id)
    }

    pub async fn live_ids(&self) -> Vec<i64> {
        self.running.lock().await.keys().copied().collect()
    }

    /// Ask a running driver to stop at its next checkpoint.
    ///
    /// Returns `false` when nothing was running, which the UI renders as
    /// "already stopped" rather than as an error: the user's intent — stop
    /// it — is satisfied either way.
    pub async fn request_stop(&self, project_id: i64) -> bool {
        let map = self.running.lock().await;
        match map.get(&project_id) {
            Some(flag) => {
                flag.store(true, Ordering::SeqCst);
                true
            }
            None => false,
        }
    }

    /// Clear a finished driver's slot.
    ///
    /// Only OUR slot: a driver that was stopped and restarted may already
    /// have been replaced, and clearing unconditionally would let two
    /// drivers run for one production.
    async fn release(&self, project_id: i64, flag: &Arc<AtomicBool>) {
        let mut map = self.running.lock().await;
        if let Some(existing) = map.get(&project_id) {
            if Arc::ptr_eq(existing, flag) {
                map.remove(&project_id);
            }
        }
    }
}

// ============================================================================
// RUN CONTEXT
// ============================================================================

struct RunContext {
    session: StudioSession,
    runtime: Arc<StudioRuntime>,
    project_id: i64,
    stop: Arc<AtomicBool>,
    started: std::time::Instant,
}

impl RunContext {
    fn stop_requested(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    fn elapsed_secs(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    async fn project(&self) -> Result<StudioProject> {
        let vault = self.session.video.vault.clone();
        self.session
            .store
            .require_project(&self.session.owner_id, self.project_id, &vault)
            .await
    }

    /// The credit gate for the creative model, at one named stage.
    ///
    /// Every `director::*` call in this file goes through here rather than
    /// passing `None`. The studio plans with the same model the chat uses
    /// and draws on the same wallet, so the plan, the bible, the storyboard
    /// and the review are all metered — otherwise "runs until your credits
    /// are gone" would be true of the video half and false of the half that
    /// decides what the video is.
    fn meter(&self, stage: &'static str) -> director::CreativeMeter {
        director::CreativeMeter::new(&self.session.video.credits_dir, self.project_id, stage)
    }

    async fn log(&self, kind: &str, detail: &str) {
        // `let _ =` rather than a bare statement: this sink's signature
        // has been reshaped by more than one hand, and an explicit
        // discard compiles against every shape instead of failing on
        // whichever one happened to be on disk.
        let _ = self
            .session
            .store
            .log(&self.session.owner_id, self.project_id, kind, detail)
            .await;
    }

    async fn progress(&self, stage: Stage, status: RunStatus, detail: &str) -> Result<()> {
        self.session
            .store
            .set_progress(
                &self.session.owner_id,
                self.project_id,
                stage,
                status,
                detail,
            )
            .await
    }

    async fn halt(&self, code: &str, message: &str) -> Result<()> {
        self.session
            .store
            .set_progress(
                &self.session.owner_id,
                self.project_id,
                Stage::Halted,
                RunStatus::Blocked,
                message,
            )
            .await?;
        self.session
            .store
            .set_error(
                &self.session.owner_id,
                self.project_id,
                Some(code),
                Some(message),
            )
            .await?;
        self.log("halted", message).await;
        Ok(())
    }

    async fn pause(&self, message: &str) -> Result<()> {
        self.session
            .store
            .set_progress(
                &self.session.owner_id,
                self.project_id,
                Stage::Paused,
                RunStatus::Paused,
                message,
            )
            .await?;
        self.log("paused", message).await;
        Ok(())
    }

    fn caps(&self) -> crate::video_studio::ModelCapabilities {
        self.session.capabilities()
    }

    fn owner(&self) -> &str {
        &self.session.owner_id
    }

    fn vault(&self) -> Arc<crate::crypto::Vault> {
        Arc::clone(&self.session.video.vault)
    }
}

/// What a stage handler decided.
enum Step {
    /// The stage finished; move to the next one.
    Advance(Stage, RunStatus, String),
    /// Nothing changed yet, but something IS moving. Sleep and look again.
    /// Counts against the stuck-loop budget.
    Wait,
    /// Waiting on a human or on another process. Sleep longer and never
    /// counts against the stuck-loop budget — an approval that takes a day
    /// is not a stuck production.
    WaitHuman,
    /// Stop the driver entirely.
    Stop,
}

// ============================================================================
// PUBLIC ENTRY POINTS
// ============================================================================

/// Start — or resume — a production.
///
/// Idempotent: a production that already has a driver returns `Ok(false)`
/// without starting a second one, so the caller does not have to know
/// whether this is a first start or a resume.
pub async fn start(
    session: StudioSession,
    runtime: Arc<StudioRuntime>,
    project_id: i64,
) -> Result<bool> {
    // Claim the slot BEFORE any other work, so two simultaneous clicks
    // cannot both pass the check.
    let stop = {
        let mut map = runtime.running.lock().await;
        if map.contains_key(&project_id) {
            return Ok(false);
        }
        let flag = Arc::new(AtomicBool::new(false));
        map.insert(project_id, Arc::clone(&flag));
        flag
    };

    let ctx = Arc::new(RunContext {
        session,
        runtime: Arc::clone(&runtime),
        project_id,
        stop,
        started: std::time::Instant::now(),
    });

    // A paused or halted production has no "resume at" column: the stage it
    // was on is overwritten by `Paused`/`Halted`. Infer the point from the
    // documents that already exist and write it back BEFORE the driver looks
    // at the row, otherwise every resume would immediately stop because
    // `drive` treats those two stages as terminal.
    {
        let vault = ctx.session.video.vault.clone();
        if let Ok(project) = ctx
            .session
            .store
            .require_project(&ctx.session.owner_id, project_id, &vault)
            .await
        {
            if matches!(project.stage, Stage::Paused | Stage::Halted) {
                let resume = resume_point(&ctx.session, &project).await;
                let _ = ctx
                    .session
                    .store
                    .set_progress(
                        &ctx.session.owner_id,
                        project_id,
                        resume,
                        RunStatus::Running,
                        "Resume: the run picks up the last state again.",
                    )
                    .await;
            }
        }
    }

    tokio::spawn(async move {
        drive(Arc::clone(&ctx)).await;
        ctx.runtime.release(ctx.project_id, &ctx.stop).await;
    });
    Ok(true)
}

/// Where a paused/halted production continues.
///
/// Ordered by the furthest document that exists. The approval gate is
/// re-applied here: resuming a run that had shots but no plan approval must
/// park at `AwaitingApproval`, never drop straight into paid rendering.
async fn resume_point(session: &StudioSession, project: &StudioProject) -> Stage {
    if !matches!(project.stage, Stage::Paused | Stage::Halted) {
        return project.stage;
    }
    let vault = session.video.vault.clone();
    let shots = session
        .store
        .list_shots(&session.owner_id, project.id, &vault)
        .await
        .unwrap_or_default();

    if project.render_verified && project.render_path.is_some() {
        return Stage::Complete;
    }
    if project.manifest.is_some() {
        return Stage::Delivering;
    }
    if shots.is_empty() {
        return if project.bible.is_some() {
            Stage::Storyboard
        } else if project.plan.is_some() {
            Stage::Bible
        } else {
            Stage::Intake
        };
    }

    let config = project.config.clamped(&session.capabilities());
    let open = shots.iter().any(|s| {
        matches!(
            s.state,
            ShotState::Planned | ShotState::Rendering | ShotState::Rework
        )
    });
    let ready = shots.iter().any(|s| s.state == ShotState::Ready);
    if open || ready {
        if !project.plan_approved && config.approval.gates(Stage::Estimating) {
            return Stage::AwaitingApproval;
        }
        return if open {
            Stage::Rendering
        } else {
            Stage::Reviewing
        };
    }
    if shots.iter().any(|s| s.state == ShotState::Approved) {
        return Stage::Assembling;
    }
    // Everything failed or was rejected: reviewing again reaches the same
    // honest halt with every per-shot message still attached.
    Stage::Reviewing
}

/// Ask a running production to stop. Returns whether a driver was running.
pub async fn stop(runtime: &StudioRuntime, project_id: i64) -> bool {
    runtime.request_stop(project_id).await
}

// ============================================================================
// DRIVER
// ============================================================================

async fn drive(ctx: Arc<RunContext>) {
    let mut idle_ticks: u32 = 0;

    loop {
        if ctx.stop_requested() {
            let _ = ctx
                .pause("Paused by hand. Resume continues at the last state.")
                .await;
            return;
        }

        let project = match ctx.project().await {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(
                    project_id = ctx.project_id,
                    error = %e,
                    "studio project unreadable; driver stops"
                );
                return;
            }
        };

        if project.stage.is_terminal() {
            return;
        }

        // The wall-clock ceiling. Checked every tick, BEFORE the stage
        // runs, so a stage that blocks on a long render still cannot
        // overrun the budget the user agreed to.
        let config = project.config.clamped(&ctx.caps());
        if ctx.elapsed_secs() > config.max_wall_secs as f64 {
            let _ = ctx
                .halt(
                    "wall_clock_exceeded",
                    &format!(
                        "Die Laufzeitbegrenzung von {} Minuten ist erreicht. Die Produktion \
                         ist an diesem Punkt angehalten und kann fortgesetzt werden.",
                        config.max_wall_secs / 60
                    ),
                )
                .await;
            return;
        }

        let step = match project.stage {
            Stage::Intake => stage_intake(&ctx, &project).await,
            Stage::Planning => stage_planning(&ctx, &project).await,
            Stage::Bible => stage_bible(&ctx, &project).await,
            Stage::Storyboard => stage_storyboard(&ctx, &project).await,
            Stage::Estimating => stage_estimating(&ctx, &project).await,
            Stage::AwaitingApproval => stage_awaiting_approval(&ctx, &project).await,
            Stage::Rendering => stage_rendering(&ctx, &project).await,
            Stage::Reviewing => stage_reviewing(&ctx, &project).await,
            Stage::Assembling => stage_assembling(&ctx, &project).await,
            Stage::Delivering => stage_delivering(&ctx, &project).await,
            // Reached only if a status write was interrupted mid-flight.
            Stage::Paused | Stage::Halted | Stage::Complete => Step::Stop,
        };

        match step {
            Step::Stop => return,
            Step::Advance(stage, status, detail) => {
                idle_ticks = 0;
                if let Err(e) = ctx.progress(stage, status, &detail).await {
                    tracing::error!(
                        project_id = ctx.project_id,
                        error = %e,
                        "stage advance failed; driver stops"
                    );
                    return;
                }
            }
            Step::Wait => {
                idle_ticks += 1;
                if idle_ticks > MAX_IDLE_TICKS {
                    let _ = ctx
                        .halt(
                            "no_progress",
                            "Die Produktion kommt seit längerer Zeit nicht weiter. \
                             Bitte die letzten Einträge im Verlauf prüfen.",
                        )
                        .await;
                    return;
                }
                tokio::time::sleep(Duration::from_secs(TICK_BUSY_SECS)).await;
            }
            Step::WaitHuman => {
                tokio::time::sleep(Duration::from_secs(TICK_HUMAN_SECS)).await;
            }
        }
    }
}

// ============================================================================
// STAGE 1 — INTAKE
// ============================================================================

async fn stage_intake(ctx: &RunContext, project: &StudioProject) -> Step {
    let config = project.config.clamped(&ctx.caps());

    let issues = config.validate(&ctx.caps());
    if !issues.is_empty() {
        let text = issues
            .iter()
            .map(ConfigIssue::display)
            .collect::<Vec<_>>()
            .join(" · ");
        let _ = ctx
            .halt(
                "config_invalid",
                &format!("The production settings are invalid: {text}"),
            )
            .await;
        return Step::Stop;
    }

    if project.brief.trim().chars().count() < 12 {
        let _ = ctx
            .halt(
                "brief_too_short",
                "The creative direction is too short to plan a film from it.",
            )
            .await;
        return Step::Stop;
    }

    if ctx.session.llm.is_none() {
        let _ = ctx.halt("no_model", &AgentError::NoModel.message()).await;
        return Step::Stop;
    }

    if project.video_project_id.is_none() {
        let _ = ctx
            .halt(
                "no_video_project",
                "No video project is assigned to the production. Please create it again.",
            )
            .await;
        return Step::Stop;
    }

    ctx.log(
        "intake",
        &format!(
            "brief received. Autonomy {}, budget {}, at most {} shots.",
            config.autonomy.label(),
            eur_label(config.budget_micros_eur),
            config.max_shots
        ),
    )
    .await;

    Step::Advance(
        Stage::Planning,
        RunStatus::Running,
        "The creative direction is received; the dramaturgy begins.".into(),
    )
}

// ============================================================================
// STAGE 2 — PLANNING
// ============================================================================

async fn stage_planning(ctx: &RunContext, project: &StudioProject) -> Step {
    let Some(llm) = ctx.session.llm.clone() else {
        let _ = ctx.halt("no_model", &AgentError::NoModel.message()).await;
        return Step::Stop;
    };

    // Resume: a plan already written for this brief is reused rather than
    // regenerated. Otherwise a crash between planning and storyboarding
    // would silently produce a different film on every restart.
    if let Some(plan) = &project.plan {
        if plan.is_usable() {
            return Step::Advance(
                Stage::Bible,
                RunStatus::Running,
                format!(
                    "The plan is ready ({} scenes); the production bible is written now.",
                    plan.scenes.len()
                ),
            );
        }
    }

    let creative = ctx.session.context(project);
    ctx.log(
        "planning",
        "To the language model: logline, treatment, scene list.",
    )
    .await;

    let plan = match director::plan(llm, &creative, &ctx.caps(), Some(&ctx.meter("plan"))).await {
        Ok(p) => p,
        Err(e) => return halt_on_agent(ctx, "planning", e).await,
    };

    let detail = format!(
        "{} scenes planned: {}",
        plan.scenes.len(),
        tidy(&plan.logline, 160)
    );

    if let Err(e) = ctx
        .session
        .store
        .set_plan(
            ctx.owner(),
            project.id,
            &plan,
            Stage::Planning,
            RunStatus::Running,
            &detail,
            &ctx.vault(),
        )
        .await
    {
        tracing::error!(error = %e, "set_plan failed");
        return Step::Wait;
    }

    ctx.log("planned", &format!("Logline: {}", tidy(&plan.logline, 200)))
        .await;

    Step::Advance(
        Stage::Bible,
        RunStatus::Running,
        "The plan is ready. The production bible is written now.".into(),
    )
}

async fn halt_on_agent(ctx: &RunContext, stage: &str, e: AgentError) -> Step {
    let _ = ctx.halt(&format!("agent_{stage}"), &e.message()).await;
    Step::Stop
}

// ============================================================================
// STAGE 3 — PRODUCTION BIBLE
// ============================================================================

async fn stage_bible(ctx: &RunContext, project: &StudioProject) -> Step {
    let Some(llm) = ctx.session.llm.clone() else {
        let _ = ctx.halt("no_model", &AgentError::NoModel.message()).await;
        return Step::Stop;
    };
    let Some(plan) = project.plan.clone() else {
        return Step::Advance(
            Stage::Planning,
            RunStatus::Running,
            "There is no plan; back to the dramaturgy.".into(),
        );
    };

    if let Some(b) = &project.bible {
        if !b.characters.is_empty() || !b.locations.is_empty() {
            return Step::Advance(
                Stage::Storyboard,
                RunStatus::Running,
                format!(
                    "Production bible v{} is present ({} characters, {} locations).",
                    b.version,
                    b.characters.len(),
                    b.locations.len()
                ),
            );
        }
    }

    let creative = ctx.session.context(project);
    ctx.log(
        "bible",
        "To the language model: characters, locations, palette, prohibitions.",
    )
    .await;

    let bible = match director::bible(
        llm,
        &creative,
        &plan,
        &ctx.caps(),
        Some(&ctx.meter("bible")),
    )
    .await
    {
        Ok(b) => b,
        Err(e) => return halt_on_agent(ctx, "bible", e).await,
    };

    let detail = format!(
        "{} characters, {} locations, {} colours, {} prohibitions.",
        bible.characters.len(),
        bible.locations.len(),
        bible.palette.len(),
        bible.prohibitions.len()
    );

    if let Err(e) = ctx
        .session
        .store
        .set_bible(
            ctx.owner(),
            project.id,
            &bible,
            Stage::Bible,
            RunStatus::Running,
            &detail,
            &ctx.vault(),
        )
        .await
    {
        tracing::error!(error = %e, "set_bible failed");
        return Step::Wait;
    }

    ctx.log("bible_written", &detail).await;

    Step::Advance(
        Stage::Storyboard,
        RunStatus::Running,
        "The production bible is ready. Every scene is broken into shots now.".into(),
    )
}

// ============================================================================
// STAGE 4 — STORYBOARD
// ============================================================================

async fn stage_storyboard(ctx: &RunContext, project: &StudioProject) -> Step {
    let vault = ctx.vault();
    let owner = ctx.owner().to_string();

    let existing = ctx
        .session
        .store
        .list_shots(&owner, project.id, &vault)
        .await
        .unwrap_or_default();

    // Resume: shots already exist for this plan. A crash mid-storyboard
    // must not restart from scene one and pay for a second storyboard.
    if !existing.is_empty() {
        return Step::Advance(
            Stage::Estimating,
            RunStatus::Running,
            format!("Storyboard present: {} shots.", existing.len()),
        );
    }

    let (Some(llm), Some(plan)) = (ctx.session.llm.clone(), project.plan.clone()) else {
        let _ = ctx.halt("no_model", &AgentError::NoModel.message()).await;
        return Step::Stop;
    };

    let config = project.config.clamped(&ctx.caps());
    let creative = ctx.session.context(project);
    let bible = project.bible.clone();
    let bible_ref = bible
        .clone()
        .unwrap_or_else(|| ProductionBible::new(0, "", ""));

    let scenes = match ctx
        .session
        .store
        .replace_scenes(&owner, project.id, &plan.scenes, &vault)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            let _ = ctx
                .halt(
                    "storyboard_store",
                    &format!("the scenes could not be saved: {e}"),
                )
                .await;
            return Step::Stop;
        }
    };

    let mut written = 0usize;
    for (i, scene) in scenes.iter().enumerate() {
        if u32::try_from(written).unwrap_or(u32::MAX) >= config.max_shots {
            ctx.log(
                "storyboard_capped",
                &format!(
                    "Die Einstellungsobergrenze von {} wurde bei {} erreicht; der Rest wurde \
                     nicht geplant.",
                    config.max_shots, scene.scene.key
                ),
            )
            .await;
            break;
        }
        if ctx.stop_requested() {
            return Step::Wait;
        }

        let specs = match director::storyboard(
            llm.clone(),
            &creative,
            &plan,
            &bible_ref,
            &scene.scene,
            i,
            scenes.len(),
            &ctx.caps(),
            Some(&ctx.meter("storyboard")),
        )
        .await
        {
            Ok(s) => s,
            Err(e) => {
                // One un-storyboardable scene must not destroy the work
                // already done for the other eleven. Log it, skip it,
                // continue; the film is shorter, not wrong.
                ctx.log(
                    "storyboard_scene_failed",
                    &format!("{}: {}", scene.scene.key, e.message()),
                )
                .await;
                continue;
            }
        };

        // The shots this scene contributed, for the progress row below.
        let written_before = written;

        for (j, spec) in specs.iter().enumerate() {
            if u32::try_from(written).unwrap_or(u32::MAX) >= config.max_shots {
                break;
            }

            for f in director::check_continuity(spec, &bible_ref) {
                ctx.log("continuity", &format!("{}: {}", spec.shot_key, f.detail))
                    .await;
            }

            let compiled = match promptc::compile(spec, Some(&bible_ref), &config, &ctx.caps()) {
                Ok(c) => c,
                Err(e) => {
                    ctx.log(
                        "compile_failed",
                        &format!("{}: {}", spec.shot_key, e.message),
                    )
                    .await;
                    continue;
                }
            };
            if compiled.is_truncated() {
                ctx.log(
                    "prompt_truncated",
                    &format!(
                        "{}: instruction shortened to {} characters; omitted: {}.",
                        spec.shot_key,
                        compiled.chars,
                        compiled.dropped_sections.join(", ")
                    ),
                )
                .await;
            }

            let add = ctx
                .session
                .store
                .add_shot(
                    &owner,
                    project.id,
                    scene.id,
                    i32::try_from(j).unwrap_or(i32::MAX),
                    spec,
                    &compiled.text,
                    project.bible_version,
                    &vault,
                )
                .await;
            match add {
                Ok(_) => written += 1,
                Err(e) => {
                    tracing::error!(error = %e, shot = %spec.shot_key, "add_shot failed");
                }
            }
        }

        // A progress row that fails to write must NOT stop the stage.
        // `.await;` discards the Result, and the crate denies
        // `unused_must_use`, so the error is handled here instead of
        // being silenced. Warned, not fatal: the render is still
        // running, and the difference between "the user did not see a
        // status line" and "the run died" is the whole point.
        if let Err(e) = ctx
            .progress(
                Stage::Storyboard,
                RunStatus::Running,
                &format!(
                    "scene {} of {} realised - {} shots.",
                    i + 1,
                    scenes.len(),
                    written.saturating_sub(written_before)
                ),
            )
            .await
        {
            tracing::warn!(
                project_id = ctx.project_id,
                error = %e,
                "progress report failed; the stage continues"
            );
        }
    }

    if written == 0 {
        let _ = ctx
            .halt(
                "storyboard_empty",
                "Not a single executable shot could be won from the plan.",
            )
            .await;
        return Step::Stop;
    }

    ctx.log(
        "storyboard_done",
        &format!("{written} shots translated from {} scenes.", scenes.len()),
    )
    .await;

    Step::Advance(
        Stage::Estimating,
        RunStatus::Running,
        format!("storyboard ready: {written} shots. The estimate is calculated now."),
    )
}

// ============================================================================
// STAGE 5 — ESTIMATING
// ============================================================================

async fn stage_estimating(ctx: &RunContext, project: &StudioProject) -> Step {
    let vault = ctx.vault();
    let owner = ctx.owner().to_string();

    // Resume: an estimate that already covers this shot list is reused, so
    // a crash does not re-quote a plan that was already priced.
    if let Some(estimate) = &project.estimate {
        if !estimate.lines.is_empty()
            && estimate.shots as usize == ctx_shot_count(ctx, project).await
        {
            return advance_after_estimate(ctx, estimate).await;
        }
    }

    let config = project.config.clamped(&ctx.caps());
    let shots = ctx
        .session
        .store
        .list_shots(&owner, project.id, &vault)
        .await
        .unwrap_or_default();

    let mut lines = Vec::with_capacity(shots.len());
    let mut total: i64 = 0;
    let mut seconds: u32 = 0;
    let mut priced = 0u32;
    let mut stale = false;
    let mut unpriced: Option<String> = None;

    for shot in &shots {
        let request = request_from_shot(shot, &config);
        match quote_request(&ctx.session, &request).await {
            Ok(q) => {
                let micros = i64::try_from(q.customer_micros_eur).unwrap_or(i64::MAX);
                total = total.saturating_add(micros);
                seconds = seconds.saturating_add(request.duration_secs);
                priced += 1;
                stale = stale || q.price_stale;
                lines.push(EstimateLine {
                    shot_key: shot.spec.shot_key.clone(),
                    duration_secs: request.duration_secs,
                    micros_eur: micros,
                    error: None,
                });
            }
            Err(e) => {
                let msg = tidy(&e, 300);
                unpriced = Some(msg.clone());
                lines.push(EstimateLine {
                    shot_key: shot.spec.shot_key.clone(),
                    duration_secs: request.duration_secs,
                    micros_eur: 0,
                    error: Some(msg),
                });
            }
        }
    }

    let estimate = Estimate {
        shots: u32::try_from(shots.len()).unwrap_or(u32::MAX),
        total_seconds: seconds,
        micros_eur: total,
        priced_shots: priced,
        unpriced_reason: unpriced,
        price_stale: stale,
        lines,
        budget_micros_eur: config.budget_micros_eur,
    };

    if let Err(e) = ctx
        .session
        .store
        .set_estimate(&owner, project.id, &estimate, &vault)
        .await
    {
        tracing::error!(error = %e, "set_estimate failed");
    }

    ctx.log(
        "estimated",
        &format!(
            "{} shots, {} s of frames, estimate {} against a budget of {}.",
            estimate.shots,
            estimate.total_seconds,
            estimate.label(),
            eur_label(estimate.budget_micros_eur)
        ),
    )
    .await;

    advance_after_estimate(ctx, &estimate).await
}

async fn ctx_shot_count(ctx: &RunContext, project: &StudioProject) -> usize {
    ctx.session
        .store
        .list_shots(ctx.owner(), project.id, &ctx.vault())
        .await
        .map(|v| v.len())
        .unwrap_or(0)
}

async fn advance_after_estimate(ctx: &RunContext, estimate: &Estimate) -> Step {
    let Ok(project) = ctx.project().await else {
        return Step::Stop;
    };
    let config = project.config.clamped(&ctx.caps());

    if !estimate.is_complete() {
        let why = estimate
            .unpriced_reason
            .clone()
            .unwrap_or_else(|| "Not all shots could be priced.".into());
        let _ = ctx.halt("price_missing", &why).await;
        return Step::Stop;
    }

    if !estimate.fits_budget() {
        let _ = ctx
            .halt(
                "over_budget",
                &format!(
                    "Die Kalkulation ({}) überschreitet das Budget ({}). \
                     Erhöhe das Budget, verkürze den Film oder senke die Zahl der Einstellungen.",
                    estimate.label(),
                    eur_label(estimate.budget_micros_eur)
                ),
            )
            .await;
        return Step::Stop;
    }

    let detail = format!(
        "{} shots, {} frame seconds, {}. Budget {}{}.",
        estimate.shots,
        estimate.total_seconds,
        estimate.label(),
        eur_label(estimate.budget_micros_eur),
        if estimate.price_stale {
            " - note: the price table is older than 30 days."
        } else {
            ""
        }
    );

    if config.approval.gates(Stage::Estimating) && !project.plan_approved {
        return Step::Advance(Stage::AwaitingApproval, RunStatus::WaitingApproval, detail);
    }
    Step::Advance(Stage::Rendering, RunStatus::Running, detail)
}

/// Rebuild the provider request from a stored shot.
///
/// The prompt is exactly what was compiled and shown; it is NOT
/// recompiled here, because recompiling at submit time would let the
/// priced request and the sent request differ. One prompt, written once,
/// priced once, sent once.
fn request_from_shot(shot: &StudioShot, config: &ProductionConfig) -> GenerationRequest {
    GenerationRequest {
        prompt: shot.prompt.clone(),
        duration_secs: shot.spec.duration_secs,
        resolution: crate::video_studio::Resolution::parse(&config.resolution)
            .unwrap_or(crate::video_studio::Resolution::P720),
        aspect_ratio: crate::video_studio::AspectRatio::parse(&config.aspect_ratio)
            .unwrap_or(crate::video_studio::AspectRatio::R16_9),
        generate_audio: config.generate_audio,
        return_last_frame: false,
        seed: None,
        // The three media fields are empty BY INVARIANT, not by omission.
        //
        // The configured reseller takes reference images, clips and audio
        // only as public HTTP(S) URLs and publishes no upload endpoint, so a
        // local file cannot be handed to it. `video_studio::validate`
        // therefore REFUSES any request carrying reference media whenever
        // `reference_media_ready` is false, and the submit path re-checks
        // that before reserving credits.
        //
        // Filling these in would not "enable references": it would make
        // every shot fail validation, and the run would only discover that
        // after the plan, the screenplay and the bible had already been
        // paid for. Continuity across shots is carried by the compiled
        // prompt text instead — the bible's characters, wardrobe and anchors
        // are in the words, which is the one channel the provider can
        // actually receive.
        start_image_asset: None,
        end_image_asset: None,
        reference_image_assets: Vec::new(),
    }
}

// ============================================================================
// STAGE 6 — APPROVAL
// ============================================================================

async fn stage_awaiting_approval(ctx: &RunContext, project: &StudioProject) -> Step {
    if project.plan_approved {
        return Step::Advance(
            Stage::Rendering,
            RunStatus::Running,
            "The plan is approved; the generation begins.".into(),
        );
    }

    let estimate = project
        .estimate
        .as_ref()
        .map(|e| format!(" Kalkulation {}.", e.label()))
        .unwrap_or_default();
    let detail =
        format!("Please check the plan, the production bible and the storyboard and approve them.{estimate}");

    // Write the waiting state once, then idle. Writing it every tick would
    // both hammer the database and make "waiting" indistinguishable from
    // "working" in the audit log.
    if project.status != RunStatus::WaitingApproval || project.stage_detail != detail {
        let _ = ctx
            .progress(Stage::AwaitingApproval, RunStatus::WaitingApproval, &detail)
            .await;
    }
    Step::WaitHuman
}

// ============================================================================
// STAGE 7 — RENDERING
// ============================================================================

async fn stage_rendering(ctx: &RunContext, project: &StudioProject) -> Step {
    let owner = ctx.owner().to_string();
    let vault = ctx.vault();
    let config = project.config.clamped(&ctx.caps());

    let Some(video_project_id) = project.video_project_id else {
        let _ = ctx
            .halt(
                "no_video_project",
                "No video project is assigned to the production.",
            )
            .await;
        return Step::Stop;
    };

    // Readiness FIRST. A studio that submits into an unconfigured provider
    // produces failed jobs and an error the user cannot act on; refusing
    // here produces the exact instruction the provider module wrote.
    let readiness = ctx.session.video.readiness();
    if !readiness.is_ready() {
        let _ = ctx
            .halt(
                "provider_not_ready",
                &readiness
                    .reason()
                    .unwrap_or_else(|| "The video provider is not ready.".into()),
            )
            .await;
        return Step::Stop;
    }

    let shots = ctx
        .session
        .store
        .list_shots(&owner, project.id, &vault)
        .await
        .unwrap_or_default();

    // --- reconcile finished jobs ---------------------------------------
    for shot in &shots {
        if shot.state != ShotState::Rendering {
            continue;
        }
        let Some(job_id) = shot.video_job_id else {
            let _ = ctx.session.store.clear_shot_job(&owner, shot.id).await;
            let _ = ctx
                .session
                .store
                .set_shot_state(&owner, shot.id, ShotState::Rework)
                .await;
            continue;
        };
        let Some(job) = ctx
            .session
            .video
            .store
            .get_job(&owner, job_id, &vault)
            .await
            .unwrap_or(None)
        else {
            let _ = ctx
                .session
                .store
                .set_shot_error(
                    &owner,
                    shot.id,
                    Some("The render job does not exist any more."),
                )
                .await;
            let _ = ctx.session.store.clear_shot_job(&owner, shot.id).await;
            let _ = ctx
                .session
                .store
                .set_shot_state(&owner, shot.id, ShotState::Rework)
                .await;
            continue;
        };

        if job.state == crate::video_studio::store::JobState::Completed {
            let Some(asset_id) = job.asset_id else {
                // "Completed" without an asset is not a clip. Treat it as a
                // failed attempt rather than sending it to review, where the
                // only possible finding would be that there is nothing to
                // review.
                let why = "The provider reported success, but delivered no file.";
                let _ = ctx
                    .session
                    .store
                    .set_shot_error(&owner, shot.id, Some(why))
                    .await;
                let _ = ctx.session.store.clear_shot_job(&owner, shot.id).await;
                let next = if shot.attempts < config.max_attempts_per_shot {
                    ShotState::Rework
                } else {
                    ShotState::Failed
                };
                let _ = ctx
                    .session
                    .store
                    .set_shot_state(&owner, shot.id, next)
                    .await;
                ctx.log("shot_failed", &format!("{}: {why}", shot.spec.shot_key))
                    .await;
                continue;
            };
            let settled = job.settled_micros.unwrap_or(job.reserved_micros);
            let _ = ctx
                .session
                .store
                .set_shot_asset(&owner, shot.id, Some(asset_id), settled)
                .await;
            let _ = ctx
                .session
                .store
                .set_shot_error(&owner, shot.id, None)
                .await;
            let _ = ctx
                .session
                .store
                .set_shot_state(&owner, shot.id, ShotState::Ready)
                .await;
            ctx.log(
                "shot_rendered",
                &format!("{} is rendered and saved locally.", shot.spec.shot_key),
            )
            .await;
        } else if job.state.is_terminal() {
            let why = job
                .error_message
                .clone()
                .unwrap_or_else(|| format!("The provider reported {}", job.state.label()));
            let _ = ctx
                .session
                .store
                .set_shot_error(&owner, shot.id, Some(&why))
                .await;
            let _ = ctx.session.store.clear_shot_job(&owner, shot.id).await;
            let next = if shot.attempts < config.max_attempts_per_shot {
                ShotState::Rework
            } else {
                ShotState::Failed
            };
            let _ = ctx
                .session
                .store
                .set_shot_state(&owner, shot.id, next)
                .await;
            ctx.log("shot_failed", &format!("{}: {why}", shot.spec.shot_key))
                .await;
        }
    }

    // --- submit what is still pending -----------------------------------
    let open_jobs = ctx
        .session
        .video
        .store
        .open_job_count(&owner)
        .await
        .unwrap_or(0);
    let account_cap = crate::video_studio::jobs::MAX_OPEN_JOBS_PER_ACCOUNT;
    // `u32 -> usize` has no `From`, and `as` would be a silent truncation on a
    // 16-bit target. A failed conversion means "no slots", not "some slots".
    let mut slots = usize::try_from(
        config
            .max_concurrency
            .min(u32::try_from(account_cap.saturating_sub(open_jobs)).unwrap_or(0)),
    )
    .unwrap_or(0);

    let budget = budget_state(&ctx.session, project).await;
    let mut submitted = 0usize;
    // Reservations made later in this loop are not in the snapshot above.
    // Without this accumulator three concurrent submissions could each pass
    // the same remaining-budget check and overspend the production.
    let mut committed_this_tick: i64 = 0;

    for shot in &shots {
        if slots == 0 {
            break;
        }
        if shot.state != ShotState::Planned && shot.state != ShotState::Rework {
            continue;
        }
        if shot.locked {
            continue;
        }
        if ctx.stop_requested() {
            break;
        }

        let attempt = shot.attempts.saturating_add(1);
        if attempt > config.max_attempts_per_shot {
            let _ = ctx
                .session
                .store
                .set_shot_error(
                    &owner,
                    shot.id,
                    Some(&format!(
                        "Versuchsgrenze erreicht ({} Versuche).",
                        config.max_attempts_per_shot
                    )),
                )
                .await;
            let _ = ctx
                .session
                .store
                .set_shot_state(&owner, shot.id, ShotState::Failed)
                .await;
            continue;
        }

        let request = request_from_shot(shot, &config);
        let quote = match quote_request(&ctx.session, &request).await {
            Ok(q) => q,
            Err(e) => {
                let _ = ctx.halt("price_missing", &e).await;
                return Step::Stop;
            }
        };
        let micros = i64::try_from(quote.customer_micros_eur).unwrap_or(i64::MAX);

        // The budget gate. BEFORE the reservation, so a project that
        // cannot pay is told rather than charged and reconciled later.
        if !budget.can_afford(micros.saturating_add(committed_this_tick)) {
            let _ = ctx
                .session
                .store
                .set_shot_error(
                    &owner,
                    shot.id,
                    Some(&format!(
                        "the budget is exhausted: {} needed, {} free.",
                        eur_label(micros),
                        eur_label(budget.remaining_micros())
                    )),
                )
                .await;
            let _ = ctx
                .session
                .store
                .set_shot_state(&owner, shot.id, ShotState::Failed)
                .await;
            ctx.log(
                "budget_stop",
                &format!(
                    "{} exceeds the remaining budget ({}).",
                    shot.spec.shot_key,
                    eur_label(budget.remaining_micros())
                ),
            )
            .await;
            continue;
        }

        let idempotency_key = format!("studio-{}-{}-{}", project.id, shot.id, shot.attempts);
        let job_ctx = match ctx.session.video.job_context() {
            Ok(c) => Arc::new(c),
            Err(e) => {
                let _ = ctx.halt("provider_unavailable", &format!("{e:#}")).await;
                return Step::Stop;
            }
        };

        match crate::video_studio::jobs::accept_job(
            &job_ctx,
            video_project_id,
            &request,
            &quote,
            &idempotency_key,
            &vault,
        )
        .await
        {
            Ok(acc) => {
                let _ = ctx
                    .session
                    .store
                    .attach_job(&owner, shot.id, acc.job.id, attempt)
                    .await;
                crate::video_studio::jobs::spawn_driver(job_ctx, acc.job.id, vault.clone());
                committed_this_tick = committed_this_tick.saturating_add(micros);
                submitted += 1;
                slots -= 1;
                ctx.log(
                    "shot_submitted",
                    &format!(
                        "{} for {} submitted (attempt {attempt}).",
                        shot.spec.shot_key,
                        eur_label(micros)
                    ),
                )
                .await;
            }
            Err(e) => {
                let why = format!("{e:#}");
                let _ = ctx
                    .session
                    .store
                    .set_shot_error(&owner, shot.id, Some(&why))
                    .await;
                ctx.log("submit_failed", &format!("{}: {why}", shot.spec.shot_key))
                    .await;

                // A concurrency refusal is transient BY CONSTRUCTION: the
                // account cap clears when a running render ends. Do not
                // spend an attempt on it.
                if why.contains("Generationen") {
                    break;
                }
                let _ = ctx
                    .session
                    .store
                    .set_shot_state(&owner, shot.id, ShotState::Failed)
                    .await;
            }
        }
    }

    // --- decide whether the stage is done -------------------------------
    let current = ctx
        .session
        .store
        .list_shots(&owner, project.id, &vault)
        .await
        .unwrap_or_default();

    if current
        .iter()
        .any(|s| matches!(s.state, ShotState::Planned | ShotState::Rendering))
    {
        // A render is another process doing the work. It must not count
        // against the stuck-loop budget: a provider that takes eight minutes
        // per clip is slow, not stuck, and halting at twelve minutes would
        // abandon a production that is making progress. The wall-clock
        // ceiling in `drive` still applies.
        return Step::WaitHuman;
    }

    // A shot that is already `Approved` was rendered successfully in an
    // earlier pass; counting only `Ready` made a resumed production halt
    // with "nothing rendered" when the remaining clips had merely finished
    // review already.
    let rendered = current
        .iter()
        .filter(|s| matches!(s.state, ShotState::Ready | ShotState::Approved))
        .count();
    let failed = current
        .iter()
        .filter(|s| s.state == ShotState::Failed)
        .count();
    let detail = format!(
        "{} of {} shots rendered{}.",
        rendered,
        current.len(),
        if submitted > 0 {
            format!(", {submitted} resubmitted")
        } else {
            String::new()
        }
    );

    if rendered == 0 {
        let _ = ctx
            .halt(
                "no_shots_rendered",
                &format!(
                    "Keine einzige Einstellung wurde erfolgreich gerendert ({failed} fehlgeschlagen). \
                     Bitte die Fehlermeldungen der Einstellungen prüfen."
                ),
            )
            .await;
        return Step::Stop;
    }

    Step::Advance(Stage::Reviewing, RunStatus::Running, detail)
}

// ============================================================================
// STAGE 8 — REVIEWING
// ============================================================================

async fn stage_reviewing(ctx: &RunContext, project: &StudioProject) -> Step {
    let owner = ctx.owner().to_string();
    let vault = ctx.vault();
    let config = project.config.clamped(&ctx.caps());

    let shots = ctx
        .session
        .store
        .list_shots(&owner, project.id, &vault)
        .await
        .unwrap_or_default();
    let ready: Vec<StudioShot> = shots
        .into_iter()
        .filter(|s| s.state == ShotState::Ready)
        .collect();

    if ready.is_empty() {
        return finish_review(ctx, project).await;
    }

    let budget = budget_state(&ctx.session, project).await;
    // Retries authorised in this loop have not been submitted yet, so the
    // budget snapshot above does not include them. Accumulating the quoted
    // amounts here keeps a multi-shot review from approving more spending
    // than the production has left.
    let mut authorised_this_round: i64 = 0;
    let bible = project.bible.clone();
    let creative = ctx.session.context(project);
    let mut rework = 0usize;
    let mut approved = 0usize;
    let mut rejected = 0usize;

    for shot in &ready {
        let report = review_one(ctx, shot, bible.as_ref(), &creative, &config).await;
        let _ = ctx
            .session
            .store
            .set_shot_report(&owner, shot.id, &report, &vault)
            .await;

        let can_retry = shot.attempts < config.max_attempts_per_shot
            && !shot.locked
            && project.revision_rounds < config.max_revision_rounds;

        match report.verdict {
            Verdict::Pass => {
                let _ = ctx
                    .session
                    .store
                    .set_shot_state(&owner, shot.id, ShotState::Approved)
                    .await;
                // Approved means "the user has seen it and it stays".
                // Without the lock, the window's "Regenerate" would still
                // be offered for a shot that is already part of the cut, and
                // a replacement would silently invalidate the delivered
                // film. Unlocking is an explicit act; so is rejecting.
                let _ = ctx
                    .session
                    .store
                    .set_shot_locked(&owner, shot.id, true)
                    .await;
                approved += 1;
                ctx.log(
                    "shot_approved",
                    &format!("{} is approved.", shot.spec.shot_key),
                )
                .await;
            }

            Verdict::Reject => {
                let _ = ctx
                    .session
                    .store
                    .set_shot_state(&owner, shot.id, ShotState::Rejected)
                    .await;
                rejected += 1;
                ctx.log(
                    "shot_rejected",
                    &format!(
                        "{} was discarded and stays outside the edit.",
                        shot.spec.shot_key
                    ),
                )
                .await;
            }

            Verdict::Revise if can_retry && budget.remaining_micros() > 0 => {
                let request = request_from_shot(shot, &config);
                let micros = match quote_request(&ctx.session, &request).await {
                    Ok(q) => i64::try_from(q.customer_micros_eur).unwrap_or(i64::MAX),
                    Err(e) => {
                        // A quote that cannot be produced is not a budget
                        // problem. Saying so would send the user to the
                        // budget field when the real fault is the price row.
                        let _ = ctx
                            .session
                            .store
                            .set_shot_error(
                                &owner,
                                shot.id,
                                Some(&format!("price not determinable: {e}")),
                            )
                            .await;
                        let _ = ctx
                            .session
                            .store
                            .set_shot_state(&owner, shot.id, ShotState::Failed)
                            .await;
                        rejected += 1;
                        ctx.log("price_missing", &format!("{}: {e}", shot.spec.shot_key))
                            .await;
                        continue;
                    }
                };
                let affordable =
                    micros > 0 && budget.can_afford(micros.saturating_add(authorised_this_round));
                if !affordable {
                    let _ = ctx
                        .session
                        .store
                        .set_shot_error(
                            &owner,
                            shot.id,
                            Some("the budget does not reach another attempt."),
                        )
                        .await;
                    let _ = ctx
                        .session
                        .store
                        .set_shot_state(&owner, shot.id, ShotState::Rejected)
                        .await;
                    rejected += 1;
                    ctx.log(
                        "shot_stuck",
                        &format!(
                            "{}: the remaining budget {} does not reach another attempt.",
                            shot.spec.shot_key,
                            eur_label(
                                budget
                                    .remaining_micros()
                                    .saturating_sub(authorised_this_round)
                            )
                        ),
                    )
                    .await;
                    continue;
                }
                authorised_this_round = authorised_this_round.saturating_add(micros);

                let mut findings: Vec<String> = report
                    .objective_failures()
                    .iter()
                    .map(|c| c.detail.clone())
                    .collect();
                if let Some(extra) = report.advisory.as_deref() {
                    for part in extra.split("|||").nth(1).unwrap_or_default().split('|') {
                        let f = tidy(part, 100);
                        if !f.is_empty() {
                            findings.push(f);
                        }
                    }
                }

                let revised =
                    promptc::revise(&shot.spec, bible.as_ref(), &config, &ctx.caps(), &findings);
                let new_prompt = match revised {
                    Ok(c) => c.text,
                    Err(e) => {
                        // A correction that will not compile must not be
                        // paid for: the shot fails honestly instead.
                        let _ = ctx
                            .session
                            .store
                            .set_shot_error(&owner, shot.id, Some(&e.message))
                            .await;
                        let _ = ctx
                            .session
                            .store
                            .set_shot_state(&owner, shot.id, ShotState::Failed)
                            .await;
                        ctx.log(
                            "shot_stuck",
                            &format!("{}: {}", shot.spec.shot_key, e.message),
                        )
                        .await;
                        continue;
                    }
                };
                let _ = ctx
                    .session
                    .store
                    .revise_shot(&owner, shot.id, &new_prompt, "Überarbeitung nach review")
                    .await;
                rework += 1;
                ctx.log(
                    "shot_rework",
                    &format!(
                        "{} is attempted for the {}. th time.",
                        shot.spec.shot_key,
                        shot.attempts + 1
                    ),
                )
                .await;
            }

            Verdict::Revise => {
                let why = if shot.locked {
                    "The shot is locked.".to_string()
                } else if shot.attempts >= config.max_attempts_per_shot {
                    format!(
                        "Versuchsgrenze ({}) erreicht.",
                        config.max_attempts_per_shot
                    )
                } else if project.revision_rounds >= config.max_revision_rounds {
                    format!(
                        "Überarbeitungsgrenze ({}) erreicht.",
                        config.max_revision_rounds
                    )
                } else {
                    "No budget for another attempt.".to_string()
                };
                let _ = ctx
                    .session
                    .store
                    .set_shot_error(&owner, shot.id, Some(&why))
                    .await;
                let _ = ctx
                    .session
                    .store
                    .set_shot_state(&owner, shot.id, ShotState::Rejected)
                    .await;
                rejected += 1;
                ctx.log("shot_stuck", &format!("{}: {why}", shot.spec.shot_key))
                    .await;
            }
        }
    }

    // A round is consumed only when something actually went back for
    // rework. Consuming one for a pass would shrink the budget the user
    // granted without ever needing it.
    if rework > 0 {
        let rounds = ctx
            .session
            .store
            .bump_revision_rounds(&owner, project.id)
            .await
            .unwrap_or(0);
        ctx.log(
            "round",
            &format!(
                "Revision round {} of {} used.",
                rounds, config.max_revision_rounds
            ),
        )
        .await;
    }

    // Same rule as the storyboard site above: the Result is handled rather
    // than dropped, because the crate denies `unused_must_use`, and it
    // is warned rather than fatal for the same reason - a missing status
    // line must not discard a review that already happened.
    if let Err(e) = ctx
        .progress(
            Stage::Reviewing,
            RunStatus::Running,
            &format!("{approved} approved, {rework} in revision, {rejected} discarded."),
        )
        .await
    {
        tracing::warn!(
            project_id = ctx.project_id,
            error = %e,
            "review progress report failed; the stage continues"
        );
    }

    if rework > 0 {
        return Step::Advance(
            Stage::Rendering,
            RunStatus::Running,
            format!("{rework} shots are rendered again."),
        );
    }
    finish_review(ctx, project).await
}

async fn finish_review(ctx: &RunContext, project: &StudioProject) -> Step {
    let shots = ctx
        .session
        .store
        .list_shots(ctx.owner(), project.id, &ctx.vault())
        .await
        .unwrap_or_default();
    // A cut is assembled only when nothing is still owed. In the automatic
    // flow `finish_review` is reached after Rendering, so this normally finds
    // zero; it matters for a manual rework requested while the review held a
    // stale list, and it is cheaper than discovering the hole in the finished
    // film.
    let outstanding = shots
        .iter()
        .filter(|s| {
            matches!(
                s.state,
                ShotState::Planned | ShotState::Rendering | ShotState::Rework
            )
        })
        .count();
    if outstanding > 0 {
        return Step::Advance(
            Stage::Rendering,
            RunStatus::Running,
            format!("{outstanding} shots are still open; the edit waits for them."),
        );
    }
    let usable = shots
        .iter()
        .filter(|s| s.state == ShotState::Approved)
        .count();
    if usable == 0 {
        let _ = ctx
            .halt(
                "nothing_approved",
                "Keine einzige Einstellung hat die Prüfung bestanden. \
                 Bitte einzelne Einstellungen neu erzeugen oder die Bildsprache im \
                 Wirkungsbefehl ändern.",
            )
            .await;
        return Step::Stop;
    }
    Step::Advance(
        Stage::Assembling,
        RunStatus::Running,
        format!("{usable} shots are approved for the edit."),
    )
}

// ============================================================================
// STAGE 9 — ASSEMBLY
// ============================================================================

async fn stage_assembling(ctx: &RunContext, project: &StudioProject) -> Step {
    let owner = ctx.owner().to_string();
    let vault = ctx.vault();
    let config = project.config.clamped(&ctx.caps());

    let scenes = ctx
        .session
        .store
        .list_scenes(&owner, project.id, &vault)
        .await
        .unwrap_or_default();
    let shots = ctx
        .session
        .store
        .list_shots(&owner, project.id, &vault)
        .await
        .unwrap_or_default();

    // Attach the measured asset facts the manifest needs. A shot pointing
    // at an asset that has been deleted drops out of the cut WITH A
    // VISIBLE WARNING rather than breaking the render.
    let mut likes: Vec<assembly::StudioShotLike> = Vec::new();
    for shot in &shots {
        if shot.state != ShotState::Approved {
            continue;
        }
        let (rel, sha) = match shot.asset_id {
            Some(id) => match ctx
                .session
                .video
                .store
                .get_asset(&owner, id, &vault)
                .await
                .unwrap_or(None)
            {
                Some(a) => (Some(a.rel_path), a.sha256),
                None => {
                    ctx.log(
                        "asset_missing",
                        &format!(
                            "{} points at a deleted file and stays empty in the edit.",
                            shot.spec.shot_key
                        ),
                    )
                    .await;
                    (None, String::new())
                }
            },
            None => (None, String::new()),
        };
        likes.push(assembly::StudioShotLike {
            shot_key: shot.spec.shot_key.clone(),
            scene_key: shot.spec.scene_key.clone(),
            state: shot.state,
            asset_id: shot.asset_id,
            asset_rel_path: rel,
            sha256: sha,
        });
    }

    let planned: Vec<PlannedScene> = scenes.into_iter().map(|s| s.scene).collect();
    let media_root = ctx.session.video.media.root().to_path_buf();

    match assembly::build_manifest(
        &project.title,
        &config.aspect_ratio,
        project.bible_version,
        &planned,
        &likes,
        &media_root,
    )
    .await
    {
        Ok((mut manifest, warnings)) => {
            for w in &warnings {
                ctx.log("assembly_warning", w).await;
            }
            manifest.fps = 24;
            let detail = format!(
                "Edit ready: {} clips, {:.1} s, {}x{} @ {} fps.",
                manifest.clips.len(),
                manifest.total_duration_secs,
                manifest.width,
                manifest.height,
                manifest.fps
            );
            if let Err(e) = ctx
                .session
                .store
                .set_manifest(&owner, project.id, &manifest, &vault)
                .await
            {
                tracing::error!(error = %e, "set_manifest failed");
            }
            ctx.log("assembled", &detail).await;

            // Missing tools stop HERE, with the manifest written. The
            // production is resumable on a machine that has ffmpeg.
            if let Some(why) = ctx.session.toolchain.missing_reason() {
                let _ = ctx.halt("toolchain_missing", &why).await;
                return Step::Stop;
            }
            Step::Advance(Stage::Delivering, RunStatus::Running, detail)
        }
        Err(e) => {
            let _ = ctx.halt(e.code(), &e.message()).await;
            Step::Stop
        }
    }
}

// ============================================================================
// STAGE 10 — DELIVERY
// ============================================================================

async fn stage_delivering(ctx: &RunContext, project: &StudioProject) -> Step {
    let owner = ctx.owner().to_string();
    let config = project.config.clamped(&ctx.caps());

    if let Some(why) = ctx.session.toolchain.missing_reason() {
        let _ = ctx.halt("toolchain_missing", &why).await;
        return Step::Stop;
    }

    if config.approval.gates(Stage::Delivering) && !project.delivery_approved {
        let detail = "Please watch the finished edit and release the delivery.".to_string();
        if project.status != RunStatus::WaitingApproval || project.stage_detail != detail {
            let _ = ctx
                .progress(Stage::Delivering, RunStatus::WaitingApproval, &detail)
                .await;
        }
        return Step::WaitHuman;
    }

    let Some(manifest) = project.manifest.clone() else {
        return Step::Advance(
            Stage::Assembling,
            RunStatus::Running,
            "There is no edit list; it is built again.".into(),
        );
    };

    // Checked once, before a render that can run for minutes.
    if ctx.stop_requested() {
        return Step::Wait;
    }

    let out_dir = ctx.session.data_dir.join("renders");
    let safe_name: String = project
        .title
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .take(64)
        .collect();
    let out_path = out_dir.join(format!("{}-{}.mp4", project.id, safe_name));
    let scratch = out_dir.join(format!(".scratch-{}", project.id));

    ctx.log(
        "render_start",
        &format!(
            "Render starts: {} clips, {:.1} s, {}x{} @ {} fps.",
            manifest.clips.len(),
            manifest.total_duration_secs,
            manifest.width,
            manifest.height,
            manifest.fps
        ),
    )
    .await;

    let outcome = assembly::render(
        &manifest,
        ctx.session.video.media.root(),
        &out_path,
        &scratch,
    )
    .await;

    let outcome = match outcome {
        Ok(o) => o,
        Err(e) => {
            let _ = ctx.halt(e.code(), &e.message()).await;
            return Step::Stop;
        }
    };

    // The verification verdict decides the outcome. A rendered-but-
    // unverified file is NOT a delivered film, and the state machine says
    // so rather than reporting a success it did not confirm.
    if !outcome.is_delivered() {
        let why = outcome
            .verification_failure
            .clone()
            .unwrap_or_else(|| "The finished file did not pass the review.".into());
        let _ = ctx
            .session
            .store
            .set_render(&owner, project.id, outcome.path.as_deref(), false)
            .await;
        let _ = ctx.halt("render_unverified", &why).await;
        return Step::Stop;
    }

    let _ = ctx
        .session
        .store
        .set_render(&owner, project.id, outcome.path.as_deref(), true)
        .await;

    let p = outcome
        .probe
        .clone()
        .unwrap_or_else(|| assembly::MediaProbe {
            duration_secs: 0.0,
            width: 0,
            height: 0,
            fps: 0.0,
            has_video: false,
            has_audio: false,
            video_codec: String::new(),
            audio_codec: String::new(),
            byte_size: 0,
        });
    let detail = format!(
        "film finished and checked: {:.1} s, {}x{}, {}, {:.1} MB, render time {:.0} s.",
        p.duration_secs,
        p.width,
        p.height,
        if p.has_audio {
            "with sound"
        } else {
            "ohne Ton"
        },
        (p.byte_size as f64 / (1024.0 * 1024.0) * 10.0).round() / 10.0,
        outcome.elapsed_secs
    );

    ctx.log("delivered", &detail).await;
    Step::Advance(Stage::Complete, RunStatus::Done, detail)
}

// ============================================================================
// OBJECTIVE REVIEW
// ============================================================================

/// Inspect one finished clip.
///
/// Two independent halves, reported separately and never merged:
///   * `objective` — file present, checksum intact, decodable, duration
///     plausible, request legal. A failure here is a FACT and it blocks.
///   * `advisory`  — what a text model, which cannot see the clip, thinks
///     the instruction would produce. It can inform a revision and it can
///     never promote a shot to `Pass`.
async fn review_one(
    ctx: &RunContext,
    shot: &StudioShot,
    bible: Option<&ProductionBible>,
    creative: &CreativeContext,
    config: &ProductionConfig,
) -> QualityReport {
    let owner = ctx.owner().to_string();
    let vault = ctx.vault();
    let mut checks: Vec<Check> = Vec::new();

    // 1. The asset exists.
    let asset = match shot.asset_id {
        Some(id) => ctx
            .session
            .video
            .store
            .get_asset(&owner, id, &vault)
            .await
            .unwrap_or(None),
        None => None,
    };
    let Some(asset) = asset else {
        checks.push(Check::fail(
            "asset_missing",
            "No file was saved for the render job.",
        ));
        return QualityReport {
            verdict: Verdict::Revise,
            objective: checks,
            advisory: None,
            advisory_model: None,
            advisory_failed: true,
            bible_version: shot.bible_version,
            checked_at: now_unix(),
        };
    };

    if asset.kind == crate::video_studio::AssetKind::Video {
        checks.push(Check::ok("asset_kind", "There is a video."));
    } else {
        checks.push(Check::fail(
            "asset_kind",
            format!(
                "The provider delivered {:?} instead of a video.",
                asset.kind
            ),
        ));
    }

    // 2. The bytes on disk are the bytes the provider sent.
    //
    // `verify` takes the OWNER first: a path that is not under this owner's
    // tree fails before it is even hashed, so a shot row cannot be made to
    // validate a file belonging to somebody else by pointing it at one.
    if ctx
        .session
        .video
        .media
        .verify(&ctx.session.owner_id, &asset.rel_path, &asset.sha256)
        .await
    {
        checks.push(Check::ok("checksum", "The saved file is unchanged."));
    } else {
        checks.push(Check::fail(
            "checksum",
            "The saved file differs from the provider checksum.",
        ));
    }

    // 3. It decodes and plays.
    let media_root = ctx.session.video.media.root().to_path_buf();
    match assembly::resolve_media_path(&media_root, &asset.rel_path) {
        Ok(path) => match assembly::probe(&path).await {
            Ok(p) => {
                checks.push(Check::ok(
                    "playable",
                    format!(
                        "Lesbar: {:.1} s, {}×{}, {}.",
                        p.duration_secs,
                        p.width,
                        p.height,
                        if p.has_audio {
                            "with sound"
                        } else {
                            "ohne Ton"
                        }
                    ),
                ));
                let delta = (p.duration_secs - f64::from(shot.spec.duration_secs)).abs();
                let tol = assembly::duration_tolerance(
                    f64::from(shot.spec.duration_secs),
                    p.duration_secs,
                );
                if delta <= tol {
                    checks.push(Check::ok(
                        "duration",
                        format!(
                            "length passt ({:.1} s statt {} s).",
                            p.duration_secs, shot.spec.duration_secs
                        ),
                    ));
                } else {
                    checks.push(Check::fail(
                        "duration",
                        format!(
                            "The shot is {:.1} s long, {} s were ordered.",
                            p.duration_secs, shot.spec.duration_secs
                        ),
                    ));
                }
                if config.generate_audio && !p.has_audio {
                    checks.push(Check::fail(
                        "audio_missing",
                        "sound was ordered, but the file has no sound track.",
                    ));
                }
            }
            Err(AssembleError::ToolMissing(tool)) => {
                // No probe tool: the remaining checks cannot be made.
                // Saying so is honest; claiming a pass would not be.
                checks.push(Check::fail(
                    "probe_unavailable",
                    format!("{tool} is missing, so the file could not be checked technically."),
                ));
            }
            Err(e) => checks.push(Check::fail(
                "playable",
                format!("The file cannot be played: {}", e.message()),
            )),
        },
        Err(e) => checks.push(Check::fail("playable", e.message())),
    }

    // 4. The prompt obeyed the provider's own validator at write time. The
    //    stored prompt IS what was sent, so this verifies the request that
    //    actually went out, not an intention.
    let request = request_from_shot(shot, config);
    let issues = crate::video_studio::validate(&request, &ctx.caps());
    if issues.is_empty() {
        checks.push(Check::ok(
            "request_valid",
            "The submitted instruction meets every provider requirement.",
        ));
    } else {
        checks.push(Check::fail(
            "request_valid",
            format!(
                "The instruction violates {} provider requirement(s): {}.",
                issues.len(),
                issues
                    .iter()
                    .map(super::super::video_studio::capabilities::ValidationIssue::display)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }

    // 5. The advisory, when a model is reachable.
    let objective_failures: Vec<String> = checks
        .iter()
        .filter(|c| !c.passed)
        .map(|c| c.detail.clone())
        .collect();

    let (advisory, advisory_model, advisory_failed) = match ctx.session.llm.clone() {
        None => (None, None, true),
        Some(llm) => {
            let empty = ProductionBible::new(shot.bible_version, "", "");
            let fallback = bible.unwrap_or(&empty);
            match director::review(
                llm,
                creative,
                fallback,
                &shot.spec,
                &shot.prompt,
                &objective_failures,
                shot.attempts,
                Some(&ctx.meter("review")),
            )
            .await
            {
                Ok((comment, fixes)) => (
                    Some(format!("{comment} ||| {fixes}")),
                    Some(creative.model_label.clone()),
                    false,
                ),
                Err(_) => (None, Some(creative.model_label.clone()), true),
            }
        }
    };

    // The verdict is OBJECTIVE only. The advisory is stored for the human
    // and for the revision, but it never flips a failing check to a pass.
    let verdict = if checks.iter().any(|c| !c.passed) {
        Verdict::Revise
    } else {
        Verdict::Pass
    };

    QualityReport {
        verdict,
        objective: checks,
        advisory,
        advisory_model,
        advisory_failed,
        bible_version: shot.bible_version,
        checked_at: now_unix(),
    }
}

// ============================================================================
// BUDGET
// ============================================================================

/// Recompute the production's budget picture from the job ledger.
///
/// Never a stored counter. A counter that only ever increases cannot
/// account for a refunded failure, and the whole point of a budget display
/// is that it tells the truth on the worst day.
pub async fn budget_state(session: &StudioSession, project: &StudioProject) -> BudgetState {
    let config = project.config.clamped(&session.capabilities());
    let vault = session.video.vault.clone();
    let mut spent = 0i64;
    let mut reserved = 0i64;
    let mut delivered = 0u32;

    // Counted over EVERY job of the video project, not over the newest page
    // of them. Summing `list_jobs(.., 200)` made the total stop growing past
    // 200 jobs: `remaining` climbed back toward the full allowance and the
    // budget stopped holding, on the long runs where it matters most. The
    // count was not visibly wrong anywhere - it just spent more than the user
    // agreed to.
    if let Some(vp) = project.video_project_id {
        if let Ok(ledger) = session
            .video
            .store
            .project_ledger(&session.owner_id, vp)
            .await
        {
            spent = ledger.spent_micros;
            reserved = ledger.reserved_micros;
            delivered = ledger.delivered;
        }
    }

    let shots = session
        .store
        .list_shots(&session.owner_id, project.id, &vault)
        .await
        .unwrap_or_default();
    let pending = u32::try_from(
        shots
            .iter()
            .filter(|s| {
                matches!(
                    s.state,
                    ShotState::Planned | ShotState::Rendering | ShotState::Rework
                )
            })
            .count(),
    )
    .unwrap_or(u32::MAX);

    let wallet = crate::billing::read_state(&session.video.credits_dir).await;

    BudgetState {
        budget_micros_eur: config.budget_micros_eur,
        spent_micros_eur: spent.max(0),
        reserved_micros_eur: reserved.max(0),
        wallet_available_micros_eur: wallet.available_micros(),
        shots_rendered: delivered,
        shots_pending: pending,
    }
}

// ============================================================================
// QUOTING
// ============================================================================

/// Price a request through the video studio's own pricing path.
///
/// `video_studio::full_quote` is the SAME function the manual generate
/// button uses, so a studio render and a hand-made render of identical
/// settings cost identical amounts — verified by construction rather than
/// asserted.
pub async fn quote_request(
    session: &StudioSession,
    request: &GenerationRequest,
) -> std::result::Result<Quote, String> {
    crate::video_studio::full_quote(&session.video, request, now_unix())
        .await
        .map_err(|e| format!("{e:#}"))
}

// ============================================================================
// OVERVIEW
// ============================================================================

/// The provider identity, model identity and toolchain in one document, so
/// the studio header can state what is actually behind it.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StudioOverview {
    pub readiness: Readiness,
    pub provider: crate::video_studio::provider::ProviderHealth,
    pub capabilities: crate::video_studio::ModelCapabilities,
    pub disclosure: String,
    pub projects: Vec<ProductionSummary>,
}

pub async fn overview(session: &StudioSession) -> Result<StudioOverview> {
    let caps = session.capabilities();
    Ok(StudioOverview {
        readiness: session.readiness(),
        provider: session.video.health(),
        capabilities: caps.clone(),
        disclosure: caps.provider.disclosure(),
        projects: summaries(session, false).await?,
    })
}

// ============================================================================
// VIEWS
// ============================================================================

/// Assemble everything the studio window renders for one production.
///
/// One call. A view that needs four round trips to draw a header and a
/// shot list is four chances to show two different numbers.
pub async fn view(session: &StudioSession, project_id: i64) -> Result<ProductionView> {
    let vault = session.video.vault.clone();
    let owner = session.owner_id.clone();
    let project = session
        .store
        .require_project(&owner, project_id, &vault)
        .await?;

    let scenes = session
        .store
        .list_scenes(&owner, project_id, &vault)
        .await
        .unwrap_or_default();
    let shots = session
        .store
        .list_shots(&owner, project_id, &vault)
        .await
        .unwrap_or_default();
    let budget = budget_state(session, &project).await;

    // Join each shot with the live job state so the card shows the
    // provider's truth rather than the studio's last write.
    let mut scene_views: Vec<SceneView> = scenes
        .iter()
        .map(|s| SceneView {
            id: s.id,
            ordinal: s.ordinal,
            scene: s.scene.clone(),
            shots: Vec::new(),
        })
        .collect();

    let mut orphans: Vec<ShotView> = Vec::new();
    for shot in &shots {
        // One read for both facts about the render job: the state it is in
        // and the percentage the provider last reported. The percentage is
        // `None` when the provider sends none - the window then says so
        // instead of drawing a bar that implies one.
        let (job_state, progress) = match shot.video_job_id {
            Some(job_id) => match session
                .video
                .store
                .get_job(&owner, job_id, &vault)
                .await
                .unwrap_or(None)
            {
                Some(j) => (
                    Some(j.state.as_str().to_string()),
                    j.progress.map(|p| p.clamp(0, 100)),
                ),
                None => (None, None),
            },
            None => (None, None),
        };
        let asset_rel_path = match shot.asset_id {
            Some(id) => session
                .video
                .store
                .get_asset(&owner, id, &vault)
                .await
                .unwrap_or(None)
                .map(|a| a.rel_path),
            None => None,
        };
        let scene_key = scenes
            .iter()
            .find(|s| s.id == shot.scene_id)
            .map(|s| s.scene.key.clone())
            .unwrap_or_else(|| shot.spec.scene_key.clone());

        let view = ShotView {
            id: shot.id,
            scene_id: shot.scene_id,
            ordinal: shot.ordinal.max(0).cast_unsigned(),
            scene_key,
            shot_key: shot.spec.shot_key.clone(),
            state: shot.state,
            locked: shot.locked,
            attempts: shot.attempts,
            spec: shot.spec.clone(),
            prompt: shot.prompt.clone(),
            duration_secs: shot.spec.duration_secs,
            video_job_id: shot.video_job_id,
            job_state,
            progress,
            asset_id: shot.asset_id,
            asset_rel_path,
            cost_micros_eur: shot.cost_micros,
            report: shot.report.clone(),
            last_error: shot.last_error.clone(),
            bible_version: shot.bible_version,
        };

        // A shot whose scene row vanished is still shown, rather than
        // silently disappearing from a film the user paid for.
        match scene_views.iter_mut().find(|s| s.id == shot.scene_id) {
            Some(target) => target.shots.push(view),
            None => orphans.push(view),
        }
    }

    if !orphans.is_empty() {
        scene_views.push(SceneView {
            id: -1,
            ordinal: i32::MAX,
            scene: PlannedScene {
                key: "?".into(),
                title: "Unassigned shots".into(),
                synopsis: String::new(),
                location: String::new(),
                time_of_day: String::new(),
                mood: String::new(),
                purpose: String::new(),
                duration_secs: 0,
            },
            shots: orphans,
        });
    }

    let all: Vec<&ShotView> = scene_views.iter().flat_map(|s| s.shots.iter()).collect();
    let total = u32::try_from(all.len()).unwrap_or(u32::MAX);
    let done = all
        .iter()
        .filter(|s| matches!(s.state, ShotState::Approved | ShotState::Rejected))
        .count();
    let progress_percent = if total == 0 {
        0
    } else {
        // Clamp ensures 0-100, so u8 is safe
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        {
            ((done as f64 / total as f64) * 100.0)
                .round()
                .clamp(0.0, 100.0) as u8
        }
    };

    Ok(ProductionView {
        id: project.id,
        title: project.title.clone(),
        brief: project.brief.clone(),
        config: project.config.clone(),
        stage: project.stage,
        status: project.status,
        stage_detail: project.stage_detail.clone(),
        video_project_id: project.video_project_id,
        revision_rounds: project.revision_rounds,
        plan: project.plan.clone(),
        bible: project.bible.clone(),
        scenes: scene_views,
        estimate: project.estimate.clone(),
        budget,
        manifest: project.manifest.clone(),
        render_path: project.render_path.clone(),
        render_verified: project.render_verified,
        error_code: project.error_code.clone(),
        error_message: project.error_message.clone(),
        created_at: project.created_at,
        updated_at: project.updated_at,
        plan_approved: project.plan_approved,
        delivery_approved: project.delivery_approved,
        progress_percent,
    })
}

/// The project browser list.
pub async fn summaries(
    session: &StudioSession,
    include_archived: bool,
) -> Result<Vec<ProductionSummary>> {
    let vault = session.video.vault.clone();
    let owner = session.owner_id.clone();
    let projects = session
        .store
        .list_projects(&owner, include_archived, 200, &vault)
        .await?;
    summaries_for(session, projects, &vault).await
}

/// The archived productions, and only those.
///
/// Its own query, not a filter over the combined list. The combined list
/// is capped at 200 rows and the cap is spent on whatever was touched
/// last, so a user with two hundred live productions had an archive that
/// came back empty - the one case where the archive has to work.
pub async fn archived_summaries(session: &StudioSession) -> Result<Vec<ProductionSummary>> {
    let vault = session.video.vault.clone();
    let owner = session.owner_id.clone();
    let projects = session
        .store
        .list_archived_projects(&owner, 200, &vault)
        .await?;
    summaries_for(session, projects, &vault).await
}

/// One summary per production.
///
/// Shared by the live list and the archive, so a row cannot mean one
/// thing in the browser and another in the archive.
async fn summaries_for(
    session: &StudioSession,
    projects: Vec<StudioProject>,
    vault: &crate::crypto::Vault,
) -> Result<Vec<ProductionSummary>> {
    let owner = session.owner_id.clone();
    let live = session.live_ids().await;

    let mut out = Vec::with_capacity(projects.len());
    for p in projects {
        let shots = session
            .store
            .list_shots(&owner, p.id, vault)
            .await
            .unwrap_or_default();
        let done = u32::try_from(
            shots
                .iter()
                .filter(|s| matches!(s.state, ShotState::Approved | ShotState::Rejected))
                .count(),
        )
        .unwrap_or(u32::MAX);
        let mut spent = 0i64;
        // Same unbounded ledger as `budget_state`. A browser row that
        // disagrees with the production's own budget panel - by silently
        // forgetting the oldest spends past 200 jobs - is worse than either
        // being wrong on its own: there is nothing to compare them against.
        if let Some(vp) = p.video_project_id {
            if let Ok(ledger) = session.video.store.project_ledger(&owner, vp).await {
                spent = ledger.spent_micros;
            }
        }
        out.push(ProductionSummary {
            id: p.id,
            title: p.title.clone(),
            logline: p
                .plan
                .as_ref()
                .map(|pl| pl.logline.clone())
                .unwrap_or_default(),
            stage: p.stage,
            status: p.status,
            autonomy: p.config.autonomy,
            shots_total: u32::try_from(shots.len()).unwrap_or(u32::MAX),
            shots_done: done,
            spent_micros_eur: spent.max(0),
            budget_micros_eur: p.config.budget_micros_eur,
            updated_at: p.updated_at,
            live: live.contains(&p.id),
            // Straight from the row the driver wrote. Cloned rather
            // than recomputed: the summary must not disagree with the
            // timeline about WHY a production stopped.
            error_message: p.error_message.clone(),
            archived_at: p.archived_at,
        });
    }
    Ok(out)
}

// ============================================================================
// RE-EXPORTS FOR THE DESKTOP
// ============================================================================

pub use crate::milo_studio::assembly::RenderOutcome as DeliveryOutcome;
pub use promptc::{CompileError, CompiledPrompt};
