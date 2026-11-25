// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS
// ============================================================================
//
// An autonomous cinematic production system. One prompt in; one verified,
// reviewable film out — assembled from a plan, a versioned production
// bible, a compiled shot list, real provider renders and a reproducible
// timeline, inside an explicit budget.
//
// WHY IT IS A SEPARATE MODULE
// ---------------------------
// The Video Studio generates clips. It has projects, a transcript, jobs and
// an asset library, and it is a finished, working workspace. Milo Studios
// is a different thing: it has a STAGE MACHINE, a screenplay, characters
// that must look the same in shot 3 and shot 19, a revision budget and a
// render step. Modelling it as a special case of a video project would
// have made every one of those a special case too.
//
// The relationship is therefore explicit and narrow:
//
//   * every production OWNS exactly one `video_projects` row;
//   * every shot POINTS at a `video_jobs.id`;
//   * every render goes through `video_studio::jobs`, unchanged;
//   * every price goes through `video_studio::full_quote`, unchanged;
//   * every clip is stored by `video_studio::MediaStore`, unchanged.
//
// Nothing here reimplements generation, pricing, billing or media storage.
// What is added is the thing a FILM needs that a CLIP does not: intent,
// continuity, ordering, verification and a boundary on spending.
//
// THE FOUR SEPARATIONS
// --------------------
//   1. PLAN / BIBLE / SHOT / PROMPT. Four documents at four granularities.
//      Collapsing them is what makes a generated film incoherent.
//   2. SHOT SPEC vs PROVIDER PROMPT. `promptc` is the only place the two
//      meet, so a provider constraint can never reach the story.
//   3. OBJECTIVE CHECK vs ADVISORY OPINION. A file that does not decode is
//      a fact; "the lighting feels off" is a text model's guess about a
//      video it cannot see. Separate fields, never merged.
//   4. CONFIGURED vs CLAIMED. `Readiness` is computed from the live
//      configuration. A studio with no provider key refuses to plan a
//      generation rather than producing one that cannot be paid for.
//
// HONESTY RULES THIS MODULE ENFORCES
// -----------------------------------
//   * No mock provider. An unconfigured provider halts the production with
//     the variable that is missing, not with a demo clip.
//   * No fabricated progress. The stage is read from the database, and a
//     shot shows `None` for a provider percentage the provider never sent.
//   * No invented prices. `full_quote` is the pricing path; a missing rate
//     row halts the production instead of guessing.
//   * No unverified delivery. `Stage::Complete` requires a probed file, and
//     the render is written to a scratch name and only published after
//     ffprobe has confirmed it.
//   * No unbounded autonomy. Six ceilings, checked before the work that
//     spends money, not after.

pub mod assembly;
pub mod director;
pub mod domain;
pub mod engine;

/// Engine-level tests: a production actually driven from a brief to a
/// plan, with a scripted model and no network.
///
/// A separate file on purpose - the engine is the file the parallel lanes
/// edit most, and a test module inside it would be in the way.
#[cfg(test)]
mod _engine_tests;

/// The LIVE production: a real film, planned by a real local model.
///
/// `#[ignore]`d, like every test that needs a tool: visibly not-run, never a
/// silent green. `cargo test -p milo-core --lib -- --ignored` runs it, and
/// it SKIPS with a message when no local gateway is up.
#[cfg(test)]
mod _live_tests;

/// A probe of the OLLAMA TRANSPORT, printing the raw answer.
///
/// `#[ignore]`d - it needs a local gateway.
#[cfg(test)]
mod _transport_probe;

/// Assembly tests: a film cut from real clips, with the real ffmpeg.
///
/// `#[ignore]`d, the way this repository handles a test that needs a tool:
/// visibly not-run, never a silent green. Run it with
/// `cargo test -p milo-core --lib -- --ignored`.
#[cfg(test)]
mod _assembly_tests;
pub mod promptc;
pub mod store;

use anyhow::Result;
use std::sync::Arc;

pub use assembly::{MediaProbe, RenderOutcome, Toolchain};
pub use domain::{
    regeneration_refusal, ApprovalPolicy, Autonomy, BudgetState, Check, ConfigIssue, EditManifest,
    Estimate, EstimateLine, ManifestClip, PlannedScene, ProductionBible, ProductionConfig,
    ProductionPlan, ProductionSummary, ProductionView, QualityReport, RunStatus, SceneView,
    ShotSpec, ShotState, ShotView, Stage, StudioEvent, Verdict,
};
pub use engine::{DeliveryOutcome, Readiness, StudioOverview, StudioRuntime, StudioSession};
pub use promptc::{CompileError, CompiledPrompt};
pub use store::{StudioProject, StudioScene, StudioShot, StudioStore};

use crate::crypto::Vault;

/// The video session Milo Studios drives. Re-exported so the desktop can
/// build one without reaching into `crate::video_studio` itself.
pub use crate::video_studio::VideoSession;

// ============================================================================
// PROJECT LIFECYCLE — THE PUBLIC API
// ============================================================================
//
// Everything the desktop shell needs, in six functions. The shell is a
// transport: it builds a session, forwards a call, returns the result.
// A rule implemented in the shell would be a second implementation.

/// Everything a new production needs from the caller.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct NewProduction {
    pub title: String,
    pub brief: String,
    #[serde(default)]
    pub config: ProductionConfig,
}

/// Create a production and its backing video project.
///
/// Two rows, written in one call. The video project is written FIRST
/// because the studio row points at it: a studio row with a dangling
/// video project would make every later submission fail at a point where
/// the error cannot name the cause.
pub async fn create(session: &StudioSession, input: NewProduction) -> Result<ProductionView> {
    let caps = session.capabilities();
    let config = input.config.clamped(&caps);

    let issues = config.validate(&caps);
    if !issues.is_empty() {
        let text = issues
            .iter()
            .map(ConfigIssue::display)
            .collect::<Vec<_>>()
            .join(" · ");
        anyhow::bail!("The production settings are invalid: {text}");
    }

    let brief = domain::clip_chars(input.brief.trim(), domain::MAX_BRIEF_CHARS);
    if brief.chars().count() < 12 {
        anyhow::bail!(
            "Der Wirkungsbefehl ist zu knapp. Beschreibe, was zu sehen sein soll, wer \
             handelt und in welcher Stimmung — mindestens ein vollständiger Satz."
        );
    }

    let vault = session.video.vault.clone();
    let video_project = session
        .video
        .store
        .create_project(&session.owner_id, &input.title, Some(&brief), &vault)
        .await?;

    let project = session
        .store
        .create_project(
            &session.owner_id,
            &input.title,
            &brief,
            &config,
            video_project.id,
            &vault,
        )
        .await?;

    session
        .store
        .log(
            &session.owner_id,
            project.id,
            "created",
            &format!("Production created as video project #{}.", video_project.id),
        )
        .await;

    view(session, project.id).await
}

/// Start or resume. Idempotent; `false` means a driver was already running.
pub async fn start(
    session: &StudioSession,
    runtime: Arc<StudioRuntime>,
    project_id: i64,
) -> Result<bool> {
    engine::start(session.clone(), runtime, project_id).await
}

/// Stop. `false` means nothing was running.
pub async fn stop(runtime: &StudioRuntime, project_id: i64) -> bool {
    engine::stop(runtime, project_id).await
}

/// The whole view of one production.
pub async fn view(session: &StudioSession, project_id: i64) -> Result<ProductionView> {
    engine::view(session, project_id).await
}

/// The header document: readiness, provider, capabilities, projects.
pub async fn overview(session: &StudioSession) -> Result<StudioOverview> {
    engine::overview(session).await
}

/// The audit trail, newest first.
pub async fn events(
    session: &StudioSession,
    project_id: i64,
    limit: usize,
) -> Result<Vec<StudioEvent>> {
    session
        .store
        .events(&session.owner_id, project_id, limit.clamp(1, 2_000))
        .await
}

/// Approve a gate.
///
/// `plan` unlocks the first paid generation, `delivery` unlocks the
/// render. They are separate because "the story is right" and "the cut is
/// right" are two different judgements.
pub async fn approve(
    session: &StudioSession,
    project_id: i64,
    plan: Option<bool>,
    delivery: Option<bool>,
) -> Result<ProductionView> {
    let vault = session.video.vault.clone();
    session
        .store
        .require_project(&session.owner_id, project_id, &vault)
        .await?;
    session
        .store
        .set_approval(&session.owner_id, project_id, plan, delivery)
        .await?;
    session
        .store
        .log(
            &session.owner_id,
            project_id,
            "approval",
            match (plan, delivery) {
                (Some(true), _) => "Plan approved.",
                (_, Some(true)) => "Delivery released.",
                _ => "approvals geändert.",
            },
        )
        .await;
    view(session, project_id).await
}

/// Change the brief and the configuration.
///
/// Resets the plan, the bible, the shots, the estimate, the manifest and
/// BOTH approvals. A screenplay written for a different idea is not a
/// screenplay the user approved, so an approval does not survive its
/// premise.
pub async fn rebrief(
    session: &StudioSession,
    project_id: i64,
    title: Option<String>,
    brief: Option<String>,
    config: Option<ProductionConfig>,
) -> Result<ProductionView> {
    let vault = session.video.vault.clone();
    let project = session
        .store
        .require_project(&session.owner_id, project_id, &vault)
        .await?;
    if project.stage == Stage::Rendering || project.status == RunStatus::Running {
        anyhow::bail!(
            "The production is running right now. Please pause it first, then change the creative direction."
        );
    }

    let caps = session.capabilities();
    let new_config = config
        .map(|c| c.clamped(&caps))
        .unwrap_or_else(|| project.config.clone());
    let issues = new_config.validate(&caps);
    if !issues.is_empty() {
        let text = issues
            .iter()
            .map(ConfigIssue::display)
            .collect::<Vec<_>>()
            .join(" · ");
        anyhow::bail!("The production settings are invalid: {text}");
    }

    let new_brief = match &brief {
        Some(b) => domain::clip_chars(b.trim(), domain::MAX_BRIEF_CHARS),
        None => project.brief.clone(),
    };
    if new_brief.chars().count() < 12 {
        anyhow::bail!("The creative direction is too short.");
    }

    if let Some(t) = &title {
        session
            .store
            .rename_project(&session.owner_id, project_id, t, &vault)
            .await?;
    }
    session
        .store
        .update_brief(
            &session.owner_id,
            project_id,
            &new_brief,
            &new_config,
            &vault,
        )
        .await?;
    session
        .store
        .invalidate_downstream(&session.owner_id, project_id)
        .await?;

    view(session, project_id).await
}

/// Regenerate exactly one shot.
///
/// The one action a user takes when a single clip is wrong. The shot goes
/// back to `Rework` with its attempt counter raised, every OTHER shot is
/// untouched, and nothing is re-rendered. This is the property that makes
/// a long production affordable to iterate on.
pub async fn regenerate_shot(
    session: &StudioSession,
    project_id: i64,
    shot_id: i64,
    reason: Option<String>,
) -> Result<ProductionView> {
    let vault = session.video.vault.clone();
    let owner = session.owner_id.clone();
    let shot = session
        .store
        .get_shot(&owner, shot_id, &vault)
        .await?
        .ok_or_else(|| anyhow::anyhow!("shot not found"))?;
    if shot.project_id != project_id {
        // The ids come from the same UI, so a mismatch is a bug or a probe.
        // Answering "not found" rather than acting on it is the safe read.
        anyhow::bail!("This shot does not belong to this production.");
    }
    let project = session
        .store
        .require_project(&owner, project_id, &vault)
        .await?;
    let config = project.config.clamped(&session.capabilities());
    // ONE predicate, shared with the window that offers the button. The
    // window used to carry its own copy of these rules, and the two drifted:
    // the window guessed at the reason, and it did not know about the
    // revision limit, so it offered a button this command refused. The
    // reason the window shows is now the reason the user would have been
    // given here.
    //
    // A manual rework while the driver is reviewing the same shot is a
    // race the engine cannot win: the review holds a stale copy and would
    // write its own verdict over this request. Pausing makes the intent
    // explicit and costs one click.
    // The ROW is not proof of life: after an app restart it still says
    // `Running`. Only the driver registry can tell an in-flight review - whose
    // stale snapshot would overwrite this decision - from an interrupted one.
    if let Some(why) = regeneration_refusal(
        shot.locked,
        shot.state,
        shot.attempts,
        &config,
        project.revision_rounds,
        session.is_running(project_id).await,
    ) {
        anyhow::bail!("{why}");
    }

    let why = reason.unwrap_or_else(|| "Regenerated by hand.".to_string());
    session
        .store
        .revise_shot(&owner, shot_id, &shot.prompt, &why)
        .await?;
    // A production that is already past rendering has no Rendering stage
    // ahead of it. Without rewinding, the command would mark the shot as
    // rework and the driver would read `Complete`/`Delivering` and never
    // render it — a paid decision that does nothing. The delivered file is
    // detached as well, because `resume_point` treats a verified render as
    // "complete" and would skip the retry.
    if matches!(
        project.stage,
        Stage::Reviewing | Stage::Assembling | Stage::Delivering | Stage::Complete
    ) {
        session
            .store
            .set_render(&owner, project_id, None, false)
            .await?;
        session
            .store
            .set_progress(
                &owner,
                project_id,
                Stage::Rendering,
                RunStatus::Idle,
                "Eine Einstellung wird neu erzeugt; der bisherige Film bleibt als Datei \
                 erhalten, gilt aber nicht mehr als aktueller Schnitt.",
            )
            .await?;
    }
    session
        .store
        .bump_revision_rounds(&owner, project_id)
        .await?;
    session
        .store
        .log(
            &owner,
            project_id,
            "manual_regenerate",
            &format!("{}: {}", shot.spec.shot_key, why),
        )
        .await;

    view(session, project_id).await
}

/// Freeze a shot so nothing regenerates it by accident.
///
/// The user's "this one is right". A locked shot survives invalidation,
/// is never sent to rework, and never loses its place in the cut.
pub async fn lock_shot(
    session: &StudioSession,
    project_id: i64,
    shot_id: i64,
    locked: bool,
) -> Result<ProductionView> {
    let vault = session.video.vault.clone();
    session
        .store
        .require_project(&session.owner_id, project_id, &vault)
        .await?;
    // Same rule as `regenerate_shot`: a shot id from another production must
    // not be silently acted on and then logged under this one.
    let shot = session
        .store
        .get_shot(&session.owner_id, shot_id, &vault)
        .await?
        .ok_or_else(|| anyhow::anyhow!("shot not found"))?;
    if shot.project_id != project_id {
        anyhow::bail!("This shot does not belong to this production.");
    }
    // A locked shot is skipped by the render loop, so locking one that has
    // no clip would exclude it from every future attempt while keeping the
    // production permanently "open". Locking is for a clip you want to keep.
    if locked && shot.asset_id.is_none() {
        anyhow::bail!("Only a shot with a produced clip can be locked.");
    }
    session
        .store
        .set_shot_locked(&session.owner_id, shot_id, locked)
        .await?;
    session
        .store
        .log(
            &session.owner_id,
            project_id,
            if locked {
                "shot_locked"
            } else {
                "shot_unlocked"
            },
            &format!("Shot #{shot_id}"),
        )
        .await;
    view(session, project_id).await
}

/// Archive a production.
///
/// Non-destructive on purpose: "I did not want this one" is not "delete my
/// work on it". The screenplay, the bible and the audit trail survive.
pub async fn archive(session: &StudioSession, project_id: i64) -> Result<()> {
    session
        .store
        .archive_project(&session.owner_id, project_id)
        .await
}

/// Bring an archived production back.
///
/// The other half of `archive`. Without it, archiving is a one-way door:
/// the production leaves the list and there is no way to ask for it again,
/// so a mis-click costs the user the work.
pub async fn unarchive(session: &StudioSession, project_id: i64) -> Result<()> {
    session
        .store
        .unarchive_project(&session.owner_id, project_id)
        .await
}

// ============================================================================
// SESSION CONSTRUCTION
// ============================================================================

/// Build a session for `owner_id` over an already-open pool.
///
/// Takes the pool rather than the whole `Db`, for the same reason the
/// video session does: a caller holding a raw pool could issue an
/// ownerless query against the studio tables.
pub fn session(
    owner_id: &str,
    pool: sqlx::SqlitePool,
    data_dir: &std::path::Path,
    vault: Arc<Vault>,
    llm: Option<crate::llm::Provider>,
    runtime: Option<Arc<StudioRuntime>>,
) -> StudioSession {
    StudioSession::new(owner_id, pool, data_dir, vault, llm, runtime)
}

/// Compile a shot prompt without storing anything.
///
/// The settings pane's "this is what the instruction looks like" preview. Same
/// function the engine uses, so the preview cannot drift from the
/// submission.
pub fn preview_prompt(
    spec: &ShotSpec,
    bible: Option<&ProductionBible>,
    config: &ProductionConfig,
) -> Result<CompiledPrompt> {
    let caps = crate::video_studio::ModelCapabilities::seedance_2_5();
    promptc::compile(spec, bible, config, &caps).map_err(|e| anyhow::anyhow!("{e}"))
}
