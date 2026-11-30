// code — Local-first coding agent.
// Copyright (c) code. All rights reserved.
//
// ============================================================================
// code STUDIOS — DESKTOP COMMAND SURFACE
// ============================================================================
//
// The IPC layer for `code_core::code_studio`. It lives in its own file
// rather than inside `main.rs` for the reason `main.rs` has grown past
// nine thousand lines: a transport is replaceable, and one that can be
// deleted without touching a rule is a transport.
//
// WHAT THIS FILE IS AND IS NOT
// ----------------------------
// It builds a `StudioSession`, forwards a call, and translates the result
// into the camelCase document `code-studios.js` renders. Every decision
// about what a stage means, what a shot costs, and whether a budget is
// enough is made in `code_core::code_studio`. A refusal the user sees here
// is the same refusal the engine would produce during a real submission,
// carried across unchanged.
//
// THE SHAPE IS FLATTENED ON PURPOSE
// --------------------------------
// The core keeps its own honest shape (`ProductionView` carries
// `budget`, `plan`, `bible` as separate documents). The window wants
// `p.spentMicros`, not `p.budget.spent_micros`. Flattening happens HERE,
// in one place, so the core never grows a field named after a UI concern
// and the window never reaches into a nested object that may be absent.
//
// NO SECRETS CROSS THIS BOUNDARY
// ------------------------------
// The provider key is read inside `video_studio::provider` and never read
// here. No command returns an environment variable, a key, or a raw
// provider response body. Asset bytes travel base64-encoded because the
// WebView may not be handed a filesystem path.

use std::sync::Arc;

// A count that fits in a `u32`.
//
// `usize` is 64 bits wide, and a silent truncation is the kind of bug
// that only shows up on the machine with the most data. The conversion
// saturates instead: a count that does not fit reports the largest
// possible number, which is visible, rather than a wrong small one.
fn count_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// A byte count that fits in an `i64`. Same rule as `count_u32`: the
/// number saturates rather than wrapping into a negative one.
fn bytes_i64(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};

use crate::{build_provider, AppState};

use milo_core::milo_studio::domain::{
    Autonomy, PlannedScene, ProductionConfig, ProductionView, RunStatus, ShotSpec, ShotState,
    ShotView, Stage,
};
use milo_core::milo_studio::{self, StudioSession};
use milo_core::video_studio;

/// The account id every studio row is written under.
///
/// A desktop install has one data directory and therefore one account. The
/// column is still written and still compared on every read, so the
/// boundary exists before a multi-account backend does.
const STUDIO_OWNER: &str = "local";

// The window's label and page live in `main.rs`, next to
// `open_studio_window` - the one place that builds the webview:
//
//   const STUDIO_WINDOW_LABEL: &str = "milo-studios";
//   const STUDIO_WINDOW_URL: &str = "milo-studios.html";
//
// They were duplicated here as `STUDIOS_WINDOW` / `STUDIOS_PAGE`, and the
// copies were never read by anything - which the compiler said, in two
// warnings, for as long as they were here. The values happened to match,
// so nothing was broken; a second copy of a value is the state right
// before the two copies disagree, and a window that loads the wrong page
// is a blank window with no error.

/// Event the window listens on.
const STATE_EVENT: &str = "milo-studio://state";

/// Frame rate every assembled film is cut at.
///
/// A fixed, even number. A per-project frame rate would mean one manifest
/// per rate and a class of concat failures that only appear on the
/// projects that happen to use the odd one.
const ASSEMBLY_FPS: u32 = 24;

// ============================================================================
// SESSION
// ============================================================================

/// Build a studio session, or explain why the app cannot.
///
/// One function, because "vault locked" and "vault locked, and you also
/// have no video provider key" must not be two different error paths.
async fn studio_session(state: &AppState) -> Result<StudioSession, String> {
    let vault = {
        let guard = state.session.lock().await;
        guard.as_ref().map(|s| s.vault.clone()).ok_or_else(|| {
            "The vault is locked. Milo Studios needs an unlocked Milo because the \
                 brief, screenplay and Production Bible are stored encrypted."
                .to_string()
        })?
    };

    let active = *state.active_provider.lock().await;
    let local_model = state.active_local_model.lock().await.clone();
    let deepseek_model = state.active_deepseek_model.lock().await.clone();
    // The SAME chat provider the coding chat uses. The user has already
    // paid for it and already configured it; a second "film model" would be
    // a second bill and a second set of credentials for a job a text model
    // does well. `None` is a state the overview reports, not an error.
    let planner = build_provider(active, &local_model, &deepseek_model).ok();

    let pool = state.db.video_pool();

    Ok(StudioSession::new(
        STUDIO_OWNER,
        pool,
        &state.data_dir,
        vault,
        planner,
        Some(Arc::clone(&state.studio_runtime)),
    ))
}

fn err<E: std::fmt::Display>(what: &str) -> impl Fn(E) -> String + '_ {
    move |e| format!("{what}: {e}")
}

/// Push a state change to every open studios window.
///
/// The window also polls; the push exists so a change made in one window
/// shows up in the other without waiting for the next tick. A failed emit
/// is not an error — a window that was closed does not need telling.
fn notify(app: &AppHandle, project_id: i64) {
    let _ = app.emit(STATE_EVENT, serde_json::json!({ "projectId": project_id }));
}

// ============================================================================
// WIRE TYPES
// ============================================================================

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReadinessWire {
    /// `ready` or `not_configured`.
    state: &'static str,
    reason: Option<String>,
    /// Non-blocking notes: the film cannot be delivered, but planning and
    /// generation still work.
    warnings: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RatioWire {
    id: String,
    label: String,
}

/// One generation model the studio can submit.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ModelTierWire {
    id: String,
    label: String,
    note: String,
    /// The tier this process will actually submit unless the operator
    /// overrode it with `MILO_VIDEO_MODEL`.
    selected: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CapabilitiesWire {
    model_id: String,
    /// The generation models the surface may offer here. The chat in
    /// MYLO Studios picks from THESE, not from the coding catalogue.
    models: Vec<ModelTierWire>,
    /// The longest brief the core will keep.
    ///
    /// The window's textarea limit is set from this. It used to be a
    /// number of its own - 8000 - while the core clips at 4000, so half of
    /// what a user typed was discarded silently and the film was made from
    /// a different prompt than the one on screen.
    max_brief_chars: usize,
    aspect_ratios: Vec<RatioWire>,
    resolutions: Vec<String>,
    supports_audio: bool,
    audio_unsupported_reason: Option<String>,
    audio_note: String,
    min_duration_secs: u32,
    max_duration_secs: u32,
    max_reference_images: usize,
    /// Whether reference media can actually be DELIVERED to the configured
    /// reseller.
    ///
    /// `max_reference_images` is a MODEL capability; this is a delivery
    /// capability. Showing the first without the second advertises a
    /// feature that the request path refuses, which is the same lie in a
    /// nicer place.
    reference_media_ready: bool,
    /// Why it cannot be delivered. Empty when `reference_media_ready`.
    reference_media_reason: String,
    source_url: String,
    disclosure: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HelpWire {
    label: String,
    help: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StageWire {
    id: &'static str,
    label: &'static str,
    help: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSummaryWire {
    id: i64,
    title: String,
    logline: String,
    stage: &'static str,
    stage_label: &'static str,
    run_state: &'static str,
    run_state_label: &'static str,
    autonomy: String,
    shots_total: u32,
    shots_done: u32,
    spent_micros: i64,
    budget_ceiling_micros: i64,
    remaining_micros: i64,
    updated_at: i64,
    blocked_reason: Option<String>,
    error_message: Option<String>,
    live: bool,
    /// When the production was archived, if it was.
    ///
    /// The browser needs this to tell an archived production from a live
    /// one - and to offer the way back. A production you cannot ask for
    /// again is a production you have lost.
    archived_at: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewWire {
    readiness: ReadinessWire,
    capabilities: CapabilitiesWire,
    autonomy_help: Vec<(String, HelpWire)>,
    stages: Vec<StageWire>,
    projects: Vec<ProjectSummaryWire>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectWire {
    id: i64,
    title: String,
    brief: String,
    logline: String,
    synopsis: String,
    genre: String,
    tone: String,

    stage: &'static str,
    stage_label: &'static str,
    run_state: &'static str,
    run_state_label: &'static str,
    stage_detail: String,
    bible_version: u32,

    created_at: i64,
    updated_at: i64,

    // --- settings ---
    autonomy: String,
    aspect_ratio: String,
    resolution: String,
    target_duration_secs: u32,
    generate_audio: bool,
    frame_rate: u32,
    budget_ceiling_micros: i64,
    max_concurrent_jobs: u32,
    max_retries_per_shot: u32,
    max_revision_rounds: u32,

    // --- money ---
    spent_micros: i64,
    held_micros: i64,
    remaining_micros: i64,
    wallet_available_micros: i64,
    estimated_micros: i64,

    // --- counts ---
    scene_count: u32,
    shots_total: u32,
    shots_done: u32,
    shots_approved: u32,
    shots_running: u32,
    shots_failed: u32,
    shots_review: u32,

    // --- gates ---
    can_run: bool,
    can_export: bool,
    /// Why the export cannot happen yet. The export's OWN reason - the
    /// production's `blocked_reason` is a different problem and does not
    /// belong on the export button.
    export_blocked_reason: Option<String>,
    needs_approval: bool,
    pending_approval_micros: Option<i64>,
    // Two sentences, deliberately distinct.
    //
    //   `blocked_reason` is what the UI shows in the blocked banner: a
    //   human sentence, with a default when the driver stopped without
    //   recording why.
    //   `error_message` is the RAW failure, absent when nothing failed.
    //
    // Collapsing them loses the difference between "stopped, and here is
    // why" and "stopped, and nobody wrote down a reason" - which is the
    // difference between a bug report and a shrug. The Studio window
    // reads `errorMessage`; without this field it rendered `undefined`
    // into the timeline for every production.
    blocked_reason: Option<String>,
    error_message: Option<String>,
    plan_approved: bool,
    delivery_approved: bool,
    render_verified: bool,
    output_path: Option<String>,

    // --- documents ---
    scenes: Vec<SceneWire>,
    shots: Vec<ShotWire>,
    /// Serialised as `activity`, which is the name the window reads (in the
    /// overview counter, the Protokoll station and the station index).
    /// This field was `agent_runs`, which serialised as `agentRuns` - a
    /// name no front-end code references. The audit trail therefore never
    /// arrived and the log station read "no entries" forever, which is the
    /// worst failure an audit surface can have: it looked correct and it
    /// was empty.
    activity: Vec<ActivityWire>,
    stages: Vec<StageWire>,
    edit: Option<EditWire>,
    characters: Vec<NamedWire>,
    locations: Vec<NamedWire>,
    toolchain_ready: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NamedWire {
    key: String,
    name: String,
    description: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SceneWire {
    id: i64,
    key: String,
    title: String,
    synopsis: String,
    location: String,
    time_of_day: String,
    mood: String,
    purpose: String,
    duration_secs: u32,
    shots: Vec<ShotWire>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShotWire {
    id: i64,
    scene_id: i64,
    ordinal: u32,
    shot_key: String,
    state: &'static str,
    state_label: &'static str,
    purpose: String,
    prompt: String,
    duration_secs: u32,
    framing: String,
    lighting: String,
    audio_intent: String,
    bible_version: u32,
    quoted_micros: i64,
    charged_micros: i64,
    job_id: Option<i64>,
    asset_id: Option<i64>,
    /// `null` when the provider reported no percentage. The window draws an
    /// indeterminate bar for `null` rather than a made-up number.
    progress: Option<i64>,
    qa_state: String,
    qa_label: String,
    attempts: u32,
    locked: bool,
    approved: bool,
    can_regenerate: bool,
    /// The backend's own reason when a shot cannot be regenerated. The
    /// window shows this text; it does not compose a reason of its own.
    can_regenerate_reason: Option<String>,
    error_message: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ActivityWire {
    at: i64,
    kind: String,
    detail: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EditWire {
    state: String,
    state_label: String,
    clip_count: u32,
    duration_secs: f64,
    output_bytes: Option<i64>,
    output_path: Option<String>,
    created_at: i64,
    error_message: Option<String>,
    verified: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanWire {
    logline: String,
    genre: String,
    tone: String,
    bible_version: u32,
    scenes: Vec<PlanSceneWire>,
    shots: Vec<PlanShotWire>,
    open_questions: Vec<String>,
    estimated_micros: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanSceneWire {
    key: String,
    title: String,
    synopsis: String,
    duration_secs: u32,
    shot_count: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlanShotWire {
    key: String,
    scene_key: String,
    duration_secs: u32,
    purpose: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanResultWire {
    plan: Option<PlanWire>,
    issues: Vec<IssueWire>,
    reason: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct IssueWire {
    message: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdWire {
    id: i64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportWire {
    ok: bool,
    output_path: String,
    output_bytes: i64,
    duration_secs: f64,
    reason: Option<String>,
    findings: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetBytesWire {
    base64: String,
    mime: String,
    byte_size: i64,
}

// ============================================================================
// ARGS
// ============================================================================

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectArgs {
    project_id: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewArgs {
    #[serde(default)]
    title: String,
    brief: String,
    #[serde(default)]
    autonomy: Option<String>,
    #[serde(default)]
    target_duration_secs: Option<u32>,
    #[serde(default)]
    aspect_ratio: Option<String>,
    #[serde(default)]
    resolution: Option<String>,
    #[serde(default)]
    budget_micros: Option<i64>,
    #[serde(default)]
    max_concurrent_jobs: Option<u32>,
    #[serde(default)]
    max_retries_per_shot: Option<u32>,
    #[serde(default)]
    max_revision_rounds: Option<u32>,
    #[serde(default)]
    generate_audio: Option<bool>,
}

/// A settings patch. Every field optional; `None` means "leave alone".
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SettingsArgs {
    project_id: i64,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    brief: Option<String>,
    #[serde(default)]
    autonomy: Option<String>,
    #[serde(default)]
    target_duration_secs: Option<u32>,
    #[serde(default)]
    aspect_ratio: Option<String>,
    #[serde(default)]
    resolution: Option<String>,
    #[serde(default)]
    budget_micros: Option<i64>,
    #[serde(default)]
    max_concurrent_jobs: Option<u32>,
    #[serde(default)]
    max_retries_per_shot: Option<u32>,
    #[serde(default)]
    max_revision_rounds: Option<u32>,
    #[serde(default)]
    generate_audio: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanArgs {
    project_id: i64,
    /// Discard a previously persisted plan and plan from scratch. Used by
    /// "Neu planen"; the default reuses the document the user already saw.
    #[serde(default)]
    regenerate: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlArgs {
    project_id: i64,
    action: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShotArgs {
    project_id: i64,
    shot_id: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShotDecisionArgs {
    project_id: i64,
    shot_id: i64,
    decision: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShotLockArgs {
    project_id: i64,
    shot_id: i64,
    locked: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetArgs {
    asset_id: i64,
}

// ============================================================================
// COMMANDS — OVERVIEW
// ============================================================================

/// Everything the window needs on open, in one call.
#[tauri::command]
pub async fn milo_studio_overview(state: State<'_, AppState>) -> Result<OverviewWire, String> {
    let session = studio_session(&state).await?;
    let core = milo_studio::overview(&session)
        .await
        .map_err(err("Milo-Studios-Übersicht"))?;

    let caps = &core.capabilities;
    let blockers = core.readiness.blockers();

    Ok(OverviewWire {
        readiness: ReadinessWire {
            state: if core.readiness.can_start() {
                "ready"
            } else {
                "not_configured"
            },
            reason: (!blockers.is_empty()).then(|| blockers.join(" ")),
            warnings: core.readiness.warnings(),
        },
        capabilities: CapabilitiesWire {
            model_id: caps.model_id.clone(),
            models: video_studio::capabilities::MODEL_TIERS
                .iter()
                .map(|(id, label, note)| ModelTierWire {
                    id: (*id).to_string(),
                    label: (*label).to_string(),
                    note: (*note).to_string(),
                    selected: *id == caps.model_id,
                })
                .collect(),
            max_brief_chars: milo_studio::domain::MAX_BRIEF_CHARS,
            aspect_ratios: caps
                .aspect_ratios
                .iter()
                .map(|r| RatioWire {
                    id: r.as_wire(),
                    label: r.label(),
                })
                .collect(),
            resolutions: caps
                .resolutions
                .iter()
                .map(|r| r.as_wire().to_string())
                .collect(),
            supports_audio: caps.supports_generate_audio,
            audio_unsupported_reason: (!caps.supports_generate_audio)
                .then(|| "Dieses Modell erzeugt keinen Ton.".to_string()),
            // The note follows the capability flag. A hardcoded "audio is
            // included" on a silent model is the window promising something
            // the clip cannot contain.
            audio_note: if caps.supports_generate_audio {
                "Der Ton entsteht im Modell und wird mit dem Clip geliefert.".into()
            } else {
                "Dieses Modell erzeugt keinen Ton; der Clip kommt stumm.".into()
            },
            min_duration_secs: caps.min_duration_secs,
            max_duration_secs: caps.max_duration_secs,
            max_reference_images: caps.max_reference_images,
            reference_media_ready: caps.reference_media_ready,
            reference_media_reason: caps.reference_media_reason.clone(),
            source_url: caps.source_url.clone(),
            disclosure: core.disclosure.clone(),
        },
        autonomy_help: Autonomy::ALL
            .iter()
            .map(|a| {
                (
                    a.wire().to_string(),
                    HelpWire {
                        label: a.label().to_string(),
                        help: a.description().to_string(),
                    },
                )
            })
            .collect(),
        stages: stage_wires(),
        projects: core.projects.iter().map(summary_wire).collect(),
    })
}

/// One production, as the project browser draws it.
///
/// Shared by the overview and by the archived list, so a row cannot mean
/// one thing in the browser and another in the archive.
fn summary_wire(p: &milo_studio::domain::ProductionSummary) -> ProjectSummaryWire {
    ProjectSummaryWire {
        id: p.id,
        title: p.title.clone(),
        logline: p.logline.clone(),
        stage: p.stage.wire(),
        stage_label: p.stage.label(),
        run_state: p.status.wire(),
        run_state_label: run_state_label(p.status),
        autonomy: p.autonomy.wire().to_string(),
        shots_total: p.shots_total,
        shots_done: p.shots_done,
        spent_micros: p.spent_micros_eur,
        budget_ceiling_micros: p.budget_micros_eur,
        remaining_micros: (p.budget_micros_eur - p.spent_micros_eur).max(0),
        updated_at: p.updated_at,
        blocked_reason: if p.status == RunStatus::Blocked {
            Some(
                p.error_message
                    .clone()
                    .unwrap_or_else(|| "Die Produktion ist gestoppt.".into()),
            )
        } else {
            None
        },
        error_message: p.error_message.clone(),
        live: p.live,
        archived_at: p.archived_at,
    }
}

/// The archived productions.
///
/// Archiving takes a production out of the list, so the list needs a way
/// to give it back - otherwise "I do not want this one right now" and
/// "I have lost it" are the same action.
#[tauri::command]
pub async fn milo_studio_projects_archived(
    state: State<'_, AppState>,
) -> Result<Vec<ProjectSummaryWire>, String> {
    let session = studio_session(&state).await?;
    let all = milo_studio::engine::archived_summaries(&session)
        .await
        .map_err(err("Archiv"))?;
    Ok(all.iter().map(summary_wire).collect())
}

// ============================================================================
// COMMANDS — PROJECT LIFECYCLE
// ============================================================================

#[tauri::command]
pub async fn milo_studio_project_get(
    app: AppHandle,
    state: State<'_, AppState>,
    args: ProjectArgs,
) -> Result<ProjectWire, String> {
    let session = studio_session(&state).await?;
    let view = milo_studio::view(&session, args.project_id)
        .await
        .map_err(err("Produktion konnte nicht geladen werden"))?;
    notify(&app, args.project_id);
    Ok(project_wire(&session, &view).await)
}

#[tauri::command]
pub async fn milo_studio_project_new(
    app: AppHandle,
    state: State<'_, AppState>,
    args: NewArgs,
) -> Result<IdWire, String> {
    let session = studio_session(&state).await?;
    let caps = session.capabilities();

    let title = if args.title.trim().is_empty() {
        derive_title(&args.brief)
    } else {
        args.title.trim().to_string()
    };

    // Refuse an unknown level instead of guessing one.
    //
    // This used to be `and_then(Autonomy::parse).unwrap_or(Supervised)`,
    // and the new-production dialog's default was `manual` — a word the
    // core has never had a variant for. So the most conservative choice
    // in the dialog ("nothing runs by itself") silently created the
    // SECOND-MOST autonomous production, which renders and spends
    // unattended. A mistake here is not cosmetic: `Supervised` authorises
    // paid generations. Omitting the field still defaults, because that is
    // an API caller saying "no preference", not a user saying "manual".
    let autonomy = match args.autonomy.as_deref() {
        None => Autonomy::Supervised,
        Some(raw) => Autonomy::parse(raw).ok_or_else(|| {
            format!(
                "Unbekannte Autonomie-Stufe \"{raw}\". Erlaubt sind: guided, supervised, autonomous."
            )
        })?,
    };

    let config = ProductionConfig {
        autonomy,
        target_duration_secs: args.target_duration_secs.unwrap_or(60),
        aspect_ratio: args
            .aspect_ratio
            .unwrap_or_else(|| caps.default_aspect_ratio.as_wire()),
        resolution: args
            .resolution
            // `as_wire` hands back a borrowed &'static str; the wire
            // field owns a String. Without the conversion this does not
            // compile, and the borrow does not outlive the call either.
            .unwrap_or_else(|| caps.default_resolution.as_wire().to_string()),
        budget_micros_eur: args.budget_micros.unwrap_or(1_000_000),
        max_concurrency: args.max_concurrent_jobs.unwrap_or(2),
        // Zero retries would mean "try exactly once", which the core
        // treats as invalid. One retry is the smallest honest setting.
        max_attempts_per_shot: args.max_retries_per_shot.unwrap_or(1).max(1),
        max_revision_rounds: args.max_revision_rounds.unwrap_or(2),
        generate_audio: args.generate_audio.unwrap_or(true),
        ..ProductionConfig::default()
    }
    .clamped(&caps);

    let view = milo_studio::create(
        &session,
        milo_studio::NewProduction {
            title,
            brief: args.brief,
            config,
        },
    )
    .await
    .map_err(err("Produktion konnte nicht angelegt werden"))?;

    notify(&app, view.id);
    Ok(IdWire { id: view.id })
}

/// Produce a plan and price it before anything is rendered.
///
/// The generated plan is persisted, so the driver reuses the exact film the
/// user was shown instead of paying the planning model a second time and
/// possibly producing a different one. Rendering still does not start here;
/// `milo_studio_plan_apply` is the accepting click.
#[tauri::command]
pub async fn milo_studio_plan(
    state: State<'_, AppState>,
    args: PlanArgs,
) -> Result<PlanResultWire, String> {
    let session = studio_session(&state).await?;
    let project = session
        .store
        .require_project(STUDIO_OWNER, args.project_id, &session.video.vault)
        .await
        .map_err(err("Produktion"))?;
    // A halted production is resumable, and "Neu planen" is allowed to
    // replace its plan (it invalidates the old storyboard below). Only a
    // finished film and a live run are off limits: the first would lose a
    // delivered cut, the second would mutate documents under the driver.
    if project.stage == Stage::Complete {
        return Err("Diese Produktion ist bereits abgeschlossen.".into());
    }
    if session.is_running(args.project_id).await {
        return Err("Diese Produktion läuft gerade. Bitte zuerst anhalten.".into());
    }

    let caps = session.capabilities();
    let config = project.config.clamped(&caps);
    let issues: Vec<IssueWire> = config
        .validate(&caps)
        .into_iter()
        .map(|i| IssueWire {
            message: i.display(),
        })
        .collect();

    let Some(planner) = session.llm.clone() else {
        return Ok(PlanResultWire {
            plan: None,
            issues,
            reason: Some(milo_studio::director::AgentError::NoModel.message()),
        });
    };

    let creative = milo_studio::director::CreativeContext::new(
        &project.title,
        &project.brief,
        &config,
        &planner.model_label(),
    );

    // Same ledger as the video side and the chat. These two calls run in the
    // IPC command rather than in the driver, so the meter is built here —
    // but it is the SAME `CreativeMeter`, because a plan that was free when
    // the user pressed "Produzieren" and metered when the driver ran it
    // would be two different accounts for one decision.
    let meter = milo_studio::director::CreativeMeter::new(
        &session.video.credits_dir,
        args.project_id,
        "plan",
    );

    let plan = match if args.regenerate {
        None
    } else {
        project
            .plan
            .clone()
            .filter(milo_studio::ProductionPlan::is_usable)
    } {
        Some(p) => p,
        None => match milo_studio::director::plan(planner, &creative, &caps, Some(&meter)).await {
            Ok(p) => p,
            Err(e) => {
                return Ok(PlanResultWire {
                    plan: None,
                    issues,
                    reason: Some(e.message()),
                })
            }
        },
    };

    // One representative shot per scene, priced with the SAME function the
    // submission path uses. `shots_for_duration` is the core's own
    // arithmetic, so the preview count and the real count cannot differ.
    let shot_count = plan.scenes.iter().fold(0u32, |acc, s| {
        acc + milo_studio::promptc::shots_for_duration(
            s.duration_secs,
            config.shot_duration_secs,
            config.max_shots.saturating_sub(acc),
        )
    });

    // The preview's shot list, scene by scene, in the same arithmetic the
    // storyboard stage will use. `key`s are `S01.S01` exactly as the
    // engine will assign them, so a user comparing the plan against the
    // finished storyboard sees the same addresses in both.
    let mut plan_shots: Vec<PlanShotWire> = Vec::new();
    for scene in &plan.scenes {
        let n = milo_studio::promptc::shots_for_duration(
            scene.duration_secs,
            config.shot_duration_secs,
            config.max_shots.saturating_sub(count_u32(plan_shots.len())),
        );
        for i in 1..=n {
            plan_shots.push(PlanShotWire {
                key: format!("{}.S{:02}", scene.key, i),
                scene_key: scene.key.clone(),
                duration_secs: config.shot_duration_secs,
                purpose: tidy(&scene.purpose, 200),
            });
        }
    }

    let probe = video_studio::GenerationRequest {
        prompt: format!("{} {}", project.title, project.brief),
        duration_secs: config.shot_duration_secs,
        resolution: video_studio::Resolution::parse(&config.resolution)
            .unwrap_or(caps.default_resolution),
        aspect_ratio: video_studio::AspectRatio::parse(&config.aspect_ratio)
            .unwrap_or(caps.default_aspect_ratio),
        generate_audio: config.generate_audio,
        return_last_frame: false,
        seed: None,
        start_image_asset: None,
        end_image_asset: None,
        reference_image_assets: Vec::new(),
    };
    let per_shot = match milo_studio::engine::quote_request(&session, &probe).await {
        Ok(q) => i64::try_from(q.customer_micros_eur).unwrap_or(i64::MAX),
        Err(e) => {
            return Ok(PlanResultWire {
                plan: None,
                issues,
                reason: Some(format!(
                    "Der Plan wurde erstellt, kann aber nicht bepreist werden: {e}"
                )),
            })
        }
    };
    let estimated = per_shot.saturating_mul(i64::from(shot_count));

    // Persist the plan we are about to show. `milo_studio_plan_apply` then
    // writes the bible and starts the driver from this document, and a later
    // "Produzieren" reuses it rather than charging the planning model again.
    //
    // A regenerated plan invalidates everything that was derived from the old
    // one. The storyboard stage treats existing shots as a resume and would
    // otherwise keep a cast built for a film that no longer exists; the bible
    // would likewise be reused by "übernehmen". The old documents are only
    // dropped AFTER the new plan was produced, so a model failure leaves the
    // previous film intact.
    if issues.is_empty() {
        if args.regenerate && (project.plan.is_some() || project.bible.is_some()) {
            session
                .store
                .invalidate_downstream(STUDIO_OWNER, args.project_id)
                .await
                .map_err(err("Zurücksetzen"))?;
        }
        session
            .store
            .set_plan(
                STUDIO_OWNER,
                args.project_id,
                &plan,
                Stage::Planning,
                RunStatus::Idle,
                &format!(
                    "Plan mit {} Szenen erstellt; wartet auf die Freigabe.",
                    plan.scenes.len()
                ),
                &session.video.vault,
            )
            .await
            .map_err(err("Plan"))?;
    }

    Ok(PlanResultWire {
        plan: Some(PlanWire {
            logline: plan.logline.clone(),
            genre: config.genre.clone(),
            tone: plan.tone.clone(),
            // Regeneration invalidates the old bible along with the plan,
            // so reporting the stored version would name a document that
            // was just deleted. The new bible is written on "übernehmen".
            bible_version: if args.regenerate {
                0
            } else {
                project.bible_version
            },
            scenes: plan
                .scenes
                .iter()
                .map(|s| {
                    let n = milo_studio::promptc::shots_for_duration(
                        s.duration_secs,
                        config.shot_duration_secs,
                        milo_studio::domain::MAX_SHOTS_PER_SCENE,
                    );
                    PlanSceneWire {
                        key: s.key.clone(),
                        title: s.title.clone(),
                        synopsis: s.synopsis.clone(),
                        duration_secs: s.duration_secs,
                        shot_count: n,
                    }
                })
                .collect(),
            shots: plan_shots,
            open_questions: plan.beats.clone(),
            estimated_micros: estimated,
        }),
        issues,
        reason: None,
    })
}

/// Persist a plan the user has just reviewed.
///
/// Writes the plan, the production bible and the scenes, then hands the
/// production to the driver. The user pressed "übernehmen", which is a
/// request to ACT, not to prepare.
#[tauri::command]
pub async fn milo_studio_plan_apply(
    app: AppHandle,
    state: State<'_, AppState>,
    args: ProjectArgs,
) -> Result<ProjectWire, String> {
    let session = studio_session(&state).await?;
    let runtime = Arc::clone(&state.studio_runtime);
    let vault = session.video.vault.clone();

    let project = session
        .store
        .require_project(STUDIO_OWNER, args.project_id, &vault)
        .await
        .map_err(err("Produktion"))?;

    // Accepting a plan is a pre-production act. Applying one to a running
    // production (or one that already has shots) would replace the scenes
    // under work that may already be paid for, so it is refused here as well
    // as being unreachable in the window.
    if project.status == RunStatus::Running
        || !matches!(project.stage, Stage::Intake | Stage::Planning)
    {
        return Err(
            "Diese Produktion hat bereits begonnen. Ein neuer Plan kann nur vor dem \
             ersten Render übernommen werden."
                .into(),
        );
    }

    let caps = session.capabilities();
    let config = project.config.clamped(&caps);

    let planner = session
        .llm
        .clone()
        .ok_or_else(|| milo_studio::director::AgentError::NoModel.message())?;

    let creative = milo_studio::director::CreativeContext::new(
        &project.title,
        &project.brief,
        &config,
        &planner.model_label(),
    );

    // Metered, like every other creative call — see the note in
    // `milo_studio_plan`. `plan` and `bible` share one meter deliberately:
    // they are one decision, and two holds for one decision would show up
    // as two ledger entries a user has to reconcile.
    let meter = milo_studio::director::CreativeMeter::new(
        &session.video.credits_dir,
        args.project_id,
        "plan_apply",
    );

    // Reuse the plan the user was just shown and priced. Regenerating it here
    // was both a second charge for one decision and a way for "übernehmen" to
    // accept a film different from the one on screen.
    let plan = match project
        .plan
        .clone()
        .filter(milo_studio::ProductionPlan::is_usable)
    {
        Some(p) => p,
        None => {
            let p = milo_studio::director::plan(planner.clone(), &creative, &caps, Some(&meter))
                .await
                .map_err(|e| e.message())?;
            session
                .store
                .set_plan(
                    STUDIO_OWNER,
                    args.project_id,
                    &p,
                    Stage::Planning,
                    RunStatus::Idle,
                    "Plan erstellt; wartet auf die Übernahme.",
                    &vault,
                )
                .await
                .map_err(err("Plan"))?;
            p
        }
    };

    let bible = match project.bible.clone() {
        Some(b) if !b.characters.is_empty() || !b.locations.is_empty() => b,
        _ => milo_studio::director::bible(planner, &creative, &plan, &caps, Some(&meter))
            .await
            .map_err(|e| e.message())?,
    };

    session
        .store
        .replace_scenes(STUDIO_OWNER, args.project_id, &plan.scenes, &vault)
        .await
        .map_err(err("Szenen"))?;

    let detail = format!(
        "{} Szenen, {} Figuren, {} Orte.",
        plan.scenes.len(),
        bible.characters.len(),
        bible.locations.len()
    );
    session
        .store
        .set_bible(
            STUDIO_OWNER,
            args.project_id,
            &bible,
            Stage::Planning,
            RunStatus::Idle,
            &detail,
            &vault,
        )
        .await
        .map_err(err("Production Bible"))?;

    let _ = milo_studio::start(&session, runtime, args.project_id).await;

    let view = milo_studio::view(&session, args.project_id)
        .await
        .map_err(err("Produktion"))?;
    notify(&app, args.project_id);
    Ok(project_wire(&session, &view).await)
}

// ============================================================================
// COMMANDS — CONTROL
// ============================================================================

/// `resume`, `pause`, `stop` or `approve`.
///
/// Four verbs, four behaviours, one place. Every one leaves the production
/// resumable: a stopped run keeps every shot it already has, because a
/// shot is a row, not a value held in a loop.
#[tauri::command]
pub async fn milo_studio_control(
    app: AppHandle,
    state: State<'_, AppState>,
    args: ControlArgs,
) -> Result<ProjectWire, String> {
    let session = studio_session(&state).await?;
    let runtime = Arc::clone(&state.studio_runtime);

    match args.action.as_str() {
        "resume" | "start" => {
            let _ = milo_studio::start(&session, Arc::clone(&runtime), args.project_id)
                .await
                .map_err(err("Produktion konnte nicht gestartet werden"))?;
        }
        "pause" | "stop" => {
            let _ = milo_studio::stop(&runtime, args.project_id).await;
            // Give the driver a moment to observe the stop flag and write
            // its checkpoint, so the window does not show "läuft" for a
            // production that has already parked.
            tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        }
        "approve" => {
            let view = milo_studio::view(&session, args.project_id)
                .await
                .map_err(err("Produktion"))?;
            if view.stage == Stage::Delivering && !view.delivery_approved {
                milo_studio::approve(
                    &session,
                    args.project_id,
                    Some(view.plan_approved),
                    Some(true),
                )
                .await
                .map_err(err("Freigabe"))?;
            } else {
                milo_studio::approve(&session, args.project_id, Some(true), None)
                    .await
                    .map_err(err("Freigabe"))?;
            }
            // Approval is a PERMISSION, not an instruction: it opens the
            // gate and lets the driver advance on its next tick.
            let _ = milo_studio::start(&session, Arc::clone(&runtime), args.project_id)
                .await
                .map_err(err("Produktion konnte nicht gestartet werden"))?;
        }
        other => {
            return Err(format!(
                "Unbekannter Befehl \"{other}\". Erlaubt sind: resume, pause, stop, approve."
            ))
        }
    }

    let view = milo_studio::view(&session, args.project_id)
        .await
        .map_err(err("Produktion"))?;
    notify(&app, args.project_id);
    Ok(project_wire(&session, &view).await)
}

// ============================================================================
// COMMANDS — SHOTS
// ============================================================================

/// `approve` or `reject` one shot.
#[tauri::command]
pub async fn milo_studio_shot_decide(
    app: AppHandle,
    state: State<'_, AppState>,
    args: ShotDecisionArgs,
) -> Result<ProjectWire, String> {
    let session = studio_session(&state).await?;

    let shot = owned_shot(&session, args.project_id, args.shot_id).await?;
    // Same race as `regenerate_shot`: a human verdict written while the
    // review of the same shot is in flight can be overwritten by the review's
    // stale snapshot. Decisions are a paused-production action. The registry,
    // not the row (which survives a crash and still says `Running`), is the
    // proof that a review is actually in flight.
    if session.is_running(args.project_id).await {
        return Err(
            "Die Produktion läuft gerade. Bitte zuerst anhalten, dann die Einstellung entscheiden."
                .into(),
        );
    }

    match args.decision.as_str() {
        "approve" => {
            // A shot without a clip is not a shot the user has seen. The
            // engine only auto-approves Ready shots; a manual override of a
            // failed QA verdict is legitimate, but approving an absence is
            // not — the cut would name a file that does not exist.
            if shot.asset_id.is_none() {
                return Err(
                    "Diese Einstellung hat noch keinen Clip. Nur ein gerenderter Clip kann \
                     freigegeben werden."
                        .into(),
                );
            }
            // Approving also LOCKS. An approved shot a background run may
            // still replace is not approved.
            session
                .store
                .set_shot_state(STUDIO_OWNER, args.shot_id, ShotState::Approved)
                .await
                .map_err(err("Freigabe"))?;
            session
                .store
                .set_shot_locked(STUDIO_OWNER, args.shot_id, true)
                .await
                .map_err(err("Sperre"))?;
        }
        "reject" => {
            session
                .store
                .set_shot_state(STUDIO_OWNER, args.shot_id, ShotState::Rejected)
                .await
                .map_err(err("Verwurf"))?;
            session
                .store
                .set_shot_locked(STUDIO_OWNER, args.shot_id, false)
                .await
                .map_err(err("Sperre aufgehoben"))?;
        }
        other => {
            return Err(format!(
                "Unbekannte Entscheidung \"{other}\". Erlaubt sind: approve, reject."
            ))
        }
    }

    session
        .store
        .log(
            STUDIO_OWNER,
            args.project_id,
            "shot_decision",
            &format!("{}: {}", shot.spec.shot_key, args.decision),
        )
        .await;

    let view = milo_studio::view(&session, args.project_id)
        .await
        .map_err(err("Produktion"))?;
    notify(&app, args.project_id);
    Ok(project_wire(&session, &view).await)
}

#[tauri::command]
pub async fn milo_studio_shot_lock(
    app: AppHandle,
    state: State<'_, AppState>,
    args: ShotLockArgs,
) -> Result<ProjectWire, String> {
    let session = studio_session(&state).await?;
    owned_shot(&session, args.project_id, args.shot_id).await?;
    milo_studio::lock_shot(&session, args.project_id, args.shot_id, args.locked)
        .await
        .map_err(err("Sperre"))?;
    let view = milo_studio::view(&session, args.project_id)
        .await
        .map_err(err("Produktion"))?;
    notify(&app, args.project_id);
    Ok(project_wire(&session, &view).await)
}

/// Re-render exactly one shot. Every other shot is untouched.
///
/// This is the property that makes a long production affordable to
/// iterate on: one wrong clip costs one clip.
#[tauri::command]
pub async fn milo_studio_shot_regenerate(
    app: AppHandle,
    state: State<'_, AppState>,
    args: ShotArgs,
) -> Result<ProjectWire, String> {
    let session = studio_session(&state).await?;
    owned_shot(&session, args.project_id, args.shot_id).await?;

    milo_studio::regenerate_shot(
        &session,
        args.project_id,
        args.shot_id,
        Some("Von Hand neu erzeugt.".into()),
    )
    .await
    .map_err(err("Neu erzeugen"))?;

    let _ = milo_studio::start(&session, Arc::clone(&state.studio_runtime), args.project_id).await;

    let view = milo_studio::view(&session, args.project_id)
        .await
        .map_err(err("Produktion"))?;
    notify(&app, args.project_id);
    Ok(project_wire(&session, &view).await)
}

/// Read one shot, proving it belongs to `project_id`.
///
/// The two ids come from the same UI, so a mismatch is a bug or a probe.
/// Answering "not found" rather than acting on it is the safe read, and it
/// is the same collapse the store itself uses for a row that belongs to
/// another account.
async fn owned_shot(
    session: &StudioSession,
    project_id: i64,
    shot_id: i64,
) -> Result<milo_studio::StudioShot, String> {
    let shot = session
        .store
        .get_shot(STUDIO_OWNER, shot_id, &session.video.vault)
        .await
        .map_err(err("Einstellung"))?
        .ok_or("Diese Einstellung existiert nicht.")?;
    if shot.project_id != project_id {
        return Err("Diese Einstellung gehört nicht zu dieser Produktion.".into());
    }
    Ok(shot)
}

// ============================================================================
// COMMANDS — SETTINGS
// ============================================================================

/// Apply a settings patch.
#[tauri::command]
pub async fn milo_studio_project_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    args: SettingsArgs,
) -> Result<ProjectWire, String> {
    let session = studio_session(&state).await?;
    let caps = session.capabilities();
    let view = milo_studio::view(&session, args.project_id)
        .await
        .map_err(err("Produktion"))?;

    let mut config = view.config.clone();
    if let Some(a) = &args.autonomy {
        config.autonomy =
            Autonomy::parse(a).ok_or_else(|| format!("Unbekannte Autonomie-Stufe \"{a}\"."))?;
    }
    if let Some(v) = args.target_duration_secs {
        config.target_duration_secs = v;
    }
    if let Some(v) = args.aspect_ratio {
        config.aspect_ratio = v;
    }
    if let Some(v) = args.resolution {
        config.resolution = v;
    }
    if let Some(v) = args.budget_micros {
        config.budget_micros_eur = v;
    }
    if let Some(v) = args.max_concurrent_jobs {
        config.max_concurrency = v;
    }
    if let Some(v) = args.max_retries_per_shot {
        config.max_attempts_per_shot = v.max(1);
    }
    if let Some(v) = args.max_revision_rounds {
        config.max_revision_rounds = v;
    }
    if let Some(v) = args.generate_audio {
        config.generate_audio = v;
    }
    let config = config.clamped(&caps);

    // Only a change of INTENT invalidates the work. Moving a budget, a
    // concurrency slider or the autonomy level does not: autonomy is a run
    // policy, re-derived into `approval` by `clamped`, and it does not make
    // the screenplay a different screenplay. Treating it as intent wiped the
    // storyboard whenever the user switched modes.
    let intent_changed = args.brief.is_some();
    if intent_changed {
        milo_studio::rebrief(
            &session,
            args.project_id,
            args.title.clone(),
            args.brief.clone(),
            Some(config),
        )
        .await
        .map_err(err("Einstellungen"))?;
    } else {
        if let Some(t) = &args.title {
            session
                .store
                .rename_project(STUDIO_OWNER, args.project_id, t, &session.video.vault)
                .await
                .map_err(err("Titel"))?;
        }
        session
            .store
            .update_config(STUDIO_OWNER, args.project_id, &config, &session.video.vault)
            .await
            .map_err(err("Einstellungen"))?;
    }

    let view = milo_studio::view(&session, args.project_id)
        .await
        .map_err(err("Produktion"))?;
    notify(&app, args.project_id);
    Ok(project_wire(&session, &view).await)
}

// ============================================================================
// COMMANDS — EXPORT
// ============================================================================

/// Cut the approved shots into one file and verify it.
///
/// Returns `{ ok: false, reason }` rather than an error when the film
/// cannot be produced, because "no ffmpeg on this machine" is a state the
/// user needs to read, not a crash.
#[tauri::command]
pub async fn milo_studio_export(
    app: AppHandle,
    state: State<'_, AppState>,
    args: ProjectArgs,
) -> Result<ExportWire, String> {
    let session = studio_session(&state).await?;
    let view = milo_studio::view(&session, args.project_id)
        .await
        .map_err(err("Produktion"))?;

    let media_root = session.video.media.root().to_path_buf();
    let planned: Vec<PlannedScene> = view
        .scenes
        .iter()
        .filter(|s| s.id > 0)
        .map(|s| s.scene.clone())
        .collect();

    // Rebuild the manifest from what is approved RIGHT NOW, so the export
    // cannot use a stale cut.
    let likes = approved_shots(&view, &session).await;
    if likes.is_empty() {
        return Ok(ExportWire {
            ok: false,
            output_path: String::new(),
            output_bytes: 0,
            duration_secs: 0.0,
            reason: Some(
                "Es ist keine Einstellung freigegeben. Ohne freigegebene Clips gibt es nichts \
                 zu schneiden."
                    .into(),
            ),
            findings: Vec::new(),
        });
    }

    let (mut manifest, warnings) = match milo_studio::assembly::build_manifest(
        &view.title,
        &view.config.aspect_ratio,
        view.bible.as_ref().map(|b| b.version).unwrap_or(0),
        &planned,
        &likes,
        &media_root,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            return Ok(ExportWire {
                ok: false,
                output_path: String::new(),
                output_bytes: 0,
                duration_secs: 0.0,
                reason: Some(e.message()),
                // No findings, because `warnings` does not exist yet on
                // this path: it is one of the values BOUND BY this very
                // `let (mut manifest, warnings) = match ...` statement,
                // so the arm that produces the error cannot read it.
                // The manifest was never built, so there is nothing to
                // report beyond the reason above.
                findings: Vec::new(),
            });
        }
    };
    manifest.fps = ASSEMBLY_FPS;

    session
        .store
        .set_manifest(
            STUDIO_OWNER,
            args.project_id,
            &manifest,
            &session.video.vault,
        )
        .await
        .map_err(err("Schnittliste"))?;

    let safe: String = view
        .title
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { '-' })
        .take(64)
        .collect();
    let out_path = session
        .data_dir
        .join("renders")
        .join(format!("{}-{}.mp4", args.project_id, safe));
    let scratch = session
        .data_dir
        .join("renders")
        .join(format!(".scratch-{}", args.project_id));

    let result =
        match milo_studio::assembly::render(&manifest, &media_root, &out_path, &scratch).await {
            Ok(o) => {
                let _ = session
                    .store
                    .set_render(STUDIO_OWNER, args.project_id, o.path.as_deref(), o.verified)
                    .await;
                let p = o.probe.clone();
                ExportWire {
                    ok: o.is_delivered(),
                    output_path: o.path.clone().unwrap_or_default(),
                    output_bytes: p.as_ref().map(|x| bytes_i64(x.byte_size)).unwrap_or(0),
                    duration_secs: p.as_ref().map(|x| x.duration_secs).unwrap_or(0.0),
                    reason: o.verification_failure.clone(),
                    findings: warnings,
                }
            }
            Err(e) => ExportWire {
                ok: false,
                output_path: String::new(),
                output_bytes: 0,
                duration_secs: 0.0,
                reason: Some(e.message()),
                findings: warnings,
            },
        };

    let _ = milo_studio::start(&session, Arc::clone(&state.studio_runtime), args.project_id).await;
    notify(&app, args.project_id);
    Ok(result)
}

/// Every approved shot with its measured asset path.
async fn approved_shots(
    view: &ProductionView,
    session: &StudioSession,
) -> Vec<milo_studio::assembly::StudioShotLike> {
    let mut out = Vec::new();
    for shot in view.scenes.iter().flat_map(|s| s.shots.iter()) {
        if shot.state != ShotState::Approved {
            continue;
        }
        let (rel, sha) = match shot.asset_id {
            Some(id) => match session
                .video
                .store
                .get_asset(STUDIO_OWNER, id, &session.video.vault)
                .await
                .unwrap_or(None)
            {
                Some(a) => (Some(a.rel_path), a.sha256),
                None => (None, String::new()),
            },
            None => (None, String::new()),
        };
        out.push(milo_studio::assembly::StudioShotLike {
            shot_key: shot.shot_key.clone(),
            scene_key: shot.scene_key.clone(),
            state: shot.state,
            asset_id: shot.asset_id,
            asset_rel_path: rel,
            sha256: sha,
        });
    }
    out
}

// ============================================================================
// COMMANDS — ASSETS
// ============================================================================

/// Read one asset's bytes for the in-window player.
///
/// Base64 over IPC because the WebView may not be handed a filesystem
/// path. Refused outright for a non-video asset, so a crafted id cannot
/// pull a document into a player element.
#[tauri::command]
pub async fn milo_studio_asset_bytes(
    state: State<'_, AppState>,
    args: AssetArgs,
) -> Result<AssetBytesWire, String> {
    let session = studio_session(&state).await?;
    let asset = session
        .video
        .store
        .get_asset(STUDIO_OWNER, args.asset_id, &session.video.vault)
        .await
        .map_err(err("Datei"))?
        .ok_or("Diese Datei existiert nicht.")?;

    if asset.kind != video_studio::AssetKind::Video {
        return Err("Dieses Objekt ist kein Video.".into());
    }

    let bytes = session
        .video
        .media
        .load(STUDIO_OWNER, &asset.rel_path, &asset.sha256)
        .await
        .map_err(err("Datei lesen"))?;

    Ok(AssetBytesWire {
        base64: base64::engine::general_purpose::STANDARD.encode(&bytes),
        mime: asset.content_type.clone(),
        byte_size: asset.byte_size,
    })
}

// ============================================================================
// COMMANDS — RETIREMENT
// ============================================================================

/// Archive a production. Non-destructive: the screenplay, the bible and
/// the audit trail survive, because "I did not want this one" is not
/// "delete my work on it".
///
/// Refused while a driver owns the production, for the same reason
/// deletion is: the driver reads the project by id, and an archived
/// project is still readable by id. So archiving a running production
/// used to hide it from the list while it kept rendering - spending the
/// user's credits on a film they could no longer see and, because it was
/// gone from the list, could no longer stop.
#[tauri::command]
pub async fn milo_studio_project_archive(
    app: AppHandle,
    state: State<'_, AppState>,
    args: ProjectArgs,
) -> Result<ProjectWire, String> {
    let session = studio_session(&state).await?;
    if state.studio_runtime.is_running(args.project_id).await {
        return Err("Die Produktion läuft gerade. Bitte zuerst anhalten, dann archivieren.".into());
    }
    milo_studio::archive(&session, args.project_id)
        .await
        .map_err(err("Archivieren"))?;
    let view = milo_studio::view(&session, args.project_id)
        .await
        .map_err(err("Produktion"))?;
    notify(&app, args.project_id);
    Ok(project_wire(&session, &view).await)
}

/// Bring an archived production back.
///
/// The other half of `milo_studio_project_archive`. Archiving takes a
/// production out of the list, and a list you cannot get a thing back
/// out of turns "not right now" into "gone" - so the window offers this
/// as the undo, and it has to exist for the undo to be real.
#[tauri::command]
pub async fn milo_studio_project_unarchive(
    app: AppHandle,
    state: State<'_, AppState>,
    args: ProjectArgs,
) -> Result<ProjectWire, String> {
    let session = studio_session(&state).await?;
    milo_studio::unarchive(&session, args.project_id)
        .await
        .map_err(err("Wiederherstellen"))?;
    let view = milo_studio::view(&session, args.project_id)
        .await
        .map_err(err("Produktion"))?;
    notify(&app, args.project_id);
    Ok(project_wire(&session, &view).await)
}

/// Permanent deletion.
///
/// Refused while a driver owns the production and while a render still
/// holds credits: deleting rows out from under a running stage machine
/// produces a film that skips half its shots without saying so.
#[tauri::command]
pub async fn milo_studio_project_delete(
    app: AppHandle,
    state: State<'_, AppState>,
    args: ProjectArgs,
) -> Result<(), String> {
    let session = studio_session(&state).await?;
    if state.studio_runtime.is_running(args.project_id).await {
        return Err("Die Produktion läuft gerade. Bitte zuerst anhalten, dann löschen.".into());
    }

    if let Some(backing) = session
        .store
        .backing_video_project(STUDIO_OWNER, args.project_id)
        .await
        .map_err(err("Produktion"))?
    {
        let jobs = session
            .video
            .store
            .open_jobs(STUDIO_OWNER, &session.video.vault)
            .await
            .unwrap_or_default();
        // Every open job of this production, not the newest page of them.
        //
        // It was `list_jobs(.., 200)` plus a terminal filter, which is a
        // different set from the one `delete_project` checks - that check is
        // an unbounded `COUNT(*)` of non-terminal jobs. So a job past the
        // 200 newest, still running, was never cancelled here and then made
        // the delete refuse with "es laufen noch Renderaufträge": a count of
        // one, after the app had just cancelled zero. The two halves now look
        // at the same rows.
        for j in jobs {
            if j.project_id == backing {
                let _ = session.video.store.cancel_job(STUDIO_OWNER, j.id).await;
            }
        }
    }

    session
        .store
        .delete_project(STUDIO_OWNER, args.project_id)
        .await
        .map_err(err("Löschen"))?;
    notify(&app, args.project_id);
    Ok(())
}

// ============================================================================
// COMMANDS -- WINDOW
// ============================================================================

// ============================================================================
//
// `open_studio_window` is deliberately NOT defined here. `main.rs` owns it
// and registers it, because a Tauri command name may be declared once and
// called once: a second `open_studio_window` in this module would be a
// duplicate the registration could not resolve, and the window would then
// have two implementations to keep in step. The window's label and page
// live there too, in `STUDIO_WINDOW_LABEL` and `STUDIO_WINDOW_URL`, and
// this module deliberately keeps no copy of either.

// ============================================================================
// HELPERS
// ============================================================================

/// Collapse whitespace and clip, matching the core's own text handling.
///
/// Used on anything that comes from the model before it reaches the wire.
/// The window renders `white-space: pre-wrap`, so an unwrapped paragraph
/// of newlines would be shown exactly as the model emitted it.
fn tidy(input: &str, max: usize) -> String {
    let joined = input.split_whitespace().collect::<Vec<_>>().join(" ");
    milo_studio::domain::clip_chars(&joined, max)
}

/// A title the user did not type, derived from their own first sentence.
fn derive_title(brief: &str) -> String {
    let first = brief
        .split(['.', '!', '?', '\n'])
        .map(str::trim)
        .find(|s| !s.is_empty())
        .unwrap_or("");
    let cut: String = first.chars().take(60).collect();
    if cut.trim().is_empty() {
        "Neue Produktion".into()
    } else {
        cut
    }
}

fn stage_wires() -> Vec<StageWire> {
    Stage::PIPELINE
        .iter()
        .map(|s| StageWire {
            id: s.wire(),
            label: s.label(),
            help: s.activity(),
        })
        .collect()
}

fn run_state_label(s: RunStatus) -> &'static str {
    match s {
        RunStatus::Idle => "Bereit",
        RunStatus::Running => "Läuft",
        RunStatus::WaitingApproval => "Wartet auf Freigabe",
        RunStatus::Paused => "Angehalten",
        RunStatus::Done => "Fertig",
        RunStatus::Blocked => "Gestoppt",
    }
}

/// Map the core's shot vocabulary onto the four the window animates.
///
/// The window's `isLive()` knows `queued`, `running`, `submitted` and
/// `processing`. Anything it does not recognise renders as a static card,
/// which is the honest rendering for a shot that is not running.
fn map_shot_state(s: ShotState) -> &'static str {
    match s {
        ShotState::Planned => "planned",
        ShotState::Rendering => "running",
        ShotState::Ready => "review",
        ShotState::Approved => "approved",
        ShotState::Rework => "queued",
        ShotState::Failed => "failed",
        ShotState::Rejected => "rejected",
    }
}

fn shot_wire(
    s: &ShotView,
    config: &ProductionConfig,
    revision_rounds: u32,
    running: bool,
) -> ShotWire {
    let (qa_state, qa_label) = match &s.report {
        None => ("unknown".to_string(), "Ungeprüft".to_string()),
        Some(r) => (r.verdict.wire().to_string(), r.verdict.label().to_string()),
    };
    // The command's own answer to "may this shot be regenerated right now,
    // and if not, why not". `None` means yes.
    let refusal = milo_studio::regeneration_refusal(
        s.locked,
        s.state,
        s.attempts,
        config,
        revision_rounds,
        running,
    );
    ShotWire {
        id: s.id,
        scene_id: s.scene_id,
        ordinal: s.ordinal,
        shot_key: s.shot_key.clone(),
        state: map_shot_state(s.state),
        state_label: s.state.label(),
        purpose: s.spec.purpose.clone(),
        prompt: s.prompt.clone(),
        duration_secs: s.duration_secs,
        framing: s.spec.framing.clone(),
        lighting: s.spec.lighting.clone(),
        audio_intent: s.spec.audio_intent.clone(),
        bible_version: s.bible_version,
        // `cost_micros` is written ONLY when an asset is recorded, so it is
        // the CHARGED figure. A view carries no per-shot quote; reporting the
        // charge as a quote would make a paid shot look merely estimated.
        quoted_micros: 0,
        charged_micros: s.cost_micros_eur,
        job_id: s.video_job_id,
        asset_id: s.asset_id,
        // The provider's own percentage, when it sent one. The job driver
        // writes it on every poll, so this is what the provider last said -
        // not a timer, not a guess. `None` means the provider sent none,
        // and the window draws an indeterminate bar for that.
        progress: s.progress,
        qa_state,
        qa_label,
        attempts: s.attempts,
        locked: s.locked,
        approved: s.state == ShotState::Approved,
        // ONE predicate, shared with the command that does the work
        // (`milo_studio::regenerate_shot`). The window used to carry its own
        // copy of these rules and the two drifted: it GUESSED a reason
        // ("the budget or the retry limit") for every cause, so a locked
        // shot claimed to be about the budget, and it did not know about
        // the revision limit at all - so it offered a button the backend
        // refused. The reason the window shows is now the reason the user
        // would have been given.
        can_regenerate: refusal.is_none(),
        can_regenerate_reason: refusal,
        error_message: s.last_error.clone(),
    }
}

/// Flatten one production into the document the window renders.
async fn project_wire(session: &StudioSession, view: &ProductionView) -> ProjectWire {
    let shots: Vec<ShotView> = view
        .scenes
        .iter()
        .flat_map(|s| s.shots.iter().cloned())
        .collect();

    // The row's `status` survives an app restart; the driver registry does
    // not. A `Running` row with no live driver is an interrupted run, not a
    // live one: reporting it as live disabled the only button that could
    // resume it. `Paused` is what the engine itself writes at a checkpoint,
    // so the window renders the same state it would after a manual pause.
    let live = session.is_running(view.id).await;
    // The CLAMPED config, because the command clamps it too. An old row can
    // hold a limit the provider does not allow, and the window must judge
    // the regeneration by the same numbers the command will.
    let config = view.config.clamped(&session.capabilities());
    let status = if !live && view.status == RunStatus::Running {
        RunStatus::Paused
    } else {
        view.status
    };

    let shots_approved = count_u32(
        shots
            .iter()
            .filter(|s| s.state == ShotState::Approved)
            .count(),
    );
    let shots_failed = count_u32(
        shots
            .iter()
            .filter(|s| s.state == ShotState::Failed)
            .count(),
    );
    let shots_running = count_u32(
        shots
            .iter()
            .filter(|s| matches!(s.state, ShotState::Rendering | ShotState::Ready))
            .count(),
    );
    let shots_review = count_u32(shots.iter().filter(|s| s.state == ShotState::Ready).count());
    let shots_done = count_u32(
        shots
            .iter()
            .filter(|s| matches!(s.state, ShotState::Approved | ShotState::Rejected))
            .count(),
    );

    let estimated = view.estimate.as_ref().map(|e| e.micros_eur).unwrap_or(0);
    let bible_version = view.bible.as_ref().map(|b| b.version).unwrap_or(0);
    let toolchain_ready = milo_studio::assembly::Toolchain::detect().can_render();
    // The EXPORT's own reason, not the production's. The window used to put
    // the production's `blocked_reason` on the export button, so a film
    // that could not be exported because there was no approved clip in the
    // cut said whatever had stopped the PRODUCTION - which sends the user
    // to a completely different problem.
    let export_refusal = if !toolchain_ready {
        Some(
            "ffmpeg was not found, so the film cannot be rendered. The edit plan is saved."
                .to_string(),
        )
    } else if shots_approved == 0 {
        Some("No approved clip is in the cut yet, so there is nothing to render.".to_string())
    } else {
        None
    };

    // The audit trail. This is the list the window's Protokoll station
    // renders, and it is read from the store rather than from the view:
    // the view carries the CURRENT state, the trail carries the run.
    //
    // It was empty for a long time, and empty is the worst thing an
    // audit surface can be - it looked correct. The wire field is
    // `activity` because that is the name the window reads; it was
    // `agent_runs`, which serialised as `agentRuns`, a name no
    // front-end code referenced.
    let activity: Vec<ActivityWire> = milo_studio::events(session, view.id, 500)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|e| ActivityWire {
            at: e.at,
            kind: e.kind,
            detail: e.detail,
        })
        .collect();

    // `WaitingApproval` is written by both gates: the plan gate parks the
    // stage at AwaitingApproval, the delivery gate parks it at Delivering.
    // Reading the status is exact; recomputing the policy here made an
    // autonomous production look like it was waiting for something.
    let needs_approval = status == RunStatus::WaitingApproval;

    // The structural cause first: a production with no video project can
    // never run, whatever its status says.
    //
    // The status rule - a run the engine halted - is applied where the
    // field is built, below, because the two answers are different
    // questions: "is this production blocked" and "can this production
    // run at all". Both have to be true to refuse.
    let blocked_reason = if view.video_project_id.is_none() {
        Some("Der Produktion ist kein Video-Projekt zugeordnet. Bitte neu anlegen.".to_string())
    } else {
        None
    };

    let can_run = blocked_reason.is_none()
        && !live
        && !view.stage.is_terminal()
        && view.error_message.is_none();

    let edit = view.manifest.as_ref().map(|m| EditWire {
        state: if view.render_verified {
            "complete".into()
        } else {
            "ready".into()
        },
        state_label: if view.render_verified {
            "Gerendert und geprüft".to_string()
        } else {
            "Schnittliste steht".to_string()
        },
        clip_count: count_u32(m.clips.len()),
        duration_secs: m.total_duration_secs,
        output_bytes: None,
        output_path: view.render_path.clone(),
        created_at: m.created_at,
        error_message: None,
        verified: view.render_verified,
    });

    ProjectWire {
        id: view.id,
        title: view.title.clone(),
        brief: view.brief.clone(),
        logline: view
            .plan
            .as_ref()
            .map(|p| p.logline.clone())
            .unwrap_or_default(),
        synopsis: view
            .plan
            .as_ref()
            .map(|p| p.treatment.clone())
            .unwrap_or_default(),
        genre: view.config.genre.clone(),
        tone: view
            .plan
            .as_ref()
            .map(|p| p.tone.clone())
            .unwrap_or_default(),

        stage: view.stage.wire(),
        stage_label: view.stage.label(),
        run_state: status.wire(),
        run_state_label: run_state_label(status),
        stage_detail: view.stage_detail.clone(),
        bible_version,

        created_at: view.created_at,
        updated_at: view.updated_at,

        autonomy: view.config.autonomy.wire().to_string(),
        aspect_ratio: view.config.aspect_ratio.clone(),
        resolution: view.config.resolution.clone(),
        target_duration_secs: view.config.target_duration_secs,
        generate_audio: view.config.generate_audio,
        frame_rate: ASSEMBLY_FPS,
        budget_ceiling_micros: view.budget.budget_micros_eur,
        max_concurrent_jobs: view.config.max_concurrency,
        max_retries_per_shot: view.config.max_attempts_per_shot,
        max_revision_rounds: view.config.max_revision_rounds,

        spent_micros: view.budget.spent_micros_eur,
        held_micros: view.budget.reserved_micros_eur,
        remaining_micros: view.budget.remaining_micros(),
        wallet_available_micros: view.budget.wallet_available_micros_eur,
        estimated_micros: estimated,

        scene_count: count_u32(view.scenes.iter().filter(|s| s.id > 0).count()),
        shots_total: count_u32(shots.len()),
        shots_done,
        shots_approved,
        shots_running,
        shots_failed,
        shots_review,

        can_run,
        can_export: export_refusal.is_none(),
        export_blocked_reason: export_refusal,
        needs_approval,
        // Only the plan gate reserves money. The delivery gate authorises a
        // render, not a new charge, so quoting an estimate there would be a
        // price for work already paid for.
        pending_approval_micros: (needs_approval && view.stage != Stage::Delivering)
            .then_some(estimated),
        blocked_reason: blocked_reason.or_else(|| {
            (view.status == RunStatus::Blocked).then(|| {
                view.error_message
                    .clone()
                    .unwrap_or_else(|| "Gestoppt.".into())
            })
        }),
        // The RAW failure, next to the sentence above. The window shows
        // one in the blocked banner and the other in the error line, and
        // the difference between them is the difference between "stopped,
        // and here is why" and "stopped, and nobody wrote down a
        // reason".
        error_message: view.error_message.clone(),
        plan_approved: view.plan_approved,
        delivery_approved: view.delivery_approved,
        render_verified: view.render_verified,
        output_path: view.render_path.clone(),

        scenes: view
            .scenes
            .iter()
            .map(|s| SceneWire {
                id: s.id,
                key: s.scene.key.clone(),
                title: s.scene.title.clone(),
                synopsis: s.scene.synopsis.clone(),
                location: s.scene.location.clone(),
                time_of_day: s.scene.time_of_day.clone(),
                mood: s.scene.mood.clone(),
                purpose: s.scene.purpose.clone(),
                duration_secs: s.scene.duration_secs,
                shots: s
                    .shots
                    .iter()
                    .map(|shot| shot_wire(shot, &config, view.revision_rounds, live))
                    .collect(),
            })
            .collect(),
        shots: shots
            .iter()
            .map(|shot| shot_wire(shot, &config, view.revision_rounds, live))
            .collect(),
        activity,
        stages: stage_wires(),
        edit,
        characters: view
            .bible
            .as_ref()
            .map(|b| {
                b.characters
                    .iter()
                    .map(|c| NamedWire {
                        key: c.key.clone(),
                        name: c.name.clone(),
                        description: c.description.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        locations: view
            .bible
            .as_ref()
            .map(|b| {
                b.locations
                    .iter()
                    .map(|l| NamedWire {
                        key: l.key.clone(),
                        name: l.name.clone(),
                        description: l.description.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        toolchain_ready,
    }
}

/// Compile one shot on demand, for a settings preview.
///
/// Exists so the core's public preview entry point has a caller in the
/// shell rather than being reachable only from a test.
#[allow(dead_code)]
fn preview_spec(spec: &ShotSpec, config: &ProductionConfig) -> String {
    milo_studio::preview_prompt(spec, None, config)
        .map(|c| c.text)
        .unwrap_or_default()
}

// ============================================================================
// REGISTRATION
// ============================================================================

/// Every command in this module, for `main.rs`'s `invoke_handler`.
pub fn commands() -> Vec<&'static str> {
    vec![
        "milo_studio_overview",
        "milo_studio_project_get",
        "milo_studio_project_new",
        "milo_studio_project_settings",
        "milo_studio_project_archive",
        "milo_studio_project_delete",
        "milo_studio_plan",
        "milo_studio_plan_apply",
        "milo_studio_control",
        "milo_studio_shot_decide",
        "milo_studio_shot_lock",
        "milo_studio_shot_regenerate",
        "milo_studio_export",
        "milo_studio_asset_bytes",
        "open_studio_window",
    ]
}
