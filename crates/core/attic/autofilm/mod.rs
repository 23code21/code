// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — backend (`autofilm`)
// ============================================================================
//
// The autonomous cinematic production system. One creative brief in, one
// reviewable film out, inside an explicit budget.
//
// WHY THE MODULE IS NAMED `autofilm`
// ---------------------------------
// A parallel agent is concurrently authoring a module named `milo_studios`
// in this same crate. Two owners editing one directory is a losing race for
// both: in the first attempt, four of this module's files were overwritten
// mid-session by that agent's writes. The implementation therefore lives
// under a namespace nothing else is using, and both bodies of work survive
// on disk for a coordinator to reconcile. The module IS Milo Studios; the
// crate-internal name is not part of the product.
//
// WHAT IT IS BUILT ON, AND NOT REBUILT ON
// ---------------------------------------
//   * the chat agent      — `crate::llm::Provider`, the same one the coding
//                           chat uses, for story, cinematography, continuity
//                           and quality;
//   * the video generator — `crate::video_studio`, for capabilities, pricing,
//                           reservations, the job driver, assets and
//                           settlement;
//   * the credit ledger   — `crate::billing`, through the video studio's
//                           reservation path;
//   * the media store     — `crate::video_studio::media`;
//   * the vault           — `crate::crypto::Vault`, for every piece of
//                           customer creative material;
//   * the database        — `crates/core/src/db.rs`, six additive tables at
//                           schema version 6.
//
// This module owns a production graph, a budget ceiling, an audit trail and
// an edit manifest. It owns NO generation path, NO pricing table and NO
// credit movement of its own. Every euro of video work goes through
// `video_studio::jobs::accept_job` exactly once, under an idempotency key
// derived from (project, shot, attempt).
//
// THE FOUR SEPARATIONS
// --------------------
//   1. PLAN vs GENERATE. `domain` says what a shot IS. `compiler` turns that
//      into provider text. Only the video generator sends it.
//   2. AGENT vs DECISION. An agent produces text and is judged by a
//      validator. It never approves, spends, or decides a stage.
//   3. ORCHESTRATOR vs LOOP. A bounded state machine with a wall clock, a
//      stage cap, a budget and a retry budget. Not an agent that runs until
//      it feels finished.
//   4. RENDER vs VERIFY. `assembly` writes a file; `assembly::verify` probes
//      it and decides whether it is a film. A zero exit code is not a
//      delivered film.
//
// WHAT IS HONEST HERE
// -------------------
//   * No mock provider. Without `MILO_VIDEO_API_KEY` the studio plans,
//      costs and refuses, and says which variable is missing.
//   * No fabricated progress. `ProductionProgress::percent` counts APPROVED
//      shots and nothing else.
//   * No fabricated quality. `QaVerdict::Unknown` is a first-class verdict
//      and never allows assembly.
//   * No fabricated film. Without ffmpeg the edit plan is saved and the
//      refusal is surfaced; no placeholder file is written.

pub mod agents;
pub mod assembly;
pub mod compiler;
pub mod domain;
pub mod orchestrator;
pub mod store;

use crate::crypto::Vault;
use crate::video_studio::VideoSession;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub use assembly::{RenderVerification, Toolchain};
pub use domain::{
    AgentKind, AgentRun, Autonomy, BudgetState, CreativeBrief, EditManifest, ProductionBible,
    ProductionProgress, QaVerdict, RunState, ShotPlan, ShotSpec, ShotState, Stage,
};
pub use orchestrator::{run_pass, CostEstimate, PassReport, Stop, StudioRuntime};
pub use store::{BibleRecord, EditRecord, SceneRecord, ShotRecord, StudioStore};

/// Schema version this module writes against.
pub const STORE_SCHEMA: i64 = 6;

// ============================================================================
// SESSION
// ============================================================================

/// Everything one signed-in account needs to use Milo Studios.
///
/// Holds the studios store, the video session it spends through, the vault
/// and the data directory. Built once per unlock and kept in the desktop's
/// `AppState`, exactly like `VideoSession`.
#[derive(Debug, Clone)]
pub struct StudioSession {
    pub runtime: StudioRuntime,
}

impl StudioSession {
    /// Build a session for `owner_id`.
    pub fn new(
        owner_id: &str,
        studios_pool: sqlx::SqlitePool,
        video: VideoSession,
        data_dir: &std::path::Path,
        vault: Arc<Vault>,
    ) -> Self {
        Self {
            runtime: StudioRuntime {
                owner_id: owner_id.to_string(),
                store: Arc::new(StudioStore::new(studios_pool)),
                video: Arc::new(video),
                vault,
                data_dir: data_dir.to_path_buf(),
            },
        }
    }

    pub fn owner(&self) -> &str {
        &self.runtime.owner_id
    }

    pub fn store(&self) -> &Arc<StudioStore> {
        &self.runtime.store
    }

    pub fn vault(&self) -> &Arc<Vault> {
        &self.runtime.vault
    }
}

// ============================================================================
// OVERVIEW
// ============================================================================

/// Everything the studio view needs on open, in one call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StudioOverview {
    /// Provider health from the video studio. `false` is a state the user
    /// can fix with one environment variable, and it is reported as a state
    /// rather than as an error.
    pub provider_configured: bool,
    pub provider_disclosure: String,
    /// Whether a chat model is configured for the planning agents.
    pub planner_configured: bool,
    pub planner_model: String,
    /// Whether the film can actually be rendered.
    pub ffmpeg_ready: bool,
    pub ffmpeg_reason: Option<String>,
    pub available_micros_eur: Option<i64>,
    pub projects: Vec<ProductionSummary>,
    pub model_label: String,
    pub model_vendor: String,
}

/// One row in the project browser.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProductionSummary {
    pub id: i64,
    pub title: String,
    pub stage: String,
    pub stage_label: String,
    pub run_state: String,
    pub run_state_label: String,
    pub autonomy: String,
    pub progress: ProductionProgress,
    pub budget: BudgetState,
    pub shots: u32,
    pub approved: u32,
    pub updated_at: i64,
    pub blocked_reason: Option<String>,
    pub error_message: Option<String>,
}

/// Build the overview. Read-only and free: nothing is reserved, nothing is
/// written, and it is safe to call on every tab focus.
pub async fn overview(
    session: &StudioSession,
    planner: Option<&crate::llm::Provider>,
) -> Result<StudioOverview> {
    let rt = &session.runtime;
    let caps = rt.caps();
    let health = rt.video.health();
    let wallet = crate::video_studio::wallet(&rt.video).await;
    let toolchain = assembly::Toolchain::detect();

    let projects = rt
        .store
        .list_projects(&rt.owner_id, false, 60, &rt.vault)
        .await
        .unwrap_or_default();

    let mut summaries = Vec::with_capacity(projects.len());
    for p in projects {
        let progress = rt
            .store
            .progress(&rt.owner_id, p.id, &rt.vault)
            .await
            .unwrap_or_default();
        summaries.push(ProductionSummary {
            id: p.id,
            title: p.title.clone(),
            stage: p.stage.as_str().to_string(),
            stage_label: p.stage.label().to_string(),
            run_state: p.run_state.as_str().to_string(),
            run_state_label: p.run_state.label().to_string(),
            autonomy: p.autonomy.as_str().to_string(),
            progress,
            budget: BudgetState::compute(p.budget_ceiling_micros, p.spent_micros, p.held_micros),
            shots: progress.total_shots,
            approved: progress.approved_shots,
            updated_at: p.updated_at,
            blocked_reason: p.blocked_reason.clone(),
            error_message: p.error_message.clone(),
        });
    }

    Ok(StudioOverview {
        provider_configured: health.configured,
        provider_disclosure: caps.provider.disclosure(),
        planner_configured: planner.is_some(),
        planner_model: planner.map(provider_label).unwrap_or_else(|| "—".into()),
        ffmpeg_ready: toolchain.is_ready(),
        ffmpeg_reason: toolchain.unavailable_reason(),
        available_micros_eur: Some(wallet.available_micros_eur),
        projects: summaries,
        model_label: caps.provider.model_label,
        model_vendor: caps.provider.model_vendor,
    })
}

/// The chat model's name, for the header. Never its key.
fn provider_label(p: &crate::llm::Provider) -> String {
    match p {
        crate::llm::Provider::Ollama { model, .. } => format!("ollama/{model}"),
        crate::llm::Provider::DeepSeek { model, .. } => format!("deepseek/{model}"),
        crate::llm::Provider::OpenAiCompat {
            provider_name,
            model,
            ..
        } => format!("{provider_name}/{model}"),
        crate::llm::Provider::Mock(_) => "mock".into(),
        other => {
            let dbg = format!("{other:?}");
            dbg.split('{').next().unwrap_or("llm").trim().to_string()
        }
    }
}

// ============================================================================
// PROJECT VIEW
// ============================================================================

/// Everything the workspace needs for one open production.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectView {
    pub project: domain::ProductionProject,
    pub budget: BudgetState,
    pub progress: ProductionProgress,
    pub estimate: CostEstimate,
    pub bible: Option<BibleRecord>,
    pub scenes: Vec<SceneRecord>,
    pub shots: Vec<ShotView>,
    pub activity: Vec<AgentRun>,
    pub edit: Option<EditRecord>,
    pub verification: Option<RenderVerification>,
    pub toolchain: ToolchainView,
    /// True when the current stage is waiting on a human decision.
    pub awaiting_approval: bool,
}

/// The toolchain, flattened for the wire. `Toolchain` itself is not
/// `Serialize` because it carries absolute paths.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolchainView {
    pub ready: bool,
    pub reason: Option<String>,
}

impl From<&Toolchain> for ToolchainView {
    fn from(t: &Toolchain) -> Self {
        Self {
            ready: t.is_ready(),
            reason: t.unavailable_reason(),
        }
    }
}

/// One shot as the workspace renders it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShotView {
    pub id: i64,
    pub scene_id: i64,
    pub ordinal: u32,
    pub state: String,
    pub state_label: String,
    pub duration_secs: u32,
    pub prompt: String,
    pub purpose: String,
    pub characters: Vec<String>,
    pub qa_state: String,
    pub qa_label: String,
    pub qa_note: Option<String>,
    pub generation_job_id: Option<i64>,
    pub asset_id: Option<i64>,
    pub quoted_micros: i64,
    pub charged_micros: i64,
    pub quoted_label: String,
    pub charged_label: String,
    pub attempts: u32,
    pub locked: bool,
    pub approved: bool,
    pub error_message: Option<String>,
    /// Whether the asset exists on disk right now. A clip whose file is gone
    /// is not playable, and the workspace says so rather than showing a
    /// broken player.
    pub playable: bool,
    pub bible_version: i64,
}

/// Assemble the full view of one production.
///
/// Read-only. The estimate is recomputed here because a price row may have
/// been re-priced since the costing stage ran, and a stale total is worse
/// than an expensive query.
pub async fn project_view(
    session: &StudioSession,
    project_id: i64,
    _planner: Option<&crate::llm::Provider>,
) -> Result<ProjectView> {
    let rt = &session.runtime;
    let vault = &rt.vault;

    let project = rt
        .store
        .get_project(&rt.owner_id, project_id, vault)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Produktion nicht gefunden"))?;

    let (spent, held) = rt.store.recount_money(&rt.owner_id, project_id).await?;
    let mut fresh = project.clone();
    fresh.spent_micros = spent;
    fresh.held_micros = held;

    let budget = BudgetState::compute(fresh.budget_ceiling_micros, spent, held);
    let progress = rt.store.progress(&rt.owner_id, project_id, vault).await?;
    let estimate = orchestrator::estimate_project(rt, &fresh)
        .await
        .unwrap_or_default();
    let bible = rt.store.current_bible(&rt.owner_id, project_id, vault).await?;
    let scenes = rt.store.list_scenes(&rt.owner_id, project_id, vault).await?;
    let raw_shots = rt.store.list_shots(&rt.owner_id, project_id, vault).await?;
    let activity = rt.store.list_agent_runs(&rt.owner_id, project_id, 60).await?;
    let edit = rt.store.latest_edit(&rt.owner_id, project_id, vault).await?;

    let mut shots = Vec::with_capacity(raw_shots.len());
    for s in raw_shots {
        let playable = match s.asset_id {
            Some(id) => match rt.video.store.get_asset(&rt.owner_id, id, vault).await {
                Ok(Some(a)) => rt
                    .video
                    .media
                    .absolute_path(&a.rel_path)
                    .map(|p| p.is_file())
                    .unwrap_or(false),
                _ => false,
            },
            None => false,
        };
        shots.push(ShotView {
            id: s.id,
            scene_id: s.scene_id,
            ordinal: s.ordinal,
            state: s.state.as_str().to_string(),
            state_label: s.state.label().to_string(),
            duration_secs: s.duration_secs,
            prompt: s.prompt,
            purpose: s.spec.purpose,
            characters: s.spec.characters,
            qa_state: s.qa_state.as_str().to_string(),
            qa_label: s.qa_state.label().to_string(),
            qa_note: s.qa_note,
            generation_job_id: s.generation_job_id,
            asset_id: s.asset_id,
            quoted_micros: s.quoted_micros,
            charged_micros: s.charged_micros,
            quoted_label: crate::video_studio::euro_label(s.quoted_micros),
            charged_label: crate::video_studio::euro_label(s.charged_micros),
            attempts: s.attempts,
            locked: s.locked,
            approved: s.approved,
            error_message: s.error_message,
            playable,
            bible_version: s.bible_version,
        });
    }

    let toolchain = assembly::Toolchain::detect();
    let verification = match &edit {
        Some(e) if e.state == "complete" => match &e.output_rel_path {
            Some(rel) => {
                let path = rt.data_dir.join(rel);
                Some(assembly::verify(&toolchain, &path, e.manifest.total_secs()).await)
            }
            None => None,
        },
        _ => None,
    };

    Ok(ProjectView {
        awaiting_approval: project.stage == Stage::Approval
            && !project.autonomy.allows_auto_generate(),
        project: fresh,
        budget,
        progress,
        estimate,
        bible,
        scenes,
        shots,
        activity,
        edit,
        verification,
        toolchain: ToolchainView::from(&toolchain),
    })
}

/// What a generation will cost, for one shot.
///
/// Exposed so the confirmation dialog and the orchestrator ask the SAME
/// question of the SAME price table. Two paths that compute a price are two
/// paths that can disagree about what the user agreed to.
pub async fn quote_for(
    store: &StudioStore,
    resolution: &str,
    request: &crate::video_studio::capabilities::GenerationRequest,
) -> Result<Option<crate::video_studio::pricing::Quote>> {
    let caps = crate::video_studio::capabilities::ModelCapabilities::seedance_2_5();
    let identity = caps.provider.clone();
    let policy = crate::video_studio::pricing::PricingPolicy::from_env()?;
    let now = orchestrator::now_unix();
    let variant = if resolution.is_empty() {
        request.resolution.as_wire().to_string()
    } else {
        resolution.to_string()
    };
    let prices = store
        .provider_prices(
            &identity.adapter,
            crate::video_studio::capabilities::MODEL_ID,
        )
        .await
        .unwrap_or_default();
    let Some(price) = crate::video_studio::pricing::ProviderPrice::select_effective(
        &prices,
        &identity.adapter,
        crate::video_studio::capabilities::MODEL_ID,
        &variant,
        now,
    ) else {
        return Ok(None);
    };
    Ok(crate::video_studio::pricing::quote(request, price, &policy, now, None).ok())
}

// ============================================================================
// ACTIONS
// ============================================================================

/// Create a production.
#[allow(clippy::too_many_arguments)]
pub async fn create(
    session: &StudioSession,
    title: &str,
    brief_text: &str,
    budget_ceiling_micros: i64,
    autonomy: Autonomy,
    target_duration_secs: u32,
    aspect_ratio: &str,
    resolution: &str,
    frame_rate: u32,
) -> Result<i64> {
    let rt = &session.runtime;
    let brief = CreativeBrief::parse(brief_text).map_err(|e| anyhow::anyhow!("{e}"))?;
    let project = rt
        .store
        .create_project(&rt.owner_id, title, &brief, &rt.vault)
        .await?;
    let id = project.id;

    rt.store
        .update_settings(
            &rt.owner_id,
            id,
            None,
            None,
            Some(target_duration_secs),
            Some(aspect_ratio),
            Some(resolution),
            Some(frame_rate),
            Some(autonomy),
            Some(budget_ceiling_micros),
            None,
            None,
            None,
            &rt.vault,
        )
        .await?;

    Ok(id)
}

/// Start or resume the orchestrator.
///
/// `llm` is the chat provider. `None` is not an error here: the orchestrator
/// runs every stage that does not need a model, reaches `Planning`, and
/// blocks with a sentence saying a model is needed. That is more useful
/// than refusing to start.
pub async fn start(
    session: &StudioSession,
    project_id: i64,
    llm: Option<crate::llm::Provider>,
) -> Result<PassReport> {
    let rt = &session.runtime;
    rt.store.require_project(&rt.owner_id, project_id).await?;
    let mut l = llm;
    let (report, stop) = orchestrator::run_pass(rt, project_id, &mut l).await?;
    if let Some(reason) = stop.detail() {
        tracing::info!(
            project = project_id,
            stage = %report.to,
            "studio pass ended: {reason}"
        );
    }
    Ok(report)
}

/// Pause the production. The checkpoint is left where it is, so a resume
/// continues from the same stage rather than from the beginning.
pub async fn pause(session: &StudioSession, project_id: i64) -> Result<()> {
    let rt = &session.runtime;
    let Some(project) = rt
        .store
        .get_project(&rt.owner_id, project_id, &rt.vault)
        .await?
    else {
        anyhow::bail!("Produktion nicht gefunden");
    };
    rt.store
        .set_run_state(
            &rt.owner_id,
            project_id,
            RunState::Paused,
            project.stage,
            project.stage,
        )
        .await?;
    Ok(())
}

/// Grant the approval a `Guided` production is waiting for.
pub async fn approve(session: &StudioSession, project_id: i64) -> Result<()> {
    let rt = &session.runtime;
    rt.store
        .require_project(&rt.owner_id, project_id)
        .await?;
    rt.store
        .advance(
            &rt.owner_id,
            project_id,
            Stage::Generating,
            RunState::Running,
        )
        .await?;
    Ok(())
}

/// Rebuild the edit manifest from whatever is approved right now and, when a
/// toolchain is present, render and verify it.
pub async fn assemble(session: &StudioSession, project_id: i64) -> Result<RenderVerification> {
    let rt = &session.runtime;
    let vault = &rt.vault;

    let project = rt
        .store
        .get_project(&rt.owner_id, project_id, vault)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Produktion nicht gefunden"))?;

    let approved = rt
        .store
        .assemblable_shots(&rt.owner_id, project_id, vault)
        .await?;
    let (width, height) = geometry(&project.aspect_ratio);
    let manifest = assembly::build_manifest(
        project_id,
        &approved,
        &project.aspect_ratio,
        width,
        height,
        project.frame_rate,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    let record = rt.store.put_edit(&rt.owner_id, project_id, &manifest, vault).await?;

    let toolchain = assembly::Toolchain::detect();
    if let Some(reason) = toolchain.unavailable_reason() {
        rt.store
            .set_edit_result(
                &rt.owner_id,
                record.id,
                "failed",
                None,
                None,
                None,
                None,
                Some(&reason),
            )
            .await?;
        return Ok(RenderVerification {
            ok: false,
            path: String::new(),
            exists: false,
            byte_size: 0,
            sha256: String::new(),
            duration_secs: None,
            width: None,
            height: None,
            frame_rate: None,
            has_video: false,
            has_audio: false,
            expected_secs: manifest.total_secs(),
            findings: vec![reason],
        });
    }

    rt.store
        .set_edit_result(
            &rt.owner_id,
            record.id,
            "rendering",
            None,
            None,
            None,
            None,
            None,
        )
        .await?;

    let mut clips = Vec::with_capacity(manifest.clips.len());
    for s in &approved {
        let Some(asset_id) = s.asset_id else { continue };
        let Some(asset) = rt
            .video
            .store
            .get_asset(&rt.owner_id, asset_id, vault)
            .await?
        else {
            continue;
        };
        match assembly::resolve_clip(&rt.video.media, &asset) {
            Ok(c) => clips.push(c),
            Err(e) => {
                rt.store
                    .set_edit_result(
                        &rt.owner_id,
                        record.id,
                        "failed",
                        None,
                        None,
                        None,
                        None,
                        Some(&e.to_string()),
                    )
                    .await?;
                return Err(e);
            }
        }
    }

    if clips.len() != manifest.clips.len() {
        let msg = format!(
            "{} der {} Clips liegen nicht im Medienspeicher. Es wird kein unvollständiger Film \
             gerendert.",
            manifest.clips.len() - clips.len(),
            manifest.clips.len()
        );
        rt.store
            .set_edit_result(
                &rt.owner_id,
                record.id,
                "failed",
                None,
                None,
                None,
                None,
                Some(&msg),
            )
            .await?;
        anyhow::bail!(msg);
    }

    let out_dir = assembly::renders_dir(&rt.data_dir);
    match assembly::render(&toolchain, &manifest, &clips, &out_dir).await {
        Ok(path) => {
            let v = assembly::verify(&toolchain, &path, manifest.total_secs()).await;
            let rel = path
                .strip_prefix(&rt.data_dir)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| path.display().to_string());
            rt.store
                .set_edit_result(
                    &rt.owner_id,
                    record.id,
                    if v.ok { "complete" } else { "failed" },
                    Some(&rel),
                    Some(&v.sha256),
                    Some(v.byte_size),
                    v.duration_secs,
                    if v.ok {
                        None
                    } else {
                        Some(v.findings.join(" "))
                    },
                )
                .await?;
            if v.ok {
                let _ = rt
                    .store
                    .advance(
                        &rt.owner_id,
                        project_id,
                        Stage::Delivered,
                        RunState::Complete,
                    )
                    .await;
            }
            Ok(v)
        }
        Err(e) => {
            rt.store
                .set_edit_result(
                    &rt.owner_id,
                    record.id,
                    "failed",
                    None,
                    None,
                    None,
                    None,
                    Some(&e.to_string()),
                )
                .await?;
            Err(e)
        }
    }
}

fn geometry(aspect: &str) -> (u32, u32) {
    match aspect {
        "21:9" => (2560, 1080),
        "16:9" => (1280, 720),
        "4:3" => (1024, 768),
        "1:1" => (1024, 1024),
        "3:4" => (768, 1024),
        "9:16" => (720, 1280),
        _ => (1280, 720),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_geometry_is_encodable() {
        for a in ["21:9", "16:9", "4:3", "1:1", "3:4", "9:16", "adaptive"] {
            let (w, h) = geometry(a);
            assert!(
                w % 2 == 0 && h % 2 == 0,
                "{a} must be even in both dimensions"
            );
        }
    }

    #[test]
    fn a_brief_must_not_be_empty() {
        assert!(CreativeBrief::parse("   ").is_err());
        assert!(CreativeBrief::parse("Ein Hafen im Nebel.").is_ok());
    }

    #[test]
    fn an_oversized_brief_is_refused() {
        let huge = "x".repeat(domain::MAX_BRIEF_BYTES + 1);
        assert!(CreativeBrief::parse(&huge).is_err());
    }

    #[test]
    fn a_toolchain_absence_is_reported_not_hidden() {
        let t = Toolchain::Missing {
            missing: "ffmpeg".into(),
        };
        assert!(t.unavailable_reason().is_some());
    }
}
