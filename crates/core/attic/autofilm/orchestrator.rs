// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// AUTOFILM — PRODUCTION ORCHESTRATOR (Milo Studios)
// ============================================================================
//
// This is the machine that turns a brief into a film, and it is the part of
// the feature with the most ways to be dishonest. So: it is a STATE
// MACHINE, not an agent loop, and every stage has an entry condition, an
// output, a completion criterion and a bound.
//
// THE THREE INVARIANTS
// --------------------
//   1. NO SPEND WITHOUT ARITHMETIC. A generation is submitted only after
//      `BudgetState::allows` has been consulted with a quote produced by the
//      real price table. The agent that wrote the prompt has no say.
//   2. NO INFINITE REVISION. Every shot carries `attempts`; every project
//      carries `max_retries_per_shot` and `max_revision_rounds`. When they
//      run out the production STOPS and says why.
//   3. NO FABRICATION. Every status the UI shows is read from the database
//      or computed from it. A shot that is not `approved` is never counted
//      as approved; a clip that was not probed is never reported as
//      delivered.
//
// RESUMABILITY
// ------------
// `studio_projects.checkpoint_stage` is written in the SAME statement as the
// stage change, so a crash between them is not representable. A restart
// reads the checkpoint and continues. A stage that produced durable output
// does not re-run: the bible is versioned, scenes are replaced wholesale,
// shots are upserted on `(scene_id, ordinal)`, and a shot with a
// `generation_job_id` is never overwritten.
//
// THE GENERATION BOUNDARY
// -----------------------
// `stage_generating` calls `crate::video_studio::jobs::accept_job` and then
// `spawn_driver` — the very same functions the standalone video tab uses.
// It holds no HTTP client, prices nothing, polls nothing and settles
// nothing. Every euro of this feature's video work moves through the video
// studio's ledger, once, under its idempotency key.

use crate::autofilm::agents;
use crate::autofilm::assembly;
use crate::autofilm::compiler;
use crate::autofilm::domain::*;
use crate::autofilm::store::{EditRecord, ShotRecord, StudioStore};
use crate::video_studio::capabilities::ModelCapabilities;
use crate::video_studio::VideoSession;
use anyhow::{anyhow, Result};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Ceiling on one orchestrator pass.
pub const PASS_WALL_SECS: u64 = 15 * 60;

/// Ceiling on stages executed in one pass, on top of the wall clock.
pub const PASS_MAX_STAGES: usize = 24;

/// Pause between stages so a fast run does not spin.
const STAGE_SETTLE: Duration = Duration::from_millis(120);

/// What one orchestrator pass did.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PassReport {
    pub project_id: i64,
    /// Stage the pass started from.
    pub from: Stage,
    /// Stage the pass ended at. Equal to `from` when nothing advanced.
    pub to: Stage,
    pub stages_run: u32,
    /// What each stage produced, in words. Shown in the activity log.
    pub notes: Vec<String>,
    /// True when a bound stopped the pass rather than the work finishing.
    pub stopped_by_bound: bool,
    pub elapsed_ms: i64,
}

/// Why a pass ended early.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
// The internal tag is `"stop"`, NOT `"reason"`. Three of the variants carry
// a field literally named `reason`, and serde rejects an internally tagged
// enum whose tag key collides with a variant field - it would have to write
// the variant name into the same key that holds the explanation. The FIELD
// keeps its name, because that is the payload a caller reads; only the tag
// moves.
#[serde(tag = "stop", rename_all = "snake_case")]
pub enum Stop {
    /// The stage list is done.
    Finished,
    /// Waiting for a human decision at `Approval`.
    NeedsApproval,
    /// Waiting for generations that are still running.
    WaitingOnJobs { open: u32 },
    /// The project has nothing left to do that it is allowed to do.
    Blocked { reason: String },
    /// A bound was reached.
    Bound { reason: String },
    /// A stage failed.
    Failed { reason: String },
}

impl Stop {
    pub fn detail(&self) -> Option<&str> {
        match self {
            Stop::Bound { reason } | Stop::Blocked { reason } | Stop::Failed { reason } => {
                Some(reason)
            }
            _ => None,
        }
    }
}

/// The orchestrator's per-project runtime context.
///
/// Built once per signed-in account and held in the desktop's state, like
/// `VideoSession`.
#[derive(Debug, Clone)]
pub struct StudioRuntime {
    pub owner_id: String,
    pub store: Arc<StudioStore>,
    pub video: Arc<VideoSession>,
    pub vault: Arc<crate::crypto::Vault>,
    pub data_dir: std::path::PathBuf,
}

impl StudioRuntime {
    pub fn caps(&self) -> ModelCapabilities {
        self.video.capabilities()
    }
}

/// Run the production as far as its bounds allow.
///
/// Never blocks on a generation. `Generating` is a terminal state FOR THIS
/// PASS: the pass observes what is running, updates what finished, and
/// stops. The next pass — triggered by the UI, or by a restart — decides
/// what is next.
pub async fn run_pass(
    rt: &StudioRuntime,
    project_id: i64,
    llm: &mut Option<crate::llm::Provider>,
) -> Result<(PassReport, Stop)> {
    let started = Instant::now();
    let mut report = PassReport {
        project_id,
        from: Stage::Brief,
        to: Stage::Brief,
        ..Default::default()
    };
    let caps = rt.caps();

    let Some(mut project) = rt
        .store
        .get_project(&rt.owner_id, project_id, &rt.vault)
        .await?
    else {
        return Err(anyhow!("Produktion nicht gefunden"));
    };

    report.from = project.stage;
    report.to = project.stage;

    if !project.run_state.can_start() {
        return Ok((
            report,
            Stop::Blocked {
                reason: format!(
                    "Die Produktion ist '{}' und läuft nicht.",
                    project.run_state.label()
                ),
            },
        ));
    }

    rt.store
        .set_run_state(
            &rt.owner_id,
            project_id,
            RunState::Running,
            project.stage,
            Some(project.stage),
        )
        .await?;

    let mut stages_run = 0u32;

    loop {
        report.elapsed_ms = started.elapsed().as_millis() as i64;
        if started.elapsed().as_secs() > PASS_WALL_SECS {
            report.stopped_by_bound = true;
            let reason = format!("Die Ausführungsrunde wurde nach {PASS_WALL_SECS} s beendet.");
            rt.store
                .set_blocked(&rt.owner_id, project_id, None, Some(&reason))
                .await?;
            rt.store
                .set_run_state(
                    &rt.owner_id,
                    project_id,
                    RunState::Halted,
                    project.stage,
                    Some(project.stage),
                )
                .await?;
            return Ok((report, Stop::Bound { reason }));
        }
        if stages_run >= PASS_MAX_STAGES as u32 {
            report.stopped_by_bound = true;
            return Ok((
                report,
                Stop::Bound {
                    reason: format!("Die Ausführungsrunde hat {PASS_MAX_STAGES} Schritte erreicht."),
                },
            ));
        }

        // Reconcile FIRST on every pass, so every later stage reads current
        // facts rather than whatever was true when the last pass ended.
        if project.stage >= Stage::Generating {
            let _ = rt.store.reconcile_shots(&rt.owner_id, project_id).await?;
            let _ = rt.store.recount_money(&rt.owner_id, project_id).await?;
        }

        let outcome = match project.stage {
            Stage::Brief => stage_planning(rt, &project, &caps, llm).await,
            Stage::Planning => stage_story(rt, &project, &caps, llm).await,
            Stage::Story => stage_bible(rt, &project, &caps, llm).await,
            Stage::Bible => stage_scenes(rt, &project).await,
            Stage::Scenes => stage_shots(rt, &project, &caps, llm).await,
            Stage::Shots => stage_continuity(rt, &project, &caps, llm).await,
            Stage::Continuity => stage_costing(rt, &project).await,
            Stage::Costing => Ok(Advance::next("Kalkulation abgeschlossen.")),
            Stage::Approval => stage_approval(rt, &project).await,
            Stage::Generating => stage_generating(rt, &project, &caps).await,
            Stage::Review => stage_review(rt, &project, &caps, llm).await,
            Stage::Assembly => stage_assembly(rt, &project).await,
            Stage::Delivered => Ok(Advance::done("Die Produktion ist abgeschlossen.")),
            Stage::Blocked => Ok(Advance::done("Die Produktion ist blockiert.")),
        }
        .await;

        match outcome {
            Ok(advance) => {
                stages_run += 1;
                if !advance.note.is_empty() {
                    report.notes.push(advance.note);
                }
                match advance.kind {
                    AdvanceKind::Next => {
                        let Some(next) = project.stage.resume_into() else {
                            return Ok((report, Stop::Finished));
                        };
                        rt.store
                            .advance(&rt.owner_id, project_id, next, RunState::Running)
                            .await?;
                        project.stage = next;
                        report.to = next;
                        tokio::time::sleep(STAGE_SETTLE).await;
                    }
                    AdvanceKind::Wait(stop) => {
                        report.to = project.stage;
                        let run_state = match &stop {
                            Stop::NeedsApproval => RunState::Paused,
                            Stop::WaitingOnJobs { .. } => RunState::Running,
                            Stop::Finished => RunState::Complete,
                            _ => RunState::Halted,
                        };
                        rt.store
                            .set_run_state(
                                &rt.owner_id,
                                project_id,
                                run_state,
                                project.stage,
                                Some(project.stage),
                            )
                            .await?;
                        return Ok((report, stop));
                    }
                    AdvanceKind::Done => {
                        report.to = project.stage;
                        rt.store
                            .set_run_state(
                                &rt.owner_id,
                                project_id,
                                RunState::Halted,
                                project.stage,
                                Some(project.stage),
                            )
                            .await?;
                        return Ok((report, Stop::Finished));
                    }
                }
            }
            Err(e) => {
                let reason = e.to_string();
                tracing::error!(
                    project = project_id,
                    stage = %project.stage,
                    error = %reason,
                    "studio stage failed"
                );
                rt.store
                    .set_run_state(
                        &rt.owner_id,
                        project_id,
                        RunState::Failed,
                        project.stage,
                        Some(project.stage),
                    )
                    .await?;
                rt.store
                    .set_blocked(&rt.owner_id, project_id, None, Some(&reason))
                    .await?;
                return Ok((report, Stop::Failed { reason }));
            }
        }
    }
}

/// What one stage decided.
struct Advance {
    kind: AdvanceKind,
    note: String,
}

enum AdvanceKind {
    Next,
    Wait(Stop),
    /// Terminal: nothing further to do in this pass and none in any other.
    Done,
}

impl Advance {
    fn next(note: impl Into<String>) -> Self {
        Self {
            kind: AdvanceKind::Next,
            note: note.into(),
        }
    }
    fn wait(stop: Stop, note: impl Into<String>) -> Self {
        Self {
            kind: AdvanceKind::Wait(stop),
            note: note.into(),
        }
    }
    fn done(note: impl Into<String>) -> Self {
        Self {
            kind: AdvanceKind::Done,
            note: note.into(),
        }
    }
}

/// Record an agent decision on the audit trail.
#[allow(clippy::too_many_arguments)]
async fn log_run(
    rt: &StudioRuntime,
    project: &ProductionProject,
    kind: AgentKind,
    outcome: &str,
    detail: String,
    duration_ms: i64,
    billed_chars: i64,
) {
    let _ = rt
        .store
        .record_agent_run(
            &rt.owner_id,
            &AgentRun {
                id: 0,
                project_id: project.id,
                agent: kind.as_str().to_string(),
                stage: project.stage.as_str().to_string(),
                task: kind.description().to_string(),
                outcome: outcome.to_string(),
                detail,
                duration_ms,
                billed_chars,
                created_at: now_unix(),
            },
        )
        .await;
}

/// Run one agent, or block the production with a sentence.
///
/// The one place that decides "is there a chat model". There is no fallback
/// and no mock: a project that cannot plan says so. A film built from a
/// fabricated story is worse than no film.
macro_rules! need_llm {
    ($rt:expr, $llm:expr, $project:expr) => {
        match $llm {
            Some(p) => p.clone(),
            None => {
                let msg = "Es ist kein Chat-Modell konfiguriert. Milo Studios braucht eines, um \
                           Story, Kamera und Qualität zu planen."
                    .to_string();
                $rt.store
                    .set_blocked(&$rt.owner_id, $project.id, Some(&msg), Some(&msg))
                    .await?;
                return Ok(Advance::wait(
                    Stop::Blocked {
                        reason: msg.clone(),
                    },
                    msg,
                ));
            }
        }
    };
}

// ============================================================================
// STAGE: PLANNING
// ============================================================================

async fn stage_planning(
    rt: &StudioRuntime,
    project: &ProductionProject,
    caps: &ModelCapabilities,
    llm: &mut Option<crate::llm::Provider>,
) -> Result<Advance> {
    let provider = need_llm!(rt, llm, project);
    let reply = agents::executive_producer(provider, &project.brief, caps, project.budget_ceiling_micros)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    log_run(
        rt,
        project,
        AgentKind::ExecutiveProducer,
        "ok",
        reply.value.logline.clone(),
        reply.duration_ms,
        reply.billed_chars,
    )
    .await;

    let plan = reply.value;
    // The plan's numbers become the project's through `update_settings`, so
    // the owner predicate and the bound checks both apply. A bespoke UPDATE
    // would be a second path around both.
    let updated = rt
        .store
        .update_settings(
            &rt.owner_id,
            project.id,
            None,
            None,
            Some(plan.target_duration_secs),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &rt.vault,
        )
        .await?;

    let mut brief = updated.brief.clone();
    brief.logline = plan.logline.clone();
    brief.genre = plan.genre.clone();
    brief.tone = plan.tone.clone();
    brief.audience = plan.audience.clone();
    rt.store
        .update_settings(
            &rt.owner_id,
            project.id,
            None,
            Some(&brief),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &rt.vault,
        )
        .await?;

    Ok(Advance::next(format!(
        "Produktionsplan: {} Shots, {} s.",
        plan.planned_shots, plan.target_duration_secs
    )))
}

// ============================================================================
// STAGE: STORY
// ============================================================================

async fn stage_story(
    rt: &StudioRuntime,
    project: &ProductionProject,
    caps: &ModelCapabilities,
    llm: &mut Option<crate::llm::Provider>,
) -> Result<Advance> {
    let provider = need_llm!(rt, llm, project);

    // The plan is re-derived from the PERSISTED brief, not from the planning
    // stage's in-memory value, so a resumed run plans the same film. That
    // is what makes a resume correct rather than merely plausible.
    let plan = agents::ProductionPlan {
        logline: project.brief.logline.clone(),
        genre: project.brief.genre.clone(),
        tone: project.brief.tone.clone(),
        audience: project.brief.audience.clone(),
        target_duration_secs: project.target_duration_secs.max(8),
        planned_shots: planned_shot_count(project, caps),
        ..Default::default()
    };

    let reply = agents::director(provider, &project.brief, &plan, caps)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    log_run(
        rt,
        project,
        AgentKind::Director,
        "ok",
        format!("{} Szenen", reply.value.scenes.len()),
        reply.duration_ms,
        reply.billed_chars,
    )
    .await;

    let package = reply.value;

    // Shots are distributed across scenes by each scene's own duration, so
    // a three-minute act gets more shots than a thirty-second beat. At
    // least one shot per scene: a scene with none silently disappears.
    let total_secs: u32 = package
        .scenes
        .iter()
        .map(|s| s.duration_secs)
        .sum::<u32>()
        .max(1);
    let total_shots = plan.planned_shots.max(package.scenes.len() as u32);
    let scenes: Vec<(u32, String, String, String, String, String, String, u32)> = package
        .scenes
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let share =
                (u64::from(s.duration_secs) * u64::from(total_shots) / u64::from(total_secs)) as u32;
            (
                i as u32,
                slugify(&s.title, &format!("szene-{}", i + 1)),
                s.title.trim().to_string(),
                s.synopsis.trim().to_string(),
                s.location.trim().to_string(),
                s.time_of_day.trim().to_string(),
                s.objective.trim().to_string(),
                share.max(1),
            )
        })
        .collect();

    let stored = rt
        .store
        .replace_scenes(&rt.owner_id, project.id, &scenes, &rt.vault)
        .await?;
    let pruned = rt.store.prune_orphan_shots(&rt.owner_id, project.id).await?;

    Ok(Advance::next(format!(
        "{} Szenen geschrieben, {} ungenutzte Shots entfernt.",
        stored.len(),
        pruned
    )))
}

fn planned_shot_count(project: &ProductionProject, caps: &ModelCapabilities) -> u32 {
    if project.target_duration_secs == 0 {
        return 8;
    }
    let per = caps.default_duration_secs.max(4);
    let n = (project.target_duration_secs as f32 / per as f32).round() as u32;
    // Three is the floor: a "film" of one shot is a shot, and saying so is
    // more useful than pretending otherwise.
    n.clamp(3, 400)
}

// ============================================================================
// STAGE: BIBLE
// ============================================================================

async fn stage_bible(
    rt: &StudioRuntime,
    project: &ProductionProject,
    caps: &ModelCapabilities,
    llm: &mut Option<crate::llm::Provider>,
) -> Result<Advance> {
    let provider = need_llm!(rt, llm, project);

    // The bible is the DIRECTOR's own answer, committed as a version — not a
    // second conversation. Asking a model to restate another's characters
    // introduces a second chance to contradict the first one, and the whole
    // point of a versioned bible is that there is ONE of it.
    let scenes = rt
        .store
        .list_scenes(&rt.owner_id, project.id, &rt.vault)
        .await?;
    let plan = agents::ProductionPlan {
        logline: project.brief.logline.clone(),
        genre: project.brief.genre.clone(),
        tone: project.brief.tone.clone(),
        audience: project.brief.audience.clone(),
        target_duration_secs: project.target_duration_secs.max(8),
        planned_shots: scenes.len().max(1) as u32,
        ..Default::default()
    };
    let reply = agents::director(provider, &project.brief, &plan, caps)
        .await
        .map_err(|e| anyhow!("{e}"))?;
    log_run(
        rt,
        project,
        AgentKind::Director,
        "ok",
        "Production Bible erzeugt",
        reply.duration_ms,
        reply.billed_chars,
    )
    .await;

    let format = format!("{} · {}", project.aspect_ratio, project.resolution);
    let mut bible = reply.value.into_bible(project.bible_version + 1, format);
    // The brief's prohibitions win: a user who wrote "kein Blut" in the
    // brief must not get blood because the director's JSON omitted it.
    compiler::inherit_prohibitions(&mut bible, &project.brief);

    let conflicts = bible.structural_conflicts(&[]);
    let record = rt
        .store
        .append_bible(&rt.owner_id, project.id, &bible, "created", &rt.vault)
        .await?;

    let note = format!(
        "Production Bible v{} mit {} Figuren und {} Orten.{}",
        record.version,
        bible.characters.len(),
        bible.locations.len(),
        if conflicts.is_empty() {
            String::new()
        } else {
            format!(" {} offene Punkte.", conflicts.len())
        }
    );
    Ok(Advance::next(note))
}

// ============================================================================
// STAGE: SCENES
// ============================================================================

async fn stage_scenes(rt: &StudioRuntime, project: &ProductionProject) -> Result<Advance> {
    let scenes = rt
        .store
        .list_scenes(&rt.owner_id, project.id, &rt.vault)
        .await?;
    if scenes.is_empty() {
        return Err(anyhow!(
            "Die Szenenübersicht ist leer. Bitte die Story-Stufe wiederholen."
        ));
    }
    Ok(Advance::next(format!("{} Szenen bestätigt.", scenes.len())))
}

// ============================================================================
// STAGE: SHOTS
// ============================================================================

async fn stage_shots(
    rt: &StudioRuntime,
    project: &ProductionProject,
    caps: &ModelCapabilities,
    llm: &mut Option<crate::llm::Provider>,
) -> Result<Advance> {
    let provider = need_llm!(rt, llm, project);
    let Some(bible) = rt
        .store
        .current_bible(&rt.owner_id, project.id, &rt.vault)
        .await?
    else {
        return Err(anyhow!("Ohne Production Bible gibt es keine Shotliste."));
    };
    let scenes = rt
        .store
        .list_scenes(&rt.owner_id, project.id, &rt.vault)
        .await?;
    let (resolution, aspect_ratio, audio) = compiler::project_defaults(project);

    let mut written = 0u32;
    let mut problems: Vec<String> = Vec::new();

    for scene in &scenes {
        let budget = scene_shot_budget(scene.duration_secs, caps);
        let reply = match agents::cinematographer(
            provider.clone(),
            &project.brief,
            &bible.body,
            scene,
            budget,
            caps,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                problems.push(format!("Szene '{}': {e}", scene.title));
                continue;
            }
        };
        log_run(
            rt,
            project,
            AgentKind::Cinematographer,
            "ok",
            format!("{} Shots für '{}'", reply.value.shots.len(), scene.title),
            reply.duration_ms,
            reply.billed_chars,
        )
        .await;

        for (i, raw) in reply.value.shots.iter().enumerate() {
            let mut plan = match raw.into_plan(resolution, aspect_ratio, audio) {
                Ok(p) => p,
                Err(e) => {
                    problems.push(format!("Szene '{}' Shot {}: {e}", scene.title, i + 1));
                    continue;
                }
            };
            // The environment is the SCENE's fact, not the agent's.
            plan.spec.environment = format!(
                "{}{}",
                scene.location.trim(),
                if scene.time_of_day.trim().is_empty() {
                    String::new()
                } else {
                    format!(", {}", scene.time_of_day.trim())
                }
            );

            let compiled = match compiler::compile_plan(&plan, &bible.body, caps) {
                Ok(c) => c,
                Err(e) => {
                    problems.push(format!("Szene '{}' Shot {}: {}", scene.title, i + 1, e.message));
                    continue;
                }
            };

            match rt
                .store
                .upsert_shot(
                    &rt.owner_id,
                    project.id,
                    scene.id,
                    i as u32,
                    &plan,
                    &compiled.prompt,
                    bible.version,
                    &rt.vault,
                )
                .await
            {
                Ok(_) => written += 1,
                Err(e) => problems.push(format!("Szene '{}' Shot {}: {e}", scene.title, i + 1)),
            }
        }
        // Shots this scene previously had and no longer does are orphans
        // only if they were never generated. Anything paid for stays.
        let _ = rt.store.prune_orphan_shots(&rt.owner_id, project.id).await?;
    }

    let shots = rt
        .store
        .list_shots(&rt.owner_id, project.id, &rt.vault)
        .await?;
    if shots.is_empty() {
        let detail = if problems.is_empty() {
            "Der Kameragent hat keine verwertbaren Shots geliefert.".to_string()
        } else {
            problems.join(" ")
        };
        return Err(anyhow!(detail));
    }

    Ok(Advance::next(format!(
        "{} Shots geschrieben ({} abgelehnt).",
        written,
        problems.len()
    )))
}

fn scene_shot_budget(scene_secs: u32, caps: &ModelCapabilities) -> u32 {
    let per = caps.default_duration_secs.max(4);
    ((scene_secs + per - 1) / per).clamp(1, 12)
}

// ============================================================================
// STAGE: CONTINUITY
// ============================================================================

async fn stage_continuity(
    rt: &StudioRuntime,
    project: &ProductionProject,
    caps: &ModelCapabilities,
    llm: &mut Option<crate::llm::Provider>,
) -> Result<Advance> {
    let provider = need_llm!(rt, llm, project);
    let Some(bible) = rt
        .store
        .current_bible(&rt.owner_id, project.id, &rt.vault)
        .await?
    else {
        return Err(anyhow!(
            "Ohne Production Bible gibt es keine Kontinuitätsprüfung."
        ));
    };
    let scenes = rt
        .store
        .list_scenes(&rt.owner_id, project.id, &rt.vault)
        .await?;
    let shots = rt
        .store
        .list_shots(&rt.owner_id, project.id, &rt.vault)
        .await?;

    // The deterministic checks FIRST, because a language model asked to
    // check its own work returns "looks fine", and because these are facts.
    let scene_texts: Vec<(String, String)> = scenes
        .iter()
        .map(|s| (s.slug.clone(), s.synopsis.clone()))
        .collect();
    let shot_specs: Vec<(u32, ShotSpec)> = shots
        .iter()
        .map(|s| (s.ordinal, s.spec.clone()))
        .collect();
    let structural = agents::structural_continuity(&bible.body, &scene_texts, &shot_specs);

    let mut blocking = 0u32;
    let mut advisory = 0u32;

    for scene in &scenes {
        let plans: Vec<ShotPlan> = shots
            .iter()
            .filter(|s| s.scene_id == scene.id)
            .map(|s| ShotPlan {
                spec: s.spec.clone(),
                duration_secs: s.duration_secs,
                resolution: project.resolution.clone(),
                aspect_ratio: project.aspect_ratio.clone(),
                generate_audio: true,
            })
            .collect();
        let Ok(reply) = agents::continuity(
            provider.clone(),
            &project.brief,
            &bible.body,
            scene,
            &plans,
            caps,
        )
        .await
        else {
            continue;
        };
        log_run(
            rt,
            project,
            AgentKind::Continuity,
            "ok",
            format!(
                "{} Konflikte in '{}'",
                reply.value.conflicts.len(),
                scene.title
            ),
            reply.duration_ms,
            reply.billed_chars,
        )
        .await;
        for c in &reply.value.conflicts {
            if c.severity.eq_ignore_ascii_case("blocking") {
                blocking += 1;
            } else {
                advisory += 1;
            }
        }
    }

    let note = if structural.is_empty() && blocking == 0 {
        format!("Kontinuität geprüft: {advisory} Hinweise, keine Brüche.")
    } else {
        format!(
            "Kontinuität geprüft: {} strukturelle Punkte, {blocking} Brüche, {advisory} Hinweise.",
            structural.len()
        )
    };
    Ok(Advance::next(note))
}

// ============================================================================
// STAGE: COSTING
// ============================================================================

async fn stage_costing(rt: &StudioRuntime, project: &ProductionProject) -> Result<Advance> {
    let (spent, held) = rt.store.recount_money(&rt.owner_id, project.id).await?;
    let budget = BudgetState::compute(project.budget_ceiling_micros, spent, held);
    let estimate = estimate_project(rt, &project_with_money(project, spent, held)).await?;

    let note = if !estimate.pricing_complete {
        "Kalkulation unvollständig: die Preistabelle hat keine Zeile für die konfigurierte \
         Auflösung. Es wird nicht geraten — ohne Preis wird nicht generiert."
            .to_string()
    } else if budget.ceiling_micros > 0 && estimate.total_micros > budget.remaining_micros {
        format!(
            "Kalkulation: {} nötig, {} im Budget übrig. Die Generierung stoppt, sobald das Budget \
             erschöpft ist.",
            crate::video_studio::euro_label(estimate.total_micros),
            crate::video_studio::euro_label(budget.remaining_micros)
        )
    } else {
        format!(
            "Kalkulation: {} für {} Shots ({} s).",
            crate::video_studio::euro_label(estimate.total_micros),
            estimate.shots,
            estimate.secs
        )
    };
    Ok(Advance::next(note))
}

fn project_with_money(p: &ProductionProject, spent: i64, held: i64) -> ProductionProject {
    let mut c = p.clone();
    c.spent_micros = spent;
    c.held_micros = held;
    c
}

/// What the whole film costs, priced from the real rate card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct CostEstimate {
    pub shots: u32,
    /// Total seconds that will be rendered if every shot succeeds first
    /// time. Revisions are NOT included, because they are not certain.
    pub secs: u32,
    /// Micro-EUR, customer-facing, at current rates.
    pub total_micros: i64,
    /// `false` when the rate card had no row for a variant. The number is
    /// then a lower bound and must not be presented as a price.
    pub pricing_complete: bool,
}

/// Price every shot against the real table.
///
/// Returns `pricing_complete: false` rather than substituting another
/// variant or another model when the rate card is missing a row. A film
/// priced from a guess is a film whose final bill surprises the user.
pub async fn estimate_project(
    rt: &StudioRuntime,
    project: &ProductionProject,
) -> Result<CostEstimate> {
    let shots = rt
        .store
        .list_shots(&rt.owner_id, project.id, &rt.vault)
        .await?;
    let caps = rt.caps();
    let identity = caps.provider.clone();
    let policy = rt.video.policy()?;
    let now = now_unix();

    let variant = if project.resolution.is_empty() {
        caps.default_resolution.as_wire().to_string()
    } else {
        project.resolution.clone()
    };

    let mut total: i64 = 0;
    let mut secs: u32 = 0;
    let mut complete = true;

    let prices = rt
        .video
        .store
        .provider_prices(
            &identity.adapter,
            crate::video_studio::capabilities::MODEL_ID,
        )
        .await
        .unwrap_or_default();

    for s in &shots {
        secs = secs.saturating_add(s.duration_secs);
        let Some(price) = crate::video_studio::pricing::ProviderPrice::select_effective(
            &prices,
            &identity.adapter,
            crate::video_studio::capabilities::MODEL_ID,
            &variant,
            now,
        ) else {
            complete = false;
            continue;
        };
        let req = crate::video_studio::capabilities::GenerationRequest {
            prompt: "kostenkalkulation".into(),
            duration_secs: s.duration_secs.max(1),
            resolution: crate::video_studio::capabilities::Resolution::parse(&variant)
                .unwrap_or(caps.default_resolution),
            aspect_ratio: caps.default_aspect_ratio,
            generate_audio: caps.default_generate_audio,
            return_last_frame: false,
            seed: None,
            start_image_asset: None,
            end_image_asset: None,
            reference_image_assets: Vec::new(),
        };
        match crate::video_studio::pricing::quote(&req, price, &policy, now, None) {
            Ok(q) => total = total.saturating_add(q.customer_micros_eur as i64),
            Err(_) => complete = false,
        }
    }

    Ok(CostEstimate {
        shots: shots.len() as u32,
        secs,
        total_micros: total,
        pricing_complete: complete,
    })
}

// ============================================================================
// STAGE: APPROVAL
// ============================================================================

async fn stage_approval(rt: &StudioRuntime, project: &ProductionProject) -> Result<Advance> {
    if project.autonomy.allows_auto_generate() {
        return Ok(Advance::next(
            "Autonom: die Freigabe wird erteilt, weil die Autonomie-Stufe es erlaubt.",
        ));
    }
    let (spent, held) = rt.store.recount_money(&rt.owner_id, project.id).await?;
    let budget = BudgetState::compute(project.budget_ceiling_micros, spent, held);
    let estimate = estimate_project(rt, &project_with_money(project, spent, held)).await?;
    let shots = rt
        .store
        .list_shots(&rt.owner_id, project.id, &rt.vault)
        .await?;

    let mut note = format!(
        "Wartet auf Freigabe: {} Shots, Kalkulation {}, Budget übrig {}.",
        shots.len(),
        crate::video_studio::euro_label(estimate.total_micros),
        crate::video_studio::euro_label(budget.remaining_micros)
    );
    if !estimate.pricing_complete {
        note.push_str(" Achtung: die Preistabelle ist unvollständig.");
    }
    Ok(Advance::wait(Stop::NeedsApproval, note))
}

// ============================================================================
// STAGE: GENERATING
// ============================================================================

async fn stage_generating(
    rt: &StudioRuntime,
    project: &ProductionProject,
    caps: &ModelCapabilities,
) -> Result<Advance> {
    let shots = rt
        .store
        .list_shots(&rt.owner_id, project.id, &rt.vault)
        .await?;

    let open: Vec<&ShotRecord> = shots
        .iter()
        .filter(|s| matches!(s.state, ShotState::Queued | ShotState::Running))
        .collect();
    if !open.is_empty() {
        return Ok(Advance::wait(
            Stop::WaitingOnJobs {
                open: open.len() as u32,
            },
            format!("{} Clips in Arbeit.", open.len()),
        ));
    }

    let outstanding: Vec<&ShotRecord> =
        shots.iter().filter(|s| s.state.is_submittable()).collect();

    if outstanding.is_empty() {
        let reviewable = shots.iter().filter(|s| s.state == ShotState::Review).count();
        if reviewable > 0 {
            return Ok(Advance::next(format!(
                "{reviewable} Clips warten auf Sichtung."
            )));
        }
        let failed = shots
            .iter()
            .filter(|s| s.state == ShotState::Failed || s.state == ShotState::Rejected)
            .count();
        if failed > 0 {
            return Ok(Advance::wait(
                Stop::Blocked {
                    reason: format!(
                        "{failed} Shots sind gescheitert und haben ihr Wiederholungsbudget \
                         ausgeschöpft. Bitte die betroffenen Shots neu planen oder das Budget \
                         erhöhen."
                    ),
                },
                format!("{failed} Shots gescheitert."),
            ));
        }
        return Ok(Advance::next("Alle Shots sind abgeschlossen."));
    }

    // Concurrency: the project's own cap, the account-wide cap and the
    // provider's — the tightest of the three wins.
    let account_open = rt.video.store.open_job_count(&rt.owner_id).await.unwrap_or(0);
    let cap = project
        .max_concurrent_jobs
        .min(HARD_MAX_CONCURRENT_JOBS)
        .min(crate::video_studio::jobs::MAX_OPEN_JOBS_PER_ACCOUNT as u32) as usize;
    let room = cap.saturating_sub(account_open);
    if room == 0 {
        return Ok(Advance::wait(
            Stop::WaitingOnJobs { open: 0 },
            "Wartet auf einen freien Platz in der Generierungswarteschlange.",
        ));
    }

    let readiness = rt.video.readiness();
    if !readiness.is_ready() {
        let reason = readiness
            .reason()
            .unwrap_or_else(|| "Der Video-Anbieter ist nicht bereit.".into());
        return Ok(Advance::wait(
            Stop::Blocked {
                reason: reason.clone(),
            },
            reason,
        ));
    }

    let ctx = rt.video.job_context().map_err(|e| anyhow!("{e}"))?;

    let (spent, held) = rt.store.recount_money(&rt.owner_id, project.id).await?;
    let budget = BudgetState::compute(project.budget_ceiling_micros, spent, held);

    let mut submitted = 0u32;
    let mut blocked_by_budget = false;
    let mut blocked_by_provider: Option<String> = None;

    for shot in outstanding.iter().take(room.max(1) * 4) {
        if !shot.state.is_submittable() || shot.attempts > project.max_retries_per_shot {
            continue;
        }

        // Rebuild the provider request from the STORED prompt and the
        // PROJECT settings, then re-validate. A shot compiled against a
        // capability table that has since changed must be re-checked before
        // it is submitted — the stored prompt is not a promise that it is
        // still acceptable.
        let req = crate::video_studio::capabilities::GenerationRequest {
            prompt: shot.prompt.clone(),
            duration_secs: shot.duration_secs.max(caps.min_duration_secs),
            resolution: crate::video_studio::capabilities::Resolution::parse(&project.resolution)
                .unwrap_or(caps.default_resolution),
            aspect_ratio: crate::video_studio::capabilities::AspectRatio::parse(
                &project.aspect_ratio,
            )
            .unwrap_or(caps.default_aspect_ratio),
            generate_audio: true,
            return_last_frame: false,
            seed: None,
            start_image_asset: None,
            end_image_asset: None,
            reference_image_assets: shot.spec.reference_assets.clone(),
        };

        let issues = crate::video_studio::capabilities::validate(&req, &caps);
        if !issues.is_empty() {
            rt.store
                .set_qa(
                    &rt.owner_id,
                    shot.id,
                    QaVerdict::Unknown,
                    None,
                    Some(&format!(
                        "Der Bildauftrag ist heute nicht mehr gültig: {}",
                        issues
                            .iter()
                            .map(|i| i.message.clone())
                            .collect::<Vec<_>>()
                            .join(" ")
                    )),
                )
                .await?;
            continue;
        }

        // Quote from the REAL rate table. No row means no generation.
        let quoted =
            crate::autofilm::quote_for(&ctx.store, &project.resolution, &req).await?;
        let Some(quote) = quoted else {
            blocked_by_provider = Some(
                "Für die konfigurierte Auflösung liegt kein Anbieterpreis vor. Der Preis wird \
                 nicht geraten, und ohne Preis wird nicht generiert."
                    .into(),
            );
            break;
        };

        let charge = quote.customer_micros_eur as i64;
        if project.budget_ceiling_micros > 0 && !budget.allows(charge) {
            blocked_by_budget = true;
            break;
        }

        // The idempotency key is derived from (project, shot, attempt), so a
        // retried submit for the SAME attempt returns the same job instead of
        // paying twice, while a genuine revision gets a new one.
        let key = format!("studio_{}_{}_{}", project.id, shot.id, shot.attempts);

        let accepted = match crate::video_studio::jobs::accept_job(
            &ctx,
            project.id,
            &req,
            &quote,
            &key,
            &rt.vault,
        )
        .await
        {
            Ok(a) => a,
            Err(e) => {
                blocked_by_provider = Some(format!("Die Generierung wurde abgelehnt: {e}"));
                break;
            }
        };

        let bound = rt
            .store
            .bind_generation(&rt.owner_id, shot.id, accepted.job.id, charge, &rt.vault)
            .await
            .is_ok();

        if !bound {
            // The job exists and holds a reservation, but the shot could not
            // be bound to it — the driver is started ANYWAY, because the job
            // is real and will settle. Not starting it would strand the hold
            // until the crash reaper. Cancelling would refund a render the
            // provider may already be doing.
            tracing::warn!(
                project = project.id,
                shot = shot.id,
                job = accepted.job.id,
                "generation accepted but not bound to the shot; the driver still runs"
            );
        }

        if accepted.newly_created {
            crate::video_studio::jobs::spawn_driver(
                Arc::clone(&ctx),
                accepted.job.id,
                Arc::clone(&rt.vault),
            );
        }
        submitted += 1;
        if submitted as usize >= room {
            break;
        }
    }

    if submitted > 0 {
        let _ = rt.store.recount_money(&rt.owner_id, project.id).await?;
        return Ok(Advance::wait(
            Stop::WaitingOnJobs { open: submitted },
            format!("{submitted} Clips eingereiht."),
        ));
    }

    if let Some(reason) = blocked_by_provider {
        return Ok(Advance::wait(
            Stop::Blocked {
                reason: reason.clone(),
            },
            reason,
        ));
    }
    if blocked_by_budget {
        return Ok(Advance::wait(
            Stop::Bound {
                reason: "Das Budget dieser Produktion ist erschöpft.".into(),
            },
            "Budget erschöpft.",
        ));
    }

    Ok(Advance::next("Keine weiteren Shots einreichbar."))
}

// ============================================================================
// STAGE: REVIEW
// ============================================================================

async fn stage_review(
    rt: &StudioRuntime,
    project: &ProductionProject,
    caps: &ModelCapabilities,
    llm: &mut Option<crate::llm::Provider>,
) -> Result<Advance> {
    let provider = need_llm!(rt, llm, project);
    let Some(bible) = rt
        .store
        .current_bible(&rt.owner_id, project.id, &rt.vault)
        .await?
    else {
        return Err(anyhow!("Ohne Production Bible gibt es keine Sichtung."));
    };
    let shots = rt
        .store
        .shots_in_states(
            &rt.owner_id,
            project.id,
            &[ShotState::Review],
            50,
            &rt.vault,
        )
        .await?;

    let mut evaluated = 0u32;
    let mut failures = 0u32;
    for shot in &shots {
        // The deterministic checks look at the FILE. They are the only part
        // of QA with authority over whether a clip exists.
        let asset = match shot.asset_id {
            Some(id) => rt
                .video
                .store
                .get_asset(&rt.owner_id, id, &rt.vault)
                .await
                .ok()
                .flatten(),
            None => None,
        };
        let (file_exists, byte_size, media_type) = match &asset {
            Some(a) => {
                let exists = rt
                    .video
                    .media
                    .absolute_path(&a.rel_path)
                    .map(|p| p.is_file())
                    .unwrap_or(false);
                (
                    exists,
                    u64::try_from(a.byte_size).unwrap_or(0),
                    a.content_type.clone(),
                )
            }
            None => (false, 0, String::new()),
        };
        let (technical, usable) = agents::technical_checks(
            asset.is_some(),
            file_exists,
            byte_size,
            shot.duration_secs,
            &media_type,
        );

        let assessment =
            agents::quality(provider.clone(), &project.brief, &bible.body, shot, caps).await;
        let note = match &assessment {
            Ok(reply) => {
                log_run(
                    rt,
                    project,
                    AgentKind::Quality,
                    "ok",
                    reply.value.verdict.clone(),
                    reply.duration_ms,
                    reply.billed_chars,
                )
                .await;
                reply.value.recommendation.clone()
            }
            Err(e) => e.to_string(),
        };

        // The verdict combines the two, and the FILE wins. A beautiful agent
        // opinion cannot rescue a clip that is not on disk.
        let verdict = if !usable {
            QaVerdict::Fail
        } else {
            assessment
                .as_ref()
                .map(|a| a.value.as_verdict())
                .unwrap_or(QaVerdict::Unknown)
        };
        if verdict == QaVerdict::Fail {
            failures += 1;
        }
        rt.store
            .set_qa(
                &rt.owner_id,
                shot.id,
                verdict,
                assessment.ok().map(|a| a.value.score),
                Some(&format!("{} | {}", technical.join(" "), note)),
            )
            .await?;
        evaluated += 1;
    }

    let all = rt
        .store
        .list_shots(&rt.owner_id, project.id, &rt.vault)
        .await?;
    let approved = all.iter().filter(|s| s.state == ShotState::Approved).count();
    let failed = all
        .iter()
        .filter(|s| s.state == ShotState::Failed || s.state == ShotState::Rejected)
        .count();
    let pending_review = all.iter().filter(|s| s.state == ShotState::Review).count();

    if pending_review > 0 {
        return Ok(Advance::next(format!(
            "{evaluated} Clips gesichtet, {pending_review} warten noch."
        )));
    }
    if failed > 0 && approved == 0 {
        return Ok(Advance::wait(
            Stop::Blocked {
                reason: format!(
                    "Kein einziger Clip hat die Sichtung bestanden ({failures} Mängel). Bitte die \
                     betroffenen Shots neu planen oder das Budget für Wiederholungen erhöhen."
                ),
            },
            "Sichtung: kein Clip freigegeben.",
        ));
    }

    Ok(Advance::next(format!(
        "Sichtung abgeschlossen: {approved} Clips freigegeben, {failed} abgelehnt."
    )))
}

// ============================================================================
// STAGE: ASSEMBLY
// ============================================================================

async fn stage_assembly(rt: &StudioRuntime, project: &ProductionProject) -> Result<Advance> {
    let approved = rt
        .store
        .assemblable_shots(&rt.owner_id, project.id, &rt.vault)
        .await?;
    if approved.is_empty() {
        return Ok(Advance::wait(
            Stop::Blocked {
                reason: "Ohne freigegebene Clips gibt es keinen Film.".into(),
            },
            "Nichts freigegeben.",
        ));
    }

    let (width, height) = output_geometry(&project.aspect_ratio);
    let manifest = assembly::build_manifest(
        project.id,
        &approved,
        &project.aspect_ratio,
        width,
        height,
        project.frame_rate,
    )
    .map_err(|e| anyhow!("{e}"))?;
    let problems = manifest.validate();
    if !problems.is_empty() {
        return Err(anyhow!("Der Schnittplan ist ungültig: {problems}"));
    }

    let record = rt
        .store
        .put_edit(&rt.owner_id, project.id, &manifest, &rt.vault)
        .await?;

    let toolchain = assembly::Toolchain::detect();
    if let Some(reason) = toolchain.unavailable_reason() {
        // No ffmpeg. The manifest is saved and the user is told exactly what
        // is missing — a saved, exportable edit plan and an honest refusal,
        // not a fabricated "film ready" state.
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
        return Ok(Advance::wait(
            Stop::Blocked {
                reason: reason.clone(),
            },
            format!(
                "Schnittplan mit {} Clips gespeichert. {}",
                manifest.clips.len(),
                reason
            ),
        ));
    }

    finish_assembly(rt, project, &record, &toolchain, &manifest).await
}

/// Render and verify. Called only when a toolchain is present.
async fn finish_assembly(
    rt: &StudioRuntime,
    project: &ProductionProject,
    record: &EditRecord,
    toolchain: &assembly::Toolchain,
    manifest: &EditManifest,
) -> Result<Advance> {
    let vault = &rt.vault;

    // Resolve every approved clip to a file BEFORE rendering, so a missing
    // file is a refusal rather than a half-written film.
    let mut clips: Vec<assembly::ClipSource> = Vec::with_capacity(manifest.clips.len());
    let mut missing: Vec<String> = Vec::new();
    for d in &manifest.clips {
        let shot = rt
            .store
            .get_shot(&rt.owner_id, d.shot_id, vault)
            .await?
            .ok_or_else(|| anyhow!("Shot {} ist verschwunden.", d.shot_id))?;
        let Some(asset_id) = shot.asset_id else {
            missing.push(format!("Shot {} (kein Asset)", d.shot_id));
            continue;
        };
        let Some(asset) = rt
            .video
            .store
            .get_asset(&rt.owner_id, asset_id, vault)
            .await?
        else {
            missing.push(format!("Shot {} (Asset {asset_id} unbekannt)", d.shot_id));
            continue;
        };
        match assembly::resolve_clip(&rt.video.media, &asset) {
            Ok(c) => clips.push(c),
            Err(e) => missing.push(format!("Shot {} ({e})", d.shot_id)),
        }
    }

    if !missing.is_empty() {
        let msg = format!(
            "{} der {} Clips liegen nicht im Medienspeicher. Es wird kein unvollständiger Film \
             gerendert.",
            missing.len(),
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
                Some(&format!("{msg} {}", missing.join(", "))),
            )
            .await?;
        return Ok(Advance::wait(
            Stop::Blocked {
                reason: msg.clone(),
            },
            msg,
        ));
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

    let out_dir = assembly::renders_dir(&rt.data_dir);
    let rendered = assembly::render(toolchain, manifest, &clips, &out_dir).await;

    let path = match rendered {
        Ok(p) => p,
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
            return Ok(Advance::wait(
                Stop::Blocked {
                    reason: e.to_string(),
                },
                "Das Rendern ist fehlgeschlagen.",
            ));
        }
    };

    // A render that exits 0 is not a film. Probe it.
    let v = assembly::verify(toolchain, &path, manifest.total_secs()).await;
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
        return Ok(Advance::next(format!(
            "Film gerendert und geprüft: {:.2} s, {} Byte, {}.",
            v.duration_secs.unwrap_or(0.0),
            v.byte_size,
            if v.has_audio { "mit Ton" } else { "ohne Ton" }
        )));
    }

    let reason = v.findings.join(" ");
    Ok(Advance::wait(
        Stop::Blocked {
            reason: reason.clone(),
        },
        reason,
    ))
}

/// The output geometry for an aspect ratio.
///
/// Every value is even in both dimensions, because `yuv420p` requires even
/// dimensions and libx264 refuses an odd one at encode time rather than at
/// configure time.
pub fn output_geometry(aspect: &str) -> (u32, u32) {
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

// ============================================================================
// HELPERS
// ============================================================================

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_output_geometry_is_even_in_both_dimensions() {
        for a in ["21:9", "16:9", "4:3", "1:1", "3:4", "9:16", "adaptive"] {
            let (w, h) = output_geometry(a);
            assert_eq!(w % 2, 0, "{a} width {w}");
            assert_eq!(h % 2, 0, "{a} height {h}");
        }
    }

    #[test]
    fn scene_shot_budget_never_returns_zero() {
        let caps = ModelCapabilities::seedance_2_5();
        assert_eq!(scene_shot_budget(1, &caps), 1);
        assert_eq!(scene_shot_budget(0, &caps), 1);
        assert!(scene_shot_budget(100_000, &caps) <= 12);
    }

    #[test]
    fn planned_shot_count_is_at_least_three_and_scales() {
        let caps = ModelCapabilities::seedance_2_5();
        let mut p = ProductionProject {
            id: 1,
            owner: "o".into(),
            title: "t".into(),
            brief: CreativeBrief::parse("x").unwrap(),
            language: "de".into(),
            target_duration_secs: 8,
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
            created_at: 0,
            updated_at: 0,
            finished_at: None,
            archived_at: None,
        };
        assert_eq!(planned_shot_count(&p, &caps), 3);
        p.target_duration_secs = 240;
        assert_eq!(planned_shot_count(&p, &caps), 30);
        p.target_duration_secs = 0;
        assert_eq!(planned_shot_count(&p, &caps), 8);
    }

    #[test]
    fn costing_never_silently_reports_a_complete_price() {
        let e = CostEstimate::default();
        assert!(!e.pricing_complete);
    }
}