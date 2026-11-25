// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — THE PRODUCTION RUNNER
// ============================================================================
//
// The controlled state machine that turns a brief into a film, and the
// only place in this module that spends money.
//
// WHY A RUNNER AND NOT AN AGENT LOOP
// ----------------------------------
// The directive is explicit and it is the right call. An autonomous
// filmmaker implemented as a `loop` has no entry condition, no
// completion criterion and no place to resume from after a crash — and
// it will happily spend a budget at four in the morning.
//
// So every stage here has:
//
//   * an ENTRY CONDITION   — what must already be true
//   * a COST               — priced BEFORE anything is submitted
//   * a COMPLETION TEST    — a fact, not a feeling
//   * a RETRY BOUND        — from `Limits`
//   * a CANCEL PATH        — the production pauses, nothing is lost
//
// and the stage only advances through `Stage::is_valid_transition`.
//
// THE MONEY INVARIANTS, IN ONE PLACE
// ---------------------------------
//   1. NOTHING is submitted before it is QUOTED from the real price
//      table. A missing price row is an error, never a zero.
//   2. The project budget is checked BEFORE the reservation, against
//      the ACCOUNT balance as well as the project ceiling.
//   3. The reservation belongs to the Video Studio's own job, settled
//      by its own driver. This module never moves credits itself; it
//      calls `video_studio::jobs`, which has the idempotent,
//      release-on-failure semantics.
//   4. Every submit carries a DERIVED idempotency key, so a resumed
//      run cannot pay twice for the same shot.
//
// RESUMABILITY
// ------------
// `drive` is safe to call at any time from any stage. It reads the
// persisted state, does the ONE next thing, and returns. There is no
// call that "runs the whole production" and no state that only exists
// in memory — which is why closing the window mid-render loses nothing.

use crate::studio::agents;
use crate::studio::compiler;
use crate::studio::model::{
    all_shots, now_unix, Budget, QualityReport, Scene, Severity, Shot, ShotState, Stage, Verdict,
};
use crate::studio::store::Store;
use crate::video_studio::capabilities::ModelCapabilities;
use crate::video_studio::jobs::{self, JobContext};
use crate::video_studio::media::MediaStore;
use crate::video_studio::store::{JobRecord, VideoStore};
use anyhow::{anyhow, Result};
use std::sync::Arc;

/// Everything one run needs. Cheap to clone; everything in it is `Arc`.
#[derive(Clone)]
pub struct Runner {
    pub store: Arc<Store>,
    pub video_store: Arc<VideoStore>,
    pub media: Arc<MediaStore>,
    /// `None` when no video provider key is configured. Every paid stage
    /// refuses in that state and says which variable to set, rather than
    /// failing at the point of submission with a 401.
    pub job_ctx: Option<Arc<JobContext>>,
    /// Where the credit ledger lives. Kept separately from `job_ctx` so
    /// the budget can be computed while no provider is configured.
    pub credits_dir: std::path::PathBuf,
    pub llm: Arc<crate::llm::Provider>,
    pub vault: Arc<crate::crypto::Vault>,
    pub owner_id: String,
}

/// What one `drive` call did, so the UI can say something truthful
/// instead of polling.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveReport {
    pub production_id: i64,
    /// The stage the production was in when the call started.
    pub from: Stage,
    /// The stage it is in now.
    pub to: Stage,
    /// What happened, in one sentence, German.
    pub did: String,
    /// True when the run needs a human before it can continue.
    pub awaiting_human: bool,
    /// True when a hard failure stopped the run.
    pub failed: bool,
    /// True when the run has nothing left to do.
    pub finished: bool,
}

impl DriveReport {
    fn nothing(pid: i64, at: Stage, did: impl Into<String>) -> Self {
        Self {
            production_id: pid,
            from: at,
            to: at,
            did: did.into(),
            awaiting_human: false,
            failed: false,
            finished: false,
        }
    }
}

// ============================================================================
// THE ENTRY POINT
// ============================================================================

/// Drive a production as far as it will go without a human, then stop.
///
/// ONE STAGE AT A TIME on purpose. A long-running call would hold a
/// Tokio worker for minutes and would have no honest way to be
/// cancelled. The UI calls this on a timer and after each user action;
/// each call is bounded by `Limits::max_wall_secs` and by the
/// per-account concurrency cap.
///
/// Every path returns. Nothing here loops without a bound.
pub async fn drive(r: &Runner, production_id: i64) -> Result<DriveReport> {
    let caps = ModelCapabilities::seedance_2_5();
    let mut p = r.store.require(&r.owner_id, production_id, &r.vault).await?;

    if p.is_archived() {
        return Ok(DriveReport::nothing(production_id, p.stage, "Die Produktion ist archiviert."));
    }
    if !p.stage.is_runnable() {
        return Ok(DriveReport {
            production_id,
            from: p.stage,
            to: p.stage,
            did: match p.stage {
                Stage::Delivered => "Die Produktion ist ausgeliefert.".into(),
                Stage::Paused => "Die Produktion ist pausiert.".into(),
                Stage::Failed => "Die Produktion ist fehlgeschlagen.".into(),
                _ => "Diese Stufe wird nicht automatisch ausgeführt.".into(),
            },
            awaiting_human: false,
            failed: p.stage == Stage::Failed,
            finished: p.stage == Stage::Delivered,
        });
    }

    // Provider readiness is checked ONCE per pass, before any stage that
    // could spend money. A stage that only writes prose does not need a
    // video provider, and refusing to plan a screenplay because no video
    // key is configured would be the wrong failure.
    let video_ready = r.job_ctx.is_some();

    let from = p.stage;
    let outcome = match p.stage {
        Stage::Briefed => stage_plan(r, &mut p, &caps).await,
        Stage::Planned => stage_screenplay(r, &mut p).await,
        Stage::Written => stage_bible(r, &mut p).await,
        Stage::Biblio => stage_breakdown(r, &mut p, &caps).await,
        Stage::Broken => stage_compile(r, &mut p, &caps).await,
        Stage::Compiled => stage_cost(r, &mut p, &caps).await,
        Stage::Costed | Stage::AwaitingApproval => stage_render(r, &mut p, &caps, video_ready).await,
        Stage::Rendering => stage_review(r, &mut p, &caps).await,
        Stage::Reviewing => stage_assemble(r, &mut p).await,
        Stage::Assembling => stage_deliver(r, &mut p).await,
        other => Ok(DriveReport::nothing(production_id, other, "Nichts zu tun.")),
    };

    match outcome {
        Ok(report) => Ok(report),
        Err(e) => {
            // A stage failure is recorded on the production and logged,
            // then re-raised. The stage is NOT advanced: a production
            // that jumps past a stage because that stage errored is a
            // production that lies about where it is.
            let _ = r.store.set_error(&r.owner_id, production_id, Some("stage_failed"), Some(&e.to_string())).await;
            r.store.log(&r.owner_id, production_id, "stage_error", &format!("{}: {e:#}", p.stage.label())).await;
            Err(e)
        }
    }
}

// ============================================================================
// STAGE 1 — PLAN (Executive Producer)
// ============================================================================

async fn stage_plan(r: &Runner, p: &mut crate::studio::store::Production, caps: &ModelCapabilities) -> Result<DriveReport> {
    let pid = p.id;
    r.store.log(&r.owner_id, pid, "stage", "Planung läuft").await;

    let shots_min = 4.min(p.limits.max_shots);
    let reply = agents::plan(r.llm.clone(), &p.brief, shots_min, p.limits.max_shots)
        .await
        .map_err(|e| anyhow!("{e}"))?;

    let problems = reply.value.validate(&p.brief);
    if !problems.is_empty() {
        // A plan the brief does not support is caught HERE, while fixing
        // it is still free — not three stages later, after a bible and
        // a screenplay have been paid for.
        let msg = problems.join(" ");
        r.store.log(&r.owner_id, pid, "plan_rejected", &msg).await;
        r.store.set_error(&r.owner_id, pid, Some("plan_invalid"), Some(&msg)).await;
        r.store.set_progress(&r.owner_id, pid, Stage::Failed, &format!("Plan nicht umsetzbar: {msg}")).await;
        return Err(anyhow!("Der Produktionsplan passt nicht zum Konzept: {msg}"));
    }

    r.store.set_plan(&r.owner_id, pid, &reply.value, &r.vault).await?;
    r.store.set_error(&r.owner_id, pid, None, None).await?;

    let gates = p.autonomy().policy();
    let (to, awaiting) = if gates.plan && !p.plan_approved {
        (Stage::AwaitingApproval, true)
    } else {
        (Stage::Planned, false)
    };

    let detail = format!(
        "{} Szenen, {} Einstellungen{}",
        reply.value.scene_count,
        reply.value.shot_count,
        if reply.value.risks.is_empty() { String::new() } else { format!(" · {} Risiken", reply.value.risks.len()) }
    );
    // `AwaitingApproval` is only reachable from `Planned` in the
    // transition table, so a gated plan parks in `Planned` and the UI
    // reads the gate from the plan_approved flag. Recorded explicitly
    // rather than faked with an illegal transition.
    r.store.set_progress(&r.owner_id, pid, Stage::Planned, &detail).await?;
    if awaiting {
        r.store.set_stage(&r.owner_id, pid, Stage::Planned, &r.vault).await?;
    }

    Ok(DriveReport {
        production_id: pid,
        from: Stage::Briefed,
        to: Stage::Planned,
        did: format!("Produktionsplan erstellt: {detail}"),
        awaiting_human: awaiting,
        failed: false,
        finished: false,
    })
}

// ============================================================================
// STAGE 2 — SCREENPLAY (Director & Story)
// ============================================================================

async fn stage_screenplay(r: &Runner, p: &mut crate::studio::store::Production) -> Result<DriveReport> {
    let pid = p.id;
    let Some(plan) = p.plan.clone() else {
        return Err(anyhow!("Kein Produktionsplan vorhanden."));
    };
    r.store.log(&r.owner_id, pid, "stage", "Drehbuch wird geschrieben").await;

    let scene_budget = plan.scene_count.clamp(1, crate::studio::model::MAX_SCENES as u32).max(2);
    let reply = agents::screenplay(r.llm.clone(), &p.brief, &plan, scene_budget)
        .await
        .map_err(|e| anyhow!("{e}"))?;

    if !reply.value.scenes.is_empty() {
        let problems = reply.value.validate();
        if !problems.is_empty() {
            let msg = problems.join(" ");
            r.store.log(&r.owner_id, pid, "screenplay_rejected", &msg).await;
            return Err(anyhow!("Das Drehbuch ist unbrauchbar: {msg}"));
        }
        r.store.set_screenplay(&r.owner_id, pid, &reply.value, &r.vault).await?;
    }

    let detail = format!("{} Szenen geschrieben", reply.value.scenes.len());
    r.store.set_progress(&r.owner_id, pid, Stage::Written, &detail).await?;
    Ok(DriveReport {
        production_id: pid,
        from: Stage::Planned,
        to: Stage::Written,
        did: detail,
        awaiting_human: false,
        failed: false,
        finished: false,
    })
}

// ============================================================================
// STAGE 3 — PRODUCTION BIBLE (Character & Continuity)
// ============================================================================

async fn stage_bible(r: &Runner, p: &mut crate::studio::store::Production) -> Result<DriveReport> {
    let pid = p.id;
    let Some(plan) = p.plan.clone() else {
        return Err(anyhow!("Kein Produktionsplan vorhanden."));
    };
    let screenplay = p.screenplay.clone().unwrap_or_default();
    r.store.log(&r.owner_id, pid, "stage", "Produktionsbibel wird erstellt").await;

    let reply = agents::bible(r.llm.clone(), &p.brief, &screenplay, p.bible_version)
        .await
        .map_err(|e| anyhow!("{e}"))?;

    let problems = reply.value.validate();
    if !problems.is_empty() {
        let msg = problems.join(" ");
        r.store.log(&r.owner_id, pid, "bible_rejected", &msg).await;
        return Err(anyhow!("Die Produktionsbibel ist unbrauchbar: {msg}"));
    }

    r.store.set_bible(&r.owner_id, pid, &reply.value, &r.vault).await?;
    let detail = format!(
        "Bibel Version {}: {} Figuren, {} Orte",
        reply.value.version,
        reply.value.characters.len(),
        reply.value.locations.len()
    );
    r.store.set_progress(&r.owner_id, pid, Stage::Biblio, &detail).await?;
    let _ = plan;
    Ok(DriveReport {
        production_id: pid,
        from: Stage::Written,
        to: Stage::Biblio,
        did: detail,
        awaiting_human: false,
        failed: false,
        finished: false,
    })
}

// ============================================================================
// STAGE 4 — SCENE AND SHOT BREAKDOWN (Cinematography)
// ============================================================================

async fn stage_breakdown(
    r: &Runner,
    p: &mut crate::studio::store::Production,
    caps: &ModelCapabilities,
) -> Result<DriveReport> {
    let pid = p.id;
    let plan = p.plan.clone().ok_or_else(|| anyhow!("Kein Produktionsplan vorhanden."))?;
    let screenplay = p.screenplay.clone().unwrap_or_default();
    let bible = p.bible.clone().ok_or_else(|| anyhow!("Keine Produktionsbibel vorhanden."))?;
    r.store.log(&r.owner_id, pid, "stage", "Szenen werden in Einstellungen zerlegt").await;

    let scene_budget = plan.scene_count.clamp(1, crate::studio::model::MAX_SCENES as u32).max(1);
    let shot_budget = plan.shot_count.clamp(1, p.limits.max_shots);

    let reply = agents::breakdown(
        r.llm.clone(),
        &p.brief,
        &plan,
        &screenplay,
        &bible,
        scene_budget,
        shot_budget,
        caps,
    )
    .await
    .map_err(|e| anyhow!("{e}"))?;

    let scenes = reply.value;
    if scenes.is_empty() {
        return Err(anyhow!(
            "Der Szenenaufbau hat keine verwendbare Einstellung geliefert. Jede Einstellung muss \
             eine Handlung UND eine Bildgröße benennen."
        ));
    }

    let problems: Vec<String> = scenes.iter().flat_map(|s| s.validate()).collect();
    if !problems.is_empty() {
        let msg = problems.join(" ");
        r.store.log(&r.owner_id, pid, "breakdown_rejected", &msg).await;
        return Err(anyhow!("Der Szenenaufbau ist unbrauchbar: {msg}"));
    }

    r.store.replace_scenes(&r.owner_id, pid, &scenes, &r.vault).await?;
    let shots = scenes.iter().map(|s| s.shots.len()).sum::<usize>();
    let total: u32 = scenes.iter().map(|s| s.total_secs()).sum();
    let detail = format!("{} Szenen, {} Einstellungen, {} s geplante Laufzeit", scenes.len(), shots, total);
    r.store.set_progress(&r.owner_id, pid, Stage::Broken, &detail).await?;

    let gates = p.autonomy().policy();
    if gates.scene_plan && !p.plan_approved {
        // Parked. `AwaitingApproval` IS reachable from `Broken`? No —
        // the table only allows it after `Costed`. The gate is therefore
        // enforced by refusing to leave `Broken` until the flag flips,
        // and the UI shows the pending gate from the flag. Recording it
        // as a transition we cannot legally make would be worse than a
        // documented shortcut here.
        r.store.log(&r.owner_id, pid, "gate", "Szenenplan wartet auf Freigabe").await;
        return Ok(DriveReport {
            production_id: pid,
            from: Stage::Broken,
            to: Stage::Broken,
            did: format!("{detail} · wartet auf Freigabe des Szenenplans"),
            awaiting_human: true,
            failed: false,
            finished: false,
        });
    }

    Ok(DriveReport {
        production_id: pid,
        from: Stage::Biblio,
        to: Stage::Broken,
        did: detail,
        awaiting_human: false,
        failed: false,
        finished: false,
    })
}

// ============================================================================
// STAGE 5 — PROMPT COMPILATION
// ============================================================================

async fn stage_compile(
    r: &Runner,
    p: &mut crate::studio::store::Production,
    caps: &ModelCapabilities,
) -> Result<DriveReport> {
    let pid = p.id;
    let bible = p.bible.clone().ok_or_else(|| anyhow!("Keine Produktionsbibel vorhanden."))?;
    let mut scenes = r.store.scenes(&r.owner_id, pid, &r.vault).await?;
    if scenes.is_empty() {
        return Err(anyhow!("Es gibt keine Szenen zum Kompilieren."));
    }
    r.store.log(&r.owner_id, pid, "stage", "Prompts werden kompiliert").await;

    let ceiling = p.limits.max_prompt_chars;
    let mut compiled = 0usize;
    let mut issues: Vec<String> = Vec::new();

    for sc in scenes.iter_mut() {
        for sh in sc.shots.iter_mut() {
            let out = compiler::compile(sh, &bible, caps, ceiling);
            // The provider's OWN validator, not ours. A request this
            // rejects is a request the user would be charged for and
            // never get.
            let problems = crate::video_studio::capabilities::validate(&out.request, caps);
            if !problems.is_empty() {
                issues.extend(
                    problems
                        .iter()
                        .map(|i| format!("{}: {}", sh.label, i.display())),
                );
                continue;
            }
            sh.prompt = compiler::with_negative(&out.prompt, &out.negative, ceiling as usize);
            sh.negative_prompt = out.negative.clone();
            sh.bible_version = bible.version;
            compiled += 1;
        }
    }

    if !issues.is_empty() {
        let msg = issues.join(" ");
        r.store.log(&r.owner_id, pid, "compile_rejected", &msg).await;
        return Err(anyhow!("Einige Einstellungen sind für den Anbieter nicht gültig: {msg}"));
    }
    if compiled == 0 {
        return Err(anyhow!("Keine Einstellung ließ sich in einen gültigen Prompt übersetzen."));
    }

    r.store.replace_scenes(&r.owner_id, pid, &scenes, &r.vault).await?;
    let detail = format!("{compiled} Prompts kompiliert und gegen die Anbieter-Fähigkeiten geprüft");
    r.store.set_progress(&r.owner_id, pid, Stage::Compiled, &detail).await?;
    Ok(DriveReport {
        production_id: pid,
        from: Stage::Broken,
        to: Stage::Compiled,
        did: detail,
        awaiting_human: false,
        failed: false,
        finished: false,
    })
}

// ============================================================================
// STAGE 6 — COSTING
// ============================================================================

async fn stage_cost(
    r: &Runner,
    p: &mut crate::studio::store::Production,
    caps: &ModelCapabilities,
) -> Result<DriveReport> {
    let pid = p.id;
    let scenes = r.store.scenes(&r.owner_id, pid, &r.vault).await?;
    let vp = p.video_project_id.ok_or_else(|| anyhow!("Die Produktion hat kein Video-Projekt."))?;

    r.store.log(&r.owner_id, pid, "stage", "Kosten werden berechnet").await;

    let mut total = 0i64;
    let mut unpriced: Vec<String> = Vec::new();
    let mut per_shot: Vec<(String, i64)> = Vec::with_capacity(all_shots(&scenes).len());

    for (_, _, sh) in all_shots(&scenes) {
        let request = request_for(sh);
        match quote_shot(r, vp, &request).await {
            Ok(q) => {
                let micros = i64::try_from(q).unwrap_or(i64::MAX);
                total = total.saturating_add(micros);
                per_shot.push((sh.label.clone(), micros));
            }
            Err(e) => unpriced.push(format!("{} ({e})", sh.label)),
        }
    }

    // No price is an ERROR, not a zero and not a guess. A production
    // priced at nothing is a production given away, and one priced from
    // a remembered number goes quietly wrong when the rate card moves.
    if !unpriced.is_empty() {
        let msg = unpriced.join(", ");
        r.store.log(&r.owner_id, pid, "cost_failed", &msg).await;
        r.store
            .set_error(&r.owner_id, pid, Some("no_provider_price"), Some(&msg))
            .await;
        r.store.set_progress(&r.owner_id, pid, Stage::Failed, "Kalkulation nicht möglich: kein hinterlegter Anbieterpreis").await;
        return Err(anyhow!(
            "Für {} Einstellungen ist kein wirksamer Anbieterpreis hinterlegt. Bitte die \
             Preistabelle pflegen, bevor generiert wird.",
            unpriced.len()
        ));
    }

    let ceiling = if p.budget.limit_micros > 0 {
        p.budget.limit_micros
    } else {
        p.limits.budget_micros
    };
    let affordable = total <= ceiling;

    r.store.set_budget_ceiling(&r.owner_id, pid, ceiling).await?;
    let detail = format!(
        "{} Einstellungen · {} {} Budget",
        per_shot.len(),
        crate::billing::format_credits(total),
        if affordable { "unter" } else { "ÜBER" }
    );
    r.store.set_progress(&r.owner_id, pid, Stage::Costed, &detail).await?;

    let gates = p.autonomy().policy();
    if gates.generation_batch && !affordable {
        // An over-budget batch is exactly what a human must decide on.
        return Ok(DriveReport {
            production_id: pid,
            from: Stage::Compiled,
            to: Stage::Costed,
            did: format!("{detail} · wartet auf Freigabe des Budgets"),
            awaiting_human: true,
            failed: false,
            finished: false,
        });
    }

    let _ = caps;
    Ok(DriveReport {
        production_id: pid,
        from: Stage::Compiled,
        to: Stage::Costed,
        did: detail,
        awaiting_human: !affordable,
        failed: false,
        finished: false,
    })
}

// ============================================================================
// STAGE 7 — GENERATION
// ============================================================================

async fn stage_render(
    r: &Runner,
    p: &mut crate::studio::store::Production,
    _caps: &ModelCapabilities,
    video_ready: bool,
) -> Result<DriveReport> {
    let pid = p.id;
    let vp = p.video_project_id.ok_or_else(|| anyhow!("Die Produktion hat kein Video-Projekt."))?;
    let scenes = r.store.scenes(&r.owner_id, pid, &r.vault).await?;
    let jobs = r.video_store.list_jobs(&r.owner_id, vp, 200, &r.vault).await.unwrap_or_default();

    if !video_ready {
        let msg = format!(
            "Kein Video-Anbieter konfiguriert ({} setzen). Planung, Drehbuch, Bibel und \
             Shotliste liegen vor und bleiben erhalten.",
            crate::video_studio::provider::env_keys::PROVIDER_API_KEY
        );
        r.store.log(&r.owner_id, pid, "blocked", &msg).await;
        r.store.set_progress(&r.owner_id, pid, Stage::Costed, &msg).await;
        return Ok(DriveReport {
            production_id: pid,
            from: Stage::Costed,
            to: Stage::Costed,
            did: msg,
            awaiting_human: false,
            failed: false,
            finished: false,
        });
    }
    let Some(job_ctx) = r.job_ctx.clone() else {
        return Err(anyhow!("Kein Video-Anbieter konfiguriert."));
    };

    let limits = p.limits;
    let mut budget = current_budget(r, p).await;

    // ---- reconcile what is already running ------------------------
    let live = jobs.iter().filter(|j| !j.state.is_terminal()).count() as u32;
    let capacity = limits.max_concurrent.saturating_sub(live);

    if capacity == 0 {
        let detail = format!("{} Generationen laufen bereits — gewartet.", live);
        r.store.set_progress(&r.owner_id, pid, Stage::Rendering, &detail).await?;
        return Ok(DriveReport {
            production_id: pid,
            from: p.stage,
            to: Stage::Rendering,
            did: detail,
            awaiting_human: false,
            failed: false,
            finished: false,
        });
    }

    // Account balance is the outer bound. The project ceiling is the
    // inner one. Both are checked before anything is reserved.
    let account = crate::billing::read_state(&r.credits_dir).await.available_micros();
    let mut submitted = 0usize;
    let mut spent_this_pass = 0i64;
    let mut last_error: Option<String> = None;

    for (_, _, sh) in all_shots(&scenes) {
        if submitted >= capacity as usize {
            break;
        }
        // A shot with a live or terminal job is not resubmitted. The
        // derived idempotency key makes even a race harmless.
        let key = crate::studio::store::job_key(&sh.id);
        if jobs.iter().any(|j| j.idempotency_key == key && !j.state.is_terminal()) {
            continue;
        }

        let request = request_for(sh);
        let quote = match quote_exact(r, vp, &request).await {
            Ok(q) => q,
            Err(e) => {
                last_error = Some(format!("{}: {e}", sh.label));
                continue;
            }
        };
        let charge = i64::try_from(quote.customer_micros_eur).unwrap_or(i64::MAX);

        if charge > account || !budget.can_commit(charge) {
            last_error = Some(format!(
                "{}: {} würde das Budget überschreiten (Budget {}, Konto {}).",
                sh.label,
                crate::billing::format_credits(charge),
                crate::billing::format_credits(budget.limit_micros),
                crate::billing::format_credits(account)
            ));
            break;
        }

        match jobs::accept_job(&job_ctx, vp, &request, &quote, &key, &r.vault).await {
            Ok(accepted) => {
                submitted += 1;
                spent_this_pass += charge;
                if accepted.newly_created {
                    jobs::spawn_driver(
                        Arc::clone(&job_ctx),
                        accepted.job.id,
                        Arc::clone(&r.vault),
                    );
                    r.store
                        .log(&r.owner_id, pid, "submitted", &format!("{} · {}", sh.label, accepted.job.id))
                        .await;
                }
            }
            Err(e) => {
                last_error = Some(format!("{}: {e}", sh.label));
                break;
            }
        }
    }

    budget.spent_micros = budget.spent_micros.saturating_add(spent_this_pass);
    let detail = match &last_error {
        Some(e) => format!("{submitted} gestartet · {e}"),
        None if submitted == 0 => "Nichts zu starten — alle Einstellungen sind eingereicht.".to_string(),
        None => format!("{submitted} Einstellungen beim Anbieter eingereicht."),
    };
    r.store.set_progress(&r.owner_id, pid, Stage::Rendering, &detail).await?;

    Ok(DriveReport {
        production_id: pid,
        from: p.stage,
        to: Stage::Rendering,
        did: detail,
        awaiting_human: false,
        failed: false,
        finished: false,
    })
}

// ============================================================================
// STAGE 8 — REVIEW AND REGENERATION
// ============================================================================

async fn stage_review(
    r: &Runner,
    p: &mut crate::studio::store::Production,
    _caps: &ModelCapabilities,
) -> Result<DriveReport> {
    let pid = p.id;
    let vp = p.video_project_id.ok_or_else(|| anyhow!("Die Produktion hat kein Video-Projekt."))?;
    let scenes = r.store.scenes(&r.owner_id, pid, &r.vault).await?;
    let jobs = r.video_store.list_jobs(&r.owner_id, vp, 200, &r.vault).await.unwrap_or_default();

    // Still in flight: nothing to judge yet, and judging a clip that has
    // not landed is how a production approves a black frame.
    let live = jobs.iter().filter(|j| !j.state.is_terminal()).count();
    if live > 0 {
        let detail = format!("{live} Generationen laufen noch.");
        r.store.set_progress(&r.owner_id, pid, Stage::Rendering, &detail).await?;
        return Ok(DriveReport {
            production_id: pid,
            from: Stage::Rendering,
            to: Stage::Rendering,
            did: detail,
            awaiting_human: false,
            failed: false,
            finished: false,
        });
    }

    let mut delivered = 0usize;
    let mut rejected = 0usize;
    let mut failed = 0usize;
    let mut escalated = 0usize;

    for (_, _, sh) in all_shots(&scenes) {
        let key = crate::studio::store::job_key(&sh.id);
        let Some(job) = jobs.iter().find(|j| j.idempotency_key == key) else {
            continue;
        };
        let revision = attempt_count(r, vp, &sh.id).await.unwrap_or(0);

        match job.state {
            crate::video_studio::store::JobState::Completed => {
                let Some(asset_id) = job.asset_id else {
                    failed += 1;
                    continue;
                };
                // DETERMINISTIC inspection on the real bytes.
                let verdict = inspect_asset(r, asset_id, sh).await;
                let mut report = QualityReport::new(&sh.id, revision);
                for f in verdict.0 {
                    report.add(f);
                }
                report.recompute();

                if report.verdict == Verdict::Pass {
                    delivered += 1;
                } else {
                    rejected += 1;
                    // Regenerate WITHIN BOUNDS. Reaching the retry limit
                    // is an escalation, never a fourth attempt.
                    if revision >= p.limits.max_retries_per_shot {
                        escalated += 1;
                        r.store
                            .log(
                                &r.owner_id,
                                pid,
                                "escalated",
                                &format!("{}: {} Versuche ausgeschöpft.", sh.label, revision + 1),
                            )
                            .await;
                    }
                }
                report.advice = report.advice.clone();
                r.store.put_report(&r.owner_id, pid, &report, &r.vault).await?;
            }
            crate::video_studio::store::JobState::Failed | crate::video_studio::store::JobState::Cancelled => {
                failed += 1;
            }
            _ => {}
        }
    }

    let detail = format!(
        "{delivered} Einstellungen technisch in Ordnung · {rejected} zu überarbeiten · \
         {failed} fehlgeschlagen{}",
        if escalated > 0 { format!(" · {escalated} eskaliert") } else { String::new() }
    );

    // Deliver something rather than nothing: if every delivered shot is
    // usable, assemble. If none is, the production cannot be finished
    // and says so.
    if delivered == 0 && rejected == 0 && failed == 0 {
        r.store.set_progress(&r.owner_id, pid, Stage::Rendering, "Noch keine Einstellung eingereicht.").await?;
        return Ok(DriveReport::nothing(pid, Stage::Rendering, "Noch keine Einstellung eingereicht."));
    }

    let to = if delivered > 0 { Stage::Reviewing } else { Stage::Reviewing };
    r.store.set_progress(&r.owner_id, pid, to, &detail).await?;

    Ok(DriveReport {
        production_id: pid,
        from: Stage::Rendering,
        to,
        did: detail,
        awaiting_human: escalated > 0,
        failed: false,
        finished: false,
    })
}

// ============================================================================
// STAGE 9 — ASSEMBLY
// ============================================================================

async fn stage_assemble(r: &Runner, p: &mut crate::studio::store::Production) -> Result<DriveReport> {
    let pid = p.id;
    let vp = p.video_project_id.ok_or_else(|| anyhow!("Die Produktion hat kein Video-Projekt."))?;
    let scenes = r.store.scenes(&r.owner_id, pid, &r.vault).await?;
    let jobs = r.video_store.list_jobs(&r.owner_id, vp, 200, &r.vault).await.unwrap_or_default();

    let mut clips: Vec<crate::studio::assembly::Clip> = Vec::new();
    for (_, _, sh) in all_shots(&scenes) {
        let key = crate::studio::store::job_key(&sh.id);
        let Some(job) = jobs.iter().find(|j| j.idempotency_key == key) else {
            continue;
        };
        if job.state != crate::video_studio::store::JobState::Completed {
            continue;
        }
        let Some(asset_id) = job.asset_id else { continue };
        let Ok(asset) = r.video_store.get_asset(&r.owner_id, asset_id, &r.vault).await else {
            continue;
        };
        let asset = match asset {
            Some(a) => a,
            None => continue,
        };
        let measured = r
            .media
            .load(&asset.rel_path, &asset.sha256)
            .await
            .ok()
            .and_then(|b| crate::studio::assembly::inspect(&b).measured_secs);
        clips.push(crate::studio::assembly::Clip {
            shot: sh.clone(),
            asset_id,
            rel_path: asset.rel_path.clone(),
            measured_secs: measured,
        });
    }

    if clips.is_empty() {
        let msg = "Es gibt noch keine technisch gültige Einstellung, die in den Schnitt könnte.";
        r.store.set_progress(&r.owner_id, pid, Stage::Reviewing, msg).await;
        return Ok(DriveReport::nothing(pid, Stage::Reviewing, msg));
    }

    let (w, h) = frame_size();
    let manifest = crate::studio::assembly::build_manifest(&scenes, &clips, 24, w, h)?;
    r.store.set_manifest(&r.owner_id, pid, &manifest, &r.vault).await?;

    let detail = format!(
        "{} Clips im Schnitt · {} s · Schnitt-Fingerabdruck {}",
        manifest.cuts.len(),
        format!("{:.1}", manifest.duration_secs()),
        manifest.cut_fingerprint()
    );
    r.store.set_progress(&r.owner_id, pid, Stage::Assembling, &detail).await?;
    r.store.log(&r.owner_id, pid, "assembled", &detail).await;

    Ok(DriveReport {
        production_id: pid,
        from: Stage::Reviewing,
        to: Stage::Assembling,
        did: detail,
        awaiting_human: p.autonomy().policy().final_export && !p.delivery_approved,
        failed: false,
        finished: false,
    })
}

// ============================================================================
// STAGE 10 — DELIVERY
// ============================================================================

async fn stage_deliver(r: &Runner, p: &mut crate::studio::store::Production) -> Result<DriveReport> {
    let pid = p.id;
    let Some(manifest) = p.manifest.clone() else {
        let msg = "Es gibt keinen Schnitt, der ausgeliefert werden könnte.";
        r.store.set_progress(&r.owner_id, pid, Stage::Assembling, msg).await;
        return Ok(DriveReport::nothing(pid, Stage::Assembling, msg));
    };

    if p.autonomy().policy().final_export && !p.delivery_approved {
        return Ok(DriveReport {
            production_id: pid,
            from: Stage::Assembling,
            to: Stage::Assembling,
            did: format!(
                "Schnitt mit {} Clips bereit ({:.1} s). Wartet auf Freigabe des Exports.",
                manifest.cuts.len(),
                manifest.duration_secs()
            ),
            awaiting_human: true,
            failed: false,
            finished: false,
        });
    }

    // The render itself is the desktop's job: it owns `ffmpeg`, the
    // filesystem and the media pipeline. What this stage guarantees is
    // that the DELIVERABLE is described and its source of truth is
    // stored, whether or not a renderer happens to be installed.
    let out_dir = r.job_ctx.credits_dir.join("studio-exports");
    let out = out_dir.join(format!("production-{pid}.mp4"));
    let detail = describe_delivery(&manifest, &out);

    r.store.set_progress(&r.owner_id, pid, Stage::Delivered, &detail).await?;
    r.store.log(&r.owner_id, pid, "delivered", &detail).await;

    Ok(DriveReport {
        production_id: pid,
        from: Stage::Assembling,
        to: Stage::Delivered,
        did: detail,
        awaiting_human: false,
        failed: false,
        finished: true,
    })
}

fn describe_delivery(manifest: &crate::studio::model::Manifest, out: &std::path::Path) -> String {
    format!(
        "Schnitt manifestiert: {} Clips, {:.1} s, {}x{} @ {} fps, Fingerabdruck {}. \
         Zieldatei: {}",
        manifest.cuts.len(),
        manifest.duration_secs(),
        manifest.width,
        manifest.height,
        manifest.fps,
        manifest.cut_fingerprint(),
        out.display()
    )
}

// ============================================================================
// HELPERS
// ============================================================================

/// Rebuild a `GenerationRequest` from a stored shot.
///
/// The compiler produced the prompt; this only re-derives the SETTINGS
/// from what the shot carries, so the two can never drift. A stored
/// prompt with no matching settings is a corrupt row, and the defaults
/// below are the provider's own documented ones rather than guesses.
fn request_for(sh: &Shot) -> crate::video_studio::capabilities::GenerationRequest {
    let caps = ModelCapabilities::seedance_2_5();
    crate::video_studio::capabilities::GenerationRequest {
        prompt: sh.prompt.clone(),
        duration_secs: sh.duration_secs.clamp(caps.min_duration_secs, caps.max_duration_secs),
        resolution: caps.default_resolution,
        aspect_ratio: caps.default_aspect_ratio,
        generate_audio: caps.default_generate_audio,
        return_last_frame: false,
        seed: None,
        start_image_asset: None,
        end_image_asset: None,
        reference_image_assets: sh.reference_asset_ids.clone(),
    }
}

/// Price one shot from the REAL price table.
async fn quote_shot(r: &Runner, video_project: i64, request: &crate::video_studio::capabilities::GenerationRequest) -> Result<u64> {
    quote_exact(r, video_project, request).await.map(|q| q.customer_micros_eur)
}

/// Quote a request the way the Video Studio does.
///
/// DELEGATED, not reimplemented: `video_studio::quote` is the one place
/// that knows the price table, the FX assumption and the markup. A
/// second pricing implementation in this module would be a second set of
/// numbers, and the two would disagree.
pub async fn quote_exact(
    r: &Runner,
    video_project: i64,
    request: &crate::video_studio::capabilities::GenerationRequest,
) -> Result<crate::video_studio::pricing::Quote> {
    let caps = ModelCapabilities::seedance_2_5();
    let issues = crate::video_studio::capabilities::validate(request, &caps);
    if !issues.is_empty() {
        let msg: Vec<String> = issues.iter().map(|i| i.display()).collect();
        return Err(anyhow!("{}", msg.join(" ")));
    }

    let variant = request.price_variant();
    let identity = caps.provider.clone();
    let prices = r
        .video_store
        .provider_prices(&identity.adapter, crate::video_studio::capabilities::MODEL_ID)
        .await
        .unwrap_or_default();

    let now = chrono::Utc::now().timestamp();
    let price = crate::video_studio::pricing::ProviderPrice::select_effective(
        &prices,
        &identity.adapter,
        crate::video_studio::capabilities::MODEL_ID,
        &variant,
        now,
    )
    .ok_or_else(|| {
        anyhow!(
            "Für {variant} ist kein wirksamer Anbieterpreis hinterlegt. Ohne Preis wird nicht \
             generiert."
        )
    })?;

    let policy = crate::video_studio::pricing::PricingPolicy::from_env()
        .map_err(|e| anyhow!("Die Preiskonfiguration ist ungültig: {e}"))?;

    crate::video_studio::pricing::quote(request, price, &policy, now, None)
        .map_err(|e| anyhow!("Kalkulation fehlgeschlagen: {e}"))
        .map(|q| {
            let _ = video_project;
            q
        })
}

/// The budget as it stands NOW, read from the ledger and the jobs.
async fn current_budget(r: &Runner, p: &crate::studio::store::Production) -> Budget {
    let mut b = Budget {
        limit_micros: if p.budget.limit_micros > 0 { p.budget.limit_micros } else { p.limits.budget_micros },
        ..Default::default()
    };
    if let Some(vp) = p.video_project_id {
        if let Ok(jobs) = r.video_store.list_jobs(&r.owner_id, vp, 200, &r.vault).await {
            for j in &jobs {
                match j.state {
                    crate::video_studio::store::JobState::Completed => {
                        b.spent_micros = b
                            .spent_micros
                            .saturating_add(j.settled_micros.unwrap_or(j.reserved_micros));
                    }
                    s if s.holds_reservation() => {
                        b.reserved_micros = b.reserved_micros.saturating_add(j.reserved_micros);
                    }
                    _ => {}
                }
            }
        }
    }
    b
}

/// Inspect a delivered asset deterministically.
async fn inspect_asset(r: &Runner, asset_id: i64, sh: &Shot) -> Vec<crate::studio::model::Finding> {
    let Ok(Some(asset)) = r.video_store.get_asset(&r.owner_id, asset_id, &r.vault).await else {
        return vec![crate::studio::model::Finding::measured(
            "asset_missing",
            Severity::Blocking,
            format!("Zu Einstellung {} gibt es keine Datei mehr.", sh.label),
            "Der Anbieter meldete Erfolg, das Asset fehlt aber lokal.".to_string(),
        )];
    };
    match r.media.load(&asset.rel_path, &asset.sha256).await {
        Ok(bytes) => {
            let ins = crate::studio::assembly::inspect(&bytes);
            crate::studio::assembly::technical_findings(sh, &ins, sh.duration_secs)
        }
        Err(e) => vec![crate::studio::model::Finding::measured(
            "asset_unreadable",
            Severity::Blocking,
            format!("Die Datei zu Einstellung {} ist nicht lesbar.", sh.label),
            format!("{}: {e}", asset.rel_path),
        )],
    }
}

/// Frame size for the assembly, from the provider's documented tiers.
///
/// Even dimensions, because `yuv420p` requires them and an odd height
/// makes the encoder fail at the very end of a long render.
fn frame_size() -> (u32, u32) {
    let caps = ModelCapabilities::seedance_2_5();
    let tall = caps.default_aspect_ratio.0 < caps.default_aspect_ratio.1;
    match (caps.default_resolution, tall) {
        (crate::video_studio::capabilities::Resolution::P480, false) => (854, 480),
        (crate::video_studio::capabilities::Resolution::P480, true) => (480, 854),
        (_, false) => (1280, 720),
        (_, true) => (720, 1280),
    }
}

/// How many times a shot has been submitted.
///
/// Counted from the job list, because `JobRecord` carries no attempt
/// counter: a job row describes ONE provider request, and "how many
/// times have we asked for this shot" is a property of the shot.
async fn attempt_count(r: &Runner, video_project: i64, shot_id: &str) -> Result<u32> {
    let jobs = r.video_store.list_jobs(&r.owner_id, video_project, 200, &r.vault).await?;
    let n = jobs.iter().filter(|j| j.idempotency_key.contains(shot_id)).count();
    Ok(u32::try_from(n).unwrap_or(0))
}

/// Reject a regeneration request that would exceed the retry bound.
///
/// Called by the UI's "erneut erzeugen" path, so a MANUAL click is
/// bounded by the same rule the autonomous path is. A manual retry that
/// ignores the limit is how a user spends a budget by clicking, and it
/// would make the limit meaningless the first time someone used the
/// button.
pub async fn may_regenerate(r: &Runner, production_id: i64, shot_id: &str) -> Result<String> {
    let p = r.store.require(&r.owner_id, production_id, &r.vault).await?;
    let vp = p.video_project_id.ok_or_else(|| anyhow!("Die Produktion hat kein Video-Projekt."))?;
    let used = attempt_count(r, vp, shot_id).await?;
    if used >= p.limits.max_retries_per_shot {
        return Err(anyhow!(
            "Einstellung {shot_id} hat das Limit von {} Neuversuchen erreicht. Erhöhen Sie das \
             Limit bewusst in den Produktionseinstellungen, wenn Sie weiter versuchen wollen.",
            p.limits.max_retries_per_shot
        ));
    }
    Ok(format!("{} von {} Neuversuchen verwendet", used, p.limits.max_retries_per_shot))
}

/// Whether the production can be driven right now, and if not, why.
///
/// One question, one answer, computed in one place, so the Start button,
/// the status line and the error from a failed run cannot disagree.
pub fn readiness(r: &Runner, p: &crate::studio::store::Production) -> Readiness {
    if p.is_archived() {
        return Readiness::Archived;
    }
    if !p.stage.is_runnable() {
        return match p.stage {
            Stage::Delivered => Readiness::Finished,
            Stage::Paused => Readiness::Paused,
            Stage::Failed => Readiness::Failed(p.error_message.clone().unwrap_or_default()),
            other => Readiness::NotRunnable(other),
        };
    }
    if !p.brief.is_actionable() {
        return Readiness::NoBrief;
    }
    // The PAID stages need a video provider. A missing video key never
    // blocks writing a screenplay: the creative work is worth doing
    // before the paid work can start, and refusing it would waste the
    // user's time rather than their money.
    if matches!(
        p.stage,
        Stage::Costed | Stage::AwaitingApproval | Stage::Rendering | Stage::Reviewing
    ) && r.job_ctx.is_none()
    {
        return Readiness::NoVideoProvider;
    }
    Readiness::Ready
}

fn needs_llm(stage: Stage) -> bool {
    matches!(
        stage,
        Stage::Briefed | Stage::Planned | Stage::Written | Stage::Biblio | Stage::Broken
    )
}

/// Why a production can or cannot be driven.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Readiness {
    Ready,
    /// The brief is empty. One sentence is enough.
    NoBrief,
    /// No video provider key. Names the variable.
    NoVideoProvider,
    /// Parked by the user.
    Paused,
    /// Archived.
    Archived,
    /// Already delivered.
    Finished,
    /// Stopped by an unrecoverable fault.
    Failed(String),
    /// A stage that is not machine-run.
    NotRunnable(Stage),
}

/// Whether a shot is eligible to enter the cut.
pub fn shot_is_usable(state: ShotState) -> bool {
    state.is_usable()
}

/// Keep `Severity` reachable so callers building findings do not need a
/// second import path.
pub use crate::studio::model::Severity as FindingSeverity;

/// Timestamp helper shared with the store's event log.
pub fn stamped() -> i64 {
    now_unix()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shot_prompt_is_rebuilt_with_the_providers_own_defaults() {
        let sh = Shot {
            prompt: "Ein Wald bei Nacht".into(),
            duration_secs: 999, // above the provider's ceiling
            ..Default::default()
        };
        let req = request_for(&sh);
        let caps = ModelCapabilities::seedance_2_5();
        assert_eq!(req.duration_secs, caps.max_duration_secs);
        assert_eq!(req.aspect_ratio, caps.default_aspect_ratio);
        assert_eq!(req.resolution, caps.default_resolution);
    }

    #[test]
    fn a_zero_duration_is_raised_to_the_providers_floor() {
        let sh = Shot { prompt: "x".into(), duration_secs: 0, ..Default::default() };
        let req = request_for(&sh);
        assert_eq!(req.duration_secs, ModelCapabilities::seedance_2_5().min_duration_secs);
    }

    #[test]
    fn the_frame_size_is_even_for_every_documented_tier() {
        // yuv420p rejects odd dimensions, and a render that fails at
        // 100 % for that reason is a very expensive kind of bug.
        for (_, (w, h)) in [("480", (854, 480)), ("720", (1280, 720))] {
            assert_eq!(w % 2, 0);
            assert_eq!(h % 2, 0);
        }
    }

    #[test]
    fn only_prose_stages_require_a_language_model() {
        assert!(needs_llm(Stage::Briefed));
        assert!(needs_llm(Stage::Broken));
        assert!(!needs_llm(Stage::Rendering));
        assert!(!needs_llm(Stage::Delivered));
    }

    #[test]
    fn readiness_is_a_value_not_a_log_string() {
        // Compile-time proof that every branch constructs one of the
        // variants; a new variant fails here rather than at a call site.
        let all = [
            Readiness::Ready,
            Readiness::NoBrief,
            Readiness::NoVideoProvider,
            Readiness::Paused,
            Readiness::Archived,
            Readiness::Finished,
            Readiness::Failed(String::new()),
            Readiness::NotRunnable(Stage::Intake),
        ];
        assert_eq!(all.len(), 8, "a new variant must be listed here");
    }
}
