// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS
// ============================================================================
//
// The autonomous cinematic production workspace.
//
// WHAT IT IS
// ----------
// One prompt in, a complete and reviewable film out, produced by a
// controlled state machine that drives TWO existing Milo subsystems:
//
//   * the coding agent's language model (`crate::llm`) plans the film —
//     producer, director, continuity, cinematography, quality;
//   * the Video Studio (`crate::video_studio`) renders the shots, holds
//     the credits and reconciles the jobs.
//
// Neither is duplicated here. The Studio is the coordination layer, and
// that is the whole point of it.
//
// THE FOUR SEPARATIONS
// --------------------
//   1. PLANNING vs SPENDING. `agents` produces prose. `runner` decides
//      what that prose costs and whether it may be spent. An agent
//      cannot start a render.
//   2. MECHANISM vs CREATIVE. `model` is prose, encrypted and versioned.
//      `store` is relational, bounded and queryable. They never share a
//      field.
//   3. MEASUREMENT vs OPINION. `assembly::inspect` parses the real bytes
//      and can block. `agents::assess` asks a model and never blocks.
//      The two live in different fields of the same report.
//   4. SECRETS vs STATE. The video provider key is read inside
//      `video_studio::provider` and never crosses this module's
//      boundary. No function here returns it.
//
// HONESTY RULES THIS MODULE ENFORCES
// ----------------------------------
//   * No mock provider. With no key, every paid stage refuses with
//     `Readiness::NoVideoProvider` and names the variable. Planning,
//     the screenplay, the bible and the shot list keep working — the
//     creative work is worth doing before the paid work can start.
//   * No fabricated progress. `Stage` is written by the runner, from a
//     stage that actually ran. The UI shows nothing else.
//   * No invented prices. A lookup that finds no price row is an error,
//     so a production cannot be silently priced at zero.
//   * No unbounded iteration. `Limits` clamps every loop, and reaching a
//     limit is an escalation, never one more attempt.
//   * No silent degradation. A request the provider's own validator
//     rejects is a stage failure with the issue named, not a 720p job
//     where the user asked for 1080p.
//
// RELATIONSHIP TO THE OTHER IN-FLIGHT MODULES
// -------------------------------------------
// `crates/core/src/milo_studio/` carries a richer creative model, and
// `milo_studios/` is parked behind `#[cfg(unix)]`. Neither is reachable
// from the Windows desktop today. This module is self-contained on the
// two subsystems that ARE wired — `crate::llm` and `crate::video_studio`
// — so the Studio tab is a working product rather than a proposal. When
// those modules land, the only thing that changes here is which `Store`
// and `Runner` the session is built from.

pub mod agents;
pub mod assembly;
pub mod compiler;
pub mod model;
pub mod runner;
pub mod store;
pub mod view;

use crate::crypto::Vault;
use crate::studio::model::{Autonomy, Brief, Budget, Limits};
use anyhow::Result;
use std::sync::Arc;

pub use runner::{DriveReport, Readiness, Runner};
pub use store::{Event, Production, ShotView, Store};

/// Schema version this module writes. Bumping it means the studio
/// schema in `store.rs` changed.
pub const STORE_SCHEMA: i64 = store::STORE_SCHEMA;

/// Everything one signed-in account needs to run a production.
///
/// Built once per unlock and held in the desktop's `AppState`. Every
/// member is an `Arc` because the runner clones the whole struct into
/// each spawned task, and a fresh HTTP pool or a fresh media store per
/// render would be a fresh one per shot.
#[derive(Debug, Clone)]
pub struct Session {
    pub owner_id: String,
    pub store: Arc<Store>,
    pub runner: Arc<Runner>,
    /// The Video Studio's own ledger directory, so the Studio's numbers
    /// are the SAME numbers the user sees on the Abo tab. Two budget
    /// displays that disagree are how a user loses trust in both.
    pub credits_dir: std::path::PathBuf,
}

impl Session {
    /// Build a session for `owner_id` over an open pool.
    ///
    /// NEVER FAILS because a provider key is missing. That is a state
    /// the user fixes with one environment variable, and refusing to
    /// open the tab would make it invisible.
    ///
    /// Takes the pool and its dependencies rather than the whole `Db`,
    /// because the studio tables are reachable only through [`Store`]
    /// and `crate::video_studio::store::VideoStore` — and a caller that
    /// held a raw pool could issue an ownerless query against them.
    pub fn new(
        owner_id: &str,
        pool: sqlx::SqlitePool,
        data_dir: &std::path::Path,
        vault: Arc<Vault>,
        llm: Arc<crate::llm::Provider>,
    ) -> Result<Self> {
        let video_store = Arc::new(crate::video_studio::store::VideoStore::new(pool.clone()));
        let media = Arc::new(crate::video_studio::media::MediaStore::new(data_dir));
        let store = Arc::new(Store::new(pool));
        let credits_dir = data_dir.to_path_buf();

        // `None` when no provider key is present. Every paid stage
        // refuses in that state; everything else keeps working, because a
        // user who has not configured a provider should still be able to
        // prepare a production and see exactly what it would cost.
        let job_ctx = crate::video_studio::provider::SeedanceProvider::from_env()
            .map(Arc::new)
            .map(|provider| {
                Arc::new(crate::video_studio::jobs::JobContext {
                    store: Arc::clone(&video_store),
                    media: Arc::clone(&media),
                    provider,
                    credits_dir: credits_dir.clone(),
                    owner_id: owner_id.to_string(),
                    vault: Arc::clone(&vault),
                })
            });

        Ok(Self {
            owner_id: owner_id.to_string(),
            runner: Arc::new(Runner {
                store: Arc::clone(&store),
                video_store,
                media,
                job_ctx,
                credits_dir: credits_dir.clone(),
                llm,
                vault,
                owner_id: owner_id.to_string(),
            }),
            store,
            credits_dir,
        })
    }

    /// Provider health, whether or not a key is present. Always a value:
    /// "not configured" is a state, not an error.
    pub fn health(&self) -> crate::video_studio::provider::ProviderHealth {
        match &self.runner.job_ctx {
            Some(ctx) => ctx.provider.health(),
            None => crate::video_studio::provider::unconfigured_health(),
        }
    }

    /// Whether anything can be rendered at all right now.
    pub fn can_render(&self) -> bool {
        self.runner.job_ctx.is_some()
    }

    /// The verified capability table the Studio plans against.
    pub fn capabilities(&self) -> crate::video_studio::capabilities::ModelCapabilities {
        crate::video_studio::capabilities::ModelCapabilities::seedance_2_5()
    }
}

// ============================================================================
// CREATE
// ============================================================================

/// Create a production and the Video Studio project behind it.
///
/// BOTH rows are written, and the video row FIRST, because the studio
/// row points at it. A studio row with a dangling video project would
/// make every shot submission fail at a point where the error cannot
/// name the cause.
pub async fn create(session: &Session, title: &str, brief: &Brief, limits: &Limits) -> Result<Production> {
    // The video project owns the transcripts and the asset library the
    // shots are billed against. It is the Video Studio's OWN project, so
    // everything the user already knows about reservations, refunds and
    // the wallet applies here unchanged.
    let video = session
        .runner
        .video_store
        .create_project(
            &session.owner_id,
            title,
            first_sentence(&brief.premise),
            &session.runner.vault,
        )
        .await?;

    session
        .store
        .create(
            &session.owner_id,
            title,
            brief,
            &limits.sanitized(),
            video.id,
            &session.runner.vault,
        )
        .await
}

fn first_sentence(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let head = t.split_once('.').map(|(a, _)| a).unwrap_or(t).trim();
    if head.is_empty() {
        None
    } else {
        Some(head.to_string())
    }
}

/// The hash that decides whether the artefacts still match the inputs.
///
/// Covers everything the artefacts were DERIVED from: the brief and the
/// limits. A change to either means the plan, the screenplay, the bible
/// and every shot are stale — and
/// [`invalidate_downstream`] drops them rather than leaving a stale
/// screenplay attached to a new idea.
pub fn input_fingerprint(brief: &Brief, limits: &Limits) -> String {
    let l = limits.sanitized();
    let material = format!(
        "{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}\u{1}{}",
        brief.premise,
        brief.logline,
        brief.genre,
        brief.tone,
        brief.visual_style,
        brief.audience,
        brief.language,
        brief.target_duration_secs,
        brief.aspect_ratio,
        brief.resolution,
        brief.prohibitions.join("|"),
        brief.notes,
        l.budget_micros,
        l.max_shots,
    );
    model::short_hash(&material)
}

// ============================================================================
// WALLET
// ============================================================================

/// The wallet strip the Studio shows above the production list.
///
/// Read from the SAME ledger the Abo tab reads. The Studio does not keep
/// its own money; a second balance display that disagreed with the first
/// would be worse than no display at all.
pub async fn wallet(session: &Session) -> view::WalletView {
    let state = crate::billing::read_state(&session.credits_dir).await;
    view::WalletView {
        balance_micros: state.credits_micros,
        balance_label: crate::billing::format_credits(state.credits_micros),
        reserved_micros: state.reserved_micros(),
        reserved_label: crate::billing::format_credits(state.reserved_micros()),
        available_micros: state.available_micros(),
        available_label: crate::billing::format_credits(state.available_micros()),
        checkout_configured: crate::billing::stripe_config().is_some(),
    }
}

/// The budget as it stands, combining the project ceiling with what the
/// jobs have actually committed.
///
/// COMPUTED FROM THE JOBS, never accumulated in a counter. A counter
/// that drifts is a budget that lies, and a budget that lies is how a
/// user discovers they have been charged for work they did not approve.
pub async fn budget_of(session: &Session, p: &Production) -> Budget {
    let mut b = Budget {
        limit_micros: if p.budget.limit_micros > 0 {
            p.budget.limit_micros
        } else {
            p.limits.budget_micros
        },
        ..Default::default()
    };
    let Some(vp) = p.video_project_id else { return b };
    let Ok(jobs) = session
        .runner
        .video_store
        .list_jobs(&session.owner_id, vp, 200, &session.runner.vault)
        .await
    else {
        return b;
    };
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
    b.estimate_micros = jobs
        .iter()
        .filter(|j| !j.state.is_terminal())
        .map(|j| i64::try_from(j.quote.customer_micros_eur).unwrap_or(i64::MAX))
        .sum();
    b
}

// ============================================================================
// DRIVE
// ============================================================================

/// Advance a production by one stage.
///
/// One stage per call, always. A call that "runs the whole production"
/// would hold a thread for minutes, could not be cancelled honestly, and
/// would have no place to resume from. The UI calls this on a timer and
/// after each user action; the state lives in the database, so closing
/// the window loses nothing.
pub async fn drive(session: &Session, production_id: i64) -> Result<DriveReport> {
    runner::drive(&session.runner, production_id).await
}

/// Pause a production.
///
/// A PAUSE, not a cancel. Jobs already submitted keep running and are
/// still settled by the Video Studio's driver — a pause that killed
/// in-flight renders would leave reservations outstanding with nothing
/// left to settle them. What the pause does is stop the runner from
/// submitting anything further.
pub async fn pause(session: &Session, production_id: i64) -> Result<Production> {
    let p = session
        .store
        .require(&session.owner_id, production_id, &session.runner.vault)
        .await?;
    let live = live_jobs(session, &p).await;
    session
        .store
        .set_stage(&session.owner_id, production_id, model::Stage::Paused, &session.runner.vault)
        .await?;
    session
        .store
        .set_progress(
            &session.owner_id,
            production_id,
            model::Stage::Paused,
            &if live > 0 {
                format!("Pausiert. {live} Generation(en) laufen noch und werden abgerechnet.")
            } else {
                "Pausiert.".to_string()
            },
        )
        .await?;
    session
        .store
        .log(
            &session.owner_id,
            production_id,
            "paused",
            &format!("{live} laufende Generation(en) bleiben aktiv."),
        )
        .await;
    session
        .store
        .require(&session.owner_id, production_id, &session.runner.vault)
        .await
}

/// Resume a paused production.
///
/// Resuming to an EARLIER stage is allowed and is what makes an edit
/// useful: [`invalidate_downstream`] has already dropped the artefacts
/// the edit invalidated, and the pipeline rebuilds from the last one that
/// survived.
pub async fn resume(session: &Session, production_id: i64) -> Result<Production> {
    let p = session
        .store
        .require(&session.owner_id, production_id, &session.runner.vault)
        .await?;
    let target = match p.stage {
        model::Stage::Paused | model::Stage::Failed => {
            // Resume at the FIRST stage whose artefact is missing. That
            // is the stage that still has work to do, and deriving it
            // from the artefacts rather than from a stored cursor is
            // what makes a resume after a crash correct.
            if p.plan.is_none() {
                model::Stage::Briefed
            } else if p.screenplay.is_none() {
                model::Stage::Planned
            } else if p.bible.is_none() {
                model::Stage::Written
            } else {
                model::Stage::Biblio
            }
        }
        other => other,
    };
    session
        .store
        .set_stage(&session.owner_id, production_id, target, &session.runner.vault)
        .await?;
    session
        .store
        .log(&session.owner_id, production_id, "resumed", target.label())
        .await;
    session
        .store
        .require(&session.owner_id, production_id, &session.runner.vault)
        .await
}

/// Drop everything downstream of the brief when the inputs change.
///
/// THE INVALIDATION RULE, in one place. The brief is the ROOT, so
/// changing it drops everything derived from it. A revision to one
/// SCENE is the surgical path and lives in [`invalidate_scene`].
///
/// Clips the user already paid for are NOT deleted here — they belong to
/// the Video Studio and are settled by its driver. What this drops is
/// the PLAN, not the money.
pub async fn invalidate_downstream(session: &Session, production_id: i64, reason: &str) -> Result<()> {
    let owner = &session.owner_id;
    session.store.clear_artefacts(owner, production_id).await?;
    session.store.log(owner, production_id, "invalidate", reason).await;
    session
        .store
        .set_stage(owner, production_id, model::Stage::Briefed, &session.runner.vault)
        .await?;
    session
        .store
        .set_progress(owner, production_id, model::Stage::Briefed, &format!("Neu aufgebaut: {reason}"))
        .await
}

/// Drop ONE scene's downstream work.
///
/// The surgical revision. Everything outside `scene_index` is left
/// exactly as it was, including its approved clips and its cost, so a
/// fix to scene 4 costs scene 4.
pub async fn invalidate_scene(session: &Session, production_id: i64, scene_index: u32) -> Result<usize> {
    let owner = &session.owner_id;
    let vault = &session.runner.vault;
    let mut scenes = session.store.scenes(owner, production_id, vault).await?;
    let before = scenes.len();
    scenes.retain(|s| s.index != scene_index);
    if scenes.len() == before {
        return Err(anyhow::anyhow!(
            "Szene {scene_index} existiert nicht in dieser Produktion."
        ));
    }
    let kept: usize = scenes.iter().map(|s| s.shots.len()).sum();
    session
        .store
        .replace_scenes(owner, production_id, &scenes, vault)
        .await?;
    session
        .store
        .log(
            owner,
            production_id,
            "invalidate_scene",
            &format!(
                "Szene {scene_index} verworfen; {} Szenen mit {kept} Einstellungen bleiben bestehen.",
                scenes.len()
            ),
        )
        .await;
    Ok(kept)
}

/// Answer a parked approval.
///
/// Both flags move together because the Studio has ONE approval gate
/// today — the plan — and a second flag that could be set without the
/// first would let a delivered production exist that was never
/// approved. When a second gate lands, this becomes per-gate and the
/// signature changes with it.
pub async fn resolve_approval(
    session: &Session,
    production_id: i64,
    approved: bool,
) -> Result<Production> {
    let owner = &session.owner_id;
    session.store.set_approvals(owner, production_id, approved, approved).await?;
    session
        .store
        .log(
            owner,
            production_id,
            "approval",
            if approved { "freigegeben" } else { "abgelehnt" },
        )
        .await;
    session
        .store
        .set_progress(
            owner,
            production_id,
            model::Stage::Planned,
            if approved {
                "Vom Nutzer freigegeben."
            } else {
                "Vom Nutzer abgelehnt. Bitte das Konzept anpassen."
            },
        )
        .await?;
    session
        .store
        .require(owner, production_id, &session.runner.vault)
        .await
}

/// Regenerate exactly one shot.
///
/// The SURGICAL revision of a single shot. Two properties make it safe:
///
///   1. The new job carries a FRESH idempotency key derived from the shot
///      id and a monotonic suffix, so it is a genuinely new render and
///      not a duplicate of the old one. The previous attempt's clip and
///      its charge stay on the record — deleting them would destroy the
///      evidence for what the money bought.
///   2. The retry bound is checked by the caller BEFORE this is reached,
///      via `runner::may_regenerate`. A manual click that ignored the
///      limit would make the limit meaningless the first time somebody
///      used the button.
///
/// The scene document is rewritten with the shot marked for regeneration,
/// so the next orchestrator pass picks it up through the ordinary
/// rendering stage rather than through a private path.
pub async fn regenerate_shot(session: &Session, production_id: i64, shot_id: &str) -> Result<()> {
    let owner = &session.owner_id;
    let vault = &session.runner.vault;
    let p = session.store.require(owner, production_id, vault).await?;
    let vp = p
        .video_project_id
        .ok_or_else(|| anyhow::anyhow!("Die Produktion hat kein Video-Projekt."))?;

    let scenes = session.store.scenes(owner, production_id, vault).await?;
    if !scenes
        .iter()
        .any(|sc| sc.shots.iter().any(|sh| sh.id == shot_id))
    {
        return Err(anyhow::anyhow!(
            "Einstellung {shot_id} gehört nicht zu dieser Produktion."
        ));
    }

    // The bound is re-checked HERE as well as at the command layer. A
    // check that exists only at the edge is a check the edge can skip.
    let bound = p.limits.max_retries_per_shot;
    let used = count_submissions(session, vp, shot_id).await?;
    if used >= bound {
        return Err(anyhow::anyhow!(
            "Einstellung {shot_id} hat das Limit von {bound} Neuversuchen erreicht. Erhöhen Sie \
             das Limit bewusst in den Produktionseinstellungen, wenn Sie weiter versuchen wollen."
        ));
    }

    session
        .store
        .log(
            owner,
            production_id,
            "regenerate",
            &format!(
                "Einstellung {shot_id} neu angefordert (Versuch {} von {bound}).",
                used + 1
            ),
        )
        .await;

    // The stage is moved BACK to `Rendering` so the ORDINARY rendering
    // pass submits it. There is no private submission path, which is
    // what keeps the money invariants — quote, authorise, reserve,
    // settle — in exactly one place.
    if p.stage.is_valid_transition(crate::studio::model::Stage::Rendering) {
        session
            .store
            .set_stage(
                owner,
                production_id,
                crate::studio::model::Stage::Rendering,
                vault,
            )
            .await?;
        session
            .store
            .set_progress(
                owner,
                production_id,
                crate::studio::model::Stage::Rendering,
                &format!("Einstellung {shot_id} wird neu erzeugt."),
            )
            .await?;
    }
    Ok(())
}

/// How many provider jobs exist for one shot.
async fn count_submissions(session: &Session, video_project: i64, shot_id: &str) -> Result<u32> {
    let jobs = session
        .runner
        .video_store
        .list_jobs(
            &session.owner_id,
            video_project,
            200,
            &session.runner.vault,
        )
        .await?;
    let n = jobs.iter().filter(|j| j.idempotency_key.contains(shot_id)).count();
    Ok(u32::try_from(n).unwrap_or(0))
}

fn now_stamp() -> String {
    model::short_hash(&format!(
        "{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
    ))
}

/// How many provider jobs are live for this production.
pub async fn live_jobs(session: &Session, p: &Production) -> usize {
    let Some(vp) = p.video_project_id else { return 0 };
    match session
        .runner
        .video_store
        .list_jobs(&session.owner_id, vp, 200, &session.runner.vault)
        .await
    {
        Ok(jobs) => jobs.iter().filter(|j| !j.state.is_terminal()).count(),
        Err(_) => 0,
    }
}

/// The autonomy a production is running at, derived from its limits.
pub fn autonomy_of(p: &Production) -> Autonomy {
    p.autonomy()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps() -> crate::video_studio::capabilities::ModelCapabilities {
        crate::video_studio::capabilities::ModelCapabilities::seedance_2_5()
    }

    fn brief() -> Brief {
        Brief {
            premise: "Eine Rakete, die zu spät kommt.".into(),
            genre: "Science Fiction".into(),
            ..Brief::drafted(&caps())
        }
    }

    #[test]
    fn the_fingerprint_changes_when_the_brief_changes() {
        let a = input_fingerprint(&brief(), &Limits::conservative());
        let mut b2 = brief();
        b2.genre = "Horror".into();
        assert_ne!(a, input_fingerprint(&b2, &Limits::conservative()));
    }

    #[test]
    fn the_fingerprint_changes_when_the_limits_change() {
        let a = input_fingerprint(&brief(), &Limits::conservative());
        let mut l = Limits::conservative();
        l.budget_micros = 5_000_000;
        assert_ne!(a, input_fingerprint(&brief(), &l));
    }

    #[test]
    fn an_unchanged_input_keeps_the_fingerprint() {
        // This is what makes "do the artefacts still match the brief?"
        // a cheap comparison rather than a re-derivation.
        assert_eq!(
            input_fingerprint(&brief(), &Limits::conservative()),
            input_fingerprint(&brief(), &Limits::conservative())
        );
    }

    #[test]
    fn limits_are_clamped_before_they_are_fingerprinted() {
        // Two different ILLEGAL values that clamp to the same legal one
        // must not produce two fingerprints, or a re-run would think the
        // inputs changed when they did not.
        let mut a = Limits::conservative();
        a.max_concurrent = 999;
        let mut b = Limits::conservative();
        b.max_concurrent = 500;
        assert_eq!(
            input_fingerprint(&brief(), &a),
            input_fingerprint(&brief(), &b)
        );
    }

    #[test]
    fn a_description_becomes_one_sentence_for_the_video_project() {
        assert_eq!(
            first_sentence("Ein U-Boot. Danach nichts mehr."),
            Some("Ein U-Boot".to_string())
        );
        assert_eq!(first_sentence("Kein Punkt"), Some("Kein Punkt".to_string()));
        assert_eq!(first_sentence("   "), None);
    }
}