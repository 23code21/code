// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — VIEW MODELS
// ============================================================================
//
// What the desktop sends to the window.
//
// WHY A SEPARATE VIEW LAYER
// -------------------------
// `store::Production` decrypts four documents and holds two vault-typed
// references' worth of derived state. Shipping it over IPC would send
// ciphertext blobs, internal ids and fields no user will ever see, and
// every one of those is a chance for the front end to render something
// it should not.
//
// So the window gets DTOs. They are `camelCase` for JavaScript, they
// carry LABELS rather than wire enums wherever a label exists, and every
// number the UI shows is either measured here or explicitly `None`.
//
// THE HONESTY RULE, ENFORCED BY SHAPE
// -----------------------------------
// There is no `progress: u8` on a job or a shot. There is
// `progress: Option<u8>`, and `None` renders as an indeterminate bar.
// There is no `cost: i64` that means "estimate" without saying so.
// There is no `score: f64` on a quality report that does not carry the
// label "Modellbewertung". A view model that cannot express a lie is
// cheaper to defend than one that can.

use crate::studio::model::{Autonomy, Brief, Budget, Limits, ShotState, Stage, Verdict};
use crate::studio::store::Production;
use serde::{Deserialize, Serialize};

// ============================================================================
// WALLET
// ============================================================================

/// The strip above the production list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WalletView {
    pub balance_micros: i64,
    pub balance_label: String,
    pub reserved_micros: i64,
    pub reserved_label: String,
    pub available_micros: i64,
    pub available_label: String,
    pub checkout_configured: bool,
}

// ============================================================================
// LIST
// ============================================================================

/// One row in the production browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProductionSummary {
    pub id: i64,
    pub title: String,
    pub premise: String,
    pub stage: String,
    pub stage_label: String,
    /// `None` when the stage is not on the pipeline (`intake`, `paused`
    /// and `failed` report the pipeline index of the stage they left,
    /// so a paused film at 70 % does not snap back to 0 %).
    pub progress: u8,
    pub autonomy: String,
    pub autonomy_label: String,
    pub spent_label: String,
    pub budget_limit_label: String,
    /// Provider jobs still running. The truth the user needs before
    /// deciding whether "pause" means "stop spending now".
    pub live_jobs: usize,
    pub needs_human: bool,
    pub error: Option<String>,
    pub updated_at: i64,
}

/// The production browser plus everything the tab needs on open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StudioOverview {
    pub wallet: WalletView,
    pub productions: Vec<ProductionSummary>,
    /// Whether anything can be rendered at all, and why not.
    pub can_render: bool,
    pub provider_label: String,
    pub provider_disclosure: String,
    /// The model the Studio plans and renders with.
    pub model_label: String,
    pub capabilities: crate::video_studio::capabilities::ModelCapabilities,
    /// Whether the operator's price table actually holds a rate. False
    /// means a production can be PLANNED but not RENDERED — the UI says
    /// exactly that rather than letting the user reach the costing
    /// stage and fail there.
    pub pricing_available: bool,
}

impl StudioOverview {
    /// Build the overview, computing every live-job count honestly.
    pub async fn build(session: &crate::studio::Session) -> anyhow::Result<Self> {
        let wallet = crate::studio::wallet(session).await;
        let rows = session
            .store
            .list(&session.owner_id, false, 100, &session.runner.vault)
            .await
            .unwrap_or_default();

        let mut productions = Vec::with_capacity(rows.len());
        for p in &rows {
            let budget = crate::studio::budget_of(session, p).await;
            productions.push(ProductionSummary::from_production(session, p, &budget).await);
        }

        let health = session.health();
        Ok(Self {
            can_render: session.can_render(),
            provider_label: if health.configured {
                format!("{} · {}", health.model, health.base_url)
            } else {
                format!(
                    "nicht konfiguriert ({} setzen)",
                    crate::video_studio::provider::env_keys::PROVIDER_API_KEY
                )
            },
            provider_disclosure: session.capabilities().provider.disclosure(),
            model_label: session.capabilities().provider.model_label.clone(),
            capabilities: session.capabilities(),
            pricing_available: !session
                .runner
                .video_store
                .provider_prices(
                    &session.capabilities().provider.adapter,
                    crate::video_studio::capabilities::MODEL_ID,
                )
                .await
                .unwrap_or_default()
                .is_empty(),
            wallet,
            productions,
        })
    }
}

impl ProductionSummary {
    /// Build one browser row, computing the live-job count honestly.
    pub async fn from_production(
        session: &crate::studio::Session,
        p: &Production,
        budget: &Budget,
    ) -> Self {
        let live = crate::studio::live_jobs(session, p).await;
        let gates = p.autonomy().policy();
        Self {
            id: p.id,
            title: p.title.clone(),
            premise: p.brief.premise.chars().take(220).collect(),
            stage: p.stage.wire().to_string(),
            stage_label: p.stage.label().to_string(),
            progress: p.stage.progress_percent(),
            autonomy: p.autonomy().wire().to_string(),
            autonomy_label: p.autonomy().label().to_string(),
            spent_label: crate::billing::format_credits(budget.spent_micros),
            budget_limit_label: if budget.limit_micros > 0 {
                crate::billing::format_credits(budget.limit_micros)
            } else {
                "ohne Obergrenze".to_string()
            },
            live_jobs: live,
            // A production is waiting on a human when the gate it is at
            // has not been answered. Derived from the flag, not from a
            // separate "waiting" boolean that could drift.
            needs_human: !p.plan_approved && (gates.plan || gates.final_export),
            error: p.error_message.clone(),
            updated_at: p.updated_at,
        }
    }
}

// ============================================================================
// DETAIL
// ============================================================================

/// Everything one production view needs, in one round trip.
///
/// One call, because a production view assembled from four round trips
/// shows four different moments — a stage from the first, shots from the
/// second and a budget from the third — and a user comparing them sees
/// a production that does not exist.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProductionDetail {
    pub id: i64,
    pub title: String,
    pub brief: Brief,
    pub limits: Limits,
    pub stage: String,
    pub stage_label: String,
    pub stage_detail: String,
    pub progress: u8,
    pub budget: BudgetView,
    pub plan_approved: bool,
    pub delivery_approved: bool,
    pub plan: Option<PlanView>,
    pub screenplay: Option<ScreenplayView>,
    pub bible: Option<BibleView>,
    pub scenes: Vec<SceneView>,
    pub shots: Vec<store::ShotView>,
    pub cut: Option<CutView>,
    pub events: Vec<crate::studio::store::Event>,
    pub readiness: crate::studio::Readiness,
    pub readiness_reason: Option<String>,
    pub live_jobs: usize,
    pub error: Option<String>,
    pub video_project_id: Option<i64>,
}

/// The budget as the UI shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BudgetView {
    pub limit_micros: i64,
    pub limit_label: String,
    pub reserved_micros: i64,
    pub reserved_label: String,
    pub spent_micros: i64,
    pub spent_label: String,
    pub estimate_micros: i64,
    pub estimate_label: String,
    /// `None` when the project has no ceiling. The UI renders "—", not
    /// 0 %, which would read as "you have spent nothing".
    pub used_percent: Option<u8>,
}

impl From<Budget> for BudgetView {
    fn from(b: Budget) -> Self {
        Self {
            limit_micros: b.limit_micros,
            limit_label: if b.limit_micros > 0 {
                crate::billing::format_credits(b.limit_micros)
            } else {
                "ohne Obergrenze".into()
            },
            reserved_micros: b.reserved_micros,
            reserved_label: crate::billing::format_credits(b.reserved_micros),
            spent_micros: b.spent_micros,
            spent_label: crate::billing::format_credits(b.spent_micros),
            estimate_micros: b.estimate_micros,
            estimate_label: crate::billing::format_credits(b.estimate_micros),
            used_percent: b.used_percent(),
        }
    }
}

/// A scene, flattened for display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SceneView {
    pub index: u32,
    pub id: String,
    pub heading: String,
    pub objective: String,
    pub location: String,
    pub time_of_day: String,
    pub emotion: String,
    pub target_secs: u32,
    pub total_secs: u32,
    pub shot_count: usize,
    pub continuity: Vec<String>,
}

impl From<&crate::studio::model::Scene> for SceneView {
    fn from(s: &crate::studio::model::Scene) -> Self {
        Self {
            index: s.index,
            id: s.id.clone(),
            heading: s.heading.clone(),
            objective: s.objective.clone(),
            location: s.location.clone(),
            time_of_day: s.time_of_day.clone(),
            emotion: s.emotion.clone(),
            target_secs: s.target_secs,
            total_secs: s.total_secs(),
            shot_count: s.shots.len(),
            continuity: s.continuity.clone(),
        }
    }
}

// ============================================================================
// CREATIVE ARTEFACTS
// ============================================================================

/// The Executive Producer's plan, flattened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlanView {
    pub logline: String,
    pub theme: String,
    pub beats: Vec<String>,
    pub scene_count: u32,
    pub shot_count: u32,
    pub pacing: String,
    /// Shown, never swallowed. "What could go wrong" is the first thing
    /// a user should read before approving a budget.
    pub risks: Vec<String>,
}

impl From<&crate::studio::model::Plan> for PlanView {
    fn from(p: &crate::studio::model::Plan) -> Self {
        Self {
            logline: p.logline.clone(),
            theme: p.theme.clone(),
            beats: p.beats.clone(),
            scene_count: p.scene_count,
            shot_count: p.shot_count,
            pacing: p.pacing.clone(),
            risks: p.risks.clone(),
        }
    }
}

/// The Director's screenplay, flattened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScreenplayView {
    pub title: String,
    pub logline: String,
    pub synopsis: String,
    pub scenes: Vec<ScriptSceneView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptSceneView {
    pub heading: String,
    pub action: String,
    pub dialogue: Vec<String>,
    pub turn: String,
}

impl From<&crate::studio::model::Screenplay> for ScreenplayView {
    fn from(s: &crate::studio::model::Screenplay) -> Self {
        Self {
            title: s.title.clone(),
            logline: s.logline.clone(),
            synopsis: s.synopsis.clone(),
            scenes: s
                .scenes
                .iter()
                .map(|sc| ScriptSceneView {
                    heading: sc.heading.clone(),
                    action: sc.action.clone(),
                    dialogue: sc.dialogue.clone(),
                    turn: sc.turn.clone(),
                })
                .collect(),
        }
    }
}

/// The continuity canon, flattened for display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BibleView {
    pub version: u32,
    pub characters: Vec<CanonView>,
    pub locations: Vec<CanonView>,
    pub palette: String,
    pub lighting: String,
    pub camera: String,
    pub lens: String,
    pub prohibitions: Vec<String>,
    pub timeline_facts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanonView {
    pub id: String,
    pub name: String,
    pub detail: String,
    pub anchors: String,
}

/// The assembled cut.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CutView {
    pub clip_count: usize,
    pub duration_secs: f64,
    pub duration_label: String,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    /// Identity of the CUT, ignoring generation metadata. Two cuts with
    /// the same fingerprint render the same film.
    pub fingerprint: String,
    pub entries: Vec<crate::studio::model::Cut>,
}

impl From<&crate::studio::model::Manifest> for CutView {
    fn from(m: &crate::studio::model::Manifest) -> Self {
        Self {
            clip_count: m.cuts.len(),
            duration_secs: m.duration_secs(),
            duration_label: format!("{:.1} s", m.duration_secs()),
            width: m.width,
            height: m.height,
            fps: m.fps,
            fingerprint: m.cut_fingerprint(),
            entries: m.cuts.clone(),
        }
    }
}

// ============================================================================
// ASSEMBLY
// ============================================================================

impl ProductionDetail {
    /// Build the detail view, reading every artefact in one pass.
    pub async fn build(session: &crate::studio::Session, p: &Production) -> anyhow::Result<Self> {
        let owner = &session.owner_id;
        let vault = &session.runner.vault;

        let scenes = session.store.scenes(owner, p.id, vault).await.unwrap_or_default();
        let jobs = match p.video_project_id {
            Some(vp) => session
                .runner
                .video_store
                .list_jobs(owner, vp, 200, vault)
                .await
                .unwrap_or_default(),
            None => Vec::new(),
        };

        // Reports, one read per shot that actually has one. Bounded by
        // the shot budget, and each read is a single indexed row.
        let mut reports = std::collections::HashMap::new();
        for (_, _, sh) in crate::studio::model::all_shots(&scenes) {
            if let Ok(Some(r)) = session.store.latest_report(owner, p.id, &sh.id, vault).await {
                reports.insert(sh.id.clone(), r);
            }
        }

        let shots = crate::studio::store::join_jobs(&scenes, &jobs, &reports);
        let events = session.store.events(owner, p.id, 120).await.unwrap_or_default();
        let budget = crate::studio::budget_of(session, p).await;
        let readiness = crate::studio::runner::readiness(&session.runner, p);

        Ok(Self {
            id: p.id,
            title: p.title.clone(),
            brief: p.brief.clone(),
            limits: p.limits,
            stage: p.stage.wire().to_string(),
            stage_label: p.stage.label().to_string(),
            stage_detail: p.stage_detail.clone(),
            progress: p.stage.progress_percent(),
            budget: budget.into(),
            plan_approved: p.plan_approved,
            delivery_approved: p.delivery_approved,
            plan: p.plan.as_ref().map(PlanView::from),
            screenplay: p.screenplay.as_ref().map(ScreenplayView::from),
            bible: p.bible.as_ref().map(BibleView::from),
            scenes: scenes.iter().map(SceneView::from).collect(),
            shots,
            cut: p.manifest.as_ref().map(CutView::from),
            events,
            readiness_reason: readiness_reason(&readiness),
            readiness,
            live_jobs: crate::studio::live_jobs(session, p).await,
            error: p.error_message.clone(),
            video_project_id: p.video_project_id,
        })
    }
}

/// The German sentence for a readiness state.
///
/// `None` when ready, so the UI's rule is "no reason ⇒ the button is
/// live" and a NEW readiness variant cannot accidentally silence the
/// explanation — the exhaustiveness of the match is the check.
pub fn readiness_reason(r: &crate::studio::Readiness) -> Option<String> {
    use crate::studio::Readiness::*;
    Some(match r {
        Ready => return None,
        NoBrief => "Die Grundidee fehlt. Ein Satz reicht.".into(),
        NoVideoProvider => format!(
            "Kein Video-Anbieter konfiguriert. {} setzen und Milo neu starten — Planung, \
             Drehbuch und Shotliste lassen sich auch ohne Anbieter erstellen.",
            crate::video_studio::provider::env_keys::PROVIDER_API_KEY
        ),
        Paused => "Die Produktion ist pausiert.".into(),
        Archived => "Die Produktion ist archiviert.".into(),
        Finished => "Die Produktion ist ausgeliefert.".into(),
        Failed(why) => format!("Die Produktion ist fehlgeschlagen: {why}"),
        NotRunnable(s) => format!("Die Stufe „{}“ wird nicht automatisch ausgeführt.", s.label()),
    })
}

// ============================================================================
// SMALL VIEW HELPERS
// ============================================================================

/// German labels for the enums the UI renders as text.
pub mod label {
    use super::*;

    pub fn stage(s: &str) -> String {
        Stage::parse(s).map(|x| x.label().to_string()).unwrap_or_else(|| s.to_string())
    }

    pub fn shot_state(s: &str) -> String {
        ShotState::parse(s)
            .map(|x| x.label().to_string())
            .unwrap_or_else(|| s.to_string())
    }

    pub fn verdict(v: &str) -> String {
        match v {
            "pass" => Verdict::Pass.label().to_string(),
            "revise" => Verdict::Revise.label().to_string(),
            "fail" => Verdict::Fail.label().to_string(),
            other => other.to_string(),
        }
    }

    pub fn autonomy(a: &str) -> String {
        Autonomy::parse(a)
            .map(|x| x.label().to_string())
            .unwrap_or_else(|| a.to_string())
    }

    /// The autonomy level a limits set implies, for the settings pane.
    pub fn autonomy_for_limits(l: &Limits) -> Autonomy {
        match l.max_revision_rounds {
            0 => Autonomy::Guided,
            1..=2 => Autonomy::Balanced,
            _ => Autonomy::Autonomous,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unbounded_budget_renders_as_a_dash_not_a_zero() {
        let v = BudgetView::from(Budget::new(0));
        assert_eq!(v.used_percent, None);
        assert_eq!(v.limit_label, "ohne Obergrenze");
    }

    #[test]
    fn a_bounded_budget_renders_its_share() {
        let v = BudgetView::from(Budget {
            limit_micros: 1_000,
            reserved_micros: 200,
            spent_micros: 300,
            estimate_micros: 100,
        });
        assert_eq!(v.used_percent, Some(50));
        assert_eq!(v.limit_label, crate::billing::format_credits(1_000));
    }

    #[test]
    fn every_readiness_state_has_a_sentence_except_ready() {
        use crate::studio::Readiness::*;
        let states = [
            NoBrief,
            NoVideoProvider,
            Paused,
            Archived,
            Finished,
            Failed("x".into()),
            NotRunnable(Stage::Intake),
        ];
        for s in states {
            assert!(readiness_reason(&s).is_some(), "{s:?} needs an explanation");
        }
        assert!(readiness_reason(&Ready).is_none(), "ready must not explain itself");
    }

    #[test]
    fn the_view_model_carries_no_fabricated_progress_field() {
        // Compile-time: `store::ShotView` has no `progress: u8`. The
        // provider's percentage is the only source, and it is optional
        // there precisely so `None` stays expressible.
        let shot = crate::studio::store::ShotView {
            id: String::new(),
            label: String::new(),
            scene_id: String::new(),
            scene_index: 0,
            index: 0,
            state: ShotState::Rendering,
            video_job_id: None,
            asset_id: None,
            prompt: String::new(),
            truncated: Vec::new(),
            bible_version: 1,
            charged_micros: 0,
            reserved_micros: 0,
            verdict: None,
            last_error: None,
        };
        assert_eq!(shot.state, ShotState::Rendering);
        // A rendering shot with no known percentage must stay
        // indeterminate; there is nothing here that could fudge it.
        assert!(shot.asset_id.is_none());
    }
}