// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — CREATIVE AGENTS
// ============================================================================
//
// Seven responsibilities, one transport, four calls.
//
//   EXECUTIVE PRODUCER   sets scope, deliverable and shot budget. Runs
//                        INSIDE the plan call as its first field, because
//                        a separate call for "how long is this" would cost
//                        a round trip to learn nothing.
//   DIRECTOR / STORY     logline, treatment, beats, scenes.   -> `plan`
//   BIBLE                characters, locations, palette, prohibitions. -> `bible`
//   CINEMATOGRAPHY       shot list per scene.                -> `storyboard`
//   CONTINUITY           checks a spec against the bible.    -> `continuity`
//   QUALITY ASSURANCE    an advisory opinion on a finished clip. -> `review`
//
// WHY ALL OF THEM SHARE `crate::llm::Provider`
// ---------------------------------------------
// Because the user already has a coding model configured, paid for, and
// credentialed. A second, separately configured "film model" would be a
// second bill and a second set of keys for a job a text model does well.
// The video model generates; the coding model thinks.
//
// WHAT IS NOT HERE
// ----------------
// There is no tool-calling loop, no memory of a previous agent's prose and
// no free-form multi-agent conversation. Each call is:
///
/// ```text
/// one bounded system prompt
///   + the documents that call actually needs
///   + one instruction
///   -> one JSON document
///   -> a struct that either validates or fails
/// ```
/// A model that returns prose where JSON was asked for produces a typed
// failure, not a half-parsed plan. That is the whole reason for this file
// existing instead of a `format!("…{json}…")` at the call site.
//
// HONESTY
// -------
// Every call has a timeout and a character ceiling. A provider that is not
// configured, not reachable, or that answers with something unusable yields
// `AgentError` with a reason the UI shows verbatim. No stage ever invents
// a plan to keep moving.
use serde::{Deserialize, Serialize};

use crate::milo_studio::domain::*;
use crate::video_studio::ModelCapabilities;

// ============================================================================
// LIMITS
// ============================================================================

/// Characters of context sent to a planning call. Enough for a treatment
/// and the bible; bounded so a 40-scene production cannot build a 200 kB
/// prompt.
pub const MAX_CONTEXT_CHARS: usize = 24_000;

/// Characters of scene synopsis accepted from the model.
pub const MAX_SYNOPSIS_CHARS: usize = 900;

/// Characters accepted for any single free-text field in a shot spec.
pub const MAX_SHOT_FIELD_CHARS: usize = 400;

// ============================================================================
// ERRORS
// ============================================================================

/// Why a creative call did not produce a usable document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentError {
    /// No creative model is configured.
    NoModel,
    /// The provider was reached but refused or timed out.
    Transport(String),
    /// The reply was not JSON, or not the JSON that was asked for.
    Unusable(String),
    /// The JSON parsed but describes something impossible.
    Rejected(String),
    /// The credit ledger refused the call before the model was asked.
    ///
    /// A separate variant because the failure is different in kind: every
    /// other variant means "the model answered and the answer was not
    /// usable", which a retry could plausibly fix. This one means the call
    /// never reached the provider at all, and retrying it would spend the
    /// remaining budget of a loop that has nothing left to spend.
    Credits(String),
}

impl AgentError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoModel => "no_model",
            Self::Transport(_) => "transport",
            Self::Unusable(_) => "unusable",
            Self::Rejected(_) => "rejected",
            Self::Credits(_) => "credits",
        }
    }

    /// A sentence the user can act on.
    pub fn message(&self) -> String {
        match self {
            Self::NoModel => {
                "Kein Sprachmodell konfiguriert. Milo Studios braucht das Coding-Modell, um \
                 Drehbuch, Bildsprache und Prüfung zu schreiben."
                    .into()
            }
            Self::Transport(d) => {
                format!("The language model was not reachable: {d}")
            }
            Self::Unusable(d) => {
                format!("The language model did not deliver a usable result: {d}")
            }
            Self::Rejected(d) => format!("The language-model result was rejected: {d}"),
            Self::Credits(d) => {
                format!(
                    "Für diesen Produktionsschritt reichen die Credits nicht: {d}. \
                     Der Lauf wurde NICHT gestartet — es wurde nichts berechnet und nichts gerendert."
                )
            }
        }
    }

    /// Whether retrying could plausibly produce a different, usable answer.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::NoModel => false,
            Self::Transport(_) => true,
            Self::Unusable(_) => true,
            Self::Rejected(_) => false,
            // An empty balance does not refill itself. Retrying here is the
            // loop the whole ceiling exists to prevent.
            Self::Credits(_) => false,
        }
    }
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message())
    }
}

// ============================================================================
// THE CREDIT METER
// ============================================================================
//
// WHY THE STUDIO PLANS BEHIND A METER
// ----------------------------------
// The studio plans with the SAME language model the chat uses. It is the
// same provider, the same key and the same account — but until this meter
// existed the two paths paid differently: video reserved credits before
// every submission, and planning did not reserve anything at all.
//
// That is not a rounding error. `Autonomy::Autonomous` is documented as
// "runs until your credits are gone". If planning were free, an autonomous
// run would loop plan → storyboard → review forever on a wallet the video
// side had already emptied, and the window would report a budget that only
// ever counted half the spend. Two models, one wallet, one gate.
//
// The gate is `metering::MeteringGate` — the same one, with the same policy,
// the same kill switch and the same ledger, that the chat opens. A local
// model is still free (`Meter::NotBilled`), because that is a fact about
// where the bytes go and not a promotional decision.

/// Where a creative call charges its tokens.
///
/// `run_id` is derived per call from the project and the stage, so every
/// agent turn is its own ledger entry — the settlement of one turn can
/// never be mistaken for the settlement of another, and a crash leaves a
/// hold that the reaper reclaims by TTL rather than one that hides.
#[derive(Debug, Clone)]
pub struct CreativeMeter {
    credits_dir: std::path::PathBuf,
    project_id: i64,
    stage: &'static str,
}

impl CreativeMeter {
    /// A meter for one production. `stage` names the calling step and is
    /// part of the ledger run id, so "planning" and "review" never share
    /// a hold.
    pub fn new(credits_dir: &std::path::Path, project_id: i64, stage: &'static str) -> Self {
        Self {
            credits_dir: credits_dir.to_path_buf(),
            project_id,
            stage,
        }
    }

    /// Ledger run id for one turn.
    ///
    /// Unique per call, and deliberately NOT stable across a retry. The
    /// ledger keys the hold on this id and detects a duplicate settlement
    /// on the reason, which embeds the same id (`meter:settle:{run_id}`).
    /// Sharing one id across a project therefore did not make retries
    /// idempotent — it made every call after the first reserve credits and
    /// then "settle" as a replay of the first: `settle_reservation`
    /// returns `Ok` on a repeated reason *before* it looks for a hold, so
    /// nothing was charged and the hold sat there until its TTL reclaimed
    /// it. A stage that runs twice really did call the provider twice, so
    /// it has to be two ledger entries.
    ///
    /// The shape matches the desktop chat's `desktop-{chat_id}-{millis}`;
    /// the process counter closes the window a bare millisecond stamp
    /// would leave open when two calls land in the same millisecond.
    fn run_id(&self) -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        format!(
            "studio-llm-{}-{}-{}-{}",
            self.project_id,
            self.stage,
            millis,
            SEQ.fetch_add(1, Ordering::Relaxed)
        )
    }

    /// The policy every studio agent is metered under.
    ///
    /// Resolved per call rather than cached, for the reason the chat
    /// resolves it per run: an invalid policy is a refusal, and a refusal
    /// must not be replaced by a stale-but-valid one.
    fn policy(&self) -> Result<crate::metering::MeterPolicy, AgentError> {
        let policy = crate::metering::MeterPolicy::from_env()
            .map_err(|e| AgentError::Credits(e.to_string()))?;
        policy
            .validate()
            .map_err(|e| AgentError::Credits(e.to_string()))?;
        Ok(policy)
    }
}

// ============================================================================
// THE CREATIVE BRIEF DOCUMENT
// ============================================================================

/// The exact context every creative call receives.
///
/// Built once per stage and passed by reference, so the same brief, the
/// same bible and the same provider settings reach the planner, the
/// cinematographer and the reviewer without any of them being re-summarised
/// by the caller. Drift between "what the planner was told" and "what the
/// reviewer is told" is the failure this type exists to make impossible.
#[derive(Debug, Clone)]
pub struct CreativeContext {
    pub title: String,
    pub brief: String,
    pub config: ProductionConfig,
    /// Which model answers. Stored in every report so a bad answer can be
    /// traced to a model.
    pub model_label: String,
}

impl CreativeContext {
    pub fn new(title: &str, brief: &str, config: &ProductionConfig, model_label: &str) -> Self {
        Self {
            title: tidy(title, MAX_TITLE_CHARS),
            brief: tidy(brief, MAX_BRIEF_CHARS),
            config: config.clone(),
            model_label: model_label.to_string(),
        }
    }

    /// The part of the brief every call gets.
    fn preamble(&self, caps: &ModelCapabilities) -> String {
        let mut s = String::new();
        s.push_str(&format!("TITEL: {}\n\n", self.title));
        s.push_str("WIRKSCHAFTUNGSBEFEHL:\n");
        s.push_str(&self.brief);
        s.push_str("\n\nPRODUCTION FRAME:\n");
        s.push_str(&format!("Genre: {}\n", self.config.genre));
        s.push_str(&format!("Sprache: {}\n", self.config.language));
        s.push_str(&format!("Visual language: {}\n", self.config.style));
        s.push_str(&format!(
            "Zielänge: {} Sekunden\n",
            self.config.target_duration_secs
        ));
        s.push_str(&format!(
            "Length of a shot: {} seconds\n",
            self.config.shot_duration_secs
        ));
        s.push_str(&format!(
            "aspect ratio: {}\n",
            caps.default_aspect_ratio.label()
        ));
        s.push_str(&format!(
            "Maximum shots in total: {}\n",
            self.config.max_shots
        ));
        s.push_str(&format!("Autonomie: {}\n", self.config.autonomy.label()));
        s
    }
}

// ============================================================================
// EXECUTIVE PRODUCER + DIRECTOR: the plan
// ============================================================================

/// Ask the model for the film.
///
/// One call, because scope and story are the same decision: a treatment
/// that cannot fit the budget is not a treatment that needs a shorter one,
/// it is a plan that was never checked.
pub async fn plan(
    provider: crate::llm::Provider,
    ctx: &CreativeContext,
    caps: &ModelCapabilities,
    meter: Option<&CreativeMeter>,
) -> Result<ProductionPlan, AgentError> {
    let budget_shots = crate::milo_studio::promptc::shots_for_duration(
        ctx.config.target_duration_secs,
        ctx.config.shot_duration_secs,
        ctx.config.max_shots,
    );

    let system = format!(
        "Du bist Regisseur und Executive Producer eines kurzen KI-Films. \
         Plane aus dem Wirkungsbefehl einen produzierbaren Film.\n\
         HARTES FORMAT: Antworte mit EINEM JSON-Objekt, ohne Text davor oder danach, \
         ohne Markdown-Codefence.\n\
         Schema:\n\
         {{\"logline\":string,\"treatment\":string,\"tone\":string,\
         \"themes\":[string],\"beats\":[string],\"scenes\":[\
         {{\"title\":string,\"synopsis\":string,\"location\":string,\"time_of_day\":string,\
         \"mood\":string,\"purpose\":string,\"duration_secs\":number}}]}}\n\
         REGELN:\n\
         - scenes ist nicht leer und höchstens {} Szenen.\n\
         - Jede Szene hat einen konkreten Ort und einen konkreten Zweck für die Geschichte.\n\
         - duration_secs liegt zwischen {} und {} (Anbietergrenze je Einstellung).\n\
         - Der Film ist mit höchstens {} Einstellungen à {} s machbar.\n\
         - Alles auf Deutsch, aussagekräftig und ohne Floskeln.\n\
         - Keine Figur wird erfunden, die im Wirkungsbefehl nicht vorkommt oder nicht \
         dafür nötig ist.",
        MAX_SCENES,
        caps.min_duration_secs,
        caps.max_duration_secs,
        ctx.config.max_shots,
        ctx.config.shot_duration_secs,
    );

    let user = format!(
        "{}\nZielanzahl Szenen: {}. Formuliere treatment als zusammenhängende \
         Synopse mit Anfang, Wendepunkt und Ende.\n\nJSON:",
        ctx.preamble(caps),
        budget_shots.min(MAX_SCENES),
    );

    let raw = call(provider, &system, &user, meter).await?;
    let doc: PlanDoc = parse_json(&raw)?;
    normalise_plan(doc, ctx, caps)
}

/// The plan as the model returned it, before normalisation.
#[derive(Debug, Clone, Deserialize)]
struct PlanDoc {
    #[serde(default)]
    logline: String,
    #[serde(default)]
    treatment: String,
    #[serde(default)]
    tone: String,
    #[serde(default)]
    themes: Vec<String>,
    #[serde(default)]
    beats: Vec<String>,
    #[serde(default)]
    scenes: Vec<SceneDoc>,
}

#[derive(Debug, Clone, Deserialize)]
struct SceneDoc {
    #[serde(default)]
    title: String,
    #[serde(default)]
    synopsis: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    time_of_day: String,
    #[serde(default)]
    mood: String,
    #[serde(default)]
    purpose: String,
    #[serde(default)]
    duration_secs: u32,
}

/// Turn a model plan into a `ProductionPlan` with engine-assigned keys.
///
/// Keys are assigned HERE, not taken from the model. A model that emits
/// two scenes called `S01` would otherwise produce two shots with the same
/// address, and every downstream log line would be ambiguous.
fn normalise_plan(
    doc: PlanDoc,
    ctx: &CreativeContext,
    caps: &ModelCapabilities,
) -> Result<ProductionPlan, AgentError> {
    if doc.scenes.is_empty() {
        return Err(AgentError::Rejected(
            "The plan does not contain a single scene.".into(),
        ));
    }
    let logline = tidy(&doc.logline, 400);
    if logline.is_empty() {
        return Err(AgentError::Rejected("The plan has no logline.".into()));
    }

    let total_budget_secs =
        u64::from(ctx.config.max_shots) * u64::from(ctx.config.shot_duration_secs);
    let mut remaining = total_budget_secs.min(u64::from(ctx.config.target_duration_secs) * 2);

    let mut scenes = Vec::with_capacity(doc.scenes.len().min(MAX_SCENES as usize));
    for (i, s) in doc.scenes.iter().take(MAX_SCENES as usize).enumerate() {
        let title = tidy(&s.title, 120);
        let synopsis = tidy(&s.synopsis, MAX_SYNOPSIS_CHARS);
        if synopsis.is_empty() {
            // A scene with no synopsis cannot be storyboarded. Dropping it
            // is better than forwarding an empty scene the cinematographer
            // would have to invent.
            continue;
        }
        // Duration: clamp to the provider's bounds and to what is left of
        // the overall budget, with a floor so a scene never becomes
        // unshootable.
        let mut d = s
            .duration_secs
            .clamp(caps.min_duration_secs, caps.max_duration_secs);
        let as_u64 = u64::from(d);
        if as_u64 > remaining {
            d = u32::try_from(remaining)
                .unwrap_or(d)
                .max(caps.min_duration_secs);
        }
        remaining = remaining.saturating_sub(u64::from(d));
        scenes.push(PlannedScene {
            key: format!("S{:02}", i + 1),
            title: if title.is_empty() {
                format!("Scene {}", i + 1)
            } else {
                title
            },
            synopsis,
            location: tidy(&s.location, 120),
            time_of_day: tidy(&s.time_of_day, 60),
            mood: tidy(&s.mood, 120),
            purpose: tidy(&s.purpose, 300),
            duration_secs: d,
        });
    }

    if scenes.is_empty() {
        return Err(AgentError::Rejected(
            "No scene of the plan had a viable action.".into(),
        ));
    }

    Ok(ProductionPlan {
        logline,
        treatment: tidy(&doc.treatment, 6_000),
        tone: tidy(&doc.tone, 300),
        themes: clean_list(&doc.themes, 8, 200),
        beats: clean_list(&doc.beats, 16, 300),
        scenes,
    })
}

// ============================================================================
// BIBLE
// ============================================================================

/// Ask for the continuity contract.
pub async fn bible(
    provider: crate::llm::Provider,
    ctx: &CreativeContext,
    plan: &ProductionPlan,
    caps: &ModelCapabilities,
    meter: Option<&CreativeMeter>,
) -> Result<ProductionBible, AgentError> {
    let system = "Du bist Head of Continuity. Du schreibst die verbindliche Production Bible \
         eines KI-Films. Alles, was du festschreibst, muss in JEDER Einstellung gleich \
         aussehen, weil kein menschlicher Regisseur zur Korrektur danebensteht.\n\
         HARTES FORMAT: EIN JSON-Objekt, kein Text davor oder danach, kein Codefence.\n\
         Schema:\n\
         {\"visual_style\":string,\"palette\":[string],\"lighting_principles\":[string],\
         \"camera_language\":[string],\"sound_direction\":string,\"music_direction\":string,\
         \"dialogue_style\":string,\"characters\":[{\"name\":string,\"description\":string,\
         \"wardrobe\":string,\"props\":string,\"continuity_notes\":[string]}],\
         \"locations\":[{\"name\":string,\"description\":string,\"lighting\":string,\
         \"palette\":[string]}],\"timeline_facts\":[string],\"prohibits\":[string]}\n\
         REGELN:\n\
         - Höchstens 6 Figuren und 8 Orte.\n\
         - Jede Figur hat Aussehen, Kleidung und mindestens eine unverwechselbare \
         Eigenschaft, die in JEDER Einstellung gleich bleibt.\n\
         - prohibits sind Dinge, die in KEINER Einstellung auftauchen dürfen \
         (Stolperfallen, Fremdkörper, Sixth-Ghost-Effekte, zufällige Requisiten).\n\
         - Alles auf Deutsch."
        .to_string();

    let user = format!(
        "{}\nLOGLINE:\n{}\n\nSYNOPSE:\n{}\n\n{}\n\nSCENES:\n{}\n\nJSON:",
        ctx.preamble(caps),
        tidy(&plan.logline, 400),
        tidy(&plan.treatment, 3_000),
        scene_list(plan),
        plan.scenes
            .iter()
            .map(|s| format!(
                "{} - {} (location: {}, time: {})\n  {}",
                s.key,
                s.title,
                if s.location.is_empty() {
                    "—"
                } else {
                    &s.location
                },
                if s.time_of_day.is_empty() {
                    "—"
                } else {
                    &s.time_of_day
                },
                tidy(&s.synopsis, 400)
            ))
            .collect::<Vec<_>>()
            .join("\n"),
    );

    let raw = call(provider, &system, &user, meter).await?;
    let doc: BibleDoc = parse_json(&raw)?;
    normalise_bible(doc, ctx, plan, caps)
}

#[derive(Debug, Clone, Deserialize)]
struct BibleDoc {
    #[serde(default)]
    visual_style: String,
    #[serde(default)]
    palette: Vec<String>,
    #[serde(default)]
    lighting_principles: Vec<String>,
    #[serde(default)]
    camera_language: Vec<String>,
    #[serde(default)]
    sound_direction: String,
    #[serde(default)]
    music_direction: String,
    #[serde(default)]
    dialogue_style: String,
    #[serde(default)]
    characters: Vec<CharacterDoc>,
    #[serde(default)]
    locations: Vec<LocationDoc>,
    #[serde(default)]
    timeline_facts: Vec<String>,
    #[serde(default)]
    prohibits: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct CharacterDoc {
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    wardrobe: String,
    #[serde(default)]
    props: String,
    #[serde(default)]
    continuity_notes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct LocationDoc {
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    lighting: String,
    #[serde(default)]
    palette: Vec<String>,
}

fn normalise_bible(
    doc: BibleDoc,
    ctx: &CreativeContext,
    plan: &ProductionPlan,
    caps: &ModelCapabilities,
) -> Result<ProductionBible, AgentError> {
    let mut out = ProductionBible::new(1, &ctx.title, &caps.default_aspect_ratio.as_wire());

    out.visual_style = if doc.visual_style.trim().is_empty() {
        tidy(&ctx.config.style, 300)
    } else {
        tidy(&doc.visual_style, 400)
    };
    out.palette = clean_list(&doc.palette, 10, 80);
    out.lighting_principles = clean_list(&doc.lighting_principles, 6, 160);
    out.camera_language = clean_list(&doc.camera_language, 6, 160);
    out.sound_direction = tidy(&doc.sound_direction, 300);
    out.music_direction = tidy(&doc.music_direction, 300);
    out.dialogue_style = tidy(&doc.dialogue_style, 200);
    out.timeline_facts = clean_list(&doc.timeline_facts, 16, 300);

    // Prohibitions never disappear. If the model returns none, the studio
    // supplies the technical ones that apply to every text-to-video model
    // regardless of story — a bible without them would leave the compiler
    // with no negative constraints at all.
    out.prohibitions = clean_list(&doc.prohibits, 12, 140);
    for fallback in DEFAULT_PROHIBITIONS {
        if !out
            .prohibitions
            .iter()
            .any(|p| normalise(p) == normalise(fallback))
        {
            out.prohibitions.push((*fallback).to_string());
        }
    }

    for (i, c) in doc.characters.iter().take(6).enumerate() {
        let name = tidy(&c.name, 80);
        if name.is_empty() {
            continue;
        }
        out.characters.push(CharacterSheet {
            key: format!("C{:02}", i + 1),
            name,
            description: tidy(&c.description, 400),
            wardrobe: tidy(&c.wardrobe, 200),
            props: tidy(&c.props, 200),
            continuity_notes: clean_list(&c.continuity_notes, 4, 160),
        });
    }

    for (i, l) in doc.locations.iter().take(8).enumerate() {
        let name = tidy(&l.name, 80);
        if name.is_empty() {
            continue;
        }
        out.locations.push(LocationSheet {
            key: format!("L{:02}", i + 1),
            name,
            description: tidy(&l.description, 400),
            lighting: tidy(&l.lighting, 200),
            palette: clean_list(&l.palette, 6, 80),
        });
    }

    // Every location named by the plan gets a sheet, even if the model
    // omitted it. A scene pointing at an unknown place silently loses its
    // environment description at compile time.
    for s in &plan.scenes {
        if s.location.trim().is_empty() {
            continue;
        }
        if out.location(&s.location).is_some() {
            continue;
        }
        out.locations.push(LocationSheet {
            key: format!("L{:02}", out.locations.len() + 1),
            name: tidy(&s.location, 80),
            description: tidy(&s.synopsis, 300),
            lighting: tidy(&s.mood, 160),
            palette: Vec::new(),
        });
    }

    if out.characters.is_empty() && out.locations.is_empty() && out.visual_style.is_empty() {
        return Err(AgentError::Rejected(
            "The production bible contains neither characters nor locations nor a visual language."
                .into(),
        ));
    }
    Ok(out)
}

/// Negative constraints that apply to every text-to-video render,
/// independent of the story.
///
/// Verified failure modes of image-conditioned video models: duplicated
/// limbs, morphing faces across frames, text and logos appearing in the
/// frame, and subject identity drifting away from the first frame.
pub const DEFAULT_PROHIBITIONS: &[&str] = &[
    "no overlaid text, no title card, no logo, no watermark",
    "no additional characters that are not described",
    "no deformed hands or limbs",
    "no abrupt identity change of the character within the shot",
];

// ============================================================================
// CINEMATOGRAPHY: the shot list
// ============================================================================

/// Ask for the shots of one scene.
///
/// Called PER SCENE, not once for the film. A single call for a forty-shot
/// production would either truncate in the middle of a scene or exceed the
/// reply ceiling, and a storyboard that loses its last scene is worse than
/// one that takes forty calls.
pub async fn storyboard(
    provider: crate::llm::Provider,
    ctx: &CreativeContext,
    _plan: &ProductionPlan,
    bible: &ProductionBible,
    scene: &PlannedScene,
    scene_index: usize,
    scene_count: usize,
    caps: &ModelCapabilities,
    meter: Option<&CreativeMeter>,
) -> Result<Vec<ShotSpec>, AgentError> {
    let how_many = crate::milo_studio::promptc::shots_for_duration(
        scene.duration_secs,
        ctx.config.shot_duration_secs,
        MAX_SHOTS_PER_SCENE,
    );

    let system = format!(
        "Du bist Director of Photography. Du zerlegst EINE Szene in einzelne Einstellungen \
         für ein Bild-Video-Modell.\n\
         HARTES FORMAT: EIN JSON-Objekt, kein Text davor oder danach, kein Codefence.\n\
         Schema:\n\
         {{\"shots\":[{{\"purpose\":string,\"subject\":string,\"action\":string,\
         \"environment\":string,\"shot_size\":string,\"framing\":string,\"camera_move\":string,\
         \"lens\":string,\"lighting\":string,\"atmosphere\":string,\"location\":string,\
         \"characters\":[string],\"dialogue\":string,\"audio_intent\":string,\
         \"continuity\":[string],\"negative\":[string],\"end_state\":string,\
         \"duration_secs\":number}}]}}\n\
         REGELN:\n\
         - Genau {how_many} Einstellungen.\n\
         - Jede Einstellung hat einen anderen Bildausschnitt (Totale / Halbtotale / Nah / Detail), \
         damit der Schnitt atmet.\n\
         - subject beschreibt, was zu sehen ist. action beschreibt, was sich im Bild tut. \
         Beide sind Pflicht und konkret.\n\
         - shot_size ist eine deutsche Einstellungsgröße, camera_move eine konkrete \
         Kamerabewegung (statisch, Slow Push-in, Schwenk, Handkamera, Tracking).\n\
         - Jede Einstellung beginnt dort, wo die vorige endet (end_state).\n\
         - characters nennt nur Figuren aus der Production Bible.\n\
         - Alles auf Deutsch, konkret, ohne Werbung.",
    );

    let user = format!(
        "{}\n{}\nPRODUCTION BIBLE (binding):\n{}\n\nSCENE {} of {} - {}:\nLocation: {}\nTime: {}\nMood: {}\nPurpose: {}\nDuration of this scene: {} s (which gives {} shots)\n\n{}\n\nJSON:",
        ctx.preamble(caps),
        render_bible(bible),
        scene_index + 1,
        scene_count,
        scene.key,
        scene.title,
        if scene.location.is_empty() { "—" } else { &scene.location },
        if scene.time_of_day.is_empty() { "—" } else { &scene.time_of_day },
        if scene.mood.is_empty() { "—" } else { &scene.mood },
        tidy(&scene.purpose, 300),
        scene.duration_secs,
        how_many,
        tidy(&scene.synopsis, MAX_SYNOPSIS_CHARS),
    );

    let raw = call(provider, &system, &user, meter).await?;
    let doc: StoryboardDoc = parse_json(&raw)?;
    normalise_storyboard(doc, scene, bible, ctx.config.shot_duration_secs, caps)
}

#[derive(Debug, Clone, Deserialize)]
struct StoryboardDoc {
    #[serde(default)]
    shots: Vec<ShotDoc>,
}

#[derive(Debug, Clone, Deserialize)]
struct ShotDoc {
    #[serde(default)]
    purpose: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    environment: String,
    #[serde(default)]
    shot_size: String,
    #[serde(default)]
    framing: String,
    #[serde(default)]
    camera_move: String,
    #[serde(default)]
    lens: String,
    #[serde(default)]
    lighting: String,
    #[serde(default)]
    atmosphere: String,
    #[serde(default)]
    location: String,
    #[serde(default)]
    characters: Vec<String>,
    #[serde(default)]
    dialogue: Option<String>,
    #[serde(default)]
    audio_intent: String,
    #[serde(default)]
    continuity: Vec<String>,
    #[serde(default)]
    negative: Vec<String>,
    #[serde(default)]
    end_state: String,
    #[serde(default)]
    duration_secs: u32,
}

fn normalise_storyboard(
    doc: StoryboardDoc,
    scene: &PlannedScene,
    bible: &ProductionBible,
    default_duration: u32,
    caps: &ModelCapabilities,
) -> Result<Vec<ShotSpec>, AgentError> {
    if doc.shots.is_empty() {
        return Err(AgentError::Rejected(format!(
            "No shot came back for scene {}.",
            scene.key
        )));
    }

    let mut out: Vec<ShotSpec> = Vec::new();
    for (i, s) in doc
        .shots
        .iter()
        .take(MAX_SHOTS_PER_SCENE as usize)
        .enumerate()
    {
        let mut spec = ShotSpec::skeleton(&scene.key, u32::try_from(i).unwrap_or(u32::MAX) + 1);
        spec.purpose = tidy(&s.purpose, 300);
        spec.subject = tidy(&s.subject, MAX_SHOT_FIELD_CHARS);
        spec.action = tidy(&s.action, MAX_SHOT_FIELD_CHARS);
        spec.environment = tidy(&s.environment, MAX_SHOT_FIELD_CHARS);
        spec.shot_size = tidy(&s.shot_size, 80);
        spec.framing = tidy(&s.framing, 200);
        spec.camera_move = tidy(&s.camera_move, 200);
        spec.lens = tidy(&s.lens, 60);
        spec.lighting = tidy(&s.lighting, MAX_SHOT_FIELD_CHARS);
        spec.atmosphere = tidy(&s.atmosphere, MAX_SHOT_FIELD_CHARS);
        spec.style = bible.visual_style.clone();
        spec.duration_secs = if s.duration_secs == 0 {
            default_duration
        } else {
            s.duration_secs
        }
        .clamp(caps.min_duration_secs, caps.max_duration_secs);
        spec.location = if s.location.trim().is_empty() {
            scene.location.clone()
        } else {
            tidy(&s.location, 120)
        };
        spec.characters = s
            .characters
            .iter()
            .map(|c| tidy(c, 80))
            .filter(|c| !c.is_empty())
            .take(6)
            .collect();
        spec.dialogue = s
            .dialogue
            .as_deref()
            .map(|d| tidy(d, 300))
            .filter(|d| !d.is_empty());
        spec.audio_intent = tidy(&s.audio_intent, 300);
        // What lands here is what the MODEL said for this shot, cleaned:
        // blanks dropped, repeats removed, at most six facts of at most 200
        // characters each.
        //
        // The scene's own facts - its synopsis, location, time, mood - were
        // already in the storyboard request, so the model could restate
        // them. The code does NOT add a continuity requirement the model
        // never made: `check_continuity` REPORTS a shot that named none, and
        // a made-up requirement would silence that report and put a
        // sentence into the render that nobody wrote.
        spec.continuity = clean_list(&s.continuity, 6, 200);
        spec.negative = clean_list(&s.negative, 6, 120);
        spec.end_state = tidy(&s.end_state, 300);
        spec.acceptance = Vec::new();

        if spec.is_compilable() {
            out.push(spec);
        }
    }

    if out.is_empty() {
        return Err(AgentError::Rejected(format!(
            "Für die Szene {} war keine Einstellung konkret genug beschrieben \
             (Motiv und Handlung fehlen).",
            scene.key
        )));
    }
    Ok(out)
}

// ============================================================================
// CONTINUITY CHECK
// ============================================================================

/// Check a shot spec against the bible without calling the model.
///
/// Pure, deterministic, and run on EVERY shot before it is stored. A spec
/// that names a character with no sheet, or that places a shot somewhere
/// the bible does not describe, is a shot whose prompt will be missing a
/// continuity sentence — which is expensive to discover after paying for
/// the render.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuityFinding {
    pub code: String,
    pub detail: String,
    /// Whether this blocks compilation.
    pub blocking: bool,
}

pub fn check_continuity(spec: &ShotSpec, bible: &ProductionBible) -> Vec<ContinuityFinding> {
    let mut out = Vec::new();

    for name in &spec.characters {
        if bible.character(name).is_none() {
            out.push(ContinuityFinding {
                code: "unknown_character".into(),
                detail: format!(
                    "\"{name}\" steht in keinem Figurenblatt der Production Bible; \
                     die Einstellung wird ohne Stammdaten kompiliert."
                ),
                blocking: false,
            });
        }
    }

    if !spec.location.trim().is_empty() && bible.location(&spec.location).is_none() {
        out.push(ContinuityFinding {
            code: "unknown_location".into(),
            detail: format!(
                "The location \"{}\" is not described in the production bible.",
                spec.location
            ),
            blocking: false,
        });
    }

    if spec.continuity.is_empty() {
        out.push(ContinuityFinding {
            code: "no_continuity".into(),
            detail: "The shot names no continuity requirement.".into(),
            blocking: false,
        });
    }

    if !spec.end_state.trim().is_empty()
        && spec.continuity.iter().any(|c| {
            let n = normalise(c);
            n.contains(&normalise(&spec.end_state))
                && n.len() > normalise(&spec.end_state).len() + 4
        })
    {
        out.push(ContinuityFinding {
            code: "end_state_repeated".into(),
            detail: "The end-frame state is already among the continuity requirements.".into(),
            blocking: false,
        });
    }

    out
}

// ============================================================================
// QUALITY ASSURANCE (ADVISORY)
// ============================================================================

/// What the model is told about a finished clip.
///
/// It CANNOT see the clip. That is stated in the prompt itself, because a
/// model asked to judge a video it cannot watch will invent an opinion,
/// and an invented opinion that then drives a regeneration is the exact
/// failure the whole review stage exists to prevent.
pub async fn review(
    provider: crate::llm::Provider,
    ctx: &CreativeContext,
    bible: &ProductionBible,
    spec: &ShotSpec,
    prompt: &str,
    objective_findings: &[String],
    attempt: u32,
    meter: Option<&CreativeMeter>,
) -> Result<(String, String), AgentError> {
    let system = "You are quality assurance on a film. You do NOT see the finished video. \"
         You get the intention, the written instruction and the technical \"
         measurements of the run. Judge from them which INSTRUCTION would miss \"
         the result most likely, and name CONCRETE changes to the instruction.\n\"
         HARD FORMAT: ONE JSON object, no text before or after, no code fence.\n\"
         Schema:\n{\"verdict\":\"pass\"|\"revise\"|\"reject\",\"comment\":string,\"
         \"prompt_fixes\":[string]}\n\"
         RULES:\n\"
         - You NEVER claim to have seen anything. \"
         \"probably\", \"likely\", \"may\".\n\"
         - prompt_fixes are concrete sentences, used as a correction in the \"
         instruction (at most 3, each under 100 characters).\n\"
         - Without a technical objection, the rule for you is: \"
         \"pass\" AND empty prompt_fixes.";

    let user = format!(
        "{}\n{}\nSHOT {} (attempt {}):\nPurpose: {}\nMotive: {}\nAction: {}\nLocation: {}\nFrames: {}\nEnd frame: {}\n\"
         INSTRUCTION TO THE MODEL:\n{}\n\"
         TECHNICAL MEASUREMENTS OF THE RUN:\n{}\n\nJSON:",
        ctx.preamble(&ModelCapabilities::seedance_2_5()),
        render_bible(bible),
        spec.shot_key,
        attempt,
        tidy(&spec.purpose, 300),
        tidy(&spec.subject, MAX_SHOT_FIELD_CHARS),
        tidy(&spec.action, MAX_SHOT_FIELD_CHARS),
        tidy(&spec.location, 120),
        tidy(&spec.continuity.join("; "), 600),
        tidy(&spec.end_state, 300),
        clip_chars(prompt, 3_000),
        if objective_findings.is_empty() {
            "no technical objections".to_string()
        } else {
            objective_findings.join("; ")
        },
    );

    let raw = call(provider, system, &user, meter).await?;
    let doc: ReviewDoc = parse_json(&raw)?;
    let _verdict = doc.verdict.unwrap_or_default();
    let comment = tidy(&doc.comment, 1_200);
    let fixes = clean_list(&doc.prompt_fixes, 3, 100);

    if comment.is_empty() {
        return Err(AgentError::Unusable("The review comment was empty.".into()));
    }
    Ok((comment, fixes.join("|")))
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ReviewDoc {
    #[serde(default)]
    verdict: Option<String>,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    prompt_fixes: Vec<String>,
}

// ============================================================================
// TRANSPORT
// ============================================================================

/// One bounded model call.
///
/// Returns the raw reply text. The caller parses it: this function's only
/// job is to bound the work, to turn "could not ask" into a typed error,
/// and to pay for the tokens it asked for. It never substitutes a
/// plausible answer for a missing one.
///
/// `meter` is the credit gate. `None` is accepted only where there is
/// genuinely no ledger in reach — every production path passes one, because
/// "the studio plans for free" is exactly what made an autonomous run
/// uncosted on one side of the budget.
pub async fn call(
    provider: crate::llm::Provider,
    system: &str,
    user: &str,
    meter: Option<&CreativeMeter>,
) -> Result<String, AgentError> {
    // --- 1. hold, BEFORE the provider is touched --------------------------
    //
    // An empty wallet is a refusal, not a free run. `NotBilled` (a local
    // model, or metering switched off) is not an error — it is the same
    // branch the chat takes for the same reasons.
    let mut lease = match meter {
        None => None,
        Some(m) => {
            let policy = m.policy()?;
            match crate::metering::MeteringGate::open(
                &m.credits_dir,
                &policy,
                &m.run_id(),
                provider.meter_target(),
            )
            .await
            {
                Ok(crate::metering::Meter::Tracked(l)) => Some(l),
                Ok(crate::metering::Meter::NotBilled { reason, target }) => {
                    tracing::info!(
                        "studio: creative call not billed ({}) for {}/{}",
                        reason.label(),
                        target.provider,
                        target.model
                    );
                    None
                }
                // Fail closed. `open` reserved nothing on this path, so
                // there is no hold to release — and inventing one here would
                // shrink the balance for a call that never ran.
                Err(e) => return Err(AgentError::Credits(e.to_string())),
            }
        }
    };

    let messages = vec![
        crate::llm::Message::system(clip_chars(system, MAX_CONTEXT_CHARS)),
        crate::llm::Message::user(clip_chars(user, MAX_CONTEXT_CHARS)),
    ];

    // The PROVIDER's request timeout, raised for this call site.
    //
    // The default is 120 s, which fits a chat answer and NOT a film plan:
    // the stream was aborted mid-object, and what arrived was a JSON
    // document without its closing brace. The outer wait below is the
    // bound that matters; this one must not fire first.
    let provider = provider.with_request_timeout(CREATIVE_CALL_TIMEOUT_SECS);

    // Read before `provider` moves into the worker task.
    let provider_name = provider.name().to_string();
    let model_label = provider.model_label();

    let (tx, mut rx) = tokio::sync::mpsc::channel::<crate::llm::ChatChunk>(64);
    let worker = tokio::spawn(async move {
        let _ = crate::llm::stream_chat_json_opts(
            provider,
            messages,
            Vec::new(),
            tx,
            crate::llm::StreamOptions::default()
                .with_max_tokens(8_192)
                .with_temperature(0.6)
                // One JSON object, from a model that can be TOLD to produce one.
                //
                // `no_think`: a reasoning model spends its budget thinking and
                // answers in a different field; a local qwen3 was observed taking
                // ten minutes over 601 stream chunks and producing no answer.
                //
                // `json_mode`: the gateway constrains the reply server-side, so
                // the model is not asked to be careful about its own quoting.
                .with_no_think()
                .with_json_mode(),
        )
        .await;
    });

    let mut raw = String::new();
    // `None` means the provider reported no usage block. That is UNKNOWN,
    // not zero — the settlement below says so instead of charging a number
    // nobody measured.
    let mut usage: Option<crate::llm::CacheStats> = None;
    while let Some(chunk) = rx.recv().await {
        if raw.len() < MAX_CREATIVE_REPLY_CHARS {
            raw.push_str(&chunk.delta);
        }
        if let Some(c) = chunk.cache {
            usage = Some(c);
        }
        if chunk.done {
            break;
        }
    }
    // Do not wait forever for a worker whose channel closed early.
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(CREATIVE_CALL_TIMEOUT_SECS),
        worker,
    )
    .await;

    // --- 2. settle --------------------------------------------------------
    //
    // Before the return, not after: every exit below this line is a return,
    // and a hold that outlives its call is a hold the reaper has to
    // reclaim. Measured with the SAME descriptor price the chat uses, so a
    // studio turn and a chat turn of the same size cost the same.
    if let Some(mut l) = lease.take() {
        match &usage {
            Some(u) => {
                let cost = crate::model_cost::descriptor_cost_fn()(
                    &provider_name,
                    &model_label,
                    u.billed_input_tokens(),
                    u.output_tokens,
                    u.hit_tokens,
                    u.write_tokens,
                );
                if let Err(e) = l.settle(cost).await {
                    // A failed settlement is NOT swallowed: the tokens were
                    // spent and the ledger says otherwise, and a user who
                    // is told nothing will discover it later as a balance
                    // that does not add up.
                    return Err(AgentError::Credits(format!(
                        "The consumption could not be settled: {e}"
                    )));
                }
            }
            None => {
                // No usage block. Release the whole hold rather than settle
                // a guess: an unmeasured turn is recorded as unmeasured.
                let _ = l.release().await;
                tracing::warn!(
                    "studio: creative call for {provider_name}/{model_label} reported no usage; \
                     the hold was released rather than settled"
                );
            }
        }
    }

    if raw.trim().is_empty() {
        return Err(AgentError::Transport(
            "The language model returned nothing.".into(),
        ));
    }
    Ok(raw)
}

/// Pull one JSON document out of a model reply.
///
/// Models wrap JSON in prose and in code fences even when told not to, so
/// the extractor looks for the first balanced object rather than trusting
/// the whole reply. Brace counting respects string literals, because a
/// `}` inside a description ("the door}") would otherwise end the document
/// early and produce a parse error on a perfectly good answer.
pub fn extract_json(raw: &str) -> Result<String, AgentError> {
    let cleaned = strip_fence(raw);

    // The candidates, in the order they are tried.
    //
    // 1. the object as the model wrote it,
    // 2. the object with stray escapes removed - a model that escaped its
    //    quotes WITHOUT being inside a string writes `{\"logline\": ...`,
    //    which is not valid JSON and which the scanner still finds, because
    //    the braces balance,
    // 3. the object inside a JSON STRING - a model that quotes its own
    //    output,
    // 4. that object with stray escapes removed as well.
    let repaired = cleaned.replace("\\\"", "\"");
    let mut candidates: Vec<String> = Vec::new();
    for text in [cleaned, repaired.as_str()] {
        if let Some(object) = scan_object(text) {
            candidates.push(object);
        }
        if let Ok(inner) = serde_json::from_str::<String>(text) {
            if let Some(object) = scan_object(&inner) {
                candidates.push(object);
            }
        }
    }

    // A candidate is accepted only if it IS JSON. The extractor never
    // returns text serde will reject.
    for candidate in &candidates {
        if serde_json::from_str::<serde_json::Value>(candidate).is_ok() {
            return Ok(candidate.clone());
        }
    }

    // The answer, or enough of it. 120 characters told an operator that
    // "the model wrote something" and nothing else; the whole point of
    // naming the reason is that the operator can SEE what the model said.
    Err(AgentError::Unusable(format!(
        "No JSON object in the answer ({} characters). Start: {}",
        cleaned.chars().count(),
        clip_chars(cleaned.trim(), 4_000)
    )))
}

/// The JSON object in `text`, if there is one.
///
/// serde_json decides, because serde_json is the authority on what is
/// valid JSON. A hand-rolled brace matcher is not: a value containing a
/// quote or a brace derails it, and the extractor then reports "no JSON
/// object in the answer" for an answer that IS one - which is exactly what
/// the live runs against a real model showed, over and over.
///
/// The whole text is tried first, and then every `{` as a candidate start;
/// the first candidate that parses as ONE value is the object. Trailing
/// prose after the object is fine - the parser stops at the end of the
/// value, which is what a model that says "here you go" after the JSON
/// produces.
///
/// The search is bounded: an answer that needs more than a few dozen
/// attempts is not a document, and a document is not megabytes long.
fn scan_object(text: &str) -> Option<String> {
    const MAX_ATTEMPTS: usize = 64;
    let cleaned = strip_fence(text);
    let trimmed = cleaned.trim();

    // The whole text, when it IS the document.
    //
    // It has to be an OBJECT. A model that quotes its own output answers with
    // a JSON STRING, and that string is a JSON document too - but the
    // question was never "is this JSON?", it was "where is the OBJECT?".
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if value.is_object() {
            return Some(trimmed.to_string());
        }
    }

    // Otherwise every `{` is a candidate. The parser stops at the end of
    // the value, so a document followed by prose is found whole.
    let hay = trimmed.as_bytes();
    let mut attempts = 0usize;
    for (i, b) in hay.iter().enumerate() {
        if *b != b'{' {
            continue;
        }
        attempts += 1;
        if attempts > MAX_ATTEMPTS {
            break;
        }
        let rest = trimmed.get(i..).unwrap_or_default();
        let mut stream = serde_json::Deserializer::from_str(rest).into_iter::<serde_json::Value>();
        if let Some(Ok(value)) = stream.next() {
            if value.is_object() {
                return Some(
                    rest.get(..stream.byte_offset())
                        .unwrap_or_default()
                        .to_string(),
                );
            }
        }
    }
    None
}

fn strip_fence(raw: &str) -> &str {
    let t = raw.trim();
    if !t.starts_with("```") {
        return t;
    }
    // Drop the opening fence line, then the closing fence if present.
    let after_open = match t.find('\n') {
        Some(i) => t.get(i + 1..).unwrap_or_default(),
        None => return t,
    };
    match after_open.rfind("```") {
        Some(i) => after_open.get(..i).unwrap_or_default(),
        None => after_open,
    }
}

/// Parse a reply into a typed document.
pub fn parse_json<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T, AgentError> {
    let slice = extract_json(raw)?;
    serde_json::from_str::<T>(&slice).map_err(|e| {
        AgentError::Unusable(format!(
            "The JSON does not match the expected document ({e}). start: {}",
            clip_chars(&slice, 160)
        ))
    })
}

// ============================================================================
// RENDERING CONTEXT
// ============================================================================

/// The bible as compact text.
///
/// Character- and wardrobe-notes are emitted per figure rather than as one
/// blob, because a model that has to find a figure inside a paragraph is a
/// model that will describe the wrong one.
pub fn render_bible(b: &ProductionBible) -> String {
    let mut s = String::new();
    s.push_str(&format!("VISUAL LANGUAGE: {}\n", b.visual_style));
    if !b.palette.is_empty() {
        s.push_str(&format!("FARBEN: {}\n", b.palette.join(", ")));
    }
    if !b.lighting_principles.is_empty() {
        s.push_str(&format!("LICHT: {}\n", b.lighting_principles.join("; ")));
    }
    if !b.camera_language.is_empty() {
        s.push_str(&format!("KAMERA: {}\n", b.camera_language.join("; ")));
    }
    if !b.characters.is_empty() {
        s.push_str("CHARACTERS (binding, the same in every shot):\n");
        for c in &b.characters {
            s.push_str(&format!("  {} {} — {}", c.key, c.name, c.description));
            if !c.wardrobe.trim().is_empty() {
                s.push_str(&format!("; Kleidung: {}", c.wardrobe));
            }
            if !c.props.trim().is_empty() {
                s.push_str(&format!("; Requisiten: {}", c.props));
            }
            if !c.continuity_notes.is_empty() {
                s.push_str(&format!("; {}", c.continuity_notes.join("; ")));
            }
            s.push('\n');
        }
    }
    if !b.locations.is_empty() {
        s.push_str("ORTE (verbindlich):\n");
        for l in &b.locations {
            s.push_str(&format!("  {} {} — {}", l.key, l.name, l.description));
            if !l.lighting.trim().is_empty() {
                s.push_str(&format!("; Licht: {}", l.lighting));
            }
            if !l.palette.is_empty() {
                s.push_str(&format!("; Farben: {}", l.palette.join(", ")));
            }
            s.push('\n');
        }
    }
    if !b.prohibitions.is_empty() {
        s.push_str(&format!("VERBOTEN: {}\n", b.prohibitions.join("; ")));
    }
    if !b.timeline_facts.is_empty() {
        s.push_str(&format!("FAKTEN: {}\n", b.timeline_facts.join("; ")));
    }
    s.push_str(&format!("TON: {}\n", b.sound_direction));
    s.push_str(&format!("MUSIK: {}\n", b.music_direction));
    clip_chars(&s, MAX_CONTEXT_CHARS)
}

fn scene_list(plan: &ProductionPlan) -> String {
    if plan.scenes.is_empty() {
        return String::new();
    }
    plan.scenes
        .iter()
        .map(|s| format!("{} {}", s.key, s.title))
        .collect::<Vec<_>>()
        .join(", ")
}

fn clean_list(input: &[String], max: usize, max_each: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in input {
        let v = tidy(raw, max_each);
        if v.is_empty() {
            continue;
        }
        if out.iter().any(|e| normalise(e) == normalise(&v)) {
            continue;
        }
        out.push(v);
        if out.len() >= max {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    /// A model that quotes its own output must still be readable.
    #[test]
    fn a_json_string_containing_the_object_is_read() {
        let object = r#"{"logline":"Ein Fischerin kehrt zurueck","scenes":[]}"#;
        let quoted = serde_json::to_string(object).expect("the object quotes");
        assert!(quoted.starts_with('"'));
        let got = extract_json(&quoted).expect("the object inside the string is found");
        assert_eq!(got, object);
    }

    /// The escaped shape must not be valid JSON, or the candidate order is
    /// wrong.
    #[test]
    fn serde_rejects_the_escaped_shape() {
        let escaped = r#"{ \"logline\": \"x\" }"#;
        assert!(
            serde_json::from_str::<serde_json::Value>(escaped).is_err(),
            "serde ACCEPTS the escaped shape - the candidate order has to change"
        );
    }

    /// A model that escaped its quotes without being inside a string.
    #[test]
    fn an_object_with_stray_escapes_is_repaired() {
        let raw = r#"{ \"logline\": \"x\", \"scenes\": [] }"#;
        let got = extract_json(raw).expect("the escaped object is repaired");
        // The DOCUMENT, not the text: the extractor returns the text it
        // found, with the model's own spacing, and `Debug` escapes every
        // quote - so comparing texts here tested the wrong thing.
        let doc: serde_json::Value =
            serde_json::from_str(&got).expect("the extracted text IS json");
        assert_eq!(doc["logline"], serde_json::json!("x"));
        assert_eq!(doc["scenes"].as_array().map(|a| a.len()), Some(0));
    }

    /// The ordinary case: an object in prose.
    #[test]
    fn an_object_in_prose_is_read() {
        let raw = "Here is the plan:\n{\"logline\":\"x\"}\nHope that helps.";
        let got = extract_json(raw).expect("the object is found");
        assert_eq!(got, r#"{"logline":"x"}"#);
    }

    /// And an answer with no object at all is an error, not a panic and not
    /// an empty document.
    #[test]
    fn an_answer_without_an_object_is_refused() {
        let err = extract_json("there is no object here").expect_err("no object");
        assert!(err.to_string().contains("No JSON object"));
    }

    /// The scene a shot is storyboarded from.
    fn a_scene() -> PlannedScene {
        PlannedScene {
            key: "S01".into(),
            title: "Der Hafen".into(),
            synopsis: "Sie geht zum Steg.".into(),
            location: "Hafen".into(),
            time_of_day: "frueh morgens".into(),
            mood: "kalt".into(),
            purpose: "Etablierung".into(),
            duration_secs: 8,
        }
    }

    /// A shot the model described, with the continuity it named.
    fn a_storyboard(continuity: &str) -> StoryboardDoc {
        serde_json::from_str(&format!(
            r#"{{"shots":[{{"subject":"Eine Fischerin","action":"Sie geht zum Steg",
                 "continuity":{continuity}}}]}}"#
        ))
        .expect("the storyboard document is read")
    }

    /// A shot that named NO continuity requirement is REPORTED, and nothing
    /// is invented to make the report go away.
    ///
    /// This is the signal that says "the model did not say how this shot
    /// stays continuous". A code path that quietly filled the list would
    /// put a sentence into the render that nobody wrote AND would hide the
    /// very thing the report exists for.
    #[test]
    fn a_shot_that_named_no_continuity_is_reported_and_none_is_invented() {
        let bible = ProductionBible::new(1, "Der Nebelhafen", "16:9");
        let caps = ModelCapabilities::seedance_2_5();
        let specs = normalise_storyboard(a_storyboard("[]"), &a_scene(), &bible, 8, &caps)
            .expect("the shot is concrete enough to keep");

        assert!(
            specs[0].continuity.is_empty(),
            "nothing is invented for a shot that named nothing: {:?}",
            specs[0].continuity
        );
        let findings = check_continuity(&specs[0], &bible);
        assert!(
            findings.iter().any(|f| f.code == "no_continuity"),
            "a shot without a continuity requirement is reported: {:?}",
            findings.iter().map(|f| &f.code).collect::<Vec<_>>()
        );
        assert!(
            !findings.iter().any(|f| f.blocking),
            "a missing continuity note is a note, not a stop: {:?}",
            findings
        );
    }

    /// What the model wrote is what the shot carries - the repeats and the
    /// blanks gone, and nothing added.
    #[test]
    fn the_continuity_the_model_wrote_is_the_continuity_the_shot_carries() {
        let bible = ProductionBible::new(1, "Der Nebelhafen", "16:9");
        let caps = ModelCapabilities::seedance_2_5();
        let specs = normalise_storyboard(
            a_storyboard(
                r#"["Die Laterne brennt.","Die Laterne brennt.","  ","Der Mantel ist nass."]"#,
            ),
            &a_scene(),
            &bible,
            8,
            &caps,
        )
        .expect("the shot is concrete enough to keep");

        assert_eq!(
            specs[0].continuity,
            vec![
                "Die Laterne brennt.".to_string(),
                "Der Mantel ist nass.".to_string()
            ],
            "the repeat and the blank are gone, and nothing else changed"
        );
        let findings = check_continuity(&specs[0], &bible);
        assert!(
            !findings.iter().any(|f| f.code == "no_continuity"),
            "a shot that named its continuity is not reported as naming none"
        );
    }
}
