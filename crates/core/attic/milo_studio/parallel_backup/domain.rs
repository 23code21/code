// Milo — Milo Studios, domain model.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// WHAT THIS FILE IS
// ============================================================================
//
// The vocabulary of an autonomous production. Every enum here names a
// state the orchestrator can be *in*, and every enum carries a
// transition table or an explicit terminal marker. That is the whole
// design rule of Milo Studios: the system is an autonomous loop, and an
// autonomous loop without a state machine is just an unbounded agent
// that can spend money without a ceiling.
//
// THE FOUR SEPARATIONS
// --------------------
//
//   1. BRIEF vs PLAN. `CreativeBrief` is what the user said, verbatim
//      and immutable. `ProductionPlan` is what the agents derived from
//      it. A revision changes the plan and never rewrites the brief,
//      because "the user asked for X" must stay auditable after the
//      system has reinterpreted it three times.
//   2. SHOT SPEC vs PROVIDER REQUEST. `ShotSpec` is provider-neutral:
//      it is what the cinematographer decided. The `video_studio`
//      `GenerationRequest` is what one configured provider accepts. The
//      compiler maps the first onto the second and validates the second
//      against the provider's own capability table.
//   3. STAGE vs SHOT STATE. `Stage` is the production-level position
//      (planning / generating / assembling). `ShotState` is per-shot
//      progress. A production is "generating" while some shots are
//      approved and one is running.
//   4. MONEY vs PROGRESS. Budget fields are micro-EUR on the ledger's
//      scale. Nothing in this file counts "shots" and calls it cost.
//
// WHAT IS DELIBERATELY ABSENT
// ---------------------------
//
// No `Rating`, no `Genre` enum with seventeen variants, no
// `QualityTier::Hollywood`. A creative brief arrives as free text from
// a user; inventing a taxonomy the provider cannot act on produces
// structure without control. `genre` and `tone` are free-text columns
// exactly as `db.rs` declares them.

use serde::{Deserialize, Serialize};

/// Persisted schema version of a production plan document.
pub const PLAN_SCHEMA: u32 = 1;

/// Bound on a project title, in characters.
pub const MAX_TITLE_CHARS: usize = 120;
/// Bound on the user's creative brief, in characters.
///
/// Generous, because a brief is where the user pastes their idea, and
/// a truncated idea is a different idea. The prompt compiler, not this
/// limit, is what keeps a single *shot* inside the provider's window.
pub const MAX_BRIEF_CHARS: usize = 8_000;
/// Bound on a production bible body, in characters.
pub const MAX_BIBLE_CHARS: usize = 24_000;
/// Bound on one scene synopsis, in characters.
pub const MAX_SYNOPSIS_CHARS: usize = 2_000;
/// Bound on one compiled shot prompt, in characters.
///
/// Enforced against the PROVIDER's own ceiling at compile time (see
/// `compiler`). This constant is the independent backstop, so a future
/// provider with a smaller window is a refusal rather than a silent
/// truncation mid-sentence.
pub const MAX_SHOT_PROMPT_CHARS: usize = 4_000;

/// Ceiling on scenes in one production.
///
/// A bound, not a goal. It exists so a misbehaving planner cannot emit
/// 4,000 scenes and turn a single "start" into a project that can
/// never finish.
pub const MAX_SCENES: usize = 120;
/// Ceiling on shots per scene.
pub const MAX_SHOTS_PER_SCENE: usize = 24;
/// Ceiling on shots in one production.
pub const MAX_SHOTS_TOTAL: usize = 400;

// ============================================================================
// AUTONOMY
// ============================================================================

/// How far the orchestrator may go without asking.
///
/// Autonomy is a *budget of decisions*, not a switch. Each level is
/// defined by exactly which checkpoints it still stops at, so "autonomous"
/// is a precise statement about which gates were skipped rather than a
/// mood.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Autonomy {
    /// Plan everything, then stop before any generation. The user sees
    /// the whole screenplay, the bible and the full cost estimate, and
    /// presses the button that spends money.
    Guided,
    /// Stop at the expensive gates only: before the first generation of
    /// a production, and before any revision beyond the first attempt.
    /// Routine planning and shot-to-shot generation continue unattended.
    Assisted,
    /// Run to the project's budget ceiling without asking. Still bounded:
    /// still stops when the budget, the retry limits or the wall clock
    /// say stop, and still reports every decision it took.
    Autonomous,
}

impl Autonomy {
    pub fn as_str(self) -> &'static str {
        match self {
            Autonomy::Guided => "guided",
            Autonomy::Assisted => "assisted",
            Autonomy::Autonomous => "autonomous",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "guided" => Some(Autonomy::Guided),
            "assisted" => Some(Autonomy::Assisted),
            "autonomous" => Some(Autonomy::Autonomous),
            _ => None,
        }
    }

    /// Whether generation may start without a fresh human approval.
    ///
    /// `Guided` is the only level that answers no. This one function
    /// is the whole of the approval gate, so the UI checkbox, the
    /// orchestrator's gate and the audit log cannot disagree about it.
    pub fn may_generate_unattended(self) -> bool {
        self != Autonomy::Guided
    }

    /// Whether a revision beyond the first attempt needs approval.
    pub fn may_revise_unattended(self) -> bool {
        self == Autonomy::Autonomous
    }

    pub fn label(self) -> &'static str {
        match self {
            Autonomy::Guided => "Geführt",
            Autonomy::Assisted => "Unterstützt",
            Autonomy::Autonomous => "Autonom",
        }
    }

    /// One line explaining what this level actually does.
    pub fn explain(self) -> &'static str {
        match self {
            Autonomy::Guided => {
                "Milo Studios plant die gesamte Produktion und hält dann an. \
                 Erst Ihre Freigabe startet die erste Generierung."
            }
            Autonomy::Assisted => {
                "Milo Studios plant und generiert selbstständig, hält aber vor \
                 der ersten Generierung und vor jeder weiteren Korrekturrunde an."
            }
            Autonomy::Autonomous => {
                "Milo Studios läuft bis zum Budgetlimit. Stoppt bei Budget, \
                 Wiederholungsgrenzen oder Zeitlimit — und protokolliert jede Entscheidung."
            }
        }
    }
}

// ============================================================================
// STAGE
// ============================================================================

/// The production-level state machine.
///
/// Ordered by pipeline position, so `next()` is a lookup and a resume
/// is "go to the stage after the last checkpoint that completed". Each
/// stage declares its own entry conditions in `orchestrator`, not here:
/// this file names the states, the orchestrator owns the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// The user has written a brief. Nothing has been derived from it.
    Brief,
    /// Logline, theme, structure and tone extracted from the brief.
    Concept,
    /// The production bible exists: characters, locations, palette,
    /// prohibitions.
    Bible,
    /// Scene breakdown with objectives and pacing.
    Screenplay,
    /// Scene plan is written and costed.
    ScenePlan,
    /// Shot-level cinematography: framing, lens, lighting, motion.
    ShotPlan,
    /// Every remaining shot has a real quote from the real price table.
    Quote,
    /// One or more shots are with the provider.
    Generate,
    /// Outputs are being inspected.
    Review,
    /// Approved clips are ordered into an editing manifest.
    Assemble,
    /// A render is running.
    Render,
    /// The verified output exists.
    Delivered,
    /// The production cannot proceed and the reason is recorded.
    Failed,
}

impl Stage {
    /// Wire form, matching `db.rs`'s `studio_projects.stage`.
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Brief => "brief",
            Stage::Concept => "concept",
            Stage::Bible => "bible",
            Stage::Screenplay => "screenplay",
            Stage::ScenePlan => "scene_plan",
            Stage::ShotPlan => "shot_plan",
            Stage::Quote => "quote",
            Stage::Generate => "generate",
            Stage::Review => "review",
            Stage::Assemble => "assemble",
            Stage::Render => "render",
            Stage::Delivered => "delivered",
            Stage::Failed => "failed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "brief" => Some(Stage::Brief),
            "concept" => Some(Stage::Concept),
            "bible" => Some(Stage::Bible),
            "screenplay" => Some(Stage::Screenplay),
            "scene_plan" => Some(Stage::ScenePlan),
            "shot_plan" => Some(Stage::ShotPlan),
            "quote" => Some(Stage::Quote),
            "generate" => Some(Stage::Generate),
            "review" => Some(Stage::Review),
            "assemble" => Some(Stage::Assemble),
            "render" => Some(Stage::Render),
            "delivered" => Some(Stage::Delivered),
            "failed" => Some(Stage::Failed),
            _ => None,
        }
    }

    /// The stage after this one, for checkpoint-driven resume.
    ///
    /// `Review -> Generate` is the revision path and is handled
    /// explicitly by the orchestrator, because a revision is only
    /// legitimate while a revision budget remains. Here it advances
    /// normally.
    pub fn next(self) -> Option<Stage> {
        let order = Stage::ORDER;
        let i = order.iter().position(|s| *s == self)?;
        order.get(i + 1).copied()
    }

    pub fn label(self) -> &'static str {
        match self {
            Stage::Brief => "Brief",
            Stage::Concept => "Konzept",
            Stage::Bible => "Produktionsbibel",
            Stage::Screenplay => "Drehbuch",
            Stage::ScenePlan => "Szenenplan",
            Stage::ShotPlan => "Shot-Plan",
            Stage::Quote => "Kosten",
            Stage::Generate => "Generierung",
            Stage::Review => "Sichtung",
            Stage::Assemble => "Schnitt",
            Stage::Render => "Render",
            Stage::Delivered => "Fertig",
            Stage::Failed => "Blockiert",
        }
    }

    /// Every stage in pipeline order, for a progress bar.
    ///
    /// `Failed` is excluded: it is not a position on the pipeline, it
    /// is a state any position can enter, and putting it in a progress
    /// bar would imply a production can finish by failing.
    pub const ORDER: [Stage; 12] = [
        Stage::Brief,
        Stage::Concept,
        Stage::Bible,
        Stage::Screenplay,
        Stage::ScenePlan,
        Stage::ShotPlan,
        Stage::Quote,
        Stage::Generate,
        Stage::Review,
        Stage::Assemble,
        Stage::Render,
        Stage::Delivered,
    ];

    /// Position on the pipeline, for progress reporting. `Failed` has no
    /// position and returns `None`.
    pub fn index(self) -> Option<usize> {
        Stage::ORDER.iter().position(|s| *s == self)
    }

    /// Whether reaching this stage spends money.
    ///
    /// The orchestrator refuses to enter any such stage without an
    /// authorization check. It is a property of the stage rather than
    /// of the caller, so a new entry point cannot forget it.
    pub fn spends_money(self) -> bool {
        matches!(self, Stage::Generate)
    }
}

// ============================================================================
// RUN STATE
// ============================================================================

/// Whether the orchestrator is allowed to be moving.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    /// Never started, or finished its planning stages and is waiting.
    Idle,
    /// A driver is advancing the production.
    Running,
    /// The user paused. A driver in flight stops at its next boundary.
    Paused,
    /// Stopped by a limit — budget, retries, wall clock. Needs a human.
    Halted,
    /// Delivered a verified output.
    Complete,
    /// Could not proceed.
    Failed,
}

impl RunState {
    pub fn as_str(self) -> &'static str {
        match self {
            RunState::Idle => "idle",
            RunState::Running => "running",
            RunState::Paused => "paused",
            RunState::Halted => "halted",
            RunState::Complete => "complete",
            RunState::Failed => "failed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "idle" => Some(RunState::Idle),
            "running" => Some(RunState::Running),
            "paused" => Some(RunState::Paused),
            "halted" => Some(RunState::Halted),
            "complete" => Some(RunState::Complete),
            "failed" => Some(RunState::Failed),
            _ => None,
        }
    }

    /// Whether a driver may advance the production right now.
    pub fn may_advance(self) -> bool {
        matches!(self, RunState::Idle | RunState::Running)
    }

    pub fn label(self) -> &'static str {
        match self {
            RunState::Idle => "Bereit",
            RunState::Running => "Läuft",
            RunState::Paused => "Pausiert",
            RunState::Halted => "Angehalten",
            RunState::Complete => "Abgeschlossen",
            RunState::Failed => "Fehlgeschlagen",
        }
    }
}

// ============================================================================
// SHOT STATE
// ============================================================================

/// Per-shot progress.
///
/// Mirrors what the video generator can actually report, plus the two
/// states only the *production* can know: `review` (an output exists
/// and nobody has judged it) and `approved`/`rejected` (a human or the
/// QA agent decided).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShotState {
    /// Specified and compiled, not yet quoted.
    Pending,
    /// A real quote exists from the real price table.
    Quoted,
    /// Accepted by the video generator; credits reserved.
    Queued,
    /// The provider is generating.
    Running,
    /// An output asset exists and awaits judgement.
    Review,
    /// Judged good. Locked against accidental replacement if `locked`.
    Approved,
    /// Judged bad. Regenerating is a new attempt, not a new shot.
    Rejected,
    /// Failed terminally after its retry budget.
    Failed,
}

impl ShotState {
    pub fn as_str(self) -> &'static str {
        match self {
            ShotState::Pending => "pending",
            ShotState::Quoted => "quoted",
            ShotState::Queued => "queued",
            ShotState::Running => "running",
            ShotState::Review => "review",
            ShotState::Approved => "approved",
            ShotState::Rejected => "rejected",
            ShotState::Failed => "failed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(ShotState::Pending),
            "quoted" => Some(ShotState::Quoted),
            "queued" => Some(ShotState::Queued),
            "running" => Some(ShotState::Running),
            "review" => Some(ShotState::Review),
            "approved" => Some(ShotState::Approved),
            "rejected" => Some(ShotState::Rejected),
            "failed" => Some(ShotState::Failed),
            _ => None,
        }
    }

    /// Whether this state will change without another generation.
    pub fn is_settled(self) -> bool {
        matches!(
            self,
            ShotState::Approved | ShotState::Rejected | ShotState::Failed
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            ShotState::Pending => "Geplant",
            ShotState::Quoted => "Kalkuliert",
            ShotState::Queued => "In Wartestellung",
            ShotState::Running => "Wird erstellt",
            ShotState::Review => "In Sichtung",
            ShotState::Approved => "Freigegeben",
            ShotState::Rejected => "Abgelehnt",
            ShotState::Failed => "Fehlgeschlagen",
        }
    }
}

// ============================================================================
// QA
// ============================================================================

/// The verdict on the current attempt.
///
/// Deliberately three-valued rather than a float: "0.62" invites a UI
/// to draw a bar that means nothing. `Weak` exists because the useful
/// production decision is "regenerate this one", not "rank eleven
/// shots against each other".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QaState {
    /// Not evaluated.
    Pending,
    /// Meets the brief's acceptance criteria.
    Pass,
    /// Usable, with named problems worth noting.
    Weak,
    /// Does not meet them. Regeneration is justified.
    Fail,
}

impl QaState {
    pub fn as_str(self) -> &'static str {
        match self {
            QaState::Pending => "pending",
            QaState::Pass => "pass",
            QaState::Weak => "weak",
            QaState::Fail => "fail",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(QaState::Pending),
            "pass" => Some(QaState::Pass),
            "weak" => Some(QaState::Weak),
            "fail" => Some(QaState::Fail),
            _ => None,
        }
    }

    /// Whether the verdict alone justifies spending money on a retry.
    ///
    /// `Weak` does not. A "could be better" is an opinion, and an
    /// opinion must never be able to spend the user's money on its own.
    pub fn justifies_retry(self) -> bool {
        matches!(self, QaState::Fail)
    }
}

// ============================================================================
// EDIT / ASSEMBLY
// ============================================================================

/// Assembly progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditState {
    /// An editing manifest exists; no output yet.
    Draft,
    /// A render is running.
    Rendering,
    /// A verified output file exists.
    Complete,
    /// Assembly failed. The reason is recorded, not guessed.
    Failed,
}

impl EditState {
    pub fn as_str(self) -> &'static str {
        match self {
            EditState::Draft => "draft",
            EditState::Rendering => "rendering",
            EditState::Complete => "complete",
            EditState::Failed => "failed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "draft" => Some(EditState::Draft),
            "rendering" => Some(EditState::Rendering),
            "complete" => Some(EditState::Complete),
            "failed" => Some(EditState::Failed),
            _ => None,
        }
    }
}

// ============================================================================
// AGENTS
// ============================================================================

/// Which specialised agent produced a decision.
///
/// Named after the production role, not after a prompt. The audit log
/// reads "cinematographer said this shot is a 40mm push-in" — which a
/// user can check against their own judgement — rather than
/// "model X returned JSON", which they cannot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentRole {
    /// Interprets the brief, scopes the production, enforces budget.
    ExecutiveProducer,
    /// Story structure, scenes, objectives, pacing.
    Director,
    /// Shot list: framing, lens, motion, light.
    Cinematographer,
    /// Character and location identity across shots.
    Continuity,
    /// Output inspection and revision recommendations.
    Quality,
    /// Chooses which configured capability fulfils which task.
    Router,
}

impl AgentRole {
    pub fn as_str(self) -> &'static str {
        match self {
            AgentRole::ExecutiveProducer => "executive_producer",
            AgentRole::Director => "director",
            AgentRole::Cinematographer => "cinematographer",
            AgentRole::Continuity => "continuity",
            AgentRole::Quality => "quality",
            AgentRole::Router => "router",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "executive_producer" => Some(AgentRole::ExecutiveProducer),
            "director" => Some(AgentRole::Director),
            "cinematographer" => Some(AgentRole::Cinematographer),
            "continuity" => Some(AgentRole::Continuity),
            "quality" => Some(AgentRole::Quality),
            "router" => Some(AgentRole::Router),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            AgentRole::ExecutiveProducer => "Produzent",
            AgentRole::Director => "Regie",
            AgentRole::Cinematographer => "Kamera",
            AgentRole::Continuity => "Kontinuität",
            AgentRole::Quality => "Qualität",
            AgentRole::Router => "Auswahl",
        }
    }

    pub const ALL: [AgentRole; 6] = [
        AgentRole::ExecutiveProducer,
        AgentRole::Director,
        AgentRole::Cinematographer,
        AgentRole::Continuity,
        AgentRole::Quality,
        AgentRole::Router,
    ];
}

// ============================================================================
// CREATIVE BRIEF
// ============================================================================

/// What the user asked for, plus the structured fields derived from it.
///
/// `prompt` is verbatim and never rewritten. Everything else is a
/// derived reading of it, and the split is the reason a later revision
/// can be audited against what was actually asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreativeBrief {
    pub title: String,
    /// The user's text, verbatim.
    pub prompt: String,
    /// One-sentence summary the system derived. May be empty before
    /// the concept stage has run.
    pub logline: String,
    pub genre: String,
    pub tone: String,
    pub audience: String,
    /// Target running time in whole seconds, summed over all shots.
    pub target_duration_secs: u32,
    /// Wire aspect ratio the user chose, validated against the
    /// provider's capability table before it is used.
    pub aspect_ratio: String,
    /// Wire resolution, likewise.
    pub resolution: String,
    pub language: String,
}

impl CreativeBrief {
    /// A brief carrying only what the user typed.
    pub fn new(title: &str, prompt: &str) -> Self {
        Self {
            title: title.trim().to_string(),
            prompt: prompt.trim().to_string(),
            logline: String::new(),
            genre: String::new(),
            tone: String::new(),
            audience: String::new(),
            target_duration_secs: 0,
            aspect_ratio: String::new(),
            resolution: String::new(),
            language: "de".into(),
        }
    }

    /// Truncate to the stored ceiling, on a char boundary.
    ///
    /// Only ever applied to derived free text (titles, synopses). The
    /// user's verbatim `prompt` is bounded at input by
    /// [`crate::milo_studios::store`], not here, because dropping the
    /// end of what someone typed is worse than refusing the save.
    pub fn bounded(mut self) -> Self {
        self.title = clip(&self.title, MAX_TITLE_CHARS);
        self.logline = clip(&self.logline, MAX_SYNOPSIS_CHARS);
        self.genre = clip(&self.genre, 120);
        self.tone = clip(&self.tone, 120);
        self.audience = clip(&self.audience, 120);
        self
    }
}

// ============================================================================
// PRODUCTION BIBLE
// ============================================================================

/// The canonical, versioned source of creative continuity.
///
/// Everything the agents must not contradict lives here: who the
/// characters are, where the story happens, what the light does, and
/// what must never appear. Append-only by construction — a change
/// produces version N+1 — so "this shot was compiled against bible v3"
/// remains true after the user edits a character at v4.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionBible {
    pub schema: u32,
    pub logline: String,
    pub theme: String,
    pub setting: String,
    pub visual_style: String,
    pub color_palette: String,
    pub lighting: String,
    pub camera_language: String,
    pub music_direction: String,
    pub characters: Vec<CharacterSheet>,
    pub locations: Vec<LocationSheet>,
    /// Explicit prohibitions, from the user and from the agents.
    pub prohibitions: Vec<String>,
}

impl ProductionBible {
    /// An empty bible at version 0. Constructed, never derived.
    pub fn empty() -> Self {
        Self {
            schema: PLAN_SCHEMA,
            logline: String::new(),
            theme: String::new(),
            setting: String::new(),
            visual_style: String::new(),
            color_palette: String::new(),
            lighting: String::new(),
            camera_language: String::new(),
            music_direction: String::new(),
            characters: Vec::new(),
            locations: Vec::new(),
            prohibitions: Vec::new(),
        }
    }

    /// Whether the bible carries enough to compile a shot against.
    ///
    /// A shot compiled against an empty bible has no continuity, which
    /// means the provider is inventing the cast — and a film whose
    /// cast changes every eight seconds is not a continuity failure the
    /// QA agent can repair downstream. It has to be refused here.
    pub fn is_usable(&self) -> bool {
        !self.logline.trim().is_empty() && !self.visual_style.trim().is_empty()
    }

    /// The stable fingerprint of this bible's content.
    ///
    /// Over the creative fields only, deliberately excluding nothing
    /// and including `schema`: a structural change to the document is
    /// exactly the kind of change that should produce a new version.
    pub fn content_hash(&self) -> String {
        let mut acc = String::with_capacity(512);
        acc.push_str(&self.schema.to_string());
        for line in [
            &self.logline,
            &self.theme,
            &self.setting,
            &self.visual_style,
            &self.color_palette,
            &self.lighting,
            &self.camera_language,
            &self.music_direction,
        ] {
            acc.push('\u{1}');
            acc.push_str(&normalize(line));
        }
        for c in &self.characters {
            acc.push('\u{2}');
            acc.push_str(&c.canonical_line());
        }
        for l in &self.locations {
            acc.push('\u{3}');
            acc.push_str(&l.canonical_line());
        }
        for p in &self.prohibitions {
            acc.push('\u{4}');
            acc.push_str(&normalize(p));
        }
        crate::video_studio::media::sha256_hex(acc.as_bytes())
    }

    /// The continuation block injected into every shot prompt.
    ///
    /// Ordered so the highest-continuity-cost facts come FIRST: when
    /// the compiler has to fit a bible into a shorter budget, the cast
    /// and the prohibitions are what must survive. Characters are named
    /// by index, not by prose, so a shot referencing "the engineer" is
    /// resolvable.
    pub fn continuity_block(&self, budget_chars: usize) -> String {
        let mut parts: Vec<String> = Vec::new();

        if !self.characters.is_empty() {
            let named: Vec<String> = self
                .characters
                .iter()
                .enumerate()
                .map(|(i, c)| {
                    let mut s = format!("Figur {}: {}", i + 1, clip(&c.appearance, 220));
                    if !c.wardrobe.is_empty() {
                        s.push_str(&format!(" Kleidung: {}.", clip(&c.wardrobe, 140)));
                    }
                    if !c.distinguishing.is_empty() {
                        s.push_str(&format!(" Merkmal: {}.", clip(&c.distinguishing, 100)));
                    }
                    s
                })
                .collect();
            parts.push(format!("Figuren — {}", named.join(" ")));
        }

        if !self.locations.is_empty() {
            let named: Vec<String> = self
                .locations
                .iter()
                .enumerate()
                .map(|(i, l)| format!("Ort {}: {}", i + 1, clip(&l.description, 200)))
                .collect();
            parts.push(format!("Orte — {}", named.join(" ")));
        }

        for (label, value) in [
            ("Bildstil", &self.visual_style),
            ("Licht", &self.lighting),
            ("Farben", &self.color_palette),
            ("Kamera", &self.camera_language),
        ] {
            if !value.trim().is_empty() {
                parts.push(format!("{label}: {}", clip(value, 200)));
            }
        }

        if !self.prohibitions.is_empty() {
            let banned: Vec<String> = self
                .prohibitions
                .iter()
                .filter(|p| !p.trim().is_empty())
                .take(12)
                .map(|p| clip(p, 80))
                .collect();
            if !banned.is_empty() {
                parts.push(format!("Unzulässig: {}", banned.join(", ")));
            }
        }

        let mut out = parts.join(" · ");
        if out.chars().count() > budget_chars {
            out = clip(&out, budget_chars);
        }
        out
    }

    /// Clamp to the stored ceiling.
    pub fn bounded(mut self) -> Self {
        self.logline = clip(&self.logline, MAX_SYNOPSIS_CHARS);
        self.theme = clip(&self.theme, 600);
        self.setting = clip(&self.setting, 1_200);
        self.visual_style = clip(&self.visual_style, 1_200);
        self.color_palette = clip(&self.color_palette, 400);
        self.lighting = clip(&self.lighting, 600);
        self.camera_language = clip(&self.camera_language, 600);
        self.music_direction = clip(&self.music_direction, 600);
        self.characters.truncate(MAX_CHARACTERS);
        self.locations.truncate(MAX_LOCATIONS);
        self.prohibitions.truncate(MAX_PROHIBITIONS);
        for c in &mut self.characters {
            c.bounded();
        }
        for l in &mut self.locations {
            l.bounded();
        }
        self
    }
}

/// Ceiling on characters in one bible.
pub const MAX_CHARACTERS: usize = 24;
/// Ceiling on locations in one bible.
pub const MAX_LOCATIONS: usize = 24;
/// Ceiling on explicit prohibitions.
pub const MAX_PROHIBITIONS: usize = 32;

/// One character's continuity facts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CharacterSheet {
    pub name: String,
    /// Stable identifier agents reference. Slugged from `name`.
    pub slug: String,
    /// Physical description the provider can be shown.
    pub appearance: String,
    /// Wardrobe and props that must not change mid-film.
    pub wardrobe: String,
    /// The single most identifying feature.
    pub distinguishing: String,
    /// Narrative role, for continuity checking rather than rendering.
    pub role: String,
}

impl CharacterSheet {
    fn canonical_line(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            normalize(&self.slug),
            normalize(&self.appearance),
            normalize(&self.wardrobe),
            normalize(&self.distinguishing),
            normalize(&self.role)
        )
    }

    fn bounded(&mut self) {
        self.name = clip(&self.name, 80);
        self.appearance = clip(&self.appearance, 600);
        self.wardrobe = clip(&self.wardrobe, 400);
        self.distinguishing = clip(&self.distinguishing, 200);
        self.role = clip(&self.role, 200);
        if self.slug.trim().is_empty() {
            self.slug = slugify(&self.name);
        }
    }

    /// Fill in a slug derived from the name, when the agent omitted one.
    pub fn with_derived_slug(mut self) -> Self {
        if self.slug.trim().is_empty() {
            self.slug = slugify(&self.name);
        }
        self
    }
}

/// One location's continuity facts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationSheet {
    pub name: String,
    pub slug: String,
    pub description: String,
    pub time_of_day: String,
}

impl LocationSheet {
    fn canonical_line(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            normalize(&self.slug),
            normalize(&self.description),
            normalize(&self.time_of_day),
            normalize(&self.name)
        )
    }

    fn bounded(&mut self) {
        self.name = clip(&self.name, 80);
        self.description = clip(&self.description, 800);
        self.time_of_day = clip(&self.time_of_day, 80);
        if self.slug.trim().is_empty() {
            self.slug = slugify(&self.name);
        }
    }

    pub fn with_derived_slug(mut self) -> Self {
        if self.slug.trim().is_empty() {
            self.slug = slugify(&self.name);
        }
        self
    }
}

// ============================================================================
// SCENE
// ============================================================================

/// The narrative unit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scene {
    pub ordinal: usize,
    pub slug: String,
    pub title: String,
    pub synopsis: String,
    pub location: String,
    pub time_of_day: String,
    /// What this scene must achieve for the story. The QA agent checks
    /// the rendered shot against THIS, not against a general notion of
    /// "good".
    pub objective: String,
    /// Budgeted running time, summed over the scene's shots.
    pub target_duration_secs: u32,
    pub shots: Vec<ShotSpec>,
}

impl Scene {
    pub fn bounded(mut self) -> Self {
        self.title = clip(&self.title, 120);
        self.synopsis = clip(&self.synopsis, MAX_SYNOPSIS_CHARS);
        self.objective = clip(&self.objective, 600);
        self.location = clip(&self.location, 200);
        self.time_of_day = clip(&self.time_of_day, 60);
        if self.slug.trim().is_empty() {
            self.slug = format!("szene-{:02}", self.ordinal + 1);
        }
        self.shots.truncate(MAX_SHOTS_PER_SCENE);
        for s in &mut self.shots {
            s.bounded();
        }
        self
    }
}

// ============================================================================
// SHOT SPEC
// ============================================================================

/// The NORMALIZED shot specification.
///
/// This is what the cinematographer decided, expressed without reference
/// to any provider. The prompt compiler turns it into text; the
/// `video_studio` adapter turns the prompt plus settings into a request
/// the configured model accepts. Keeping these apart is what lets a
/// second provider be added without re-deciding the cinematography.
///
/// Every field is optional except the three the compiler cannot invent:
/// what happens (`subject_action`), where (`environment`) and how long
/// (`duration_secs`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShotSpec {
    /// Position within the scene, 0-based.
    pub ordinal: usize,
    /// What this shot must accomplish. Carried into QA.
    pub narrative_purpose: String,
    /// The subject and what it does. REQUIRED.
    pub subject_action: String,
    /// Where it happens. REQUIRED.
    pub environment: String,
    pub duration_secs: u32,
    pub framing: String,
    pub camera_movement: String,
    pub lens: String,
    pub composition: String,
    pub lighting: String,
    pub atmosphere: String,
    pub visual_style: String,
    /// Character slugs from the bible this shot must keep consistent.
    pub character_refs: Vec<String>,
    /// Location slug from the bible.
    pub location_ref: String,
    /// State at the start of the shot, in words. Used for chaining.
    pub start_state: String,
    /// State at the end of the shot, in words.
    pub end_state: String,
    /// Dialogue or voice-over intent. Audio intent only — the provider
    /// renders what it renders, and the brief says so honestly.
    pub audio_intent: String,
    /// Facts from the bible this shot must not violate.
    pub continuity: Vec<String>,
    /// Local `video_assets` ids to send as visual references.
    pub reference_asset_ids: Vec<i64>,
    /// Local `video_assets` id for the first frame. Mutually exclusive
    /// with `reference_asset_ids` on providers that say so; the
    /// compiler enforces that, not this struct.
    pub start_frame_asset: Option<i64>,
    /// What must NOT appear. Rendered as an explicit prohibition line
    /// only on providers that document negative prompting; otherwise
    /// carried for QA.
    pub negative: Vec<String>,
    /// Objective, checkable conditions for "this shot worked".
    pub acceptance_criteria: Vec<String>,
}

impl ShotSpec {
    /// Whether the compiler has enough to build a prompt.
    pub fn is_specified(&self) -> bool {
        !self.subject_action.trim().is_empty()
            && !self.environment.trim().is_empty()
            && self.duration_secs > 0
    }

    pub fn bounded(mut self) -> Self {
        self.narrative_purpose = clip(&self.narrative_purpose, 300);
        self.subject_action = clip(&self.subject_action, 600);
        self.environment = clip(&self.environment, 400);
        self.framing = clip(&self.framing, 120);
        self.camera_movement = clip(&self.camera_movement, 120);
        self.lens = clip(&self.lens, 80);
        self.composition = clip(&self.composition, 200);
        self.lighting = clip(&self.lighting, 200);
        self.atmosphere = clip(&self.atmosphere, 200);
        self.visual_style = clip(&self.visual_style, 300);
        self.character_refs.truncate(MAX_CHARACTERS);
        self.location_ref = clip(&self.location_ref, 80);
        self.start_state = clip(&self.start_state, 300);
        self.end_state = clip(&self.end_state, 300);
        self.audio_intent = clip(&self.audio_intent, 300);
        self.continuity.truncate(24);
        self.reference_asset_ids.truncate(30);
        self.negative.truncate(12);
        self.acceptance_criteria.truncate(12);
        for s in &mut self.continuity {
            *s = clip(s, 200);
        }
        for s in &mut self.negative {
            *s = clip(s, 120);
        }
        for s in &mut self.acceptance_criteria {
            *s = clip(s, 200);
        }
        self
    }
}

// ============================================================================
// PLAN
// ============================================================================

/// What the planning agents produced.
///
/// One document covering concept, bible, scenes and shots, so the
/// whole plan is reviewable as one artifact and a revision produces a
/// new artifact rather than a partially-updated database.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionPlan {
    pub schema: u32,
    pub bible: ProductionBible,
    pub scenes: Vec<Scene>,
}

impl ProductionPlan {
    pub fn new() -> Self {
        Self {
            schema: PLAN_SCHEMA,
            bible: ProductionBible::empty(),
            scenes: Vec::new(),
        }
    }

    pub fn total_shots(&self) -> usize {
        self.scenes.iter().map(|s| s.shots.len()).sum()
    }

    pub fn total_duration_secs(&self) -> u32 {
        self.scenes
            .iter()
            .flat_map(|s| s.shots.iter())
            .map(|s| s.duration_secs)
            .sum()
    }

    /// Clamp to the structural ceilings and re-derive slugs.
    ///
    /// This is the function that makes an over-eager planner safe: a
    /// plan with 900 shots becomes a plan with a bounded number of
    /// shots, and the refusal to go further is reported rather than
    /// hidden.
    pub fn bounded(mut self) -> (Self, Vec<String>) {
        let mut notes = Vec::new();
        self.bible = self.bible.bounded();
        if self.scenes.len() > MAX_SCENES {
            notes.push(format!(
                "Der Plan enthielt {} Szenen; auf {MAX_SCENES} gekürzt.",
                self.scenes.len()
            ));
            self.scenes.truncate(MAX_SCENES);
        }
        let mut total = 0usize;
        for (i, scene) in self.scenes.iter_mut().enumerate() {
            scene.ordinal = i;
            let before = scene.shots.len();
            if before > MAX_SHOTS_PER_SCENE {
                scene.shots.truncate(MAX_SHOTS_PER_SCENE);
                notes.push(format!(
                    "Szene {} hatte {before} Shots; auf {MAX_SHOTS_PER_SCENE} gekürzt.",
                    i + 1
                ));
            }
            if total + scene.shots.len() > MAX_SHOTS_TOTAL {
                scene.shots.truncate(MAX_SHOTS_TOTAL - total);
                notes.push(format!(
                    "Die Produktion ist auf {MAX_SHOTS_TOTAL} Shots begrenzt; \
                     Szene {} wurde gekürzt.",
                    i + 1
                ));
            }
            total += scene.shots.len();
            for (j, shot) in scene.shots.iter_mut().enumerate() {
                shot.ordinal = j;
                *shot = std::mem::take(shot).bounded();
            }
            *scene = std::mem::take(scene).bounded();
        }
        (self, notes)
    }
}

// ============================================================================
// EDITING MANIFEST
// ============================================================================

/// The reproducible editing decision list.
///
/// The source of truth for assembly: the same approved assets plus the
/// same manifest produce the same sequence. Rendering never reads the
/// database directly; it reads this.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edl {
    pub schema: u32,
    /// Target frame rate. Every input is conformed to it.
    pub frame_rate: u32,
    /// Target width × height, derived from the project's aspect ratio.
    pub width: u32,
    pub height: u32,
    pub entries: Vec<EdlEntry>,
}

impl Edl {
    pub fn new(frame_rate: u32, width: u32, height: u32) -> Self {
        Self {
            schema: PLAN_SCHEMA,
            frame_rate: frame_rate.clamp(1, 120),
            width: width.max(2),
            height: height.max(2),
            entries: Vec::new(),
        }
    }

    pub fn duration_secs(&self) -> f64 {
        self.entries.iter().map(|e| e.duration_secs).sum()
    }

    /// Stable fingerprint of the DECISION, not of the media.
    ///
    /// Deliberately excludes the asset content hash: swapping a clip for
    /// a better take of the same shot is a new edit worth recording,
    /// but the user's edit intent ("cut straight to the close-up") is
    /// unchanged, and the hash must not move for it.
    pub fn content_hash(&self) -> String {
        let mut acc = String::with_capacity(256);
        acc.push_str(&format!("{}|{}x{}|{}\n", self.schema, self.width, self.height, self.frame_rate));
        for e in &self.entries {
            acc.push_str(&format!(
                "{}|{}|{}|{}|{}\n",
                e.ordinal, e.shot_id, e.duration_secs, e.transition, e.audio_gain_db
            ));
        }
        crate::video_studio::media::sha256_hex(acc.as_bytes())
    }
}

/// One clip's place in the cut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdlEntry {
    /// Position in the cut, 0-based.
    pub ordinal: usize,
    pub shot_id: i64,
    /// The `video_assets` row this entry plays.
    pub asset_id: i64,
    /// Relative media path of that asset.
    pub rel_path: String,
    /// How long this entry occupies the timeline. Equal to the shot's
    /// requested duration; a clip that came back shorter is conformed,
    /// never silently stretched.
    pub duration_secs: f64,
    /// `'cut'` or `'fade'`. Only transitions the render actually
    /// performs are offered; see `assembly`.
    pub transition: String,
    /// Per-entry audio gain in dB.
    pub audio_gain_db: f64,
}

impl EdlEntry {
    pub fn new(ordinal: usize, shot_id: i64, asset_id: i64, rel_path: &str, duration_secs: f64) -> Self {
        Self {
            ordinal,
            shot_id,
            asset_id,
            rel_path: rel_path.to_string(),
            duration_secs,
            transition: "cut".into(),
            audio_gain_db: 0.0,
        }
    }
}

// ============================================================================
// PROJECT (view of a persisted row)
// ============================================================================

/// A persisted production, decrypted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StudioProject {
    pub id: i64,
    pub title: String,
    pub brief: CreativeBrief,
    pub autonomy: Autonomy,
    pub stage: Stage,
    pub run_state: RunState,
    pub bible_version: i32,
    pub budget_ceiling_micros: i64,
    pub spent_micros: i64,
    pub held_micros: i64,
    pub max_concurrent_jobs: i64,
    pub max_retries_per_shot: i64,
    pub max_revision_rounds: i64,
    pub checkpoint_stage: Option<String>,
    pub blocked_reason: Option<String>,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub finished_at: Option<i64>,
    pub archived_at: Option<i64>,
}

impl StudioProject {
    /// Budget still available, micro-EUR.
    ///
    /// `None` when the project declared no ceiling — which is NOT
    /// unlimited, it means "the account balance is the ceiling". The
    /// difference matters: a caller must never read `None` as
    /// "infinite" and authorize on that basis.
    pub fn budget_remaining_micros(&self) -> Option<i64> {
        if self.budget_ceiling_micros <= 0 {
            return None;
        }
        Some((self.budget_ceiling_micros - self.spent_micros - self.held_micros).max(0))
    }

    /// Whether the project may still move.
    pub fn is_running(&self) -> bool {
        self.run_state.may_advance()
    }

    /// One-line progress for the project list.
    pub fn progress_label(&self) -> String {
        match self.run_state {
            RunState::Complete => "Ausgeliefert".into(),
            RunState::Failed => "Fehlgeschlagen".into(),
            RunState::Halted => "Angehalten — Grenze erreicht".into(),
            _ => self.stage.label().to_string(),
        }
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// Clip to `max` characters on a char boundary, never mid-escape.
pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    s.chars().take(max).collect()
}

/// Whitespace-and-case normalisation, for hashing and slugging.
pub fn normalize(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// A URL-safe, stable slug. Empty input yields an empty slug, which
/// callers treat as "not yet named".
pub fn slugify(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(48));
    let mut last_dash = true;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && out.len() < 48 {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}