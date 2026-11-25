// Milo â€” Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS â€” DOMAIN MODEL
// ============================================================================
//
// The durable state of an autonomous film production, expressed as plain
// serialisable types. No behaviour lives here beyond the invariants that
// are cheaper to enforce in one place than to re-derive at every call
// site: the stage order, the shot lifecycle, and the budget arithmetic.
//
// WHAT THIS IS NOT
// ----------------
// It is not a second video generator. A `Shot` here is a *specification*
// and a pointer (`generation_job_id`) into a real `video_jobs` row. The
// bytes, the pricing, the reservation, the polling, the download and the
// settlement all happen inside `crate::video_studio`, through the same
// entry point the standalone video tab uses. If this module ever grew its
// own HTTP call to Seedance, it would be a second billing path â€” and the
// one thing this feature must never be is a second billing path.
//
// THE AGENTS ARE NOT SEVEN LOOPS
// -------------------------------
// `AgentKind` names five responsibilities. Each one is a prompt template
// plus a JSON contract plus a validator, and each one runs inside the
// orchestrator's bounded state machine â€” not as a free-running agent that
// decides what to do next. An autonomous loop with no stage entry
// condition is an unbounded loop that spends money.

use serde::{Deserialize, Serialize};

// ============================================================================
// LIMITS
// ============================================================================

/// Longest creative brief, in bytes. A brief is a paragraph to a page; a
/// user pasting an entire screenplay into the brief field has misunderstood
/// what it is for, and the screenplay belongs in the bible instead.
pub const MAX_BRIEF_BYTES: usize = 8_000;

/// Longest agent-authored document (screenplay, treatment, shot notes), in
/// bytes. Bounded because every one of these is billed to the user's chat
/// provider on the way back out.
pub const MAX_DOCUMENT_BYTES: usize = 120_000;

/// Longest compiled provider prompt, in bytes.
///
/// The provider's own ceiling is 4 000 CHARACTERS (`caps.max_prompt_chars`)
/// and it counts characters, not bytes. This bound is the pre-flight one:
/// the compiler produces a byte count and validation produces the
/// character count, and both are checked.
pub const MAX_COMPILED_PROMPT_BYTES: usize = 16_000;

/// Longest title, in characters.
pub const MAX_TITLE_CHARS: usize = 120;

/// Absolute ceiling on a project's target running time, in seconds.
///
/// Ten hours of generated video is far beyond what any credit balance will
/// buy, so the bound is not a product decision â€” it is a refusal to let a
/// mis-typed number produce a plan of two million shots.
pub const MAX_TARGET_DURATION_SECS: u32 = 36_000;

/// Absolute ceiling on shots in one project. Same reasoning.
pub const MAX_SHOTS_PER_PROJECT: u32 = 4_000;

/// Absolute ceiling on scenes in one project.
pub const MAX_SCENES_PER_PROJECT: u32 = 1_000;

/// Hard ceiling on the number of credits one project may ever commit,
/// micro-EUR, regardless of what the user typed into the budget field.
pub const MAX_PROJECT_BUDGET_MICROS: i64 = 2_000_000_000; // EUR 2 000.00

/// Ceiling on concurrent generation jobs a project may hold, whatever the
/// stored value says. Three renders in flight is already the most the
/// provider queue is asked to take from one account.
pub const HARD_MAX_CONCURRENT_JOBS: u32 = 3;

/// Ceiling on revision attempts per shot.
pub const HARD_MAX_RETRIES_PER_SHOT: u32 = 6;

/// Ceiling on whole-project revision rounds.
pub const HARD_MAX_REVISION_ROUNDS: u32 = 12;

// ============================================================================
// AUTONOMY
// ============================================================================

/// How far the orchestrator may go without stopping for a human.
///
/// Ordered, and the order is the product: each level is the previous one
/// plus exactly one more decision the system makes on the user's behalf.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Autonomy {
    /// Every plan is shown before it is executed. The system proposes;
    /// the user disposes.
    Manual,
    /// The plan is built and shown; only generation costs money and only
    /// generation needs approval.
    Guided,
    /// The story, bible and shot list are built autonomously. Generation
    /// still needs approval as a batch.
    Supervised,
    /// Everything runs inside the budget ceiling. The user is told what
    /// happened afterwards.
    Autonomous,
}

impl Autonomy {
    pub const ALL: [Autonomy; 4] = [
        Autonomy::Manual,
        Autonomy::Guided,
        Autonomy::Supervised,
        Autonomy::Autonomous,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Autonomy::Manual => "manual",
            Autonomy::Guided => "guided",
            Autonomy::Supervised => "supervised",
            Autonomy::Autonomous => "autonomous",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "manual" => Some(Autonomy::Manual),
            "guided" => Some(Autonomy::Guided),
            "supervised" => Some(Autonomy::Supervised),
            "autonomous" => Some(Autonomy::Autonomous),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Autonomy::Manual => "Manuell",
            Autonomy::Guided => "GefÃ¼hrt",
            Autonomy::Supervised => "Ãœberwacht",
            Autonomy::Autonomous => "Autonom",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Autonomy::Manual => "Jeder Plan wird vor der AusfÃ¼hrung gezeigt.",
            Autonomy::Guided => "Der Plan wird gezeigt; nur die Generierung kostet Geld und braucht eine Freigabe.",
            Autonomy::Supervised => "Story, Bible und Shotliste entstehen selbststÃ¤ndig. Die Generierung wird als Stapel freigegeben.",
            Autonomy::Autonomous => "Der Film entsteht selbststÃ¤ndig innerhalb des Budgetlimits. Sie sehen danach den Bericht.",
        }
    }

    /// Whether the orchestrator may advance a stage without asking.
    pub fn allows_auto_plan(self) -> bool {
        self >= Autonomy::Supervised
    }

    /// Whether the orchestrator may submit paid generations without asking.
    pub fn allows_auto_generate(self) -> bool {
        self >= Autonomy::Autonomous
    }
}

impl Default for Autonomy {
    fn default() -> Self {
        Autonomy::Guided
    }
}

// ============================================================================
// STAGES
// ============================================================================

/// The production state machine's stages, in execution order.
///
/// `ordinal()` is the authority. The orchestrator never compares stage
/// strings to decide what to do next; it compares ordinals, so a new
/// stage inserted in the middle cannot silently reorder the pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Nothing has been produced yet. The brief exists.
    Brief,
    /// The production plan: scope, deliverables, shot budget.
    Planning,
    /// Logline, treatment, outline, screenplay.
    Story,
    /// The versioned production bible.
    Bible,
    /// Scene breakdown.
    Scenes,
    /// Shot list: one normalized specification per shot.
    Shots,
    /// Continuity check across the planned shots.
    Continuity,
    /// Cost estimate against the real price table.
    Costing,
    /// Waiting for a human decision, if the autonomy level requires one.
    Approval,
    /// Shots are being rendered through the video generator.
    Generating,
    /// Generated clips are being inspected.
    Review,
    /// Approved clips are being assembled.
    Assembly,
    /// Done, with an export on disk.
    Delivered,
    /// The project cannot proceed and the reason is recorded.
    Blocked,
}

impl Stage {
    pub const ALL: [Stage; 14] = [
        Stage::Brief,
        Stage::Planning,
        Stage::Story,
        Stage::Bible,
        Stage::Scenes,
        Stage::Shots,
        Stage::Continuity,
        Stage::Costing,
        Stage::Approval,
        Stage::Generating,
        Stage::Review,
        Stage::Assembly,
        Stage::Delivered,
        Stage::Blocked,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Brief => "brief",
            Stage::Planning => "planning",
            Stage::Story => "story",
            Stage::Bible => "bible",
            Stage::Scenes => "scenes",
            Stage::Shots => "shots",
            Stage::Continuity => "continuity",
            Stage::Costing => "costing",
            Stage::Approval => "approval",
            Stage::Generating => "generating",
            Stage::Review => "review",
            Stage::Assembly => "assembly",
            Stage::Delivered => "delivered",
            Stage::Blocked => "blocked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Stage::ALL.iter().copied().find(|s| s.as_str() == raw)
    }

    /// Position in the pipeline. Monotonic: the orchestrator resumes by
    /// ordinal, so a stage that has been passed is never re-run.
    pub fn ordinal(self) -> u8 {
        match self {
            Stage::Brief => 0,
            Stage::Planning => 1,
            Stage::Story => 2,
            Stage::Bible => 3,
            Stage::Scenes => 4,
            Stage::Shots => 5,
            Stage::Continuity => 6,
            Stage::Costing => 7,
            Stage::Approval => 8,
            Stage::Generating => 9,
            Stage::Review => 10,
            Stage::Assembly => 11,
            Stage::Delivered => 12,
            Stage::Blocked => 13,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Stage::Brief => "Creative Brief",
            Stage::Planning => "Produktionsplan",
            Stage::Story => "Story & Drehbuch",
            Stage::Bible => "Production Bible",
            Stage::Scenes => "Szenen",
            Stage::Shots => "Shotliste",
            Stage::Continuity => "KontinuitÃ¤t",
            Stage::Costing => "Kostenkalkulation",
            Stage::Approval => "Freigabe",
            Stage::Generating => "Generierung",
            Stage::Review => "Sichtung",
            Stage::Assembly => "Schnitt",
            Stage::Delivered => "Fertig",
            Stage::Blocked => "Blockiert",
        }
    }

    /// The stage a checkpoint at `self` resumes INTO.
    ///
    /// `Approval` is the one stage that re-enters itself: an approval that
    /// was granted resumes at `Generating`, a rejection goes back to
    /// `Shots`.
    pub fn resume_into(self) -> Option<Stage> {
        Some(match self {
            Stage::Brief => Stage::Planning,
            Stage::Planning => Stage::Story,
            Stage::Story => Stage::Bible,
            Stage::Bible => Stage::Scenes,
            Stage::Scenes => Stage::Shots,
            Stage::Shots => Stage::Continuity,
            Stage::Continuity => Stage::Costing,
            Stage::Costing => Stage::Approval,
            Stage::Approval => Stage::Generating,
            Stage::Generating => Stage::Review,
            Stage::Review => Stage::Assembly,
            Stage::Assembly => Stage::Delivered,
            Stage::Delivered => return None,
            Stage::Blocked => Stage::Brief,
        })
    }

    /// Whether a checkpoint at this stage has produced anything a user
    /// would want to see before the next stage runs.
    pub fn is_user_visible(self) -> bool {
        matches!(
            self,
            Stage::Planning
                | Stage::Story
                | Stage::Bible
                | Stage::Scenes
                | Stage::Shots
                | Stage::Costing
                | Stage::Approval
                | Stage::Review
                | Stage::Assembly
                | Stage::Delivered
                | Stage::Blocked
        )
    }
}

impl Default for Stage {
    fn default() -> Self {
        Stage::Brief
    }
}

/// `Display` prints the WIRE name, not the human label.
///
/// `as_str()` is the name the stage goes by everywhere it is persisted,
/// compared, or shown, so a log line printing `label()` would grep
/// differently from the value in the database. Callers that want the German
/// label for a person call `label()` directly.
impl std::fmt::Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether the orchestrator is allowed to move at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    /// Not started, or stopped between stages.
    Idle,
    /// A stage is executing right now.
    Running,
    /// Paused by the user. Resumes from `checkpoint_stage`.
    Paused,
    /// Stopped because a bound was hit. `blocked_reason` says which.
    Halted,
    /// The film was delivered.
    Complete,
    /// A stage failed. `error_message` says which.
    Failed,
}

impl RunState {
    pub const ALL: [RunState; 6] = [
        RunState::Idle,
        RunState::Running,
        RunState::Paused,
        RunState::Halted,
        RunState::Complete,
        RunState::Failed,
    ];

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
        RunState::ALL.iter().copied().find(|s| s.as_str() == raw)
    }

    pub fn label(self) -> &'static str {
        match self {
            RunState::Idle => "Bereit",
            RunState::Running => "LÃ¤uft",
            RunState::Paused => "Pausiert",
            RunState::Halted => "Angehalten",
            RunState::Complete => "Abgeschlossen",
            RunState::Failed => "Fehlgeschlagen",
        }
    }

    pub fn is_active(self) -> bool {
        matches!(self, RunState::Running)
    }

    /// Whether the orchestrator may be started from this state.
    pub fn can_start(self) -> bool {
        matches!(
            self,
            RunState::Idle | RunState::Paused | RunState::Halted | RunState::Failed
        )
    }
}

impl Default for RunState {
    fn default() -> Self {
        RunState::Idle
    }
}

// ============================================================================
// BRIEF
// ============================================================================

/// The structured, agent-maintained creative brief.
///
/// Derived from the user's own words, never replacing them: `text` is
/// stored verbatim in `brief_enc` and is the authority. Everything else is
/// an interpretation, and every field carries the fact that it is one by
/// living here rather than on the project row.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CreativeBrief {
    /// The user's own words. Immutable once created.
    pub text: String,
    /// One sentence: who wants what, and what stops them.
    pub logline: String,
    pub genre: String,
    pub tone: String,
    pub audience: String,
    pub language: String,
    /// Character names the story needs, in the order they appear.
    pub characters: Vec<String>,
    /// Locations the story needs.
    pub locations: Vec<String>,
    /// Things that must not appear. Enforced in the compiled prompt.
    pub prohibitions: Vec<String>,
    /// Visual references the user wants honoured.
    pub visual_style: String,
    /// Mood board in words: palette, lighting, lens language.
    pub look: String,
    /// Questions the brief genuinely cannot answer yet. An empty list means
    /// the planner believes it can proceed.
    pub open_questions: Vec<String>,
}

impl CreativeBrief {
    /// Parse and bound a raw brief. This is the only way a brief enters
    /// the system.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let text = raw.trim();
        if text.is_empty() {
            return Err("Der Creative Brief darf nicht leer sein.".into());
        }
        if text.len() > MAX_BRIEF_BYTES {
            return Err(format!(
                "Der Creative Brief ist {} Bytes lang; erlaubt sind hÃ¶chstens {MAX_BRIEF_BYTES}.",
                text.len()
            ));
        }
        Ok(Self {
            text: text.to_string(),
            language: "de".into(),
            ..Self::default()
        })
    }

    /// The one paragraph an agent reads before deciding anything.
    pub fn render(&self) -> String {
        let mut s = String::new();
        s.push_str("CREATIVE BRIEF (in den Worten der SchÃ¶pferin / des SchÃ¶pfers):\n");
        s.push_str(&self.text);
        s.push_str("\n\n");
        if !self.logline.is_empty() {
            s.push_str(&format!("LOGLINE: {}\n", self.logline));
        }
        if !self.genre.is_empty() {
            s.push_str(&format!("GENRE: {}\n", self.genre));
        }
        if !self.tone.is_empty() {
            s.push_str(&format!("TON: {}\n", self.tone));
        }
        if !self.audience.is_empty() {
            s.push_str(&format!("PUBLIKUM: {}\n", self.audience));
        }
        if !self.visual_style.is_empty() {
            s.push_str(&format!("BILDSPRACHE: {}\n", self.visual_style));
        }
        if !self.look.is_empty() {
            s.push_str(&format!("FARBE, LICHT, OBJEKTIV: {}\n", self.look));
        }
        if !self.characters.is_empty() {
            s.push_str(&format!("FIGUREN: {}\n", self.characters.join(", ")));
        }
        if !self.locations.is_empty() {
            s.push_str(&format!("ORTE: {}\n", self.locations.join(", ")));
        }
        if !self.prohibitions.is_empty() {
            s.push_str(&format!(
                "VERBOTEN (darf in keinem Bild vorkommen): {}\n",
                self.prohibitions.join("; ")
            ));
        }
        if !self.open_questions.is_empty() {
            s.push_str(&format!("OFFENE FRAGEN: {}\n", self.open_questions.join("; ")));
        }
        s
    }
}

// ============================================================================
// PRODUCTION BIBLE
// ============================================================================

/// One character, as the bible holds them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CharacterSheet {
    pub name: String,
    /// Physical description an image model can actually render.
    pub appearance: String,
    pub wardrobe: String,
    pub props: String,
    pub voice: String,
    /// Reference image asset ids from `video_assets`, approved by the user.
    pub reference_assets: Vec<i64>,
}

/// One location, as the bible holds it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LocationSheet {
    pub name: String,
    pub description: String,
    pub time_of_day: String,
    pub weather: String,
    pub reference_assets: Vec<i64>,
}

/// The versioned creative continuity document.
///
/// Append-only by construction: [`ProductionBible::version`] increases and
/// a shot records the version it was compiled against. Editing a character
/// description creates version N+1 rather than mutating version N, which
/// is what lets a two-hour-old render still be explained by the bible it
/// was actually built from.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProductionBible {
    pub version: i64,
    pub logline: String,
    pub synopsis: String,
    pub themes: Vec<String>,
    pub characters: Vec<CharacterSheet>,
    pub locations: Vec<LocationSheet>,
    pub timeline: Vec<String>,
    pub relationships: Vec<String>,
    /// The colour palette every shot inherits.
    pub palette: String,
    /// The lighting rule every shot inherits.
    pub lighting: String,
    /// The lens and camera language every shot inherits.
    pub camera_language: String,
    /// Sound direction.
    pub sound: String,
    pub dialogue: String,
    /// Explicit prohibitions. Compiled into every prompt.
    pub prohibitions: Vec<String>,
    /// Aspect ratio and format, as decided at project level.
    pub format: String,
}

impl ProductionBible {
    pub fn new(version: i64) -> Self {
        Self {
            version,
            ..Self::default()
        }
    }

    /// The continuity block an agent reads before writing a shot prompt.
    ///
    /// Bounded on purpose: this text is prepended to every compiled prompt
    /// and the provider caps the prompt at 4 000 characters. A bible that
    /// renders to more than this is a bible that would push the shot's own
    /// description out of the provider's window, so it is truncated at a
    /// point that keeps the shot description whole.
    pub fn continuity_block(&self) -> String {
        let mut s = String::new();
        if !self.logline.is_empty() {
            s.push_str(&format!("Story: {}. ", self.logline));
        }
        if !self.palette.is_empty() {
            s.push_str(&format!("Palette: {}. ", self.palette));
        }
        if !self.lighting.is_empty() {
            s.push_str(&format!("Lighting: {}. ", self.lighting));
        }
        if !self.camera_language.is_empty() {
            s.push_str(&format!("Camera language: {}. ", self.camera_language));
        }
        if !self.characters.is_empty() {
            let who = self
                .characters
                .iter()
                .map(|c| {
                    let mut line = c.name.clone();
                    if !c.appearance.is_empty() {
                        line.push_str(&format!(" ({})", c.appearance));
                    }
                    if !c.wardrobe.is_empty() {
                        line.push_str(&format!(" in {}", c.wardrobe));
                    }
                    line
                })
                .collect::<Vec<_>>()
                .join("; ");
            s.push_str(&format!("Characters: {who}. "));
        }
        if !self.prohibitions.is_empty() {
            s.push_str(&format!(
                "Must not appear: {}. ",
                self.prohibitions.join(", ")
            ));
        }
        if s.chars().count() > 1_600 {
            let mut cut: String = s.chars().take(1_600).collect();
            // Written as an escape rather than the literal glyph: a literal
            // U+2026 here survived one PowerShell round trip as three
            // characters and stopped the crate compiling, because `push`
            // takes a single char. An escape is pure ASCII and cannot be
            // re-encoded into something that is not one char.
            cut.push('\u{2026}');
            return cut;
        }
        s
    }

    /// Contradictions an agent can detect WITHOUT a language model.
    ///
    /// Purely structural: a character in the scene list who does not exist
    /// in the bible, a scene with no description. These are the checks that
    /// must not be delegated to an LLM, because an LLM asked to check its
    /// own work returns "looks fine".
    pub fn structural_conflicts(&self, scene_texts: &[(String, String)]) -> Vec<String> {
        let mut out = Vec::new();
        for (scene_slug, text) in scene_texts {
            for c in &self.characters {
                if c.name.is_empty() {
                    continue;
                }
                let hay = text.to_lowercase();
                if hay.contains(&c.name.to_lowercase()) && c.appearance.trim().is_empty() {
                    out.push(format!(
                        "Szene '{scene_slug}' verwendet '{}', aber die Production Bible beschreibt \
                         kein Erscheinungsbild. Ohne Beschreibung ist die Figur in jedem Bild eine andere.",
                        c.name
                    ));
                }
            }
            if text.trim().is_empty() {
                out.push(format!("Szene '{scene_slug}' hat keine Beschreibung."));
            }
        }
        if self.characters.is_empty() && !self.synopsis.is_empty() {
            out.push(
                "Die Production Bible hat keine Figuren. Jede Szene mit Personen wird dann \
                 zufÃ¤llig besetzt."
                    .into(),
            );
        }
        out
    }
}

// ============================================================================
// NORMALIZED SHOT SPECIFICATION
// ============================================================================

/// Shot size. An enum rather than free text because the prompt compiler
/// has to emit a phrase the model has seen, and because the UI needs to
/// group shots by size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShotSize {
    ExtremeWide,
    Wide,
    MediumWide,
    Medium,
    MediumClose,
    CloseUp,
    ExtremeClose,
    Insert,
    OverShoulder,
    TwoShot,
    HighAngle,
    LowAngle,
    Overhead,
    Aerial,
}

impl ShotSize {
    pub const ALL: [ShotSize; 14] = [
        ShotSize::ExtremeWide,
        ShotSize::Wide,
        ShotSize::MediumWide,
        ShotSize::Medium,
        ShotSize::MediumClose,
        ShotSize::CloseUp,
        ShotSize::ExtremeClose,
        ShotSize::Insert,
        ShotSize::OverShoulder,
        ShotSize::TwoShot,
        ShotSize::HighAngle,
        ShotSize::LowAngle,
        ShotSize::Overhead,
        ShotSize::Aerial,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ShotSize::ExtremeWide => "extreme_wide",
            ShotSize::Wide => "wide",
            ShotSize::MediumWide => "medium_wide",
            ShotSize::Medium => "medium",
            ShotSize::MediumClose => "medium_close",
            ShotSize::CloseUp => "close_up",
            ShotSize::ExtremeClose => "extreme_close",
            ShotSize::Insert => "insert",
            ShotSize::OverShoulder => "over_shoulder",
            ShotSize::TwoShot => "two_shot",
            ShotSize::HighAngle => "high_angle",
            ShotSize::LowAngle => "low_angle",
            ShotSize::Overhead => "overhead",
            ShotSize::Aerial => "aerial",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let t = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        ShotSize::ALL.iter().copied().find(|s| s.as_str() == t)
    }

    /// The English phrase the video model is given. Deliberately English
    /// even in a German product: the image-to-video models were trained on
    /// English cinematography vocabulary, and translating "totale" into
    /// "extreme wide shot" only because the interface is German would make
    /// the output worse for no reason.
    pub fn prompt_phrase(self) -> &'static str {
        match self {
            ShotSize::ExtremeWide => "extreme wide establishing shot",
            ShotSize::Wide => "wide shot",
            ShotSize::MediumWide => "medium wide shot",
            ShotSize::Medium => "medium shot",
            ShotSize::MediumClose => "medium close shot",
            ShotSize::CloseUp => "close-up",
            ShotSize::ExtremeClose => "extreme close-up",
            ShotSize::Insert => "insert detail shot",
            ShotSize::OverShoulder => "over-the-shoulder shot",
            ShotSize::TwoShot => "medium two-shot",
            ShotSize::HighAngle => "high-angle shot looking down",
            ShotSize::LowAngle => "low-angle shot looking up",
            ShotSize::Overhead => "top-down overhead shot",
            ShotSize::Aerial => "aerial shot from above",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ShotSize::ExtremeWide => "Totale",
            ShotSize::Wide => "Weit",
            ShotSize::MediumWide => "Halbweit",
            ShotSize::Medium => "Mittel",
            ShotSize::MediumClose => "Nah",
            ShotSize::CloseUp => "Nahaufnahme",
            ShotSize::ExtremeClose => "GroÃŸaufnahme",
            ShotSize::Insert => "Insert",
            ShotSize::OverShoulder => "Ãœber die Schulter",
            ShotSize::TwoShot => "Zweierschuss",
            ShotSize::HighAngle => "Aufsicht",
            ShotSize::LowAngle => "Untersicht",
            ShotSize::Overhead => "Bird's Eye",
            ShotSize::Aerial => "Luftaufnahme",
        }
    }
}

/// Camera movement. Same reasoning as [`ShotSize`]: an enum the compiler
/// can turn into a phrase it trusts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CameraMove {
    Static,
    Pan,
    Tilt,
    Dolly,
    Truck,
    Pedestal,
    Zoom,
    Handheld,
    Crane,
    Steadicam,
    Tracking,
    Orbit,
    RackFocus,
    PushIn,
    PullOut,
}

impl CameraMove {
    pub const ALL: [CameraMove; 15] = [
        CameraMove::Static,
        CameraMove::Pan,
        CameraMove::Tilt,
        CameraMove::Dolly,
        CameraMove::Truck,
        CameraMove::Pedestal,
        CameraMove::Zoom,
        CameraMove::Handheld,
        CameraMove::Crane,
        CameraMove::Steadicam,
        CameraMove::Tracking,
        CameraMove::Orbit,
        CameraMove::RackFocus,
        CameraMove::PushIn,
        CameraMove::PullOut,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CameraMove::Static => "static",
            CameraMove::Pan => "pan",
            CameraMove::Tilt => "tilt",
            CameraMove::Dolly => "dolly",
            CameraMove::Truck => "truck",
            CameraMove::Pedestal => "pedestal",
            CameraMove::Zoom => "zoom",
            CameraMove::Handheld => "handheld",
            CameraMove::Crane => "crane",
            CameraMove::Steadicam => "steadicam",
            CameraMove::Tracking => "tracking",
            CameraMove::Orbit => "orbit",
            CameraMove::RackFocus => "rack_focus",
            CameraMove::PushIn => "push_in",
            CameraMove::PullOut => "pull_out",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let t = raw.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        CameraMove::ALL.iter().copied().find(|m| m.as_str() == t)
    }

    pub fn prompt_phrase(self) -> &'static str {
        match self {
            CameraMove::Static => "locked-off static camera",
            CameraMove::Pan => "slow horizontal pan",
            CameraMove::Tilt => "slow vertical tilt",
            CameraMove::Dolly => "dolly move",
            CameraMove::Truck => "lateral tracking move",
            CameraMove::Pedestal => "vertical pedestal move",
            CameraMove::Zoom => "gradual zoom",
            CameraMove::Handheld => "subtle handheld camera",
            CameraMove::Crane => "rising crane move",
            CameraMove::Steadicam => "steadicam follow",
            CameraMove::Tracking => "smooth tracking shot following the subject",
            CameraMove::Orbit => "orbiting camera move around the subject",
            CameraMove::RackFocus => "rack focus between foreground and subject",
            CameraMove::PushIn => "slow push-in",
            CameraMove::PullOut => "slow pull-out reveal",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CameraMove::Static => "Statisch",
            CameraMove::Pan => "Pan",
            CameraMove::Tilt => "Tilt",
            CameraMove::Dolly => "Dolly",
            CameraMove::Truck => "Tracking seitlich",
            CameraMove::Pedestal => "Pedestal",
            CameraMove::Zoom => "Zoom",
            CameraMove::Handheld => "Handkamera",
            CameraMove::Crane => "Kran",
            CameraMove::Steadicam => "Steadicam",
            CameraMove::Tracking => "Verfolgung",
            CameraMove::Orbit => "Orbit",
            CameraMove::RackFocus => "SchÃ¤rfewechsel",
            CameraMove::PushIn => "AnnÃ¤herung",
            CameraMove::PullOut => "Erweiterung",
        }
    }
}

/// How the shot ends. A generated clip that ends mid-action cannot be cut
/// into anything, so this is a required field rather than a nicety.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShotEnd {
    /// Settles into a hold the next shot can cut from.
    Hold,
    /// Subject leaves frame.
    Exit,
    /// Motion carries across the cut.
    Motion,
    /// Dissolve-ready: subject still, composition calm.
    Dissolve,
}

impl ShotEnd {
    pub const ALL: [ShotEnd; 4] = [
        ShotEnd::Hold,
        ShotEnd::Exit,
        ShotEnd::Motion,
        ShotEnd::Dissolve,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ShotEnd::Hold => "hold",
            ShotEnd::Exit => "exit",
            ShotEnd::Motion => "motion",
            ShotEnd::Dissolve => "dissolve",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let t = raw.trim().to_ascii_lowercase();
        ShotEnd::ALL.iter().copied().find(|e| e.as_str() == t)
    }

    pub fn prompt_phrase(self) -> &'static str {
        match self {
            ShotEnd::Hold => "the shot settles into a still hold at the end",
            ShotEnd::Exit => "the subject exits frame at the end",
            ShotEnd::Motion => "the motion carries through to the cut",
            ShotEnd::Dissolve => "the frame comes to rest, ready for a dissolve",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ShotEnd::Hold => "HÃ¤lt",
            ShotEnd::Exit => "VerlÃ¤sst Bild",
            ShotEnd::Motion => "Bewegung trÃ¤gt",
            ShotEnd::Dissolve => "AuflÃ¶sebereit",
        }
    }
}

/// The normalized, provider-independent shot specification.
///
/// This is the contract between the cinematography agent and the prompt
/// compiler. It names what the shot IS; the compiler decides how to say it
/// to a specific model. Nothing here is a provider field, and nothing the
/// provider wants is missing: everything the provider accepts is derived
/// from these fields plus the project-level settings.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ShotSpec {
    /// Narrative purpose. Why this shot exists at all.
    pub purpose: String,
    /// What the viewer sees.
    pub subject: String,
    /// What the subject does, in verbs.
    pub action: String,
    /// Where it happens.
    pub environment: String,
    pub shot_size: Option<ShotSize>,
    pub camera_move: Option<CameraMove>,
    /// Composition: rule of thirds, symmetry, foreground occlusion â€¦
    pub composition: String,
    pub lighting: String,
    pub atmosphere: String,
    /// The end state the cut depends on.
    pub ends_on: Option<ShotEnd>,
    /// Dialogue or voiceover intent. Empty means no speech.
    pub dialogue: String,
    /// Audio intent: ambience, music cue, sound effect.
    pub audio_intent: String,
    /// Characters in this shot. Used for reference-image selection and
    /// for the continuity agent.
    pub characters: Vec<String>,
    /// Local `video_assets` rows approved as visual references.
    pub reference_assets: Vec<i64>,
    /// The last scene's end state this shot must continue from.
    pub continuity_in: String,
    /// Things that must not appear in this shot.
    pub negative: Vec<String>,
    /// What "good" looks like for this shot, for the QA agent.
    pub acceptance: String,
}

impl ShotSpec {
    /// Every reason this specification cannot be compiled, joined.
    ///
    /// The same pattern as `video_studio::domain::GenerationRequest::validate`:
    /// one function, called on the costing path AND the submit path, so a
    /// shot cannot be priced and then rejected.
    pub fn validate(&self) -> String {
        let mut errs: Vec<String> = Vec::new();
        if self.subject.trim().is_empty() {
            errs.push("Das Bildmotiv fehlt.".into());
        }
        if self.action.trim().is_empty() && self.purpose.trim().is_empty() {
            errs.push("Weder Handlung noch narrativer Zweck ist angegeben.".into());
        }
        if self.environment.trim().is_empty() {
            errs.push("Die Umgebung fehlt.".into());
        }
        if self.shot_size.is_none() {
            errs.push("Die BildgrÃ¶ÃŸe fehlt.".into());
        }
        if self.ends_on.is_none() {
            errs.push("Der Endzustand des Shots fehlt.".into());
        }
        if self.reference_assets.len() > 30 {
            errs.push(format!(
                "{} Referenzbilder; das Modell nimmt hÃ¶chstens 30.",
                self.reference_assets.len()
            ));
        }
        errs.join(" ")
    }

    /// The one-paragraph brief a cinematography agent reads when it is
    /// asked to design this shot.
    pub fn render(&self) -> String {
        let mut s = String::new();
        if !self.purpose.is_empty() {
            s.push_str(&format!("NARRATIVER ZWECK: {}\n", self.purpose));
        }
        s.push_str(&format!("MOTIV: {}\n", self.subject));
        if !self.action.is_empty() {
            s.push_str(&format!("HANDLUNG: {}\n", self.action));
        }
        s.push_str(&format!("UMGEBUNG: {}\n", self.environment));
        if let Some(sz) = self.shot_size {
            s.push_str(&format!("BILDGRÃ–SSE: {}\n", sz.label()));
        }
        if let Some(mv) = self.camera_move {
            s.push_str(&format!("KAMERA: {}\n", mv.label()));
        }
        if !self.composition.is_empty() {
            s.push_str(&format!("KOMPOSITION: {}\n", self.composition));
        }
        if !self.lighting.is_empty() {
            s.push_str(&format!("LICHT: {}\n", self.lighting));
        }
        if !self.atmosphere.is_empty() {
            s.push_str(&format!("ATMOSPHÃ„RE: {}\n", self.atmosphere));
        }
        if !self.continuity_in.is_empty() {
            s.push_str(&format!("KONTINUITÃ„T VON: {}\n", self.continuity_in));
        }
        if !self.characters.is_empty() {
            s.push_str(&format!("FIGUREN: {}\n", self.characters.join(", ")));
        }
        if !self.dialogue.is_empty() {
            s.push_str(&format!("DIALOG: {}\n", self.dialogue));
        }
        if !self.audio_intent.is_empty() {
            s.push_str(&format!("TON: {}\n", self.audio_intent));
        }
        if !self.negative.is_empty() {
            s.push_str(&format!("VERBOTEN: {}\n", self.negative.join("; ")));
        }
        if !self.acceptance.is_empty() {
            s.push_str(&format!("ABNAHME: {}\n", self.acceptance));
        }
        s
    }
}

/// What the cinematography agent produced: a specification plus the
/// provider-level settings it decided on.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ShotPlan {
    pub spec: ShotSpec,
    /// Whole seconds. The provider's own bound is enforced downstream; an
    /// agent asking for 90 seconds gets an error it has to fix, not a
    /// silently clamped 30.
    pub duration_secs: u32,
    /// "480p" | "720p". Any other value is rejected, not coerced.
    pub resolution: String,
    /// "adaptive" or "WxH". Any other value is rejected.
    pub aspect_ratio: String,
    /// Whether the shot carries synchronously generated audio.
    pub generate_audio: bool,
}

impl ShotPlan {
    /// Compile-time bound check that does NOT need the capability table,
    /// used as a cheap pre-filter before the full provider validation.
    pub fn validate_shape(&self) -> String {
        let mut errs: Vec<String> = Vec::new();
        let inner = self.spec.validate();
        if !inner.is_empty() {
            errs.push(inner);
        }
        if self.duration_secs == 0 {
            errs.push("Die Shottdauer ist 0.".into());
        }
        if !matches!(self.resolution.as_str(), "480p" | "720p") {
            errs.push(format!(
                "AuflÃ¶sung '{}' ist nicht verfÃ¼gbar; erlaubt sind 480p und 720p.",
                self.resolution
            ));
        }
        errs.join(" ")
    }
}

// ============================================================================
// SHOT LIFECYCLE
// ============================================================================

/// A shot's state inside the production.
///
/// Deliberately NOT the same enum as `video_studio::store::JobState`. The
/// job state answers "what is the generator doing"; this answers "where is
/// this shot in the film". Merging them would force the orchestrator to
/// infer creative progress from transport progress, which is exactly the
/// kind of coupling that makes a resumable pipeline impossible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShotState {
    /// Specified and compiled, not yet priced.
    Pending,
    /// Priced against the real rate card. Not yet submitted.
    Quoted,
    /// Accepted by the video generator; a `video_jobs` row exists.
    Queued,
    /// The generator is working on it.
    Running,
    /// A clip exists and is waiting for a decision.
    Review,
    /// A human or the QA agent accepted it. It may be assembled.
    Approved,
    /// Explicitly refused. Regeneration is allowed.
    Rejected,
    /// The generation failed. Regeneration is allowed.
    Failed,
}

impl ShotState {
    pub const ALL: [ShotState; 8] = [
        ShotState::Pending,
        ShotState::Quoted,
        ShotState::Queued,
        ShotState::Running,
        ShotState::Review,
        ShotState::Approved,
        ShotState::Rejected,
        ShotState::Failed,
    ];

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
        ShotState::ALL.iter().copied().find(|s| s.as_str() == raw)
    }

    pub fn label(self) -> &'static str {
        match self {
            ShotState::Pending => "Entwurf",
            ShotState::Quoted => "Kalkuliert",
            ShotState::Queued => "Eingereiht",
            ShotState::Running => "In Produktion",
            ShotState::Review => "In Sichtung",
            ShotState::Approved => "Freigegeben",
            ShotState::Rejected => "Abgelehnt",
            ShotState::Failed => "Fehlgeschlagen",
        }
    }

    /// Whether the shot may be submitted for generation.
    pub fn is_submittable(self) -> bool {
        matches!(
            self,
            ShotState::Pending | ShotState::Quoted | ShotState::Rejected | ShotState::Failed
        )
    }

    /// Whether the shot's clip may go into the timeline.
    pub fn is_assemblable(self) -> bool {
        matches!(self, ShotState::Approved)
    }

    /// Whether a revision budget should be spent on this shot.
    pub fn needs_retry(self) -> bool {
        matches!(self, ShotState::Rejected | ShotState::Failed)
    }
}

// ============================================================================
// QUALITY
// ============================================================================

/// The QA agent's verdict on one shot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QaVerdict {
    /// Not evaluated yet. Never rendered as a pass.
    Pending,
    /// Met the brief.
    Pass,
    /// Does not meet the brief, but is usable with the defect noted.
    MinorDefect,
    /// Cannot go into the film. Regenerate or re-plan.
    Fail,
    /// Could not be evaluated â€” no analyser, no clip, provider error.
    Unknown,
}

impl QaVerdict {
    pub const ALL: [QaVerdict; 5] = [
        QaVerdict::Pending,
        QaVerdict::Pass,
        QaVerdict::MinorDefect,
        QaVerdict::Fail,
        QaVerdict::Unknown,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            QaVerdict::Pending => "pending",
            QaVerdict::Pass => "pass",
            QaVerdict::MinorDefect => "minor_defect",
            QaVerdict::Fail => "fail",
            QaVerdict::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        QaVerdict::ALL.iter().copied().find(|v| v.as_str() == raw)
    }

    pub fn label(self) -> &'static str {
        match self {
            QaVerdict::Pending => "Nicht geprÃ¼ft",
            QaVerdict::Pass => "Bestanden",
            QaVerdict::MinorDefect => "Kleiner Mangel",
            QaVerdict::Fail => "Durchgefallen",
            QaVerdict::Unknown => "Unbekannt",
        }
    }

    /// Whether a clip with this verdict may be assembled into the film.
    ///
    /// `Unknown` is NOT a pass. A shot the system could not evaluate is a
    /// shot a human has to look at, and saying otherwise would be the
    /// single easiest way to ship a broken film with a green tick on it.
    pub fn allows_assembly(self) -> bool {
        matches!(self, QaVerdict::Pass | QaVerdict::MinorDefect)
    }

    /// Whether this verdict is grounds for spending a revision.
    pub fn wants_revision(self) -> bool {
        matches!(self, QaVerdict::Fail | QaVerdict::MinorDefect)
    }
}

// ============================================================================
// EDITING
// ============================================================================

/// One clip in the timeline.
///
/// The manifest is the source of truth for assembly, so it names the shot
/// and the ASSET, not a file path. A path can be re-derived from the asset
/// row, which means a moved media root invalidates the render instead of
/// silently producing a film full of missing frames.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EditDecision {
    pub shot_id: i64,
    pub ordinal: u32,
    /// Seconds of this clip to use, starting at `trim_start_secs`.
    pub trim_start_secs: f64,
    pub duration_secs: f64,
    /// Cross-fade into the next clip. Bounded by the validator to at most
    /// half the shorter of the two clips.
    pub transition_secs: f64,
    /// Whether the clip keeps its own audio track.
    pub keep_audio: bool,
    /// A caption or title burned over this clip.
    pub title: String,
}

impl EditDecision {
    pub fn new(shot_id: i64, ordinal: u32, duration_secs: f64) -> Self {
        Self {
            shot_id,
            ordinal,
            trim_start_secs: 0.0,
            duration_secs,
            transition_secs: 0.0,
            keep_audio: true,
            title: String::new(),
        }
    }

    pub fn validate(&self) -> String {
        let mut errs: Vec<String> = Vec::new();
        if !self.duration_secs.is_finite() || self.duration_secs <= 0.0 {
            errs.push(format!("Shot {}: Dauer muss grÃ¶ÃŸer als 0 sein.", self.shot_id));
        }
        if !self.trim_start_secs.is_finite() || self.trim_start_secs < 0.0 {
            errs.push(format!(
                "Shot {}: Einstiegspunkt darf nicht negativ sein.",
                self.shot_id
            ));
        }
        if !self.transition_secs.is_finite() || self.transition_secs < 0.0 {
            errs.push(format!("Shot {}: Ãœberblendzeit ist ungÃ¼ltig.", self.shot_id));
        }
        errs.join(" ")
    }
}

/// The reproducible editing manifest.
///
/// Deterministic by construction: same approved shots in the same order
/// with the same decisions produce the same EDL, and the renderer is a
/// pure function of (EDL, assets).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EditManifest {
    pub project_id: i64,
    pub version: i64,
    pub aspect_ratio: String,
    pub width: u32,
    pub height: u32,
    pub frame_rate: u32,
    /// Rendered clips, in cut order.
    pub clips: Vec<EditDecision>,
    /// Whole-film continuity notes for the assembler.
    pub notes: String,
}

impl EditManifest {
    /// Total running time after transitions, in seconds.
    pub fn total_secs(&self) -> f64 {
        let sum: f64 = self.clips.iter().map(|c| c.duration_secs).sum();
        let fades: f64 = self.clips.iter().map(|c| c.transition_secs).sum();
        (sum - fades).max(0.0)
    }

    /// Whether every clip is structurally sound.
    pub fn validate(&self) -> String {
        let mut errs: Vec<String> = Vec::new();
        if self.clips.is_empty() {
            errs.push("Der Schnittplan enthÃ¤lt keine Clips.".into());
        }
        if self.clips.len() > MAX_SHOTS_PER_PROJECT as usize {
            errs.push(format!(
                "{} Clips im Schnittplan; erlaubt sind hÃ¶chstens {MAX_SHOTS_PER_PROJECT}.",
                self.clips.len()
            ));
        }
        for c in &self.clips {
            let e = c.validate();
            if !e.is_empty() {
                errs.push(e);
            }
        }
        // A transition longer than half the clip it sits on produces a
        // frame that is two different frames at once, which ffmpeg renders
        // by silently dropping one. Refuse instead.
        for w in self.clips.windows(2) {
            let limit = w[0].duration_secs.min(w[1].duration_secs) / 2.0;
            if w[0].transition_secs > limit + 1e-6 {
                errs.push(format!(
                    "Ãœberblendung von {} s zwischen Shot {} und {} ist lÃ¤nger als die HÃ¤lfte \
                     des kÃ¼rzeren Clips ({limit:.2} s).",
                    w[0].transition_secs, w[0].shot_id, w[1].shot_id
                ));
            }
        }
        errs.join(" ")
    }
}

// ============================================================================
// AGENTS
// ============================================================================

/// The five agent responsibilities.
///
/// Each is a prompt template plus a JSON contract plus a validator. None of
/// them owns a loop, a tool session or a spend decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    ExecutiveProducer,
    Director,
    Cinematographer,
    Continuity,
    Quality,
}

impl AgentKind {
    pub const ALL: [AgentKind; 5] = [
        AgentKind::ExecutiveProducer,
        AgentKind::Director,
        AgentKind::Cinematographer,
        AgentKind::Continuity,
        AgentKind::Quality,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            AgentKind::ExecutiveProducer => "executive_producer",
            AgentKind::Director => "director",
            AgentKind::Cinematographer => "cinematographer",
            AgentKind::Continuity => "continuity",
            AgentKind::Quality => "quality",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        AgentKind::ALL.iter().copied().find(|a| a.as_str() == raw)
    }

    pub fn label(self) -> &'static str {
        match self {
            AgentKind::ExecutiveProducer => "Executive Producer",
            AgentKind::Director => "Regie & Story",
            AgentKind::Cinematographer => "Kamera & Storyboard",
            AgentKind::Continuity => "KontinuitÃ¤t",
            AgentKind::Quality => "QualitÃ¤tssicherung",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            AgentKind::ExecutiveProducer => "Legt Umfang, Lieferobjekte, Budget und AbhÃ¤ngigkeiten fest.",
            AgentKind::Director => "Entwickelt Logline, Treatment, Dramaturgie und Drehbuch.",
            AgentKind::Cinematographer => "Zerlegt Szenen in eine Shotliste mit Kamera-, Licht- und Bildideen.",
            AgentKind::Continuity => "PrÃ¼ft Figuren, Requisiten, Zeit und Ort Ã¼ber die Shots hinweg.",
            AgentKind::Quality => "PrÃ¼ft fertige Clips gegen den Brief und empfiehlt Revisionen.",
        }
    }
}

/// One recorded agent decision.
///
/// Append-only. A film produced without this table is not reviewable, and
/// "the agent did it" is not an explanation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentRun {
    pub id: i64,
    pub project_id: i64,
    pub agent: String,
    pub stage: String,
    pub task: String,
    /// "ok" | "failed" | "skipped" | "blocked"
    pub outcome: String,
    pub detail: String,
    pub duration_ms: i64,
    /// Prompt characters sent to the chat provider. This is the number the
    /// user can actually be billed for, so it is recorded rather than
    /// guessed at the end of a run.
    pub billed_chars: i64,
    pub created_at: i64,
}

// ============================================================================
// PROJECT
// ============================================================================

/// The durable production project.
///
/// Persisted column-by-column, not as a blob: the orchestrator queries
/// `stage`, `run_state`, `spent_micros` and `held_micros` without the
/// vault key, and the UI needs a project list that does not decrypt a
/// megabyte of screenplay per row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProductionProject {
    pub id: i64,
    pub owner: String,
    pub title: String,
    pub brief: CreativeBrief,
    pub language: String,
    pub target_duration_secs: u32,
    pub aspect_ratio: String,
    pub resolution: String,
    pub frame_rate: u32,
    pub autonomy: Autonomy,
    pub stage: Stage,
    pub run_state: RunState,
    pub bible_version: i64,
    pub budget_ceiling_micros: i64,
    pub spent_micros: i64,
    pub held_micros: i64,
    pub max_concurrent_jobs: u32,
    pub max_retries_per_shot: u32,
    pub max_revision_rounds: u32,
    pub checkpoint_stage: Option<Stage>,
    pub blocked_reason: Option<String>,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    pub finished_at: Option<i64>,
    pub archived_at: Option<i64>,
}

/// What the budget allows right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetState {
    pub ceiling_micros: i64,
    pub spent_micros: i64,
    pub held_micros: i64,
    /// `ceiling - spent - held`, floored at zero. The amount the
    /// orchestrator may still commit.
    pub remaining_micros: i64,
}

impl BudgetState {
    pub fn compute(ceiling: i64, spent: i64, held: i64) -> Self {
        let remaining = (ceiling - spent - held).max(0);
        Self {
            ceiling_micros: ceiling,
            spent_micros: spent,
            held_micros: held,
            remaining_micros: remaining,
        }
    }

    /// Whether one more generation of this size may be committed.
    ///
    /// The check is `<=`, and the remaining amount is inclusive: a
    /// reservation of exactly the remaining budget is affordable, and
    /// refusing it would mean the last euro of a project's budget is never
    /// usable.
    pub fn allows(&self, cost_micros: i64) -> bool {
        cost_micros >= 0 && cost_micros <= self.remaining_micros
    }
}

/// How a project is doing, for the project list and the header.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProductionProgress {
    pub total_shots: u32,
    pub approved_shots: u32,
    pub failed_shots: u32,
    pub running_shots: u32,
    pub pending_shots: u32,
    /// 0..=100, computed from APPROVED shots over TOTAL shots. A shot that
    /// is being generated is not progress; a shot nobody looked at is not
    /// progress. Counting anything else is how a progress bar starts
    /// lying at 40 % on a film that is 0 % finished.
    pub percent: u8,
    pub planned_duration_secs: u32,
    pub approved_duration_secs: u32,
}

impl ProductionProgress {
    pub fn compute(
        total: u32,
        approved: u32,
        failed: u32,
        running: u32,
        planned_secs: u32,
        approved_secs: u32,
    ) -> Self {
        let pending = total.saturating_sub(approved + failed + running);
        let percent = if total == 0 {
            0
        } else {
            // Integer math on purpose: `f64` would produce 66.66666 and the
            // UI would round it differently from the header.
            ((u64::from(approved) * 100) / u64::from(total)).min(100) as u8
        };
        Self {
            total_shots: total,
            approved_shots: approved,
            failed_shots: failed,
            running_shots: running,
            pending_shots: pending,
            percent,
            planned_duration_secs: planned_secs,
            approved_duration_secs: approved_secs,
        }
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// Normalise and bound a user-supplied title.
pub fn clean_title(raw: &str) -> Result<String, String> {
    let t = raw
        .trim()
        .replace(['\n', '\r', '\t'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if t.is_empty() {
        return Err("Der Titel darf nicht leer sein.".into());
    }
    if t.chars().count() > MAX_TITLE_CHARS {
        return Err(format!(
            "Der Titel ist {} Zeichen lang; erlaubt sind hÃ¶chstens {MAX_TITLE_CHARS}.",
            t.chars().count()
        ));
    }
    Ok(t)
}

/// Turn a free-text title into a stable, URL-safe slug.
///
/// Used for scene slugs, which appear in agent prompts and in filenames.
/// Deterministic â€” a reproducible production cannot have random scene names
/// in its prompts.
pub fn slugify(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(48));
    let mut last_dash = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        // Umlauts are written as escapes, not literals, for the same reason as the
        // ellipsis above: literal non-ASCII glyphs in this file did not
        // survive a round trip, and a three-character "ä" is a syntax error
        // in a `char` pattern rather than a wrong character.
        } else if matches!(ch, '\u{e4}' | '\u{f6}' | '\u{fc}' | '\u{df}') {
            out.push_str(match ch {
                '\u{e4}' => "ae",
                '\u{f6}' => "oe",
                '\u{fc}' => "ue",
                _ => "ss",
            });
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 48 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_ordinals_are_strictly_increasing() {
        // The orchestrator resumes by ordinal. Two stages sharing one
        // would make "resume after X" ambiguous, so this is pinned.
        let mut prev = -1i32;
        for s in Stage::ALL {
            let o = s.ordinal() as i32;
            assert!(o > prev, "{s} has ordinal {o}, not above {prev}");
            prev = o;
        }
    }

    #[test]
    fn resume_into_is_monotonic_except_at_approval() {
        for s in Stage::ALL {
            if s == Stage::Delivered {
                assert!(s.resume_into().is_none());
                continue;
            }
            let next = s.resume_into().expect("every non-terminal stage resumes");
            if s == Stage::Approval {
                assert_eq!(next, Stage::Generating);
            } else {
                assert!(next.ordinal() > s.ordinal(), "{s} -> {next} must move forward");
            }
        }
    }

    #[test]
    fn autonomy_order_matches_capability_order() {
        assert!(!Autonomy::Manual.allows_auto_plan());
        assert!(!Autonomy::Guided.allows_auto_plan());
        assert!(Autonomy::Supervised.allows_auto_plan());
        assert!(!Autonomy::Supervised.allows_auto_generate());
        assert!(Autonomy::Autonomous.allows_auto_generate());
    }

    #[test]
    fn unknown_quality_verdict_never_allows_assembly() {
        assert!(!QaVerdict::Unknown.allows_assembly());
        assert!(!QaVerdict::Pending.allows_assembly());
        assert!(!QaVerdict::Fail.allows_assembly());
        assert!(QaVerdict::Pass.allows_assembly());
    }

    #[test]
    fn progress_counts_only_approved_shots() {
        let p = ProductionProgress::compute(4, 1, 1, 2, 40, 10);
        // 1 of 4 approved is 25 %. The failed shot and the two running
        // shots do not count.
        assert_eq!(p.percent, 25);
        assert_eq!(p.pending_shots, 0);
    }

    #[test]
    fn budget_allows_exactly_the_remaining_amount() {
        let b = BudgetState::compute(1_000, 600, 300);
        assert_eq!(b.remaining_micros, 100);
        assert!(b.allows(100));
        assert!(!b.allows(101));
    }

    #[test]
    fn budget_never_goes_negative() {
        let b = BudgetState::compute(1_000, 900, 500);
        assert_eq!(b.remaining_micros, 0);
        assert!(b.allows(0));
        assert!(!b.allows(1));
    }

    #[test]
    fn a_shot_without_an_end_state_is_refused() {
        let spec = ShotSpec {
            subject: "eine Gestalt".into(),
            action: "geht".into(),
            environment: "Hafen".into(),
            shot_size: Some(ShotSize::Wide),
            ..Default::default()
        };
        assert!(spec.validate().contains("Endzustand"));
    }

    #[test]
    fn edit_manifest_refuses_an_over_long_transition() {
        let m = EditManifest {
            clips: vec![
                EditDecision::new(1, 0, 4.0),
                EditDecision {
                    transition_secs: 3.0,
                    ..EditDecision::new(2, 1, 4.0)
                },
            ],
            ..Default::default()
        };
        assert!(m.validate().contains("Ãœberblendung"));
    }

    #[test]
    fn slug_is_stable_and_ascii() {
        assert_eq!(slugify("Szene 1 - Der Hafen", "szene"), "szene-1-der-hafen");
        assert_eq!(slugify("Die BrÃ¼cke im Nebel", "szene"), "die-brucke-im-nebel");
        assert_eq!(slugify("***", "fallback"), "fallback");
    }
}
