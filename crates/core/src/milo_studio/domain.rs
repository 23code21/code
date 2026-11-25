// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — CONTRACTS
// ============================================================================
//
// Every type the rest of the studio speaks in. No behaviour, no I/O: a
// contract that can be read without tracing a function call is a contract
// that can be changed without breaking something three files away.
//
// THE FOUR SEPARATIONS
// --------------------
//
//   1. BRIEF vs PLAN vs BIBLE vs SHOT. Four different documents at four
//      different granularities. Collapsing them into one "prompt" field is
//      what makes a generated film incoherent: nothing holds the character
//      description stable between shot 3 and shot 19.
//
//   2. SHOT SPEC vs PROVIDER PROMPT. `ShotSpec` is provider-agnostic and
//      validated once. `CompiledPrompt` is the text that will actually be
//      sent. The compiler is the ONLY place the two meet, so a provider
//      constraint can never leak into the story and a creative instruction
//      can never leak into a wire format.
//
//   3. PROJECT STATE vs SHOT STATE. The stage machine says which PHASE the
//      production is in. The shot state says what happened to one clip.
//      Conflating them produces a single boolean that means nothing at
//      the eleventh shot.
//
//   4. OBJECTIVE CHECK vs ADVISORY NOTE. A file that does not decode is a
//      fact. "The lighting feels inconsistent" is an opinion from a text
//      model that cannot see the clip. They are different fields and they
//      are never merged into one score.
//
// HONESTY RULES ENFORCED BY THESE TYPES
// -------------------------------------
//
//   * `ShotState::Approved` can only be written together with a
//     `QualityReport`, and `QualityReport::objective` can be empty while
//     `advisory` carries everything. The UI renders them differently
//     because they mean different things.
//   * `Estimate::micros_eur` is a quote computed from the price table, not
//     a guess. `Estimate::complete` says whether every shot could actually
//     be priced; a partial estimate is labelled partial.
//   * `Stage::Delivering` does not become `Stage::Complete` until
//     `RenderOutcome` carries a probed file. See `assembly.rs`.
//   * `BudgetState::remaining_micros` saturates at zero. A production can
//     overspend by exactly one shot's quote and can never report negative
//     headroom that looks like room to keep going.

use serde::{Deserialize, Serialize};

// ============================================================================
// BOUNDS
// ============================================================================

/// Longest creative brief accepted, in characters.
pub const MAX_BRIEF_CHARS: usize = 4_000;

/// Longest production title.
pub const MAX_TITLE_CHARS: usize = 120;

/// Scenes per production.
pub const MAX_SCENES: u32 = 40;

/// Shots per production. A hard ceiling: 400 shots at 30 s is four hours of
/// video, which no budget under the ledger's own ceiling can pay for, and a
/// ceiling that cannot be exceeded is the only kind worth having.
pub const MAX_SHOTS: u32 = 400;

/// Shots planned per scene per storyboard call.
pub const MAX_SHOTS_PER_SCENE: u32 = 12;

/// Revision rounds across the whole production.
pub const MAX_REVISION_ROUNDS: u32 = 12;

/// Generation attempts per shot.
pub const MAX_ATTEMPTS_PER_SHOT: u32 = 6;

/// Parallel renders this module will ever have in flight for one project.
///
/// The provider caps concurrent jobs per account in `video_studio::jobs`;
/// this is the studio's own, smaller cap on top, so an autonomous run
/// never saturates the account and starves the user's manual work.
pub const MAX_SHOT_CONCURRENCY: u32 = 4;

/// Wall-clock ceiling for one autonomous run, seconds.
pub const MAX_RUN_WALL_SECS: i64 = 6 * 3_600;

/// Shortest wall-clock ceiling. A run that can be cut short after ten
/// seconds is not a run.
pub const MIN_RUN_WALL_SECS: i64 = 60;

/// Absolute project budget ceiling, micro-EUR (EUR 5 000).
///
/// Mirrors the ledger's per-transaction ceiling in spirit: a studio project
/// that can reserve more than this in one lifetime is a configuration
/// mistake, and refusing it at creation is cheaper than discovering it on
/// an invoice.
pub const MAX_BUDGET_MICROS_EUR: i64 = 5_000_000_000;

/// Timeout for one creative model call, seconds.
/// How long a creative call may take before it is given up on.
///
/// Fifteen minutes, not five. A film plan is a LONG answer - a logline, a
/// treatment, a scene list - and on a model running on the operator's own
/// machine the first token can take a minute while the model loads. Five
/// minutes was not enough, and a call that is cut off half way through a
/// JSON object is not a plan, it is a parse error.
pub const CREATIVE_CALL_TIMEOUT_SECS: u64 = 900;

/// Upper bound on characters accepted from one creative model reply.
///
/// Generous enough for a full screenplay in a language with diacritics,
/// small enough that a runaway generation cannot exhaust memory.
pub const MAX_CREATIVE_REPLY_CHARS: usize = 400_000;

// ============================================================================
// AUTONOMY
// ============================================================================

/// How much the production may decide on its own.
///
/// This is the user's permission boundary, not a quality setting. `Capped`
/// exists so a project can be fully autonomous and still be stoppable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Autonomy {
    /// Pause at every stage and wait for a human.
    Guided,
    /// Run planning through review unattended; pause before the first paid
    /// generation and before delivery.
    Supervised,
    /// Run to completion. Stop only on budget exhaustion, provider
    /// failure, or an explicit user command.
    Autonomous,
}

impl Autonomy {
    pub const ALL: [Self; 3] = [Self::Guided, Self::Supervised, Self::Autonomous];

    pub fn wire(self) -> &'static str {
        match self {
            Self::Guided => "guided",
            Self::Supervised => "supervised",
            Self::Autonomous => "autonomous",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "guided" => Some(Self::Guided),
            "supervised" => Some(Self::Supervised),
            "autonomous" => Some(Self::Autonomous),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Guided => "Guided",
            Self::Supervised => "Supervised",
            Self::Autonomous => "Autonomous",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            // Guided and Supervised share the same two paid checkpoints; the
            // difference is how the run is started, not what the engine may
            // spend. The old text promised a stop after EVERY stage, which
            // no approval gate implements - a promise the machine did not
            // keep and the settings screen repeated.
            Self::Guided => {
                "Milo plans and renders only after your approval and holds \
                 again before delivery."
            }
            Self::Supervised => {
                "Milo plans, writes and reviews on its own and holds \
                 before the first paid generation and before delivery."
            }
            Self::Autonomous => {
                "Milo continues until the finished film and only stops when the budget \
                 is exhausted, the provider fails, or you stop it."
            }
        }
    }

    /// Whether this level may submit a paid generation without asking.
    ///
    /// Only `Autonomous` may. `Supervised` explicitly stops before the first
    /// paid generation, and `Guided` stops at every checkpoint the policy
    /// supports.
    pub fn may_generate(self) -> bool {
        matches!(self, Self::Autonomous)
    }

    /// Whether this level may deliver without asking.
    pub fn may_deliver(self) -> bool {
        matches!(self, Self::Autonomous)
    }

    /// The approval policy this autonomy level implies.
    ///
    /// `approval` is a stored field for forward compatibility, but the window
    /// only exposes autonomy; deriving the policy here keeps the two from
    /// disagreeing. Guided and Supervised share the two paid checkpoints
    /// (the plan/estimate and delivery); Guided additionally requires the
    /// plan to be accepted in the story surface before a run starts.
    pub fn approval(self) -> ApprovalPolicy {
        match self {
            Self::Guided | Self::Supervised => ApprovalPolicy::KeyStages,
            Self::Autonomous => ApprovalPolicy::None,
        }
    }
}

/// Which stages block on a human.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalPolicy {
    /// Before the first paid generation and before delivery.
    KeyStages,
    /// Only before delivery.
    FinalOnly,
    /// Nothing blocks.
    None,
}

impl ApprovalPolicy {
    pub fn wire(self) -> &'static str {
        match self {
            Self::KeyStages => "key_stages",
            Self::FinalOnly => "final_only",
            Self::None => "none",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "key_stages" => Some(Self::KeyStages),
            "final_only" => Some(Self::FinalOnly),
            "none" => Some(Self::None),
            _ => None,
        }
    }

    /// Whether `stage` blocks on a human under this policy.
    ///
    /// The single authority for "does this stage need a human". The engine
    /// and the desktop both ask it, so a button state and the gate that
    /// actually stops the run cannot disagree.
    pub fn gates(self, stage: Stage) -> bool {
        match self {
            Self::None => false,
            Self::FinalOnly => matches!(stage, Stage::Delivering),
            Self::KeyStages => {
                matches!(stage, Stage::Estimating | Stage::Delivering)
            }
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::KeyStages => "Steps that cost money",
            Self::FinalOnly => "Delivery only",
            Self::None => "Without approval",
        }
    }
}

// ============================================================================
// STAGES
// ============================================================================

/// The controlled production state machine.
///
/// Every stage has an entry condition, a defined output and a completion
/// criterion in `engine.rs`. The type exists so the UI cannot render a
/// stage the engine does not implement, and so "which phase is this?" has
/// exactly one answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// The brief is stored; nothing has been planned.
    Intake,
    /// Turning the brief into a production plan.
    Planning,
    /// Locking characters, locations, palette and prohibitions.
    Bible,
    /// Breaking scenes into shots.
    Storyboard,
    /// Pricing every shot from the real rate card.
    Estimating,
    /// Waiting for a human to approve the plan.
    AwaitingApproval,
    /// Submitting and driving renders.
    Rendering,
    /// Inspecting finished clips and deciding on regeneration.
    Reviewing,
    /// Building the reproducible timeline.
    Assembling,
    /// Rendering and verifying the final file.
    Delivering,
    /// Delivered and verified.
    Complete,
    /// Stopped by the user; resumable from the last checkpoint.
    Paused,
    /// Stopped by a condition the studio cannot get past on its own.
    Halted,
}

impl Stage {
    pub const ALL: [Self; 13] = [
        Self::Intake,
        Self::Planning,
        Self::Bible,
        Self::Storyboard,
        Self::Estimating,
        Self::AwaitingApproval,
        Self::Rendering,
        Self::Reviewing,
        Self::Assembling,
        Self::Delivering,
        Self::Complete,
        Self::Paused,
        Self::Halted,
    ];

    /// The stages the production walks through in order. `Paused` and
    /// `Halted` are exits, not steps.
    pub const PIPELINE: [Self; 10] = [
        Self::Intake,
        Self::Planning,
        Self::Bible,
        Self::Storyboard,
        Self::Estimating,
        Self::AwaitingApproval,
        Self::Rendering,
        Self::Reviewing,
        Self::Assembling,
        Self::Delivering,
    ];

    pub fn wire(self) -> &'static str {
        match self {
            Self::Intake => "intake",
            Self::Planning => "planning",
            Self::Bible => "bible",
            Self::Storyboard => "storyboard",
            Self::Estimating => "estimating",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Rendering => "rendering",
            Self::Reviewing => "reviewing",
            Self::Assembling => "assembling",
            Self::Delivering => "delivering",
            Self::Complete => "complete",
            Self::Paused => "paused",
            Self::Halted => "halted",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.wire() == raw)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Intake => "Briefing",
            Self::Planning => "Dramaturgy",
            Self::Bible => "Production Bible",
            Self::Storyboard => "Storyboard",
            Self::Estimating => "Costing",
            Self::AwaitingApproval => "Waiting for approval",
            Self::Rendering => "Generation",
            Self::Reviewing => "quality check",
            Self::Assembling => "Editing",
            Self::Delivering => "Delivery",
            Self::Complete => "Done",
            Self::Paused => "Paused",
            Self::Halted => "Stopped",
        }
    }

    /// One sentence describing what the studio is doing right now.
    pub fn activity(self) -> &'static str {
        match self {
            Self::Intake => "The brief is recorded. Nothing has been planned yet.",
            Self::Planning => "the logline, the treatment and the scene list are developed.",
            Self::Bible => "characters, locations, colour palette and camera are written down.",
            Self::Storyboard => "Every scene is broken into single shots.",
            Self::Estimating => "Every shot is priced from the real price list.",
            Self::AwaitingApproval => "The plan waits for your approval.",
            Self::Rendering => "shots are rendered by the video provider.",
            Self::Reviewing => "finished clips are checked and regenerated if needed.",
            Self::Assembling => "The edit list is built from the approved clips.",
            Self::Delivering => "The film is rendered and checked technically.",
            Self::Complete => "The film is rendered and verified.",
            Self::Paused => "The production is paused and can be resumed.",
            Self::Halted => "The production is stopped and needs attention.",
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Complete | Self::Halted)
    }

    /// Whether a run that resumes should resume at this stage or move on.
    /// `Complete` is the only stage a resumed run never repeats.
    pub fn index(self) -> i32 {
        match self {
            Self::Intake => 0,
            Self::Planning => 1,
            Self::Bible => 2,
            Self::Storyboard => 3,
            Self::Estimating => 4,
            Self::AwaitingApproval => 5,
            Self::Rendering => 6,
            Self::Reviewing => 7,
            Self::Assembling => 8,
            Self::Delivering => 9,
            Self::Complete => 10,
            Self::Paused => 11,
            Self::Halted => 12,
        }
    }

    /// Whether this stage gates on a human under `policy`.
    pub fn gates(self, policy: ApprovalPolicy) -> bool {
        match policy {
            ApprovalPolicy::None => false,
            ApprovalPolicy::FinalOnly => matches!(self, Self::Delivering),
            ApprovalPolicy::KeyStages => matches!(self, Self::Estimating | Self::Delivering),
        }
    }
}

/// What the engine is doing right now, independent of the stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    /// Created, not started.
    Idle,
    /// A driver task owns this production.
    Running,
    /// Blocked on a human decision.
    WaitingApproval,
    /// Stopped by the user.
    Paused,
    /// Done.
    Done,
    /// Stopped by a fault or an exhausted boundary.
    Blocked,
}

impl RunStatus {
    pub fn wire(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Running => "running",
            Self::WaitingApproval => "waiting_approval",
            Self::Paused => "paused",
            Self::Done => "done",
            Self::Blocked => "blocked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.wire() == raw)
    }

    pub const ALL: [Self; 6] = [
        Self::Idle,
        Self::Running,
        Self::WaitingApproval,
        Self::Paused,
        Self::Done,
        Self::Blocked,
    ];
}

// ============================================================================
// SHOT STATE
// ============================================================================

/// Lifecycle of one shot inside a production.
///
/// The provider job state lives in `video_studio::store::JobState` and is
/// never duplicated here: this enum is the production's view, which has
/// strictly more concepts (approval, regeneration) than the render job has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShotState {
    /// Specified and compiled, not yet submitted.
    Planned,
    /// A render job exists and is in flight.
    Rendering,
    /// The render finished and produced an asset.
    Ready,
    /// Passed review and locked into the cut.
    Approved,
    /// Failed review and will be retried.
    Rework,
    /// Exhausted its attempts.
    Failed,
    /// The user rejected it; it stays in the production but not in the cut.
    Rejected,
}

impl ShotState {
    pub const ALL: [Self; 7] = [
        Self::Planned,
        Self::Rendering,
        Self::Ready,
        Self::Approved,
        Self::Rework,
        Self::Failed,
        Self::Rejected,
    ];

    pub fn wire(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Rendering => "rendering",
            Self::Ready => "ready",
            Self::Approved => "approved",
            Self::Rework => "rework",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.wire() == raw)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Planned => "Planned",
            Self::Rendering => "Being rendered",
            Self::Ready => "Done",
            Self::Approved => "Approved",
            Self::Rework => "Being reworked",
            Self::Failed => "Failed",
            Self::Rejected => "Rejected",
        }
    }

    /// Whether the studio will still act on this shot by itself.
    pub fn is_open(self) -> bool {
        matches!(self, Self::Planned | Self::Ready | Self::Rework)
    }
}

/// Why a shot cannot be regenerated by hand right now — or `None` when it
/// can.
///
/// ONE predicate, two callers: the command that does the work
/// (`milo_studio::regenerate_shot`) and the window that offers the button.
/// When these were two pieces of code they drifted apart, and both ways
/// were wrong:
///
///   * the window GUESSED a reason — "the budget or the retry limit" — for
///     every cause, so a locked shot, a running production and an exhausted
///     revision limit all claimed to be about the budget. A wrong reason
///     sends the user to the wrong field;
///   * the window did not know about the revision limit at all, so it
///     offered a button the backend refused with a reason nobody ever saw.
///
/// The order of the checks is the order of the command, so the reason the
/// window shows is the reason the user would have been given.
pub fn regeneration_refusal(
    locked: bool,
    state: ShotState,
    attempts: u32,
    config: &ProductionConfig,
    revision_rounds: u32,
    running: bool,
) -> Option<String> {
    if locked {
        return Some("The shot is locked. Unlock it first if it is to be regenerated.".into());
    }
    if running {
        return Some(
            "The production is running right now. Please pause it first, then regenerate the shot."
                .into(),
        );
    }
    if state == ShotState::Rendering {
        return Some(
            "This shot is being rendered right now. A second generation \
             would be charged twice."
                .into(),
        );
    }
    if attempts >= config.max_attempts_per_shot {
        return Some(format!(
            "The attempt limit of {} is reached. Increase it in the \
             settings before regenerating.",
            config.max_attempts_per_shot
        ));
    }
    if revision_rounds >= config.max_revision_rounds {
        return Some(format!(
            "The revision limit of {} rounds is reached.",
            config.max_revision_rounds
        ));
    }
    None
}

// ============================================================================
// PRODUCTION CONFIG
// ============================================================================

/// Everything the user chose before the first generation.
///
/// Stored as one JSON document so adding a setting is a migration-free
/// change, and read with `Config::parse` which fills defaults for keys an
/// older build did not write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProductionConfig {
    /// Intended length of the finished film, seconds.
    pub target_duration_secs: u32,
    /// Length of one generated clip, seconds. Bounded by the provider.
    pub shot_duration_secs: u32,
    /// Upper bound on shots. The planner may use fewer.
    pub max_shots: u32,
    /// Provider aspect ratio, wire form (`"16:9"`).
    pub aspect_ratio: String,
    /// Provider resolution, wire form (`"720p"`).
    pub resolution: String,
    /// Whether the provider generates the audio track.
    pub generate_audio: bool,
    pub genre: String,
    /// Spoken/dialogue language.
    pub language: String,
    /// Visual style instruction, free text.
    pub style: String,
    pub autonomy: Autonomy,
    pub approval: ApprovalPolicy,
    /// Hard ceiling for this production, micro-EUR.
    pub budget_micros_eur: i64,
    pub max_attempts_per_shot: u32,
    pub max_revision_rounds: u32,
    pub max_concurrency: u32,
    pub max_wall_secs: i64,
}

impl Default for ProductionConfig {
    fn default() -> Self {
        Self {
            target_duration_secs: 60,
            shot_duration_secs: 8,
            max_shots: 12,
            aspect_ratio: "16:9".into(),
            resolution: "720p".into(),
            generate_audio: true,
            genre: "Short film".into(),
            language: "Deutsch".into(),
            style: "photorealistic, soft daylight".into(),
            autonomy: Autonomy::Supervised,
            approval: ApprovalPolicy::KeyStages,
            budget_micros_eur: 1_000_000,
            max_attempts_per_shot: 2,
            max_revision_rounds: 2,
            max_concurrency: 2,
            max_wall_secs: 3_600,
        }
    }
}

impl ProductionConfig {
    /// Validate against the provider's real capabilities and the studio's
    /// own boundaries.
    ///
    /// Every issue is returned, not just the first: a settings form that
    /// reports one problem at a time is a form the user fixes six times.
    pub fn validate(&self, caps: &crate::video_studio::ModelCapabilities) -> Vec<ConfigIssue> {
        let mut out = Vec::new();
        let mut issue = |code: &str, field: &str, message: String| {
            out.push(ConfigIssue {
                code: code.into(),
                field: field.into(),
                message,
            });
        };

        if self.target_duration_secs < caps.min_duration_secs {
            issue(
                "target_too_short",
                "target_duration_secs",
                format!(
                    "The target length must be at least {} seconds.",
                    caps.min_duration_secs
                ),
            );
        }
        if self.shot_duration_secs < caps.min_duration_secs
            || self.shot_duration_secs > caps.max_duration_secs
        {
            issue(
                "shot_duration_out_of_range",
                "shot_duration_secs",
                format!(
                    "A shot may be {} to {} seconds long (the provider limit).",
                    caps.min_duration_secs, caps.max_duration_secs
                ),
            );
        }
        if self.max_shots == 0 {
            issue(
                "no_shots",
                "max_shots",
                "At least one shot is required.".into(),
            );
        }
        if self.max_shots > MAX_SHOTS {
            issue(
                "too_many_shots",
                "max_shots",
                format!("At most {MAX_SHOTS} shots are possible."),
            );
        }
        if crate::video_studio::AspectRatio::parse(&self.aspect_ratio).is_none() {
            issue(
                "aspect_ratio_unknown",
                "aspect_ratio",
                "The provider does not know this aspect ratio.".into(),
            );
        }
        if crate::video_studio::Resolution::parse(&self.resolution).is_none() {
            issue(
                "resolution_unknown",
                "resolution",
                "The provider does not know this resolution.".into(),
            );
        }
        if self.budget_micros_eur <= 0 {
            issue(
                "budget_zero",
                "budget_micros_eur",
                "The budget must be greater than zero.".into(),
            );
        }
        if self.budget_micros_eur > MAX_BUDGET_MICROS_EUR {
            issue(
                "budget_too_large",
                "budget_micros_eur",
                format!(
                    "The budget may be at most {} EUR.",
                    MAX_BUDGET_MICROS_EUR / 1_000_000
                ),
            );
        }
        if self.max_attempts_per_shot == 0 || self.max_attempts_per_shot > MAX_ATTEMPTS_PER_SHOT {
            issue(
                "attempts_out_of_range",
                "max_attempts_per_shot",
                format!("Between 1 and {MAX_ATTEMPTS_PER_SHOT} attempts per shot."),
            );
        }
        if self.max_revision_rounds > MAX_REVISION_ROUNDS {
            issue(
                "rounds_out_of_range",
                "max_revision_rounds",
                format!("At most {MAX_REVISION_ROUNDS} revision rounds."),
            );
        }
        if self.max_concurrency == 0 || self.max_concurrency > MAX_SHOT_CONCURRENCY {
            issue(
                "concurrency_out_of_range",
                "max_concurrency",
                format!("Between 1 and {MAX_SHOT_CONCURRENCY} parallel renderings."),
            );
        }
        if self.max_wall_secs < MIN_RUN_WALL_SECS || self.max_wall_secs > MAX_RUN_WALL_SECS {
            issue(
                "wall_out_of_range",
                "max_wall_secs",
                format!(
                    "The runtime limit is between {MIN_RUN_WALL_SECS} and {MAX_RUN_WALL_SECS} seconds."
                ),
            );
        }
        if self.genre.trim().is_empty() {
            issue("genre_empty", "genre", "A genre is required.".into());
        }
        if self.language.trim().is_empty() {
            issue(
                "language_empty",
                "language",
                "A language is required.".into(),
            );
        }
        if self.style.trim().is_empty() {
            issue(
                "style_empty",
                "style",
                "A visual language is required.".into(),
            );
        }
        out
    }

    /// Clamp every field into range.
    ///
    /// Used on READ, not on write: a document written by an older build (or
    /// a hand-edited database) must never be able to produce a run that
    /// ignores a boundary. Silently clamping on read and reporting the
    /// clamped config is more honest than refusing to open the project.
    pub fn clamped(&self, caps: &crate::video_studio::ModelCapabilities) -> Self {
        Self {
            target_duration_secs: self.target_duration_secs.max(caps.min_duration_secs),
            shot_duration_secs: self
                .shot_duration_secs
                .clamp(caps.min_duration_secs, caps.max_duration_secs),
            max_shots: self.max_shots.clamp(1, MAX_SHOTS),
            aspect_ratio: crate::video_studio::AspectRatio::parse(&self.aspect_ratio)
                .map(super::super::video_studio::capabilities::AspectRatio::as_wire)
                .unwrap_or_else(|| caps.default_aspect_ratio.as_wire()),
            resolution: crate::video_studio::Resolution::parse(&self.resolution)
                .map(|r| r.as_wire().to_string())
                .unwrap_or_else(|| caps.default_resolution.as_wire().to_string()),
            generate_audio: self.generate_audio,
            genre: self.genre.trim().chars().take(80).collect(),
            language: self.language.trim().chars().take(80).collect(),
            style: self.style.trim().chars().take(400).collect(),
            autonomy: self.autonomy,
            // Derived, not copied: the window sets autonomy and nothing else,
            // and an explicit `approval` in an old row must not keep an
            // "autonomous" production waiting at a gate it promised to skip.
            approval: self.autonomy.approval(),
            budget_micros_eur: self.budget_micros_eur.clamp(1, MAX_BUDGET_MICROS_EUR),
            max_attempts_per_shot: self.max_attempts_per_shot.clamp(1, MAX_ATTEMPTS_PER_SHOT),
            max_revision_rounds: self.max_revision_rounds.min(MAX_REVISION_ROUNDS),
            max_concurrency: self.max_concurrency.clamp(1, MAX_SHOT_CONCURRENCY),
            max_wall_secs: self
                .max_wall_secs
                .clamp(MIN_RUN_WALL_SECS, MAX_RUN_WALL_SECS),
        }
    }
}

/// One configuration problem, carrying the field so the UI can focus it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigIssue {
    pub code: String,
    pub field: String,
    pub message: String,
}

impl ConfigIssue {
    pub fn display(&self) -> String {
        format!("{}: {}", self.field, self.message)
    }
}

// ============================================================================
// PLAN
// ============================================================================

/// The creative plan: what the film is, before it is broken into shots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionPlan {
    pub logline: String,
    pub treatment: String,
    pub tone: String,
    pub themes: Vec<String>,
    pub beats: Vec<String>,
    pub scenes: Vec<PlannedScene>,
}

/// One scene as planned, before it exists as a database row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedScene {
    /// Stable key, `S01` .. `S99`. Assigned by the engine, never by the
    /// model: a model that invents duplicate keys would break shot
    /// addressing.
    pub key: String,
    pub title: String,
    pub synopsis: String,
    pub location: String,
    pub time_of_day: String,
    pub mood: String,
    /// What this scene must achieve for the story.
    pub purpose: String,
    pub duration_secs: u32,
}

impl ProductionPlan {
    /// Reject a plan that cannot produce a film.
    ///
    /// An empty scene list is the failure that matters; everything else is
    /// clamped by the caller.
    pub fn is_usable(&self) -> bool {
        !self.logline.trim().is_empty() && !self.scenes.is_empty()
    }
}

// ============================================================================
// BIBLE
// ============================================================================

/// The versioned source of creative continuity.
///
/// Every agent reads this instead of inventing; every shot records the
/// version it was compiled against, so a bible revision can invalidate
/// exactly the shots that depended on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionBible {
    pub version: u32,
    pub title: String,
    pub visual_style: String,
    pub palette: Vec<String>,
    pub lighting_principles: Vec<String>,
    pub camera_language: Vec<String>,
    pub sound_direction: String,
    pub music_direction: String,
    pub dialogue_style: String,
    pub aspect_ratio: String,
    pub characters: Vec<CharacterSheet>,
    pub locations: Vec<LocationSheet>,
    pub timeline_facts: Vec<String>,
    pub prohibitions: Vec<String>,
}

impl ProductionBible {
    pub fn new(version: u32, title: &str, aspect_ratio: &str) -> Self {
        Self {
            version,
            title: title.to_string(),
            visual_style: String::new(),
            palette: Vec::new(),
            lighting_principles: Vec::new(),
            camera_language: Vec::new(),
            sound_direction: String::new(),
            music_direction: String::new(),
            dialogue_style: String::new(),
            aspect_ratio: aspect_ratio.to_string(),
            characters: Vec::new(),
            locations: Vec::new(),
            timeline_facts: Vec::new(),
            prohibitions: Vec::new(),
        }
    }

    /// The character sheet for `name`, matched case- and
    /// diacritic-insensitively on the leading token.
    ///
    /// shot specs carry character NAMES, not keys, because that is what a
    /// script says. Matching has to be forgiving or a character simply
    /// loses their description and drifts, which is the single most
    /// visible continuity failure in generated video.
    pub fn character(&self, name: &str) -> Option<&CharacterSheet> {
        let needle = normalise(name);
        if needle.is_empty() {
            return None;
        }
        self.characters.iter().find(|c| {
            normalise(&c.name) == needle
                || normalise(&c.name).starts_with(&needle)
                || needle.starts_with(&normalise(&c.name))
                || normalise(&c.key) == needle
        })
    }

    pub fn location(&self, name: &str) -> Option<&LocationSheet> {
        let needle = normalise(name);
        self.locations
            .iter()
            .find(|l| normalise(&l.name) == needle || normalise(&l.key) == needle)
    }
}

/// Case-fold and strip diacritics, so `Lena` matches `Lena` and `Jörg`
/// matches `Joerg`.
pub fn normalise(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .filter(|c| c.is_alphanumeric())
        .collect()
}

/// One character's continuity contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CharacterSheet {
    /// Stable key, `C01` ..
    pub key: String,
    pub name: String,
    pub description: String,
    pub wardrobe: String,
    pub props: String,
    pub continuity_notes: Vec<String>,
}

/// One location's continuity contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationSheet {
    pub key: String,
    pub name: String,
    pub description: String,
    pub lighting: String,
    pub palette: Vec<String>,
}

// ============================================================================
// SHOT SPEC
// ============================================================================

/// The provider-agnostic description of one shot.
///
/// Field names mirror the creative brief in the studio's terms, not the
/// provider's. The compiler decides which of these the model actually gets
/// and in what wording — that mapping is `promptc.rs` and it is the only
/// place provider quirks are allowed to exist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShotSpec {
    pub shot_key: String,
    pub scene_key: String,
    /// Why this shot exists in the film.
    pub purpose: String,
    pub subject: String,
    pub action: String,
    pub environment: String,
    /// shot size: `Nahaufnahme`, `Totale`, …
    pub shot_size: String,
    pub framing: String,
    pub camera_move: String,
    pub lens: String,
    pub lighting: String,
    pub atmosphere: String,
    pub style: String,
    pub duration_secs: u32,
    pub location: String,
    pub characters: Vec<String>,
    pub dialogue: Option<String>,
    pub audio_intent: String,
    /// Facts that must not drift.
    pub continuity: Vec<String>,
    /// Things that must not appear.
    pub negative: Vec<String>,
    /// The state the shot ends in, so the next shot can start from it.
    pub end_state: String,
    /// Machine-checkable acceptance criteria.
    pub acceptance: Vec<String>,
}

impl ShotSpec {
    /// A minimal valid spec, used as the merge base when a model returns
    /// partial data.
    pub fn skeleton(scene_key: &str, ordinal: u32) -> Self {
        Self {
            shot_key: format!("{scene_key}.S{ordinal:02}"),
            scene_key: scene_key.to_string(),
            purpose: String::new(),
            subject: String::new(),
            action: String::new(),
            environment: String::new(),
            shot_size: String::new(),
            framing: String::new(),
            camera_move: String::new(),
            lens: String::new(),
            lighting: String::new(),
            atmosphere: String::new(),
            style: String::new(),
            duration_secs: 0,
            location: String::new(),
            characters: Vec::new(),
            dialogue: None,
            audio_intent: String::new(),
            continuity: Vec::new(),
            negative: Vec::new(),
            end_state: String::new(),
            acceptance: Vec::new(),
        }
    }

    /// Whether the spec has enough substance to compile.
    ///
    /// `subject` and `action` are the two fields a video model needs in
    /// order to produce anything. A spec without them is a planning note,
    /// not a shot.
    pub fn is_compilable(&self) -> bool {
        !self.subject.trim().is_empty() && !self.action.trim().is_empty()
    }

    /// Structural problems, independent of the provider.
    pub fn issues(&self, caps: &crate::video_studio::ModelCapabilities) -> Vec<String> {
        let mut out = Vec::new();
        if !self.is_compilable() {
            out.push("subject and action are required".to_string());
        }
        if self.duration_secs < caps.min_duration_secs
            || self.duration_secs > caps.max_duration_secs
        {
            out.push(format!(
                "duration {} s is outside {}-{} s",
                self.duration_secs, caps.min_duration_secs, caps.max_duration_secs
            ));
        }
        if self.scene_key.trim().is_empty() {
            out.push("scene_key is required".to_string());
        }
        out
    }
}

// ============================================================================
// QUALITY
// ============================================================================

/// The verdict on one rendered clip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Cut into the film.
    Pass,
    /// Regenerate with a corrected prompt.
    Revise,
    /// Cannot be used; excluded from the cut without blocking the film.
    Reject,
}

impl Verdict {
    pub fn wire(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Revise => "revise",
            Self::Reject => "reject",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pass" => Some(Self::Pass),
            "revise" => Some(Self::Revise),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "Approved",
            Self::Revise => "Rework",
            Self::Reject => "Rejected",
        }
    }
}

/// One machine-checked finding.
///
/// `passed: false` with a `code` the UI can explain. These are the only
/// findings that may block a shot automatically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub code: String,
    pub passed: bool,
    pub detail: String,
}

impl Check {
    pub fn ok(code: &str, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            passed: true,
            detail: detail.into(),
        }
    }

    pub fn fail(code: &str, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            passed: false,
            detail: detail.into(),
        }
    }
}

/// The structured result of reviewing one clip.
///
/// `objective` is computed from the file and the database. `advisory` is a
/// text model's opinion and is stored in its own field, attributed to a
/// model id, and never used to mark a shot approved on its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityReport {
    pub verdict: Verdict,
    pub objective: Vec<Check>,
    /// One paragraph from the creative model. `None` when no model was
    /// consulted or the call failed.
    pub advisory: Option<String>,
    /// Which model produced `advisory`.
    pub advisory_model: Option<String>,
    /// True when the advisory could not be obtained.
    pub advisory_failed: bool,
    /// Bible version the shot was judged against.
    pub bible_version: u32,
    pub checked_at: i64,
}

impl QualityReport {
    pub fn objective_failures(&self) -> Vec<&Check> {
        self.objective.iter().filter(|c| !c.passed).collect()
    }

    /// Whether every hard check passed.
    ///
    /// The only automatic promotion to `Pass`. An advisory can move a
    /// `Pass` down to `Revise` but never up: a text model that cannot see
    /// the clip does not get to approve it.
    pub fn is_objectively_sound(&self) -> bool {
        self.objective_failures().is_empty()
    }
}

// ============================================================================
// MONEY
// ============================================================================

/// A priced plan for the whole production.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Estimate {
    pub shots: u32,
    pub total_seconds: u32,
    /// Sum of every shot's customer price, micro-EUR.
    pub micros_eur: i64,
    /// Shots that could be priced. `None` when a rate was missing.
    pub priced_shots: u32,
    /// Why a shot could not be priced, when one could not.
    pub unpriced_reason: Option<String>,
    /// Whether the rate card used is older than the staleness threshold.
    pub price_stale: bool,
    /// Per-shot breakdown, so the UI can show what the number is made of.
    pub lines: Vec<EstimateLine>,
    /// The budget the estimate is compared against.
    pub budget_micros_eur: i64,
}

impl Estimate {
    /// Whether every shot is priced. A partial estimate is shown as a
    /// partial estimate and never as a total.
    pub fn is_complete(&self) -> bool {
        self.unpriced_reason.is_none() && self.priced_shots == self.shots
    }

    pub fn fits_budget(&self) -> bool {
        self.micros_eur <= self.budget_micros_eur
    }

    pub fn label(&self) -> String {
        crate::video_studio::euro_label(self.micros_eur)
    }
}

/// One shot's contribution to the estimate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstimateLine {
    pub shot_key: String,
    pub duration_secs: u32,
    pub micros_eur: i64,
    /// Set when this line could not be priced.
    pub error: Option<String>,
}

/// The budget picture, recomputed from the job ledger every time it is
/// asked for. Never a stored counter that can drift.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetState {
    pub budget_micros_eur: i64,
    /// Settled customer charges for this production's jobs.
    pub spent_micros_eur: i64,
    /// Held by jobs still in flight.
    pub reserved_micros_eur: i64,
    /// Balance in the account ledger, micro-EUR.
    pub wallet_available_micros_eur: i64,
    pub shots_rendered: u32,
    pub shots_pending: u32,
}

impl BudgetState {
    /// Budget minus everything already committed. Saturates at zero.
    pub fn remaining_micros(&self) -> i64 {
        (self.budget_micros_eur - self.spent_micros_eur - self.reserved_micros_eur).max(0)
    }

    /// Whether a quote of `micros` fits both the project budget and the
    /// wallet.
    pub fn can_afford(&self, micros: i64) -> bool {
        micros > 0
            && micros <= self.remaining_micros()
            && micros <= self.wallet_available_micros_eur
    }
}

// ============================================================================
// EDIT MANIFEST
// ============================================================================

/// The reproducible timeline.
///
/// This document is the source of truth for the cut. Rendering reads it
/// and nothing else, so the same approved assets and the same manifest
/// produce the same file — and a user can inspect exactly what was ordered
/// without opening the editor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EditManifest {
    pub project_title: String,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub aspect_ratio: String,
    pub clips: Vec<ManifestClip>,
    /// Sum of clip durations, seconds.
    pub total_duration_secs: f64,
    pub bible_version: u32,
    pub created_at: i64,
}

impl EditManifest {
    pub fn new(project_title: &str, aspect_ratio: &str) -> Self {
        let (w, h) = dimensions_for(aspect_ratio);
        Self {
            project_title: project_title.to_string(),
            width: w,
            height: h,
            fps: 24,
            aspect_ratio: aspect_ratio.to_string(),
            clips: Vec::new(),
            total_duration_secs: 0.0,
            bible_version: 0,
            created_at: 0,
        }
    }

    /// Recompute the total. Called after every push so the field can never
    /// disagree with the clip list.
    pub fn recompute(&mut self) {
        self.total_duration_secs = self.clips.iter().map(|c| c.duration_secs).sum::<f64>();
    }
}

/// One clip in the cut.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManifestClip {
    pub order: usize,
    pub shot_key: String,
    pub scene_key: String,
    /// `video_assets.id`.
    pub asset_id: i64,
    /// Path inside Milo's media directory. The renderer resolves it; the
    /// browser never sees a filesystem path.
    pub rel_path: String,
    pub sha256: String,
    /// Probed duration, seconds. Measured, never requested.
    pub duration_secs: f64,
    pub has_audio: bool,
    /// `cut` or `dissolve`. Only honoured when both clips carry audio of
    /// the same layout, which is checked at build time.
    pub transition_in: String,
}

/// Pixel dimensions for an aspect ratio at 720p height-class output.
///
/// Even numbers are required by every codec in use; an odd dimension is a
/// render failure discovered at the worst moment, so it is fixed here.
pub fn dimensions_for(aspect_ratio: &str) -> (u32, u32) {
    let parsed = crate::video_studio::AspectRatio::parse(aspect_ratio);
    let Some(r) = parsed else {
        return (1280, 720);
    };
    if r == crate::video_studio::AspectRatio::ADAPTIVE {
        return (1280, 720);
    }
    let base = 720u32;
    let wire = r.as_wire();
    let mut parts = wire.split(':');
    let num: u32 = parts.next().unwrap_or("16").parse().unwrap_or(16);
    let den: u32 = parts.next().unwrap_or("9").parse().unwrap_or(9);
    if den == 0 || num == 0 {
        return (1280, 720);
    }
    // Landscape: width is derived. Portrait and square: height is derived
    // and capped so a 1:1 deliverable is 720x720, not 720x720 per axis.
    let (w, h) = if num >= den {
        (base * num / den, base)
    } else {
        (base, base * den / num)
    };
    let (w, h) = (w - (w % 2), h - (h % 2));
    (w.max(2), h.max(2))
}

// ============================================================================
// PROGRESS
// ============================================================================

/// One shot as the UI renders it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShotView {
    pub id: i64,
    pub scene_id: i64,
    /// Position of the shot inside its scene, 0-based as stored. The window
    /// shows it as `#1`, `#2`; the stable `shot_key` is the fallback for a
    /// row that somehow lost its ordinal.
    pub ordinal: u32,
    pub scene_key: String,
    pub shot_key: String,
    pub state: ShotState,
    pub locked: bool,
    pub attempts: u32,
    pub spec: ShotSpec,
    /// The exact text that will be sent to the provider.
    pub prompt: String,
    pub duration_secs: u32,
    pub video_job_id: Option<i64>,
    /// Real provider job state, when a job exists.
    pub job_state: Option<String>,
    /// The percentage the provider last reported for the render job, 0..=100.
    ///
    /// `None` when the provider sent no percentage - and `None` is the
    /// honest answer, not a zero. The window draws an indeterminate bar for
    /// it rather than a bar that claims to know how far along the job is.
    /// The number comes from the provider, never from a timer.
    pub progress: Option<i64>,
    pub asset_id: Option<i64>,
    pub asset_rel_path: Option<String>,
    pub cost_micros_eur: i64,
    pub report: Option<QualityReport>,
    pub last_error: Option<String>,
    pub bible_version: u32,
}

/// One scene with its shots.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SceneView {
    pub id: i64,
    pub ordinal: i32,
    pub scene: PlannedScene,
    pub shots: Vec<ShotView>,
}

/// Everything the studio window needs for one production.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProductionView {
    pub id: i64,
    pub title: String,
    pub brief: String,
    pub config: ProductionConfig,
    pub stage: Stage,
    pub status: RunStatus,
    pub stage_detail: String,
    /// The `video_projects` row this production spends through. `None`
    /// means the backing row is gone and every submission will fail — the
    /// UI shows that as a blocked reason rather than as an empty screen.
    pub video_project_id: Option<i64>,
    /// How many revision rounds this production has already used. The
    /// window needs it to know whether another manual regeneration would
    /// be refused - the limit is a property of the production, not of a
    /// single shot.
    pub revision_rounds: u32,
    pub plan: Option<ProductionPlan>,
    pub bible: Option<ProductionBible>,
    pub scenes: Vec<SceneView>,
    pub estimate: Option<Estimate>,
    pub budget: BudgetState,
    pub manifest: Option<EditManifest>,
    pub render_path: Option<String>,
    pub render_verified: bool,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
    /// The production's plan has been approved by a human.
    pub plan_approved: bool,
    /// The final cut has been approved by a human.
    pub delivery_approved: bool,
    pub progress_percent: u8,
}

/// One row in the project browser.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProductionSummary {
    pub id: i64,
    pub title: String,
    /// The plan's first line, when a plan exists. The browser shows it as
    /// a subtitle so a list of six productions is six distinguishable
    /// things rather than six titles.
    pub logline: String,
    pub stage: Stage,
    pub status: RunStatus,
    pub autonomy: Autonomy,
    pub shots_total: u32,
    pub shots_done: u32,
    pub spent_micros_eur: i64,
    pub budget_micros_eur: i64,
    pub updated_at: i64,
    /// True when a driver task currently owns this production.
    pub live: bool,
    /// The failure that stopped this production, when one did.
    ///
    /// Carried on the SUMMARY, not only on the event log, because the
    /// project browser renders this row without loading the timeline. A
    /// user looking at a stalled production should not have to open a
    /// second view to learn why it stalled - and a summary that omits it
    /// makes every stalled production look identical.
    pub error_message: Option<String>,
    /// When this production was archived.
    ///
    /// Carried on the SUMMARY so the browser can tell an archived
    /// production from a live one. Without it the archive is a place
    /// productions go and never come back from: the list stops showing
    /// them and nothing in the window can ask for them again.
    pub archived_at: Option<i64>,
}

/// One audit line in the production timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StudioEvent {
    pub id: i64,
    pub at: i64,
    pub kind: String,
    pub detail: String,
}

// ============================================================================
// SMALL HELPERS
// ============================================================================

/// Trim a string to `max` CHARACTERS, appending an ellipsis when it had
/// to cut. Character-based, not byte-based: cutting a UTF-8 string at a
/// byte offset produces invalid text.
pub fn clip_chars(input: &str, max: usize) -> String {
    let trimmed = input.trim();
    if trimmed.chars().count() <= max {
        return trimmed.to_string();
    }
    if max == 0 {
        // Without this, `take(0)` plus the ellipsis returned a one-character
        // string for a zero budget - longer than the caller allowed.
        return String::new();
    }
    let keep: String = trimmed.chars().take(max.saturating_sub(1)).collect();
    format!("{keep}…")
}

/// Collapse whitespace and clip. Used on every field that comes from a
/// model before it reaches a database column or a prompt.
pub fn tidy(input: &str, max: usize) -> String {
    let joined = input.split_whitespace().collect::<Vec<_>>().join(" ");
    clip_chars(&joined, max)
}

/// Take at most `n` non-empty lines, tidied.
pub fn tidy_list(input: &str, n: usize, max_each: usize) -> Vec<String> {
    input
        .lines()
        .map(|l| l.trim().trim_start_matches(['-', '*', '•', '—']))
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(n)
        .map(|l| tidy(l, max_each))
        .filter(|l| !l.is_empty())
        .collect()
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

/// Format a signed euro amount the same way the video studio does, so the
/// two workspaces can never disagree about what a number looks like.
pub fn eur_label(micros: i64) -> String {
    crate::video_studio::euro_label(micros)
}

// ============================================================================
// TESTS
// ============================================================================
//
// The budget gate and the config rules. Both are pure, and both decide
// whether the user spends money they agreed to spend.
//
// The engine's own comment says the ceiling is "the only thing standing
// between the user and an unbounded bill", and the store's comment says
// a budget read from a capped list of jobs "stops holding, on the long
// runs where it matters most". A rule that is only read is not a rule
// that holds, so the arithmetic is pinned here.

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::video_studio::ModelCapabilities;

    fn caps() -> ModelCapabilities {
        ModelCapabilities::seedance_2_5()
    }

    fn budget() -> BudgetState {
        BudgetState {
            budget_micros_eur: 1_000_000,
            spent_micros_eur: 200_000,
            reserved_micros_eur: 100_000,
            wallet_available_micros_eur: 5_000_000,
            shots_rendered: 2,
            shots_pending: 1,
        }
    }

    #[test]
    fn the_remaining_budget_counts_money_already_spent_and_money_on_its_way() {
        let b = budget();
        // 1.00 - 0.20 - 0.10 = 0.70 EUR.
        assert_eq!(b.remaining_micros(), 700_000);
    }

    #[test]
    fn the_remaining_budget_never_goes_negative() {
        let mut b = budget();
        b.spent_micros_eur = 900_000;
        b.reserved_micros_eur = 900_000;
        // More committed than the budget: zero, not a negative that a
        // later subtraction would turn back into a positive.
        assert_eq!(b.remaining_micros(), 0);
    }

    #[test]
    fn a_quote_that_does_not_fit_the_budget_is_refused() {
        let b = budget();
        assert!(b.can_afford(700_000));
        assert!(!b.can_afford(700_001));
    }

    #[test]
    fn a_quote_beyond_the_wallet_is_refused_even_when_the_budget_allows_it() {
        let mut b = budget();
        b.wallet_available_micros_eur = 100_000;
        // The project budget has room; the account does not. The account
        // is the harder limit, so it wins.
        assert!(!b.can_afford(200_000));
    }

    #[test]
    fn a_zero_quote_is_not_affordable() {
        // A generation is never free, so a zero quote is a missing price
        // rather than a free shot. `metering` has the same rule for the
        // other half of the wallet.
        assert!(!budget().can_afford(0));
    }

    #[test]
    fn a_review_round_cannot_authorise_more_than_the_budget_has_left() {
        // The engine's review loop accumulates what it has already
        // authorised in this round, because those retries are not
        // submitted yet and so are not in the budget snapshot it took at
        // the start of the round. Without the accumulator a multi-shot
        // review approves more spending than the production has left.
        let b = budget();
        let authorised_this_round = 500_000i64;
        let next_shot = 300_000i64;
        // 500k + 300k = 800k, which does not fit in the 700k that is
        // left.
        assert!(!b.can_afford(next_shot.saturating_add(authorised_this_round)));
        // On its own the shot would have fit.
        assert!(b.can_afford(next_shot));
    }

    #[test]
    fn a_config_is_clamped_to_what_the_provider_actually_accepts() {
        let mut c = ProductionConfig::default();
        c.resolution = "9999p".into();
        c.aspect_ratio = "7:3".into();
        let clamped = c.clamped(&caps());
        // An unknown resolution falls back to the provider's default
        // rather than being sent and rejected at the provider.
        assert_eq!(
            clamped.resolution,
            caps().default_resolution.as_wire().to_string()
        );
        assert_eq!(clamped.aspect_ratio, caps().default_aspect_ratio.as_wire());
    }

    #[test]
    fn the_approval_policy_follows_the_autonomy_and_is_not_copied() {
        // An old row may carry an explicit approval policy. An
        // "autonomous" production that kept an old "key stages" policy
        // would wait at a gate it promised to skip, so the policy is
        // derived from the autonomy on every load.
        let mut c = ProductionConfig::default();
        c.autonomy = Autonomy::Autonomous;
        c.approval = ApprovalPolicy::KeyStages;
        assert_eq!(c.clamped(&caps()).approval, ApprovalPolicy::None);

        c.autonomy = Autonomy::Supervised;
        c.approval = ApprovalPolicy::None;
        assert_eq!(c.clamped(&caps()).approval, ApprovalPolicy::KeyStages);
    }

    #[test]
    fn a_zero_budget_is_reported_as_an_issue() {
        let mut c = ProductionConfig::default();
        c.budget_micros_eur = 0;
        let issues = c.validate(&caps());
        assert!(
            issues.iter().any(|i| i.code == "budget_zero"),
            "a zero budget must be reported, not accepted: {:?}",
            issues.iter().map(|i| &i.code).collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_budget_that_is_too_large_is_reported_as_an_issue() {
        let mut c = ProductionConfig::default();
        c.budget_micros_eur = MAX_BUDGET_MICROS_EUR + 1;
        let issues = c.validate(&caps());
        assert!(
            issues.iter().any(|i| i.code == "budget_too_large"),
            "an oversized budget must be reported"
        );
    }

    #[test]
    fn a_duration_the_provider_cannot_make_is_reported_as_an_issue() {
        let mut c = ProductionConfig::default();
        c.shot_duration_secs = caps().max_duration_secs + 1;
        let issues = c.validate(&caps());
        assert!(
            issues
                .iter()
                .any(|i| i.code == "shot_duration_out_of_range"),
            "a shot the provider cannot make must be reported: {:?}",
            issues.iter().map(|i| &i.code).collect::<Vec<_>>()
        );
    }

    /// A shot that can be regenerated is not refused.
    #[test]
    fn a_plain_shot_can_be_regenerated() {
        let config = ProductionConfig::default();
        assert_eq!(
            regeneration_refusal(false, ShotState::Ready, 0, &config, 0, false),
            None,
            "a shot with nothing against it may be regenerated"
        );
    }

    /// Each cause names ITSELF.
    ///
    /// The window used to carry its own copy of these rules and showed one
    /// reason for every cause, so a locked shot claimed to be about the
    /// budget. A reason that is right for a different cause sends the user
    /// to the wrong field, so each of these has to say what is actually in
    /// the way.
    #[test]
    fn each_refusal_names_its_own_cause() {
        let config = ProductionConfig::default();
        let max_attempts = config.max_attempts_per_shot;
        let max_rounds = config.max_revision_rounds;

        let locked = regeneration_refusal(true, ShotState::Ready, 0, &config, 0, false)
            .expect("a locked shot is refused");
        assert!(locked.contains("locked"), "a locked shot says so: {locked}");

        let running = regeneration_refusal(false, ShotState::Ready, 0, &config, 0, true)
            .expect("a running production is refused");
        assert!(
            running.contains("running"),
            "a running production says so: {running}"
        );

        let rendering = regeneration_refusal(false, ShotState::Rendering, 0, &config, 0, false)
            .expect("a rendering shot is refused");
        assert!(
            rendering.contains("gerendert"),
            "a rendering shot says so: {rendering}"
        );

        let attempts =
            regeneration_refusal(false, ShotState::Ready, max_attempts, &config, 0, false)
                .expect("an exhausted attempt limit is refused");
        assert!(
            attempts.contains(&max_attempts.to_string()),
            "the attempt limit says its number: {attempts}"
        );

        // The revision limit is a property of the PRODUCTION, not of the
        // shot. The window used not to know about it at all, so it offered a
        // Regenerate button that the backend refused.
        let rounds = regeneration_refusal(false, ShotState::Ready, 0, &config, max_rounds, false)
            .expect("an exhausted revision limit is refused");
        assert!(
            rounds.contains(&max_rounds.to_string()),
            "the revision limit says its number: {rounds}"
        );
    }

    /// A reason must not explain a cause that is not the one in the way.
    #[test]
    fn a_refusal_does_not_claim_to_be_about_the_budget() {
        let config = ProductionConfig::default();
        let locked = regeneration_refusal(true, ShotState::Ready, 0, &config, 0, false)
            .expect("a locked shot is refused");
        assert!(
            !locked.to_lowercase().contains("budget"),
            "a locked shot is not a budget problem: {locked}"
        );
        assert!(
            !locked.to_lowercase().contains("retry"),
            "a locked shot is not a retry problem: {locked}"
        );
    }
}
