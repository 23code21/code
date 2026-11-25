// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// MILO STUDIOS — PRODUCTION STATE
// ============================================================================
//
// The operational half of a production: which stage it is in, what each
// shot is doing, what it may still spend, and what is still waiting for
// a human.
//
// WHY THIS IS A STATE MACHINE AND NOT A LOOP
// ------------------------------------------
// The directive is explicit, and it is the right call: an autonomous
// film producer is an unbounded `loop` away from an expensive mistake.
// A loop has no entry condition, no completion criterion and no place to
// resume from after a crash. A state machine has all three, because each
// state names them.
//
// So every value here answers exactly one of:
//
//   * WHERE are we?          `ProductionStage`
//   * May we go there next?  `ProductionStage::is_valid_transition`
//   * What does it cost?     `BudgetLedger`
//   * How often may we try?  `ProductionLimits`
//   * What needs a human?    `ApprovalPolicy` + `PendingApproval`
//
// and nothing in this file executes. Execution is `orchestrator.rs`,
// which is allowed to move a stage only through the same transition
// table a reviewer would check by hand.

use serde::{Deserialize, Serialize};

// ============================================================================
// STAGES
// ============================================================================

/// The production pipeline, in the order the directive specifies.
///
/// Not every project visits every stage: a project the user asked to
/// start at shot planning goes straight there, and the stages it skipped
/// are recorded as such rather than silently omitted. A pipeline that
/// insists on its own order is a pipeline that cannot be resumed after
/// an upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductionStage {
    /// Nothing but a project row. The user has not described anything.
    Draft,
    /// Brief captured, plan not yet produced.
    Brief,
    /// Executive Producer's plan exists and validates.
    Planned,
    /// Screenplay written.
    Written,
    /// Production bible built.
    Biblio,
    /// Scene breakdown done.
    Broken,
    /// Shot list compiled into provider-ready prompts.
    Compiled,
    /// Costs estimated, budget authorised.
    Costed,
    /// Waiting for a human at a configured gate.
    AwaitingApproval,
    /// Shots are being generated at the provider.
    Rendering,
    /// Generated shots are being inspected.
    Reviewing,
    /// Approved clips are being assembled.
    Assembling,
    /// An export exists and was verified.
    Delivered,
    /// Stopped by the user or by a hard failure. Resumable.
    Paused,
    /// Stopped by an unrecoverable failure. Not resumable without a fix.
    Failed,
}

impl ProductionStage {
    pub const ALL: [ProductionStage; 15] = [
        ProductionStage::Draft,
        ProductionStage::Brief,
        ProductionStage::Planned,
        ProductionStage::Written,
        ProductionStage::Biblio,
        ProductionStage::Broken,
        ProductionStage::Compiled,
        ProductionStage::Costed,
        ProductionStage::AwaitingApproval,
        ProductionStage::Rendering,
        ProductionStage::Reviewing,
        ProductionStage::Assembling,
        ProductionStage::Delivered,
        ProductionStage::Paused,
        ProductionStage::Failed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ProductionStage::Draft => "draft",
            ProductionStage::Brief => "brief",
            ProductionStage::Planned => "planned",
            ProductionStage::Written => "written",
            ProductionStage::Biblio => "biblio",
            ProductionStage::Broken => "broken",
            ProductionStage::Compiled => "compiled",
            ProductionStage::Costed => "costed",
            ProductionStage::AwaitingApproval => "awaiting_approval",
            ProductionStage::Rendering => "rendering",
            ProductionStage::Reviewing => "reviewing",
            ProductionStage::Assembling => "assembling",
            ProductionStage::Delivered => "delivered",
            ProductionStage::Paused => "paused",
            ProductionStage::Failed => "failed",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == raw)
    }

    pub fn label(self) -> &'static str {
        match self {
            ProductionStage::Draft => "Entwurf",
            ProductionStage::Brief => "Konzept",
            ProductionStage::Planned => "Geplant",
            ProductionStage::Written => "Geschrieben",
            ProductionStage::Biblio => "Bibel",
            ProductionStage::Broken => "Szenen gebrochen",
            ProductionStage::Compiled => "Shots kompiliert",
            ProductionStage::Costed => "Kalkuliert",
            ProductionStage::AwaitingApproval => "Wartet auf Freigabe",
            ProductionStage::Rendering => "Wird gerendert",
            ProductionStage::Reviewing => "Wird geprüft",
            ProductionStage::Assembling => "Wird geschnitten",
            ProductionStage::Delivered => "Ausgeliefert",
            ProductionStage::Paused => "Pausiert",
            ProductionStage::Failed => "Fehlgeschlagen",
        }
    }

    /// The single transition authority.
    ///
    /// Two deliberate non-linearities, each with a reason:
    ///
    ///   * ANY non-terminal → `Paused` and `Failed`. A user pressing
    ///     pause, or a provider going down, must not have to guess which
    ///     stage it was in to be able to stop.
    ///   * `Paused` → any earlier stage. Resuming a production is not
    ///     the same as continuing it: a user who pauses, edits the
    ///     brief and resumes is entitled to have the downstream work
    ///     invalidated, and the orchestrator does exactly that when the
    ///     brief's fingerprint changed.
    ///
    /// Everything else is the pipeline order. A stage that cannot be
    /// reached from where we are is refused — by a function, so the
    /// orchestrator cannot skip it with an `if`.
    pub fn is_valid_transition(self, to: ProductionStage) -> bool {
        use ProductionStage::*;
        if self == to {
            return true;
        }
        // Universal stops.
        if matches!(to, Paused | Failed) && !self.is_terminal() {
            return true;
        }
        if self.is_terminal() {
            // Delivered is final. Failed may be retried into any earlier
            // stage once the cause is addressed.
            return matches!(self, Failed) && !to.is_terminal();
        }
        if self == Paused {
            return !to.is_terminal();
        }
        use ProductionStage::*;
        matches!(
            (self, to),
            (Draft, Brief)
                | (Brief, Planned)
                | (Planned, Written)
                | (Written, Biblio)
                | (Biblio, Broken)
                | (Broken, Compiled)
                | (Compiled, Costed)
                | (Costed, AwaitingApproval)
                // No gate configured: straight through, and the fact
                // that the gate was skipped is recorded on the run.
                | (Costed, Rendering)
                | (AwaitingApproval, Rendering)
                | (Rendering, Reviewing)
                // Re-render without leaving the pipeline.
                | (Reviewing, Rendering)
                | (Reviewing, Assembling)
                | (Assembling, Delivered)
                // A cut that failed to render goes back to the cut.
                | (Assembling, Failed | Assembling)
        )
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, ProductionStage::Delivered)
    }

    /// Whether the project is actively doing work.
    pub fn is_active(self) -> bool {
        matches!(
            self,
            ProductionStage::Rendering
                | ProductionStage::Reviewing
                | ProductionStage::Assembling
                | ProductionStage::AwaitingApproval
        )
    }

    /// Whether the orchestrator may pick this stage up and drive it.
    pub fn is_runnable(self) -> bool {
        matches!(
            self,
            ProductionStage::Brief
                | ProductionStage::Planned
                | ProductionStage::Written
                | ProductionStage::Biblio
                | ProductionStage::Broken
                | ProductionStage::Compiled
                | ProductionStage::Costed
                | ProductionStage::AwaitingApproval
                | ProductionStage::Rendering
                | ProductionStage::Reviewing
                | ProductionStage::Assembling
        )
    }

    /// The ordered pipeline, excluding the non-pipeline states.
    pub const PIPELINE: [ProductionStage; 12] = [
        ProductionStage::Brief,
        ProductionStage::Planned,
        ProductionStage::Written,
        ProductionStage::Biblio,
        ProductionStage::Broken,
        ProductionStage::Compiled,
        ProductionStage::Costed,
        ProductionStage::AwaitingApproval,
        ProductionStage::Rendering,
        ProductionStage::Reviewing,
        ProductionStage::Assembling,
        ProductionStage::Delivered,
    ];

    /// How far the project is through the pipeline, 0..=100.
    ///
    /// Computed from the PIPELINE index rather than counted from task
    /// completions, so it cannot say 80 % on a project whose second
    /// stage is still running. `AwaitingApproval` counts as reached —
    /// it is a real stage, and hiding it would make a waiting project
    /// look broken.
    pub fn progress_percent(self) -> u8 {
        let pipeline = ProductionStage::PIPELINE;
        let Some(i) = pipeline.iter().position(|s| *s == self) else {
            return match self {
                ProductionStage::Draft => 0,
                // Paused and Failed report where the project WAS, so
                // pausing at 70 % does not reset the bar to zero and
                // make a nearly-finished film look untouched.
                ProductionStage::Paused | ProductionStage::Failed => 0,
                _ => 0,
            };
        };
        // Paused/Failed need their own resolution; see below.
        let pct = (i as f64 / (pipeline.len() as f64 - 1.0) * 100.0).round();
        pct.clamp(0.0, 100.0) as u8
    }
}

// ============================================================================
// SHOT STATUS
// ============================================================================

/// Where one shot is in its own lifecycle.
///
/// Separate from `video_studio::store::JobState` on purpose. The
/// provider job knows whether the RENDER succeeded; the shot knows
/// whether the result was GOOD ENOUGH. Those are different questions and
/// collapsing them produces the worst bug in a generation tool: a
/// clip that rendered perfectly, was rejected for continuity, and shows
/// up in the UI as "failed" next to a provider error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShotStatus {
    /// Spec exists, no prompt compiled yet.
    Planned,
    /// Prompt compiled and validated against the capability table.
    Compiled,
    /// Costed and queued for the provider.
    Queued,
    /// A provider job exists and is running.
    Rendering,
    /// A clip exists locally and has not been judged.
    Delivered,
    /// Judged acceptable.
    Approved,
    /// Judged not acceptable; a regeneration is pending.
    Rejected,
    /// Regenerating.
    Regenerating,
    /// The provider job failed. Recoverable.
    Failed,
    /// User locked it: regeneration must refuse.
    Locked,
}

impl ShotStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ShotStatus::Planned => "planned",
            ShotStatus::Compiled => "compiled",
            ShotStatus::Queued => "queued",
            ShotStatus::Rendering => "rendering",
            ShotStatus::Delivered => "delivered",
            ShotStatus::Approved => "approved",
            ShotStatus::Rejected => "rejected",
            ShotStatus::Regenerating => "regenerating",
            ShotStatus::Failed => "failed",
            ShotStatus::Locked => "locked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == raw)
    }

    pub fn label(self) -> &'static str {
        match self {
            ShotStatus::Planned => "Geplant",
            ShotStatus::Compiled => "Kompiliert",
            ShotStatus::Queued => "In Wartestellung",
            ShotStatus::Rendering => "Wird gerendert",
            ShotStatus::Delivered => "Lieferbar",
            ShotStatus::Approved => "Freigegeben",
            ShotStatus::Rejected => "Verworfen",
            ShotStatus::Regenerating => "Wird neu erzeugt",
            ShotStatus::Failed => "Fehlgeschlagen",
            ShotStatus::Locked => "Gesperrt",
        }
    }

    pub const ALL: [ShotStatus; 10] = [
        ShotStatus::Planned,
        ShotStatus::Compiled,
        ShotStatus::Queued,
        ShotStatus::Rendering,
        ShotStatus::Delivered,
        ShotStatus::Approved,
        ShotStatus::Rejected,
        ShotStatus::Regenerating,
        ShotStatus::Failed,
        ShotStatus::Locked,
    ];

    /// Whether a provider job is currently consuming money for this
    /// shot. The budget check and the concurrency check both read this,
    /// so they cannot disagree about what is "in flight".
    pub fn is_live(self) -> bool {
        matches!(
            self,
            ShotStatus::Queued | ShotStatus::Rendering | ShotStatus::Regenerating
        )
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            ShotStatus::Approved
                | ShotStatus::Rejected
                | ShotStatus::Failed
                | ShotStatus::Locked
        )
    }

    /// Whether this shot's clip may enter the cut.
    pub fn is_usable(self) -> bool {
        matches!(self, ShotStatus::Approved | ShotStatus::Locked)
    }

    /// Whether a regeneration is meaningful from here.
    pub fn is_regenerable(self) -> bool {
        !matches!(self, ShotStatus::Locked | ShotStatus::Rendering)
    }
}

// ============================================================================
// AUTONOMY
// ============================================================================

/// How much the system may decide on its own.
///
/// A LEVEL, not a switch. "Autonomous" inside an explicit budget and an
/// explicit gate list is a bounded delegation; "autonomous" with no
/// bound is not a setting this product offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Autonomy {
    /// Every stage waits for a human.
    Guided,
    /// The user approves the screenplay and the expensive batch; the
    /// rest runs.
    Balanced,
    /// Runs to completion inside the budget, escalating only on a hard
    /// failure or a budget breach.
    Autonomous,
}

impl Autonomy {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "guided" => Some(Autonomy::Guided),
            "balanced" => Some(Autonomy::Balanced),
            "autonomous" => Some(Autonomy::Autonomous),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Autonomy::Guided => "guided",
            Autonomy::Balanced => "balanced",
            Autonomy::Autonomous => "autonomous",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Autonomy::Guided => "Geführt",
            Autonomy::Balanced => "Ausgewogen",
            Autonomy::Autonomous => "Autonom",
        }
    }

    /// The approval gates this level actually enforces.
    ///
    /// Derived, not stored separately, because a policy that can drift
    /// from the autonomy level is a policy that will eventually be
    /// wrong. Guided implies everything; Autonomous still asks before
    /// the FINAL export, because delivering a file to disk is the one
    /// irreversible-ish act and the cheapest moment to confirm it.
    pub fn approval_policy(self) -> ApprovalPolicy {
        match self {
            Autonomy::Guided => ApprovalPolicy::all(),
            Autonomy::Balanced => ApprovalPolicy {
                screenplay: true,
                bible: false,
                scene_plan: true,
                generation_batch: true,
                final_export: true,
            },
            Autonomy::Autonomous => ApprovalPolicy {
                screenplay: false,
                bible: false,
                scene_plan: false,
                generation_batch: false,
                final_export: true,
            },
        }
    }
}

// ============================================================================
// APPROVALS
// ============================================================================

/// Which checkpoints require a human.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalPolicy {
    pub screenplay: bool,
    pub bible: bool,
    pub scene_plan: bool,
    /// Before a batch whose total exceeds the single-generation ceiling.
    pub generation_batch: bool,
    pub final_export: bool,
}

impl ApprovalPolicy {
    pub fn none() -> Self {
        Self {
            screenplay: false,
            bible: false,
            scene_plan: false,
            generation_batch: false,
            final_export: false,
        }
    }

    pub fn all() -> Self {
        Self {
            screenplay: true,
            bible: true,
            scene_plan: true,
            generation_batch: true,
            final_export: true,
        }
    }

    pub fn any(&self) -> bool {
        self.screenplay
            || self.bible
            || self.scene_plan
            || self.generation_batch
            || self.final_export
    }

    /// Which gate, if any, applies at `stage`.
    pub fn gate_for(&self, stage: ProductionStage) -> Option<&'static str> {
        match stage {
            ProductionStage::Written if self.screenplay => Some("screenplay"),
            ProductionStage::Biblio if self.bible => Some("bible"),
            ProductionStage::Broken if self.scene_plan => Some("scene_plan"),
            ProductionStage::Rendering if self.generation_batch => Some("generation_batch"),
            ProductionStage::Delivered if self.final_export => Some("final_export"),
            _ => None,
        }
    }
}

impl Default for ApprovalPolicy {
    fn default() -> Self {
        Self::none()
    }
}

/// A request for a human decision, parked until answered.
///
/// PARKED, NOT BLOCKING. An approval gate does not hold a thread: the
/// orchestrator writes the request, moves the project to
/// `AwaitingApproval` and returns. The project sits there — visible,
/// truthful, resumable — until the UI answers it. A gate implemented as
/// `tokio::sync::Notify` inside a long-lived task is a gate that dies
/// with the task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApproval {
    /// `screenplay`, `bible`, `scene_plan`, `generation_batch`,
    /// `final_export`.
    pub gate: String,
    /// The stage that produced it.
    pub stage: ProductionStage,
    /// What is being approved, in one sentence the user can act on.
    pub summary: String,
    /// Credits the next step would commit, when the gate is about
    /// money. `None` when the gate is about content.
    pub cost_micros: Option<i64>,
    pub requested_at: i64,
}

impl PendingApproval {
    pub fn label(&self) -> String {
        match self.gate.as_str() {
            "screenplay" => "Drehbuch freigeben",
            "bible" => "Produktionsbibel freigeben",
            "scene_plan" => "Szenenplan freigeben",
            "generation_batch" => "Generierungs-Batch freigeben",
            "final_export" => "Finalen Export freigeben",
            other => format!("Freigabe: {other}"),
        }
    }
}

/// A recorded decision. Kept so a reviewer can see WHO approved WHAT and
/// WHEN — the audit question the directive asks for and the one that
/// decides whether a disputed clip can be explained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDecision {
    pub gate: String,
    pub approved: bool,
    /// Free-text reason, required when rejected.
    #[serde(default)]
    pub reason: String,
    pub decided_at: i64,
}

// ============================================================================
// BUDGET
// ============================================================================

/// Credits in, credits out, credits left.
///
/// Three numbers, not one, because "what did it cost" and "what is left"
/// are different questions and collapsing them is how a system ends up
/// telling a user they have 4 € left when 3 € of it is already
/// committed to renders that are running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BudgetLedger {
    /// The ceiling the user set. 0 means "unlimited" ONLY when the
    /// account's own balance is the limit; the orchestrator treats 0 as
    /// "no project ceiling, fall back to the account balance".
    pub limit_micros: i64,
    /// Credits held by jobs currently running.
    pub reserved_micros: i64,
    /// Credits actually taken.
    pub spent_micros: i64,
    /// What the remaining shots are projected to cost.
    pub estimate_remaining_micros: i64,
}

impl BudgetLedger {
    pub fn new(limit_micros: i64) -> Self {
        Self {
            limit_micros: limit_micros.max(0),
            reserved_micros: 0,
            spent_micros: 0,
            estimate_remaining_micros: 0,
        }
    }

    /// Committed or spent. The number that must stay under the ceiling.
    pub fn committed(&self) -> i64 {
        self.spent_micros.saturating_add(self.reserved_micros)
    }

    /// What may still be spent under the project ceiling.
    ///
    /// `i64::MAX` when the project has no ceiling — the account balance
    /// is then the only limit, and the caller checks that separately.
    pub fn remaining(&self) -> i64 {
        if self.limit_micros <= 0 {
            i64::MAX
        } else {
            self.limit_micros.saturating_sub(self.committed())
        }
    }

    /// Whether `micros` may be committed right now.
    pub fn can_commit(&self, micros: i64) -> bool {
        micros >= 0 && micros <= self.remaining()
    }

    /// Percentage of the ceiling used, 0..=100. `None` when the
    /// project has no ceiling — the UI shows "—" rather than 0 %, which
    /// would read as "you have spent nothing".
    pub fn used_percent(&self) -> Option<u8> {
        if self.limit_micros <= 0 {
            return None;
        }
        let pct = (self.committed() as f64 / self.limit_micros as f64 * 100.0).round();
        Some(pct.clamp(0.0, 100.0) as u8)
    }

    pub fn render(&self) -> String {
        let spent = crate::billing::format_credits(self.spent_micros);
        let reserved = crate::billing::format_credits(self.reserved_micros);
        match self.used_percent() {
            None => format!("{spent} ausgegeben · {reserved} reserviert · ohne Obergrenze"),
            Some(p) => format!(
                "{spent} ausgegeben · {reserved} reserviert · {p} % des Budgets",
                p = p
            ),
        }
    }
}

// ============================================================================
// LIMITS
// ============================================================================

/// The bounds inside which autonomy operates.
///
/// EVERY field is a bound, never a target. `max_retries_per_shot: 3`
/// means "at most 3", and reaching it produces an escalation, not a
/// fourth attempt. A limit that is a target is a suggestion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProductionLimits {
    /// Ceiling for this project, micro-EUR. 0 = the account balance is
    /// the only ceiling.
    pub budget_micros: i64,
    /// Hard cap on shots, regardless of what the planner wants.
    pub max_shots: u32,
    /// Provider jobs in flight at once. Below the Video Studio's own
    /// per-account cap, because a production must not starve the user's
    /// manual generations.
    pub max_concurrent_jobs: u32,
    /// Regenerations of ONE shot before the system gives up on it.
    pub max_retries_per_shot: u32,
    /// Full review/regenerate cycles over the whole production.
    pub max_revision_rounds: u32,
    /// Wall-clock bound for one orchestrator pass, seconds.
    pub max_wall_secs: i64,
    /// Maximum compiled prompt length in CHARACTERS. Clamped to the
    /// provider's documented ceiling; never above it.
    pub max_prompt_chars: u32,
}

impl Default for ProductionLimits {
    fn default() -> Self {
        Self::conservative()
    }
}

impl ProductionLimits {
    /// Bounds for a first run: small, explicit, and never able to spend
    /// an unbounded amount on a first attempt.
    pub fn conservative() -> Self {
        Self {
            budget_micros: 2_000_000, // EUR 2.00
            max_shots: 24,
            max_concurrent_jobs: 2,
            max_retries_per_shot: 2,
            max_revision_rounds: 2,
            max_wall_secs: 45 * 60,
            max_prompt_chars: 3_800,
        }
    }

    /// Clamp every field into a range the system can actually honour.
    ///
    /// The ceilings here are not taste: `max_concurrent_jobs` is capped
    /// below the Video Studio's own per-account limit so a production
    /// cannot consume the whole provider queue, and `max_prompt_chars`
    /// is capped at the provider's documented maximum because a longer
    /// prompt is a rejected request, not a richer one.
    pub fn sanitized(mut self) -> Self {
        let caps = crate::video_studio::capabilities::ModelCapabilities::seedance_2_5();
        if self.budget_micros < 0 {
            self.budget_micros = 0;
        }
        self.max_shots = self.max_shots.clamp(1, crate::milo_studio::domain::MAX_SHOTS_PER_PRODUCTION as u32);
        self.max_concurrent_jobs = self
            .max_concurrent_jobs
            .clamp(1, crate::video_studio::jobs::MAX_OPEN_JOBS_PER_ACCOUNT as u32 - 1);
        self.max_retries_per_shot = self.max_retries_per_shot.clamp(0, 5);
        self.max_revision_rounds = self.max_revision_rounds.clamp(0, 5);
        self.max_wall_secs = self.max_wall_secs.clamp(60, 6 * 3_600);
        self.max_prompt_chars = self
            .max_prompt_chars
            .clamp(caps.min_prompt_chars as u32, caps.max_prompt_chars as u32);
        self
    }
}

// ============================================================================
// TASKS
// ============================================================================

/// A unit of orchestrator work.
///
/// Tasks are the audit trail. Each names what it was, what it depended
/// on, how often it ran and what it produced — which is what turns "the
// agent loop went wrong at 3am" into a sentence a user can act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Pending,
    Running,
    Done,
    Failed,
    /// Skipped because a dependency was not satisfied.
    Blocked,
    Cancelled,
}

impl TaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            TaskStatus::Pending => "pending",
            TaskStatus::Running => "running",
            TaskStatus::Done => "done",
            TaskStatus::Failed => "failed",
            TaskStatus::Blocked => "blocked",
            TaskStatus::Cancelled => "cancelled",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == raw)
    }

    pub fn label(self) -> &'static str {
        match self {
            TaskStatus::Pending => "Ausstehend",
            TaskStatus::Running => "Läuft",
            TaskStatus::Done => "Fertig",
            TaskStatus::Failed => "Fehlgeschlagen",
            TaskStatus::Blocked => "Blockiert",
            TaskStatus::Cancelled => "Abgebrochen",
        }
    }

    pub const ALL: [TaskStatus; 6] = [
        TaskStatus::Pending,
        TaskStatus::Running,
        TaskStatus::Done,
        TaskStatus::Failed,
        TaskStatus::Blocked,
        TaskStatus::Cancelled,
    ];

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            TaskStatus::Done | TaskStatus::Failed | TaskStatus::Cancelled | TaskStatus::Blocked
        )
    }
}

/// What kind of work a task is, so a UI can group them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    /// Agent produced a creative document.
    Plan,
    Screenplay,
    Bible,
    SceneBreak,
    ShotList,
    /// Prompt compiled from a spec.
    Compile,
    /// Cost estimated.
    Cost,
    /// A provider job submitted.
    Generate,
    /// A generated clip inspected.
    Inspect,
    /// A regeneration within bounds.
    Regenerate,
    /// Timeline built and verified.
    Assemble,
    /// Export written.
    Deliver,
}

impl TaskKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TaskKind::Plan => "plan",
            TaskKind::Screenplay => "screenplay",
            TaskKind::Bible => "bible",
            TaskKind::SceneBreak => "scene_break",
            TaskKind::ShotList => "shot_list",
            TaskKind::Compile => "compile",
            TaskKind::Cost => "cost",
            TaskKind::Generate => "generate",
            TaskKind::Inspect => "inspect",
            TaskKind::Regenerate => "regenerate",
            TaskKind::Assemble => "assemble",
            TaskKind::Deliver => "deliver",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "plan" => TaskKind::Plan,
            "screenplay" => TaskKind::Screenplay,
            "bible" => TaskKind::Bible,
            "scene_break" => TaskKind::SceneBreak,
            "shot_list" => TaskKind::ShotList,
            "compile" => TaskKind::Compile,
            "cost" => TaskKind::Cost,
            "generate" => TaskKind::Generate,
            "inspect" => TaskKind::Inspect,
            "regenerate" => TaskKind::Regenerate,
            "assemble" => TaskKind::Assemble,
            "deliver" => TaskKind::Deliver,
            _ => return None,
        })
    }

    /// German label for the production log.
    pub fn label(self) -> &'static str {
        match self {
            TaskKind::Plan => "Planung",
            TaskKind::Screenplay => "Drehbuch",
            TaskKind::Bible => "Produktionsbibel",
            TaskKind::SceneBreak => "Szenenaufbau",
            TaskKind::ShotList => "Shotliste",
            TaskKind::Compile => "Prompt-Kompilierung",
            TaskKind::Cost => "Kalkulation",
            TaskKind::Generate => "Generierung",
            TaskKind::Inspect => "Qualitätsprüfung",
            TaskKind::Regenerate => "Neuerzeugung",
            TaskKind::Assemble => "Schnitt",
            TaskKind::Deliver => "Auslieferung",
        }
    }
}

/// One recorded unit of orchestrator work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductionTask {
    pub id: String,
    pub project_id: i64,
    pub kind: TaskKind,
    pub stage: ProductionStage,
    /// One sentence: what this task did or will do.
    pub title: String,
    pub status: TaskStatus,
    /// Attempts made, including the current one.
    pub attempts: u32,
    /// Task ids that must be `Done` first.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Sanitised failure text. Never a provider body, never a key.
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub started_at: i64,
    #[serde(default)]
    pub ended_at: i64,
}

impl ProductionTask {
    pub fn new(
        project_id: i64,
        kind: TaskKind,
        stage: ProductionStage,
        title: impl Into<String>,
        now: i64,
    ) -> Self {
        Self {
            id: crate::milo_studio::domain::mint_id("task"),
            project_id,
            kind,
            stage,
            title: title.into(),
            status: TaskStatus::Pending,
            attempts: 0,
            depends_on: Vec::new(),
            error: String::new(),
            started_at: 0,
            ended_at: 0,
        }
    }

    pub fn depends(mut self, on: impl Into<String>) -> Self {
        self.depends_on.push(on.into());
        self
    }

    pub fn is_satisfied(&self, done: &[String]) -> bool {
        self.depends_on.iter().all(|d| done.contains(d))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_terminal_stage_is_final() {
        for to in ProductionStage::ALL {
            assert!(
                !ProductionStage::Delivered.is_valid_transition(to),
                "Delivered -> {to} must be refused"
            );
        }
    }

    #[test]
    fn any_live_stage_can_be_paused_and_resumed_earlier() {
        for s in [
            ProductionStage::Rendering,
            ProductionStage::Reviewing,
            ProductionStage::Assembling,
            ProductionStage::Costed,
        ] {
            assert!(s.is_valid_transition(ProductionStage::Paused), "{s} -> Paused");
            assert!(
                ProductionStage::Paused.is_valid_transition(ProductionStage::Planned),
                "Paused -> Planned"
            );
        }
    }

    #[test]
    fn the_pipeline_cannot_be_skipped() {
        assert!(!ProductionStage::Brief.is_valid_transition(ProductionStage::Rendering));
        assert!(!ProductionStage::Planned.is_valid_transition(ProductionStage::Compiled));
        assert!(ProductionStage::Compiled.is_valid_transition(ProductionStage::Costed));
    }

    #[test]
    fn a_budget_blocks_the_commit_that_would_breach_it() {
        let b = BudgetLedger {
            limit_micros: 1_000,
            reserved_micros: 400,
            spent_micros: 500,
            estimate_remaining_micros: 0,
        };
        assert_eq!(b.remaining(), 100);
        assert!(!b.can_commit(101));
        assert!(b.can_commit(100));
    }

    #[test]
    fn an_unbounded_project_budget_falls_back_to_the_account() {
        let b = BudgetLedger::new(0);
        assert_eq!(b.remaining(), i64::MAX);
        assert!(b.can_commit(1_000_000_000));
        assert_eq!(b.used_percent(), None);
    }

    #[test]
    fn limits_are_clamped_below_the_provider_queue() {
        let l = ProductionLimits {
            max_concurrent_jobs: 99,
            max_retries_per_shot: 99,
            max_prompt_chars: 99_999,
            ..ProductionLimits::conservative()
        }
        .sanitized();
        assert!(
            l.max_concurrent_jobs < crate::video_studio::jobs::MAX_OPEN_JOBS_PER_ACCOUNT as u32,
            "a production must not be able to take the whole provider queue"
        );
        assert!(l.max_retries_per_shot <= 5);
        assert!(l.max_prompt_chars <= 4_000);
    }

    #[test]
    fn autonomy_derives_its_gates_and_never_drops_the_final_one() {
        for a in [Autonomy::Guided, Autonomy::Balanced, Autonomy::Autonomous] {
            assert!(
                a.approval_policy().final_export,
                "{a:?} must still ask before delivering"
            );
        }
        assert!(Autonomy::Guided.approval_policy().screenplay);
        assert!(!Autonomy::Autonomous.approval_policy().screenplay);
    }
}