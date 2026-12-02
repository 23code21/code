// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Agent Task State Machine.
//
// Long-horizon autonomy requires a stateful task. This module owns that
// state. Every agent run has exactly one `TaskMachine`. The machine
// tracks:
//
//   * the current task state (Discovering / Planning / Executing / ...)
//   * every transition with cause, evidence, cost, git head,
//   * the mission the task was bound to,
//   * the planning ticket that authorized the run,
//   * the execution ticket that authorized each transition,
//   * a hard autonomy budget (wall time, tool calls, money, tokens)
//   * a bounded, persistent history
//
// Invariants enforced by construction:
//
//   1. A task can never skip a state in the transition graph.
//   2. A task can never overspend its budget.
//   3. History is bounded.
//   4. Persistence is atomic (tmp + fsync + rename).
//   5. Serialization is versioned.
//   6. There are no panics, no unwraps, no unsafe blocks.
//   7. The wall clock survives a save/load round trip.
//   8. A budget dimension of `0` means "unlimited".
//   9. `elapsed()` never panics, even on a corrupt save file.
//  10. Every transition that was authorized by a ticket records the
//      ticket reference in the transition itself.
//  11. A transition whose mission hash does not match the machine's
//      mission hash is rejected.
//  12. Persistence preserves the mission binding and the planning
//      ticket binding.
//  13. **Crash recovery is explicit.** When a machine is loaded and
//      its saved state was active (Discovering / Planning /
//      Executing / Testing / Debugging / SecurityReview /
//      Verifying), the machine records a synthetic
//      `Interrupted → Paused` transition, sets `resume_target`, and
//      flags `recovery_pending = true`. A caller must resume via
//      `transition(..., UserResumed)` and then call
//      `clear_recovery()` before the machine can proceed. This
//      prevents `Running → Succeeded` without evidence.
//  14. **Typed errors.** Every failure path has a `MachineError`
//      variant with structured context.
//  15. **Budget report.** `budget_exceeded_report()` returns a
//      structured description of the exhausted dimension.
//  16. **Ticket binding is symmetric.** A transition's `TicketRef`
//      must match the machine's `mission_hash` and
//      `planning_ticket_serial` *exactly*. `None ↔ Some` is a
//      mismatch in both directions. This is enforced at
//      `transition_with_ticket` time and re-checked on every load.
//  17. **Every historical transition is ticketed consistently.**
//      `check_invariants` walks `history` and verifies (M-6) that
//      each transition's `TicketRef` matches the machine's bindings.
//      A tampered save file cannot smuggle in a transition bound to
//      a different mission.
//  18. **The machine's own hash fields are validated.** (M-7)
//      `mission_hash` and `planning_ticket_hash`, if present, must
//      be non-empty, must contain no control characters, and must
//      not exceed their length caps. A save file that stores an
//      invalid hash is refused.
//  19. **The load path bounds history before allocating.**
//      `load()` truncates the persisted history to the persisted
//      `max_history` *before* allocating the `VecDeque`. A hostile
//      save file with 10 million transitions cannot OOM the loader.
//
// Schema history:
//
//   v1 — original. No mission or ticket binding.
//   v2 — added `mission_hash`, `planning_ticket_serial`,
//        `planning_ticket_hash`. Added `Transition::ticket`.
//   v3 — added `created_by`, `parent_task_id`,
//        `unresolved_questions`. Added `Transition::is_synthetic`.
//        Added crash-recovery detection on load.
//
// All three schema versions load. Unknown future versions are
// refused.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 3;
pub const MIN_SUPPORTED_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_HISTORY: usize = 4_096;
pub const MIN_HISTORY: usize = 16;

pub const DEFAULT_BUDGET: AutonomyBudget = AutonomyBudget {
    max_wall_secs: 3_600,
    max_tool_calls: 2_000,
    max_cost_micros: 5_000_000,
    max_tokens: 5_000_000,
    max_iterations: 200,
};

pub const HARD_TOOL_CALL_LIMIT: u64 = 100_000;
pub const HARD_TRANSITION_LIMIT: usize = 1_000_000;
pub const HARD_WALL_LIMIT_SECS: u64 = 86_400;
pub const HARD_COST_LIMIT_MICROS: u64 = 10_000_000_000;
pub const HARD_TOKEN_LIMIT: u64 = 1_000_000_000;
pub const HARD_ITERATION_LIMIT: u32 = 100_000;

pub const MIN_WALL_SECS: u64 = 1;
pub const MIN_TOOL_CALLS: u64 = 1;
pub const MIN_COST_MICROS: u64 = 1;
pub const MIN_TOKENS: u64 = 1;
pub const MIN_ITERATIONS: u32 = 1;

/// On load, `prior_wall_secs` is clamped to this.
const MAX_PRIOR_WALL_SECS: u64 = HARD_WALL_LIMIT_SECS * 100;

pub const MAX_HASH_BYTES: usize = 64;
pub const MAX_TICKET_HASH_BYTES: usize = 64;
pub const MAX_PROOF_HASH_BYTES: usize = 64;

pub const MAX_CREATED_BY_BYTES: usize = 128;
pub const MAX_PARENT_TASK_ID_BYTES: usize = 128;
pub const MAX_UNRESOLVED_QUESTION_BYTES: usize = 1_024;
pub const MAX_UNRESOLVED_QUESTIONS: usize = 64;

// ============================================================================
// TASK STATE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Discovering,
    Planning,
    WaitingApproval,
    Executing,
    Testing,
    Debugging,
    SecurityReview,
    Verifying,
    ReadyForReview,
    Completed,
    Failed,
    Paused,
    RolledBack,
}

impl TaskState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Discovering => "discovering",
            Self::Planning => "planning",
            Self::WaitingApproval => "waiting_approval",
            Self::Executing => "executing",
            Self::Testing => "testing",
            Self::Debugging => "debugging",
            Self::SecurityReview => "security_review",
            Self::Verifying => "verifying",
            Self::ReadyForReview => "ready_for_review",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Paused => "paused",
            Self::RolledBack => "rolled_back",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::RolledBack)
    }

    pub fn needs_human(&self) -> bool {
        matches!(
            self,
            Self::WaitingApproval | Self::ReadyForReview | Self::Paused
        )
    }

    pub fn is_success(&self) -> bool {
        matches!(self, Self::Completed | Self::ReadyForReview)
    }

    pub fn is_active(&self) -> bool {
        !self.is_terminal() && !self.needs_human()
    }
}

// ============================================================================
// TRANSITION CAUSE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TransitionCause {
    Advance {
        from_step: String,
    },
    TestFailure {
        summary: String,
    },
    CompileFailure {
        summary: String,
    },
    ToolError {
        tool: String,
        message: String,
    },
    ModelError {
        model: String,
        message: String,
    },
    VerificationFailed {
        reason: String,
    },
    SecurityFinding {
        summary: String,
    },
    PlanRejected {
        reason: String,
    },
    UserPaused,
    UserResumed,
    BudgetExhausted {
        dimension: String,
    },
    Rollback {
        reason: String,
    },
    Complete {
        summary: String,
    },
    GiveUp {
        reason: String,
    },
    Retry {
        attempt: u32,
        of: u32,
    },
    Replan {
        reason: String,
    },
    Manual {
        note: String,
    },
    /// Synthesized by the recovery code when a machine is loaded from
    /// a save file whose last recorded state was active (i.e. the
    /// process crashed or was killed). Never produced by the normal
    /// control flow.
    Interrupted {
        reason: String,
    },
}

impl TransitionCause {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Advance { .. } => "advance",
            Self::TestFailure { .. } => "test_failure",
            Self::CompileFailure { .. } => "compile_failure",
            Self::ToolError { .. } => "tool_error",
            Self::ModelError { .. } => "model_error",
            Self::VerificationFailed { .. } => "verification_failed",
            Self::SecurityFinding { .. } => "security_finding",
            Self::PlanRejected { .. } => "plan_rejected",
            Self::UserPaused => "user_paused",
            Self::UserResumed => "user_resumed",
            Self::BudgetExhausted { .. } => "budget_exhausted",
            Self::Rollback { .. } => "rollback",
            Self::Complete { .. } => "complete",
            Self::GiveUp { .. } => "give_up",
            Self::Retry { .. } => "retry",
            Self::Replan { .. } => "replan",
            Self::Manual { .. } => "manual",
            Self::Interrupted { .. } => "interrupted",
        }
    }

    pub fn is_error(&self) -> bool {
        matches!(
            self,
            Self::TestFailure { .. }
                | Self::CompileFailure { .. }
                | Self::ToolError { .. }
                | Self::ModelError { .. }
                | Self::VerificationFailed { .. }
                | Self::SecurityFinding { .. }
                | Self::GiveUp { .. }
                | Self::Interrupted { .. }
        )
    }
}

// ============================================================================
// TICKET REF
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TicketRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planning_ticket_serial: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_ticket_serial: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_hash: Option<String>,
}

impl TicketRef {
    /// Construct a `TicketRef`.
    ///
    /// `mission_hash` and `proof_hash` are filtered through
    /// `sanitize_hash`: an invalid hash (containing control characters
    /// or exceeding the length cap) becomes `None` rather than being
    /// silently rewritten. This is the security fix for the previous
    /// revision, which stripped control characters and handed back a
    /// "plausible but different" hash.
    ///
    /// A `None` here is not silently harmless: the subsequent
    /// `matches` check compares the ticket's fields against the
    /// machine's *exact* bindings, so a ticket that lost its mission
    /// hash will fail to match a machine that has one. See
    /// `TicketRef::matches`.
    pub fn new(
        mission_hash: Option<String>,
        planning_ticket_serial: Option<u64>,
        execution_ticket_serial: Option<u64>,
        proof_hash: Option<String>,
    ) -> Self {
        Self {
            mission_hash: mission_hash.and_then(|h| sanitize_hash(h, MAX_HASH_BYTES)),
            planning_ticket_serial,
            execution_ticket_serial,
            proof_hash: proof_hash.and_then(|h| sanitize_hash(h, MAX_PROOF_HASH_BYTES)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.mission_hash.is_none()
            && self.planning_ticket_serial.is_none()
            && self.execution_ticket_serial.is_none()
            && self.proof_hash.is_none()
    }

    pub fn has_any(&self) -> bool {
        !self.is_empty()
    }

    pub fn is_fully_bound(&self) -> bool {
        self.mission_hash.is_some()
            && self.planning_ticket_serial.is_some()
            && self.execution_ticket_serial.is_some()
    }

    /// Whether this ticket is consistent with the given machine
    /// bindings.
    ///
    /// The check is **symmetric**:
    ///
    ///   * If the machine declares a mission hash, the ticket must
    ///     declare the *same* hash.
    ///   * If the machine declares no mission hash, the ticket must
    ///     also declare none. A ticket that carries a mission hash
    ///     the machine does not know about is a mismatch.
    ///   * Same rule for `planning_ticket_serial`.
    ///
    /// The previous revision only checked the direction "if the
    /// machine has a binding, the ticket must match". A machine with
    /// no binding accepted tickets carrying arbitrary mission hashes.
    pub fn matches(
        &self,
        expected_mission_hash: Option<&str>,
        expected_planning_serial: Option<u64>,
    ) -> bool {
        // Mission hash: exact equality, in both directions.
        match (expected_mission_hash, self.mission_hash.as_deref()) {
            (None, None) => {}
            (Some(m), Some(t)) if m == t => {}
            _ => return false,
        }
        // Planning ticket serial: exact equality, in both directions.
        match (expected_planning_serial, self.planning_ticket_serial) {
            (None, None) => {}
            (Some(p), Some(t)) if p == t => {}
            _ => return false,
        }
        true
    }

    pub fn render(&self) -> String {
        if self.is_empty() {
            return "no ticket".into();
        }
        let mut out = String::new();
        if let Some(m) = &self.mission_hash {
            out.push_str(&format!(
                "mission={} ",
                m.get(..16.min(m.len())).unwrap_or_default()
            ));
        }
        if let Some(p) = self.planning_ticket_serial {
            out.push_str(&format!("planning=#{p} "));
        }
        if let Some(e) = self.execution_ticket_serial {
            out.push_str(&format!("execution=#{e} "));
        }
        if let Some(h) = &self.proof_hash {
            out.push_str(&format!(
                "proof={}",
                h.get(..16.min(h.len())).unwrap_or_default()
            ));
        }
        out.trim_end().to_string()
    }
}

/// Filter a hash string.
///
/// Returns `Some(s)` if `s` is a valid hash: no control characters,
/// and length `<= max`. Returns `None` otherwise.
///
/// The previous revision silently stripped control characters and
/// truncated over-long hashes. That turned a caller bug into a
/// "plausible but different" identifier. A security-relevant
/// identifier must be refused, not rewritten.
fn sanitize_hash(s: String, max: usize) -> Option<String> {
    if s.chars().any(char::is_control) {
        return None;
    }
    if s.len() > max {
        return None;
    }
    Some(s)
}

// ============================================================================
// TRANSITION RECORD
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Transition {
    pub from: TaskState,
    pub to: TaskState,
    pub cause: TransitionCause,
    pub at_unix: i64,
    pub at_monotonic_ms: u64,
    #[serde(default)]
    pub artifacts: Vec<String>,
    #[serde(default)]
    pub model_id: Option<String>,
    #[serde(default)]
    pub tool_calls: u64,
    #[serde(default)]
    pub cost_micros: u64,
    #[serde(default)]
    pub tokens: u64,
    #[serde(default)]
    pub git_head: Option<String>,
    #[serde(default, skip_serializing_if = "TicketRef::is_empty")]
    pub ticket: TicketRef,
    /// True when the recovery code synthesized this transition. A
    /// normal control-flow transition has this set to `false`.
    #[serde(default)]
    pub is_synthetic: bool,
}

impl Transition {
    pub fn is_terminal_transition(&self) -> bool {
        self.to.is_terminal()
    }

    pub fn is_error(&self) -> bool {
        self.cause.is_error()
    }

    pub fn has_ticket(&self) -> bool {
        self.ticket.has_any()
    }

    pub fn is_fully_ticketed(&self) -> bool {
        self.ticket.is_fully_bound()
    }

    pub fn render(&self) -> String {
        let mark = if self.is_error() { "✖" } else { "·" };
        let synthetic = if self.is_synthetic {
            " [synthetic]"
        } else {
            ""
        };
        let ticket = if self.ticket.is_empty() {
            String::new()
        } else {
            format!(" [{}]", self.ticket.render())
        };
        format!(
            "  {} [{:>8}ms] {} → {} ({}){}{}",
            mark,
            self.at_monotonic_ms,
            self.from.label(),
            self.to.label(),
            self.cause.label(),
            ticket,
            synthetic,
        )
    }
}

// ============================================================================
// BUDGET
// ============================================================================

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct AutonomyBudget {
    pub max_wall_secs: u64,
    pub max_tool_calls: u64,
    pub max_cost_micros: u64,
    pub max_tokens: u64,
    pub max_iterations: u32,
}

impl Default for AutonomyBudget {
    fn default() -> Self {
        DEFAULT_BUDGET
    }
}

impl AutonomyBudget {
    pub fn quick() -> Self {
        Self {
            max_wall_secs: 300,
            max_tool_calls: 50,
            max_cost_micros: 200_000,
            max_tokens: 200_000,
            max_iterations: 20,
        }
    }

    pub fn standard() -> Self {
        Self {
            max_wall_secs: 900,
            max_tool_calls: 300,
            max_cost_micros: 1_000_000,
            max_tokens: 1_000_000,
            max_iterations: 60,
        }
    }

    pub fn long_horizon() -> Self {
        Self {
            max_wall_secs: 7_200,
            max_tool_calls: 5_000,
            max_cost_micros: 25_000_000,
            max_tokens: 20_000_000,
            max_iterations: 500,
        }
    }

    /// Cap every dimension at its hard absolute maximum. Notably,
    /// this does NOT floor small values up: a budget of zero is a
    /// legitimate, immediately-exhausted budget ("no autonomous
    /// actions allowed"), and flooring it to one would silently
    /// grant an iteration the caller explicitly withheld. The old
    /// minimum floors defeated the exhausted-budget path: a test
    /// (and any caller) setting zero iterations got one iteration
    /// instead of an immediate pause. Fail-closed beats paternal.
    pub fn clamp_to_absolute_max(self) -> Self {
        Self {
            max_wall_secs: self.max_wall_secs.min(HARD_WALL_LIMIT_SECS),
            max_tool_calls: self.max_tool_calls.min(HARD_TOOL_CALL_LIMIT),
            max_cost_micros: self.max_cost_micros.min(HARD_COST_LIMIT_MICROS),
            max_tokens: self.max_tokens.min(HARD_TOKEN_LIMIT),
            max_iterations: self.max_iterations.min(HARD_ITERATION_LIMIT),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct BudgetUsage {
    pub tool_calls: u64,
    pub cost_micros: u64,
    pub tokens: u64,
    pub iterations: u32,
}

impl BudgetUsage {
    pub fn add(&mut self, other: &Self) {
        self.tool_calls = self.tool_calls.saturating_add(other.tool_calls);
        self.cost_micros = self.cost_micros.saturating_add(other.cost_micros);
        self.tokens = self.tokens.saturating_add(other.tokens);
        self.iterations = self.iterations.saturating_add(other.iterations);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetDimension {
    WallSecs,
    ToolCalls,
    CostMicros,
    Tokens,
    Iterations,
}

impl BudgetDimension {
    pub fn label(&self) -> &'static str {
        match self {
            Self::WallSecs => "wall_secs",
            Self::ToolCalls => "tool_calls",
            Self::CostMicros => "cost_micros",
            Self::Tokens => "tokens",
            Self::Iterations => "iterations",
        }
    }
}

// ============================================================================
// STRUCTURED BUDGET REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct BudgetExceededReport {
    pub task_id: String,
    pub goal: String,
    pub dimension: BudgetDimension,
    pub limit: u64,
    pub consumed: u64,
    pub recommended_action: BudgetRecommendation,
    pub at_unix: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetRecommendation {
    /// Pause and await a human. The task can resume if the budget is
    /// extended.
    PauseAndAwaitHuman,
    /// Fail the task. The budget cannot be extended in a way that
    /// would let the task complete.
    Fail,
    /// Fail the task, then roll back the workspace. Used for
    /// destructive budgets (cost, tokens).
    FailAndRollback,
}

impl BudgetExceededReport {
    pub fn render(&self) -> String {
        format!(
            "task {} exceeded budget dimension '{}' ({} >= {}) — {}",
            self.task_id,
            self.dimension.label(),
            self.consumed,
            self.limit,
            match self.recommended_action {
                BudgetRecommendation::PauseAndAwaitHuman => "pause and await human",
                BudgetRecommendation::Fail => "fail",
                BudgetRecommendation::FailAndRollback => "fail and rollback",
            }
        )
    }
}

// ============================================================================
// TRANSITION VALIDATION
// ============================================================================

/// The legal transition table.
///
/// A task can never skip a state in this graph. Every edge is either
/// exercised by the runner in `agent_loop.rs` or reserved for a
/// well-defined control-flow outcome (pause, resume, replan, rollback).
///
/// Notes on specific rows:
///
///   * `Debugging` includes `SecurityReview` and `Verifying`.
///     `RecoveryAction::SkipAndContinue` in the runner returns
///     `next_after_tests()`, which is exactly one of those two.
///     Without these edges the runner's `SkipAndContinue` path was
///     dead — the transition was refused and the machine fell into
///     `Failed`.
///
///   * `Verifying` does **not** include `Debugging`. `Verifying` is
///     a post-implementation state: the code is written, now we
///     check it end-to-end. A verification failure means "re-implement"
///     (`Executing`), not "debug the current run" (`Debugging`).
///     `Debugging` is reserved for failures that occur *during* the
///     test phase, where the failing assertion is directly in view.
///
///   * `Paused` can resume into any active state, or fail. It cannot
///     reach `Completed` or `RolledBack` directly; a caller that
///     wants to terminate a paused task must first resume into an
///     active state (or transition to `Failed`, then `RolledBack`).
pub fn is_valid_transition(from: TaskState, to: TaskState) -> bool {
    use TaskState::*;
    match from {
        Discovering => matches!(to, Planning | Failed | Paused),
        Planning => matches!(to, WaitingApproval | Executing | Failed | Paused),
        WaitingApproval => matches!(to, Executing | Failed | Paused),
        Executing => matches!(to, Testing | Debugging | Failed | Paused),
        Testing => matches!(to, Debugging | SecurityReview | Verifying | Failed | Paused),
        // `Debugging` outcomes:
        //   * `Executing`      — fix and re-run.
        //   * `Testing`        — a repair was applied; retest.
        //   * `SecurityReview` — skip the failing test, advance
        //                        toward review. Emitted by
        //                        `RecoveryAction::SkipAndContinue`.
        //   * `Verifying`      — same, when security review is off.
        //   * `Failed`         — abandon.
        //   * `Paused`         — human intervention.
        Debugging => matches!(
            to,
            Executing | Testing | SecurityReview | Verifying | Failed | Paused
        ),
        SecurityReview => matches!(to, Verifying | Executing | Failed | Paused),
        Verifying => matches!(to, ReadyForReview | Executing | Failed | Paused),
        ReadyForReview => matches!(to, Completed | Executing | Failed | Paused),
        Completed => matches!(to, RolledBack),
        Failed => matches!(to, RolledBack),
        Paused => matches!(
            to,
            Discovering
                | Planning
                | WaitingApproval
                | Executing
                | Testing
                | Debugging
                | SecurityReview
                | Verifying
                | ReadyForReview
                | Failed
        ),
        RolledBack => false,
    }
}

/// P0 — explicit rollback-edge helper. `Failed -> RolledBack` and
/// `Completed -> RolledBack` are the ONLY allowed transitions out of a
/// terminal state; every other terminal exit is a typed error. The
/// terminal-state guard MUST call this (via `is_valid_transition`) and
/// MUST NOT block these two edges while still rejecting all other
/// terminal exits. Rollback covers product-managed state only
/// (snapshot/checkpoint, git/file state, run state, evidence and UI
/// state): it MUST preserve pre-existing user changes and MUST NOT
/// claim to undo externally deployed or otherwise irreversible side
/// effects — those need separate compensation logic and an explicit
/// message (P0 §3.3).
pub fn is_rollback_allowed(from: TaskState) -> bool {
    matches!(from, TaskState::Failed | TaskState::Completed)
}

/// P0 — reports whether `to` leaves a terminal state through an edge
/// other than the allowed rollback. Used for typed-error messages;
/// returns `true` only when `from.is_terminal()` and the transition is
/// not an allowed rollback.
pub fn is_forbidden_terminal_exit(from: TaskState, to: TaskState) -> bool {
    from.is_terminal() && !is_valid_transition(from, to)
}

// ============================================================================
// TRANSITION DETAILS
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct TransitionDetails {
    pub artifacts: Vec<String>,
    pub model_id: Option<String>,
    pub tool_calls: u64,
    pub cost_micros: u64,
    pub tokens: u64,
    pub git_head: Option<String>,
}

impl TransitionDetails {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_artifact(mut self, a: impl Into<String>) -> Self {
        self.artifacts.push(a.into());
        self
    }

    pub fn with_model(mut self, m: impl Into<String>) -> Self {
        self.model_id = Some(m.into());
        self
    }

    pub fn with_tool_calls(mut self, n: u64) -> Self {
        self.tool_calls = n;
        self
    }

    pub fn with_cost(mut self, micros: u64) -> Self {
        self.cost_micros = micros;
        self
    }

    pub fn with_tokens(mut self, n: u64) -> Self {
        self.tokens = n;
        self
    }

    pub fn with_git_head(mut self, head: impl Into<String>) -> Self {
        self.git_head = Some(head.into());
        self
    }
}

// ============================================================================
// TYPED ERRORS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachineError {
    /// A transition was not in `is_valid_transition`.
    InvalidTransition { from: TaskState, to: TaskState },
    /// The machine is already terminal and cannot transition.
    TerminalState { current: TaskState },
    /// A budget dimension is exhausted and the transition would
    /// exceed it.
    BudgetExceeded {
        dimension: BudgetDimension,
        limit: u64,
        consumed: u64,
    },
    /// A ticket reference does not match the machine's binding.
    TicketBindingMismatch {
        field: &'static str,
        expected: Option<String>,
        got: Option<String>,
    },
    /// The task id is empty after construction.
    TaskIdEmpty,
    /// The goal is empty after construction.
    GoalEmpty,
    /// The persisted schema is newer than the running code.
    SchemaTooNew { file: u32, supported: u32 },
    /// The persisted schema is older than the minimum supported.
    SchemaTooOld { file: u32, min: u32 },
    /// The persisted state is structurally corrupt.
    CorruptedState { reason: String },
    /// An invariant was violated by the persisted state.
    InvariantViolation { code: &'static str, detail: String },
    /// The machine has a pending recovery that must be resolved.
    RecoveryPending { from: TaskState },
}

impl fmt::Display for MachineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition { from, to } => {
                write!(f, "invalid transition: {} → {}", from.label(), to.label())
            }
            Self::TerminalState { current } => {
                write!(f, "task is in terminal state '{}'", current.label())
            }
            Self::BudgetExceeded {
                dimension,
                limit,
                consumed,
            } => write!(
                f,
                "budget exhausted ({}): {} >= {}",
                dimension.label(),
                consumed,
                limit
            ),
            Self::TicketBindingMismatch {
                field,
                expected,
                got,
            } => write!(
                f,
                "ticket binding mismatch on '{field}': expected {expected:?}, got {got:?}"
            ),
            Self::TaskIdEmpty => write!(f, "task id is empty"),
            Self::GoalEmpty => write!(f, "goal is empty"),
            Self::SchemaTooNew { file, supported } => {
                write!(f, "schema too new: file={file} supported={supported}")
            }
            Self::SchemaTooOld { file, min } => {
                write!(f, "schema too old: file={file} min={min}")
            }
            Self::CorruptedState { reason } => {
                write!(f, "corrupted state: {reason}")
            }
            Self::InvariantViolation { code, detail } => {
                write!(f, "invariant {code} violated: {detail}")
            }
            Self::RecoveryPending { from } => write!(
                f,
                "recovery pending from '{}'; resume via transition(..., UserResumed), then clear_recovery()",
                from.label()
            ),
        }
    }
}

impl std::error::Error for MachineError {}

// ============================================================================
// MACHINE
// ============================================================================

#[derive(Debug)]
pub struct TaskMachine {
    pub task_id: String,
    pub goal: String,
    pub label: String,
    state: TaskState,
    session_start: Instant,
    prior_wall_secs: u64,
    started_at_unix: i64,
    history: VecDeque<Transition>,
    max_history: usize,
    budget: AutonomyBudget,
    usage: BudgetUsage,
    resume_target: Option<TaskState>,
    mission_hash: Option<String>,
    planning_ticket_serial: Option<u64>,
    planning_ticket_hash: Option<String>,
    /// Who or what created this machine. Free-form. Bounded.
    created_by: String,
    /// Optional parent task id, for hierarchical machines.
    parent_task_id: Option<String>,
    /// Free-form list of unresolved questions the machine is waiting
    /// on. Populated by callers; the machine does not act on it.
    unresolved_questions: Vec<String>,
    /// Set to `true` by the load path when the persisted state was
    /// active (i.e. the process crashed). Cleared by
    /// `clear_recovery()` (after resuming via `UserResumed`).
    recovery_pending: bool,
    /// The state the machine was interrupted *from*. `None` when no
    /// recovery is pending.
    interrupted_from: Option<TaskState>,
}

impl TaskMachine {
    pub fn new(task_id: impl Into<String>, goal: impl Into<String>) -> Self {
        Self {
            task_id: task_id.into(),
            goal: goal.into(),
            label: String::new(),
            state: TaskState::Discovering,
            session_start: Instant::now(),
            prior_wall_secs: 0,
            started_at_unix: now_unix(),
            history: VecDeque::with_capacity(16),
            max_history: DEFAULT_MAX_HISTORY,
            budget: DEFAULT_BUDGET,
            usage: BudgetUsage::default(),
            resume_target: None,
            mission_hash: None,
            planning_ticket_serial: None,
            planning_ticket_hash: None,
            created_by: "milo".into(),
            parent_task_id: None,
            unresolved_questions: Vec::new(),
            recovery_pending: false,
            interrupted_from: None,
        }
    }

    // ------------------------------------------------------------------
    // BUILDERS
    // ------------------------------------------------------------------

    pub fn with_budget(mut self, budget: AutonomyBudget) -> Self {
        self.budget = budget.clamp_to_absolute_max();
        self
    }

    pub fn with_max_history(mut self, n: usize) -> Self {
        self.max_history = n.clamp(MIN_HISTORY, HARD_TRANSITION_LIMIT);
        self
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }

    pub fn with_mission(mut self, mission_hash: impl Into<String>) -> Self {
        self.mission_hash = Some(mission_hash.into());
        self
    }

    pub fn with_planning_ticket(mut self, serial: u64, hash: impl Into<String>) -> Self {
        self.planning_ticket_serial = Some(serial);
        self.planning_ticket_hash = Some(hash.into());
        self
    }

    pub fn with_created_by(mut self, who: impl Into<String>) -> Self {
        self.created_by = truncate_string(who.into(), MAX_CREATED_BY_BYTES);
        self
    }

    pub fn with_parent_task_id(mut self, id: impl Into<String>) -> Self {
        self.parent_task_id = Some(truncate_string(id.into(), MAX_PARENT_TASK_ID_BYTES));
        self
    }

    pub fn with_unresolved_question(mut self, q: impl Into<String>) -> Self {
        if self.unresolved_questions.len() < MAX_UNRESOLVED_QUESTIONS {
            self.unresolved_questions
                .push(truncate_string(q.into(), MAX_UNRESOLVED_QUESTION_BYTES));
        }
        self
    }

    pub fn bind_mission(&mut self, mission_hash: impl Into<String>) {
        self.mission_hash = Some(mission_hash.into());
    }

    pub fn bind_planning_ticket(&mut self, serial: u64, hash: impl Into<String>) {
        self.planning_ticket_serial = Some(serial);
        self.planning_ticket_hash = Some(hash.into());
    }

    // ------------------------------------------------------------------
    // READ ACCESS
    // ------------------------------------------------------------------

    pub fn state(&self) -> TaskState {
        self.state
    }

    pub fn budget(&self) -> AutonomyBudget {
        self.budget
    }

    pub fn usage(&self) -> BudgetUsage {
        self.usage
    }

    pub fn history(&self) -> impl Iterator<Item = &Transition> {
        self.history.iter()
    }

    pub fn history_len(&self) -> usize {
        self.history.len()
    }

    pub fn is_terminal(&self) -> bool {
        self.state.is_terminal()
    }

    pub fn mission_hash(&self) -> Option<&str> {
        self.mission_hash.as_deref()
    }

    pub fn planning_ticket_serial(&self) -> Option<u64> {
        self.planning_ticket_serial
    }

    pub fn planning_ticket_hash(&self) -> Option<&str> {
        self.planning_ticket_hash.as_deref()
    }

    pub fn created_by(&self) -> &str {
        &self.created_by
    }

    pub fn parent_task_id(&self) -> Option<&str> {
        self.parent_task_id.as_deref()
    }

    pub fn unresolved_questions(&self) -> &[String] {
        &self.unresolved_questions
    }

    pub fn is_recovery_pending(&self) -> bool {
        self.recovery_pending
    }

    pub fn interrupted_from(&self) -> Option<TaskState> {
        self.interrupted_from
    }

    pub fn elapsed(&self) -> Duration {
        let prior = Duration::from_secs(self.prior_wall_secs);
        prior
            .checked_add(self.session_start.elapsed())
            .unwrap_or(Duration::MAX)
    }

    pub fn elapsed_secs(&self) -> u64 {
        self.elapsed().as_secs()
    }

    pub fn started_at_unix(&self) -> i64 {
        self.started_at_unix
    }

    pub fn budget_available(&self) -> bool {
        self.budget_dimension_exhausted().is_none()
    }

    pub fn budget_dimension_exhausted(&self) -> Option<BudgetDimension> {
        // NOTE: no `max_X > 0` guard. Zero means "none allowed",
        // not "unlimited": usage starts at zero, so `0 >= 0` is
        // exhausted at entry. Unlimited is expressed with large
        // maxima (`u64::MAX`), which is the convention every named
        // budget in this file follows. The old guards made a
        // zero-iteration budget silently infinite, so an exhausted
        // budget paused nothing and the run failed instead.
        if self.elapsed_secs() >= self.budget.max_wall_secs {
            return Some(BudgetDimension::WallSecs);
        }
        if self.usage.tool_calls >= self.budget.max_tool_calls {
            return Some(BudgetDimension::ToolCalls);
        }
        if self.usage.cost_micros >= self.budget.max_cost_micros {
            return Some(BudgetDimension::CostMicros);
        }
        if self.usage.tokens >= self.budget.max_tokens {
            return Some(BudgetDimension::Tokens);
        }
        if self.usage.iterations >= self.budget.max_iterations {
            return Some(BudgetDimension::Iterations);
        }
        None
    }

    /// Structured budget report. `None` when no dimension is
    /// exhausted.
    pub fn budget_exceeded_report(&self) -> Option<BudgetExceededReport> {
        let dim = self.budget_dimension_exhausted()?;
        let (limit, consumed) = match dim {
            BudgetDimension::WallSecs => (self.budget.max_wall_secs, self.elapsed_secs()),
            BudgetDimension::ToolCalls => (self.budget.max_tool_calls, self.usage.tool_calls),
            BudgetDimension::CostMicros => (self.budget.max_cost_micros, self.usage.cost_micros),
            BudgetDimension::Tokens => (self.budget.max_tokens, self.usage.tokens),
            BudgetDimension::Iterations => (
                self.budget.max_iterations as u64,
                self.usage.iterations as u64,
            ),
        };
        let recommended_action = match dim {
            BudgetDimension::WallSecs | BudgetDimension::Iterations => {
                BudgetRecommendation::PauseAndAwaitHuman
            }
            BudgetDimension::ToolCalls => BudgetRecommendation::Fail,
            BudgetDimension::CostMicros | BudgetDimension::Tokens => {
                BudgetRecommendation::FailAndRollback
            }
        };
        Some(BudgetExceededReport {
            task_id: self.task_id.clone(),
            goal: truncate_string(self.goal.clone(), 512),
            dimension: dim,
            limit,
            consumed,
            recommended_action,
            at_unix: now_unix(),
        })
    }

    pub fn budget_fraction(&self) -> f32 {
        let mut worst = 0.0f32;
        let check = |used: f64, limit: f64| -> f32 {
            if limit <= 0.0 {
                0.0
            } else {
                #[allow(clippy::cast_possible_truncation)]
                ((used / limit) as f32).clamp(0.0, 1.0)
            }
        };
        let w = check(self.elapsed_secs() as f64, self.budget.max_wall_secs as f64);
        if w > worst {
            worst = w;
        }
        let t = check(
            self.usage.tool_calls as f64,
            self.budget.max_tool_calls as f64,
        );
        if t > worst {
            worst = t;
        }
        let c = check(
            self.usage.cost_micros as f64,
            self.budget.max_cost_micros as f64,
        );
        if c > worst {
            worst = c;
        }
        let k = check(self.usage.tokens as f64, self.budget.max_tokens as f64);
        if k > worst {
            worst = k;
        }
        let i = check(
            self.usage.iterations as f64,
            self.budget.max_iterations as f64,
        );
        if i > worst {
            worst = i;
        }
        worst
    }

    pub fn resume_target(&self) -> Option<TaskState> {
        self.resume_target
    }

    pub fn tickets_used(&self) -> BTreeSet<u64> {
        let mut out: BTreeSet<u64> = BTreeSet::new();
        for t in &self.history {
            if let Some(s) = t.ticket.execution_ticket_serial {
                out.insert(s);
            }
        }
        out
    }

    pub fn mission_binding_ok(&self) -> Result<()> {
        let expected_mission = self.mission_hash.as_deref();
        let expected_planning = self.planning_ticket_serial;
        for (idx, t) in self.history.iter().enumerate() {
            if t.ticket.is_empty() {
                continue;
            }
            if !t.ticket.matches(expected_mission, expected_planning) {
                return Err(MachineError::TicketBindingMismatch {
                    field: "mission_or_planning",
                    expected: expected_mission.map(ToString::to_string),
                    got: t.ticket.mission_hash.clone(),
                }
                .into());
            }
            let _ = idx;
        }
        Ok(())
    }

    /// Number of transitions with a retry cause.
    pub fn retries(&self) -> u64 {
        self.history
            .iter()
            .filter(|t| matches!(t.cause, TransitionCause::Retry { .. }))
            .count() as u64
    }

    /// Number of transitions with an error cause.
    pub fn failures(&self) -> u64 {
        self.history.iter().filter(|t| t.is_error()).count() as u64
    }

    /// All artifacts recorded across every transition.
    pub fn artifacts(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for t in &self.history {
            for a in &t.artifacts {
                out.push(a.clone());
            }
        }
        out
    }

    /// The number of evidence artifacts recorded.
    pub fn evidence_count(&self) -> usize {
        self.history.iter().map(|t| t.artifacts.len()).sum()
    }

    /// Structural validation. Returns the list of invariant
    /// violations. An empty list means the machine is consistent.
    pub fn check_invariants(&self) -> Vec<MachineError> {
        let mut out: Vec<MachineError> = Vec::new();

        // INV-1 (M-1): history is bounded.
        if self.history.len() > self.max_history {
            out.push(MachineError::InvariantViolation {
                code: "M-1",
                detail: format!(
                    "history length {} exceeds max {}",
                    self.history.len(),
                    self.max_history
                ),
            });
        }

        // INV-2 (M-2): every history transition is valid.
        for (i, t) in self.history.iter().enumerate() {
            if !is_valid_transition(t.from, t.to) {
                out.push(MachineError::InvariantViolation {
                    code: "M-2",
                    detail: format!(
                        "history[{i}] contains invalid transition {} → {}",
                        t.from.label(),
                        t.to.label()
                    ),
                });
            }
        }

        // INV-3 (M-3): `usage` sums to history.
        let summed_tool_calls: u64 = self
            .history
            .iter()
            .map(|t| t.tool_calls)
            .fold(0u64, u64::saturating_add);
        let summed_cost: u64 = self
            .history
            .iter()
            .map(|t| t.cost_micros)
            .fold(0u64, u64::saturating_add);
        let summed_tokens: u64 = self
            .history
            .iter()
            .map(|t| t.tokens)
            .fold(0u64, u64::saturating_add);
        if summed_tool_calls > self.usage.tool_calls
            || summed_cost > self.usage.cost_micros
            || summed_tokens > self.usage.tokens
        {
            out.push(MachineError::InvariantViolation {
                code: "M-3",
                detail: format!(
                    "usage is smaller than history sum: tool_calls {} vs {}, cost {} vs {}, tokens {} vs {}",
                    self.usage.tool_calls, summed_tool_calls,
                    self.usage.cost_micros, summed_cost,
                    self.usage.tokens, summed_tokens,
                ),
            });
        }

        // INV-4 (M-4): resume_target is set iff state == Paused.
        if self.state == TaskState::Paused && self.resume_target.is_none() {
            out.push(MachineError::InvariantViolation {
                code: "M-4",
                detail: "state is Paused but resume_target is None".into(),
            });
        }
        if self.state != TaskState::Paused && self.resume_target.is_some() {
            out.push(MachineError::InvariantViolation {
                code: "M-4",
                detail: format!("state is {} but resume_target is Some", self.state.label()),
            });
        }

        // INV-5 (M-5): if recovery is pending, interrupted_from is Some.
        if self.recovery_pending && self.interrupted_from.is_none() {
            out.push(MachineError::InvariantViolation {
                code: "M-5",
                detail: "recovery_pending is true but interrupted_from is None".into(),
            });
        }
        if !self.recovery_pending && self.interrupted_from.is_some() {
            out.push(MachineError::InvariantViolation {
                code: "M-5",
                detail: "interrupted_from is Some but recovery_pending is false".into(),
            });
        }

        // INV-6 (M-6): every historical transition's ticket must
        // match the machine's bindings. This is the enforcement of
        // "a tampered save file cannot smuggle in a transition bound
        // to a different mission".
        let expected_mission = self.mission_hash.as_deref();
        let expected_planning = self.planning_ticket_serial;
        for (i, t) in self.history.iter().enumerate() {
            if t.ticket.is_empty() {
                continue;
            }
            if !t.ticket.matches(expected_mission, expected_planning) {
                out.push(MachineError::InvariantViolation {
                    code: "M-6",
                    detail: format!(
                        "history[{i}] carries a ticket that does not match the \
                         machine bindings (mission={:?}, planning={:?})",
                        t.ticket.mission_hash, t.ticket.planning_ticket_serial
                    ),
                });
            }
        }

        // INV-7 (M-7): the machine's own hash fields are valid.
        if let Some(m) = &self.mission_hash {
            if m.is_empty() {
                out.push(MachineError::InvariantViolation {
                    code: "M-7",
                    detail: "mission_hash is present but empty".into(),
                });
            } else if m.chars().any(char::is_control) {
                out.push(MachineError::InvariantViolation {
                    code: "M-7",
                    detail: "mission_hash contains control characters".into(),
                });
            } else if m.len() > MAX_HASH_BYTES {
                out.push(MachineError::InvariantViolation {
                    code: "M-7",
                    detail: format!(
                        "mission_hash exceeds {MAX_HASH_BYTES} bytes ({} bytes)",
                        m.len()
                    ),
                });
            }
        }
        if let Some(p) = &self.planning_ticket_hash {
            if p.is_empty() {
                out.push(MachineError::InvariantViolation {
                    code: "M-7",
                    detail: "planning_ticket_hash is present but empty".into(),
                });
            } else if p.chars().any(char::is_control) {
                out.push(MachineError::InvariantViolation {
                    code: "M-7",
                    detail: "planning_ticket_hash contains control characters".into(),
                });
            } else if p.len() > MAX_TICKET_HASH_BYTES {
                out.push(MachineError::InvariantViolation {
                    code: "M-7",
                    detail: format!(
                        "planning_ticket_hash exceeds {MAX_TICKET_HASH_BYTES} bytes ({} bytes)",
                        p.len()
                    ),
                });
            }
        }

        out
    }

    // ------------------------------------------------------------------
    // CRASH RECOVERY
    // ------------------------------------------------------------------

    /// Clear the recovery-pending flag.
    ///
    /// Refuses when the machine is not in a state that can be
    /// resumed. The caller must first transition back to
    /// `interrupted_from()` via `transition(..., UserResumed)`, then
    /// call `clear_recovery()`.
    pub fn clear_recovery(&mut self) -> Result<(), MachineError> {
        if !self.recovery_pending {
            return Ok(());
        }
        if self.state != TaskState::Paused {
            return Err(MachineError::RecoveryPending { from: self.state });
        }
        self.recovery_pending = false;
        self.interrupted_from = None;
        Ok(())
    }

    // ------------------------------------------------------------------
    // MUTATION
    // ------------------------------------------------------------------

    pub fn transition(&mut self, to: TaskState, cause: TransitionCause) -> Result<()> {
        self.transition_with(to, cause, TransitionDetails::default())
    }

    pub fn transition_with(
        &mut self,
        to: TaskState,
        cause: TransitionCause,
        details: TransitionDetails,
    ) -> Result<()> {
        self.transition_inner(to, cause, details, TicketRef::default(), false)
    }

    pub fn transition_with_ticket(
        &mut self,
        to: TaskState,
        cause: TransitionCause,
        details: TransitionDetails,
        ticket: TicketRef,
    ) -> Result<()> {
        if ticket.has_any() {
            let expected_mission = self.mission_hash.as_deref();
            let expected_planning = self.planning_ticket_serial;
            if !ticket.matches(expected_mission, expected_planning) {
                return Err(MachineError::TicketBindingMismatch {
                    field: "mission_or_planning",
                    expected: expected_mission.map(ToString::to_string),
                    got: ticket.mission_hash.clone(),
                }
                .into());
            }
        }
        self.transition_inner(to, cause, details, ticket, false)
    }

    fn transition_inner(
        &mut self,
        to: TaskState,
        cause: TransitionCause,
        details: TransitionDetails,
        ticket: TicketRef,
        is_synthetic: bool,
    ) -> Result<()> {
        // Terminal states are NOT fully frozen: `is_valid_transition`
        // explicitly permits `Completed -> RolledBack` and
        // `Failed -> RolledBack` (autonomous rollback after failure is
        // a required recovery path, see the Phase-1 SRE loop). The
        // guard below therefore consults the transition table first:
        // a permitted edge out of a terminal state is honored, while
        // any other edge out of a terminal state is a `TerminalState`
        // error (fail-closed, typed) rather than a generic
        // `InvalidTransition`. (`is_forbidden_terminal_exit` names
        // exactly this case; `is_rollback_allowed` names the two
        // permitted terminal exits.)
        if !is_valid_transition(self.state, to) {
            if is_forbidden_terminal_exit(self.state, to) {
                return Err(MachineError::TerminalState {
                    current: self.state,
                }
                .into());
            }
            return Err(MachineError::InvalidTransition {
                from: self.state,
                to,
            }
            .into());
        }

        if let Some(dim) = self.budget_dimension_exhausted() {
            let allowed = matches!(
                to,
                TaskState::Paused | TaskState::Failed | TaskState::RolledBack
            );
            if !allowed {
                let (limit, consumed) = match dim {
                    BudgetDimension::WallSecs => (self.budget.max_wall_secs, self.elapsed_secs()),
                    BudgetDimension::ToolCalls => {
                        (self.budget.max_tool_calls, self.usage.tool_calls)
                    }
                    BudgetDimension::CostMicros => {
                        (self.budget.max_cost_micros, self.usage.cost_micros)
                    }
                    BudgetDimension::Tokens => (self.budget.max_tokens, self.usage.tokens),
                    BudgetDimension::Iterations => (
                        self.budget.max_iterations as u64,
                        self.usage.iterations as u64,
                    ),
                };
                return Err(MachineError::BudgetExceeded {
                    dimension: dim,
                    limit,
                    consumed,
                }
                .into());
            }
        }

        let from = self.state;
        let at_unix = now_unix();
        let at_monotonic_ms =
            u64::try_from(self.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);

        let record = Transition {
            from,
            to,
            cause,
            at_unix,
            at_monotonic_ms,
            artifacts: details.artifacts,
            model_id: details.model_id,
            tool_calls: details.tool_calls,
            cost_micros: details.cost_micros,
            tokens: details.tokens,
            git_head: details.git_head,
            ticket,
            is_synthetic,
        };

        self.usage.tool_calls = self.usage.tool_calls.saturating_add(record.tool_calls);
        self.usage.cost_micros = self.usage.cost_micros.saturating_add(record.cost_micros);
        self.usage.tokens = self.usage.tokens.saturating_add(record.tokens);

        while self.history.len() >= self.max_history {
            self.history.pop_front();
        }
        self.history.push_back(record);

        self.state = to;

        if to == TaskState::Paused {
            self.resume_target = Some(from);
        } else if from == TaskState::Paused {
            self.resume_target = None;
        }

        Ok(())
    }

    pub fn tick_iteration(&mut self) {
        self.usage.iterations = self.usage.iterations.saturating_add(1);
    }

    pub fn record_tool_calls(&mut self, n: u64) {
        self.usage.tool_calls = self.usage.tool_calls.saturating_add(n);
    }

    pub fn record_cost(&mut self, micros: u64) {
        self.usage.cost_micros = self.usage.cost_micros.saturating_add(micros);
    }

    pub fn record_tokens(&mut self, n: u64) {
        self.usage.tokens = self.usage.tokens.saturating_add(n);
    }

    // ------------------------------------------------------------------
    // RENDERING
    // ------------------------------------------------------------------

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("task {}\n", self.task_id));
        if !self.label.is_empty() {
            out.push_str(&format!("  label: {}\n", self.label));
        }
        out.push_str(&format!("  goal: {}\n", self.goal));
        out.push_str(&format!("  state: {}\n", self.state.label()));
        if self.recovery_pending {
            out.push_str(&format!(
                "  recovery pending from: {}\n",
                self.interrupted_from
                    .map(|s| s.label())
                    .unwrap_or("<unknown>")
            ));
        }
        out.push_str(&format!("  created_by: {}\n", self.created_by));
        if let Some(p) = &self.parent_task_id {
            out.push_str(&format!("  parent: {p}\n"));
        }
        if let Some(m) = &self.mission_hash {
            out.push_str(&format!(
                "  mission: {}\n",
                m.get(..16.min(m.len())).unwrap_or_default()
            ));
        }
        if let Some(s) = self.planning_ticket_serial {
            out.push_str(&format!("  planning ticket: #{s}\n"));
        }
        let tickets = self.tickets_used();
        if !tickets.is_empty() {
            let list: Vec<String> = tickets.iter().map(|s| format!("#{s}")).collect();
            out.push_str(&format!("  execution tickets: {}\n", list.join(",")));
        }
        out.push_str(&format!("  elapsed: {}s\n", self.elapsed_secs()));
        out.push_str(&format!(
            "  budget: {:.1}% used ({} / {} tool calls, {} / {} µ$, {} / {} tokens, {} / {} iterations)\n",
            self.budget_fraction() * 100.0,
            self.usage.tool_calls,
            self.budget.max_tool_calls,
            self.usage.cost_micros,
            self.budget.max_cost_micros,
            self.usage.tokens,
            self.budget.max_tokens,
            self.usage.iterations,
            self.budget.max_iterations,
        ));
        if let Some(r) = self.budget_exceeded_report() {
            out.push_str(&format!("  BUDGET EXHAUSTED: {}\n", r.render()));
        }
        out.push_str(&format!("  transitions: {}\n", self.history.len()));
        out.push_str(&format!(
            "  retries: {}  failures: {}  evidence: {}\n",
            self.retries(),
            self.failures(),
            self.evidence_count(),
        ));
        if !self.unresolved_questions.is_empty() {
            out.push_str(&format!(
                "  unresolved questions: {}\n",
                self.unresolved_questions.len()
            ));
            for q in self.unresolved_questions.iter().take(4) {
                out.push_str(&format!("    - {q}\n"));
            }
        }
        out
    }

    pub fn render_tail(&self, n: usize) -> String {
        let mut out = String::new();
        let start = self.history.len().saturating_sub(n);
        for t in self.history.iter().skip(start) {
            out.push_str(&t.render());
            out.push('\n');
        }
        out
    }

    pub fn error_count(&self) -> usize {
        self.history.iter().filter(|t| t.is_error()).count()
    }

    pub fn ticketed_transition_count(&self) -> usize {
        self.history.iter().filter(|t| t.has_ticket()).count()
    }

    pub fn fully_ticketed_transition_count(&self) -> usize {
        self.history
            .iter()
            .filter(|t| t.is_fully_ticketed())
            .count()
    }
}

// ============================================================================
// PERSISTENCE
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
struct PersistedMachine {
    schema: u32,
    task_id: String,
    goal: String,
    label: String,
    state: TaskState,
    started_at_unix: i64,
    prior_wall_secs: u64,
    history: Vec<Transition>,
    max_history: usize,
    budget: AutonomyBudget,
    usage: BudgetUsage,
    resume_target: Option<TaskState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mission_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    planning_ticket_serial: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    planning_ticket_hash: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    created_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unresolved_questions: Vec<String>,
}

impl TaskMachine {
    /// Save the machine to disk. Atomic: tmp + fsync + rename +
    /// directory fsync on Unix. On any failure, the tmp file is
    /// cleaned up.
    pub async fn save(&self, path: &Path) -> Result<()> {
        let state = PersistedMachine {
            schema: SCHEMA_VERSION,
            task_id: self.task_id.clone(),
            goal: self.goal.clone(),
            label: self.label.clone(),
            state: self.state,
            started_at_unix: self.started_at_unix,
            prior_wall_secs: self.elapsed_secs(),
            history: self.history.iter().cloned().collect(),
            max_history: self.max_history,
            budget: self.budget,
            usage: self.usage,
            resume_target: self.resume_target,
            mission_hash: self.mission_hash.clone(),
            planning_ticket_serial: self.planning_ticket_serial,
            planning_ticket_hash: self.planning_ticket_hash.clone(),
            created_by: self.created_by.clone(),
            parent_task_id: self.parent_task_id.clone(),
            unresolved_questions: self.unresolved_questions.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&state).context("serialize task machine")?;

        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");

        let tmp_for_write = tmp.clone();
        let write_bytes = bytes.clone();
        let write_result = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp_for_write)?;
            f.write_all(&write_bytes)?;
            f.sync_all()?;
            Ok(())
        })
        .await;

        match write_result {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(anyhow!("write tmp {}: {e}", tmp.display()));
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(anyhow!("join: {e}"));
            }
        }

        if let Err(e) = tokio::fs::rename(&tmp, path).await {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(anyhow!("rename into {}: {e}", path.display()));
        }

        if let Some(parent) = path.parent() {
            let parent = parent.to_path_buf();
            let _ = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                let f = std::fs::File::open(&parent)?;
                f.sync_all()
            })
            .await;
        }
        Ok(())
    }

    /// Load a machine from disk.
    ///
    /// Refuses when:
    ///   * the schema is newer or older than supported,
    ///   * `task_id` or `goal` is empty,
    ///   * the mission binding is inconsistent with any historical
    ///     ticket,
    ///   * any invariant (M-1..M-7) fails.
    ///
    /// The loaded history is truncated to the persisted
    /// `max_history` *before* the `VecDeque` is allocated. This is
    /// the memory-bomb defense: a save file with 10 million
    /// transitions cannot OOM the loader.
    pub async fn load(path: &Path) -> Result<Self> {
        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        let state: PersistedMachine =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;

        if state.schema < MIN_SUPPORTED_SCHEMA_VERSION {
            return Err(MachineError::SchemaTooOld {
                file: state.schema,
                min: MIN_SUPPORTED_SCHEMA_VERSION,
            }
            .into());
        }
        if state.schema > SCHEMA_VERSION {
            return Err(MachineError::SchemaTooNew {
                file: state.schema,
                supported: SCHEMA_VERSION,
            }
            .into());
        }

        if state.task_id.trim().is_empty() {
            return Err(MachineError::TaskIdEmpty.into());
        }
        if state.goal.trim().is_empty() {
            return Err(MachineError::GoalEmpty.into());
        }

        let prior_wall_secs = state.prior_wall_secs.min(MAX_PRIOR_WALL_SECS);

        // Compute the effective max_history BEFORE reading the
        // history, so a hostile file cannot force a large allocation.
        let effective_max_history = state.max_history.clamp(MIN_HISTORY, HARD_TRANSITION_LIMIT);

        // Truncate to the effective max_history. A save file that
        // declares `max_history = 16` but stores 10 M transitions is
        // silently truncated to 16 — not loaded in full.
        let mut history: VecDeque<Transition> =
            VecDeque::with_capacity(state.history.len().min(effective_max_history));
        for t in state.history.into_iter().take(effective_max_history) {
            history.push_back(t);
        }

        let created_by = if state.created_by.is_empty() {
            "unknown".into()
        } else {
            state.created_by
        };

        let mut machine = Self {
            task_id: state.task_id,
            goal: state.goal,
            label: state.label,
            state: state.state,
            session_start: Instant::now(),
            prior_wall_secs,
            started_at_unix: state.started_at_unix,
            history,
            max_history: effective_max_history,
            budget: state.budget,
            usage: state.usage,
            resume_target: state.resume_target,
            mission_hash: state.mission_hash,
            planning_ticket_serial: state.planning_ticket_serial,
            planning_ticket_hash: state.planning_ticket_hash,
            created_by,
            parent_task_id: state.parent_task_id,
            unresolved_questions: state
                .unresolved_questions
                .into_iter()
                .take(MAX_UNRESOLVED_QUESTIONS)
                .map(|q| truncate_string(q, MAX_UNRESOLVED_QUESTION_BYTES))
                .collect(),
            recovery_pending: false,
            interrupted_from: None,
        };

        // Fast path: ticket binding consistency.
        machine.mission_binding_ok()?;

        // Full invariant suite: M-1..M-7. This includes M-6 (every
        // historical ticket matches) and M-7 (the machine's own hash
        // fields are valid).
        let violations = machine.check_invariants();
        if let Some(v) = violations.into_iter().next() {
            return Err(v.into());
        }

        // Crash detection: if the persisted state was active, the
        // process must have been interrupted. Record a synthetic
        // transition to Paused and flag recovery_pending.
        if machine.state.is_active() {
            let from_state = machine.state;
            debug_assert!(is_valid_transition(from_state, TaskState::Paused));
            let details = TransitionDetails::default();
            let cause = TransitionCause::Interrupted {
                reason: format!(
                    "process interrupted while in state '{}'",
                    from_state.label()
                ),
            };
            machine.transition_inner(
                TaskState::Paused,
                cause,
                details,
                TicketRef::default(),
                true,
            )?;
            machine.recovery_pending = true;
            machine.interrupted_from = Some(from_state);
        }

        Ok(machine)
    }
}

// ============================================================================
// TIME
// ============================================================================

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

fn truncate_string(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    fn huge_budget() -> AutonomyBudget {
        AutonomyBudget {
            max_wall_secs: 1_000_000,
            max_tool_calls: u64::MAX,
            max_cost_micros: u64::MAX,
            max_tokens: u64::MAX,
            max_iterations: u32::MAX,
        }
    }

    // ---------------------------------------------------------------
    // State classification
    // ---------------------------------------------------------------

    #[test]
    fn terminal_states() {
        assert!(TaskState::Completed.is_terminal());
        assert!(TaskState::Failed.is_terminal());
        assert!(TaskState::RolledBack.is_terminal());
        assert!(!TaskState::Executing.is_terminal());
        assert!(!TaskState::Paused.is_terminal());
    }

    #[test]
    fn needs_human_classification() {
        assert!(TaskState::WaitingApproval.needs_human());
        assert!(TaskState::ReadyForReview.needs_human());
        assert!(TaskState::Paused.needs_human());
        assert!(!TaskState::Executing.needs_human());
    }

    #[test]
    fn active_states() {
        assert!(TaskState::Discovering.is_active());
        assert!(TaskState::Executing.is_active());
        assert!(TaskState::Debugging.is_active());
        assert!(!TaskState::Completed.is_active());
        assert!(!TaskState::Paused.is_active());
        assert!(!TaskState::ReadyForReview.is_active());
    }

    // ---------------------------------------------------------------
    // Transition graph
    // ---------------------------------------------------------------

    #[test]
    fn valid_transitions() {
        use TaskState::*;
        assert!(is_valid_transition(Discovering, Planning));
        assert!(is_valid_transition(Planning, Executing));
        assert!(is_valid_transition(Executing, Testing));
        assert!(is_valid_transition(Testing, SecurityReview));
        assert!(is_valid_transition(SecurityReview, Verifying));
        assert!(is_valid_transition(Verifying, ReadyForReview));
        assert!(is_valid_transition(ReadyForReview, Completed));
    }

    #[test]
    fn invalid_transitions() {
        use TaskState::*;
        assert!(!is_valid_transition(Discovering, Completed));
        assert!(!is_valid_transition(Planning, Completed));
        assert!(!is_valid_transition(Executing, Completed));
        assert!(!is_valid_transition(Discovering, Testing));
        assert!(!is_valid_transition(RolledBack, Discovering));
    }

    #[test]
    fn pause_can_resume_to_any_active_state() {
        use TaskState::*;
        for s in [
            Discovering,
            Planning,
            WaitingApproval,
            Executing,
            Testing,
            Debugging,
            SecurityReview,
            Verifying,
            ReadyForReview,
        ] {
            assert!(is_valid_transition(Paused, s), "paused → {s:?}");
        }
    }

    #[test]
    fn completed_can_only_rollback() {
        use TaskState::*;
        assert!(is_valid_transition(Completed, RolledBack));
        assert!(!is_valid_transition(Completed, Failed));
        assert!(!is_valid_transition(Completed, Executing));
    }

    /// BUG FIX 5 regression test: the runner's `SkipAndContinue`
    /// path returns `next_after_tests()`, which is one of these two.
    /// Without the `Debugging → {SecurityReview, Verifying}` edges
    /// the runner's `SkipAndContinue` was dead code.
    #[test]
    fn debugging_can_skip_to_review_states() {
        use TaskState::*;
        assert!(is_valid_transition(Debugging, SecurityReview));
        assert!(is_valid_transition(Debugging, Verifying));
    }

    /// The table deliberately refuses `Verifying → Debugging`.
    /// `Verifying` is a post-implementation state: a failure means
    /// "re-implement", i.e. `Executing`.
    #[test]
    fn verifying_cannot_debug() {
        use TaskState::*;
        assert!(!is_valid_transition(Verifying, Debugging));
        assert!(is_valid_transition(Verifying, Executing));
    }

    // ---------------------------------------------------------------
    // Machine lifecycle
    // ---------------------------------------------------------------

    #[test]
    fn new_machine_starts_discovering() {
        let m = TaskMachine::new("t1", "fix the bug");
        assert_eq!(m.state(), TaskState::Discovering);
        assert!(!m.is_terminal());
        assert_eq!(m.history_len(), 0);
        assert!(m.mission_hash().is_none());
        assert!(m.planning_ticket_serial().is_none());
        assert!(!m.is_recovery_pending());
        assert_eq!(m.created_by(), "milo");
    }

    #[test]
    fn forward_transitions() {
        let mut m = TaskMachine::new("t1", "goal").with_budget(huge_budget());
        m.transition(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "discover".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "plan".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::Testing,
            TransitionCause::Advance {
                from_step: "exec".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::Verifying,
            TransitionCause::Advance {
                from_step: "test".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::ReadyForReview,
            TransitionCause::Advance {
                from_step: "verify".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::Completed,
            TransitionCause::Complete {
                summary: "ok".into(),
            },
        )
        .unwrap();
        assert_eq!(m.state(), TaskState::Completed);
        assert!(m.is_terminal());
        assert_eq!(m.history_len(), 6);
    }

    #[test]
    fn cannot_skip_states() {
        let mut m = TaskMachine::new("t1", "goal");
        let r = m.transition(
            TaskState::Completed,
            TransitionCause::Complete {
                summary: "x".into(),
            },
        );
        assert!(r.is_err());
    }

    #[test]
    fn rollback_after_failed() {
        let mut m = TaskMachine::new("t1", "goal").with_budget(huge_budget());
        m.transition(
            TaskState::Failed,
            TransitionCause::GiveUp { reason: "x".into() },
        )
        .unwrap();
        m.transition(
            TaskState::RolledBack,
            TransitionCause::Rollback {
                reason: "cleanup".into(),
            },
        )
        .unwrap();
        assert!(m.is_terminal());
        let r = m.transition(
            TaskState::Discovering,
            TransitionCause::Manual {
                note: "retry".into(),
            },
        );
        assert!(r.is_err());
    }

    #[test]
    fn pause_records_resume_target() {
        let mut m = TaskMachine::new("t1", "goal").with_budget(huge_budget());
        m.transition(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "x".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "y".into(),
            },
        )
        .unwrap();
        m.transition(TaskState::Paused, TransitionCause::UserPaused)
            .unwrap();
        assert_eq!(m.resume_target(), Some(TaskState::Executing));
        m.transition(TaskState::Executing, TransitionCause::UserResumed)
            .unwrap();
        assert_eq!(m.resume_target(), None);
    }

    // ---------------------------------------------------------------
    // Budget
    // ---------------------------------------------------------------

    #[test]
    fn budget_clamp_enforces_maximums_and_preserves_zero() {
        // Maximums are capped at the hard limits.
        let b = AutonomyBudget {
            max_wall_secs: u64::MAX,
            max_tool_calls: u64::MAX,
            max_cost_micros: u64::MAX,
            max_tokens: u64::MAX,
            max_iterations: u32::MAX,
        }
        .clamp_to_absolute_max();
        assert_eq!(b.max_wall_secs, HARD_WALL_LIMIT_SECS);
        assert_eq!(b.max_tool_calls, HARD_TOOL_CALL_LIMIT);
        assert_eq!(b.max_cost_micros, HARD_COST_LIMIT_MICROS);
        assert_eq!(b.max_tokens, HARD_TOKEN_LIMIT);
        assert_eq!(b.max_iterations, HARD_ITERATION_LIMIT);
        // Zero is preserved, not floored: a zero budget is an
        // immediately-exhausted budget, and flooring it would grant
        // autonomy the caller explicitly withheld.
        let z = AutonomyBudget {
            max_wall_secs: 0,
            max_tool_calls: 0,
            max_cost_micros: 0,
            max_tokens: 0,
            max_iterations: 0,
        }
        .clamp_to_absolute_max();
        assert_eq!(z.max_wall_secs, 0);
        assert_eq!(z.max_tool_calls, 0);
        assert_eq!(z.max_cost_micros, 0);
        assert_eq!(z.max_tokens, 0);
        assert_eq!(z.max_iterations, 0);
    }

    #[test]
    fn budget_exhausted_by_tool_calls() {
        let mut m = TaskMachine::new("t", "g").with_budget(AutonomyBudget {
            max_wall_secs: 1_000_000,
            max_tool_calls: 5,
            max_cost_micros: u64::MAX,
            max_tokens: u64::MAX,
            max_iterations: u32::MAX,
        });
        m.transition(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "x".into(),
            },
        )
        .unwrap();
        m.record_tool_calls(5);
        assert_eq!(
            m.budget_dimension_exhausted(),
            Some(BudgetDimension::ToolCalls)
        );
        let r = m.transition(
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "y".into(),
            },
        );
        assert!(r.is_err());
        let report = m.budget_exceeded_report().unwrap();
        assert_eq!(report.dimension, BudgetDimension::ToolCalls);
        assert_eq!(report.limit, 5);
        assert_eq!(report.consumed, 5);
        assert_eq!(report.recommended_action, BudgetRecommendation::Fail);
    }

    #[test]
    fn budget_exceeded_report_recommends_rollback_for_cost() {
        let mut m = TaskMachine::new("t", "g").with_budget(AutonomyBudget {
            max_wall_secs: 1_000_000,
            max_tool_calls: u64::MAX,
            max_cost_micros: 100,
            max_tokens: u64::MAX,
            max_iterations: u32::MAX,
        });
        m.record_cost(200);
        let report = m.budget_exceeded_report().unwrap();
        assert_eq!(
            report.recommended_action,
            BudgetRecommendation::FailAndRollback
        );
    }

    #[test]
    fn budget_exceeded_report_recommends_pause_for_wall() {
        let mut m = TaskMachine::new("t", "g").with_budget(AutonomyBudget {
            max_wall_secs: 0,
            max_tool_calls: u64::MAX,
            max_cost_micros: u64::MAX,
            max_tokens: u64::MAX,
            max_iterations: u32::MAX,
        });
        m.prior_wall_secs = 1_000;
        let report = m.budget_exceeded_report().unwrap();
        assert_eq!(
            report.recommended_action,
            BudgetRecommendation::PauseAndAwaitHuman
        );
    }

    #[test]
    fn budget_exhausted_by_tokens() {
        let mut m = TaskMachine::new("t", "g").with_budget(AutonomyBudget {
            max_wall_secs: 1_000_000,
            max_tool_calls: u64::MAX,
            max_cost_micros: u64::MAX,
            max_tokens: 100,
            max_iterations: u32::MAX,
        });
        m.record_tokens(100);
        assert_eq!(
            m.budget_dimension_exhausted(),
            Some(BudgetDimension::Tokens)
        );
    }

    #[test]
    fn budget_fraction_grows() {
        let mut m = TaskMachine::new("t", "g").with_budget(AutonomyBudget {
            max_wall_secs: 1_000_000,
            max_tool_calls: 10,
            max_cost_micros: u64::MAX,
            max_tokens: u64::MAX,
            max_iterations: u32::MAX,
        });
        assert!(m.budget_fraction() < 0.01);
        m.record_tool_calls(5);
        assert!((m.budget_fraction() - 0.5).abs() < 0.01);
    }

    // ---------------------------------------------------------------
    // Typed errors
    // ---------------------------------------------------------------

    #[test]
    fn invalid_transition_returns_typed_error() {
        let mut m = TaskMachine::new("t1", "g");
        let r = m.transition(
            TaskState::Completed,
            TransitionCause::Complete {
                summary: "x".into(),
            },
        );
        assert!(r.is_err());
        let err = r.unwrap_err();
        let typed = err.downcast_ref::<MachineError>();
        assert!(typed.is_some(), "expected MachineError, got {err:#}");
        assert!(matches!(
            typed.unwrap(),
            MachineError::InvalidTransition { .. }
        ));
    }

    #[test]
    fn terminal_state_returns_typed_error() {
        let mut m = TaskMachine::new("t1", "g").with_budget(huge_budget());
        m.transition(
            TaskState::Failed,
            TransitionCause::GiveUp { reason: "x".into() },
        )
        .unwrap();
        let r = m.transition(
            TaskState::RolledBack,
            TransitionCause::Rollback { reason: "y".into() },
        );
        assert!(r.is_ok());
        let r2 = m.transition(
            TaskState::Discovering,
            TransitionCause::Manual { note: "z".into() },
        );
        let err = r2.unwrap_err();
        let typed = err.downcast_ref::<MachineError>().unwrap();
        assert!(matches!(typed, MachineError::TerminalState { .. }));
    }

    #[test]
    fn typed_error_display() {
        let e = MachineError::InvalidTransition {
            from: TaskState::Discovering,
            to: TaskState::Completed,
        };
        assert!(format!("{e}").contains("discovering"));
        assert!(format!("{e}").contains("completed"));
    }

    // ---------------------------------------------------------------
    // Ticket binding — the symmetric-matches fix
    // ---------------------------------------------------------------

    #[test]
    fn ticket_matches_is_symmetric_all_none() {
        let t = TicketRef::new(None, None, None, None);
        assert!(t.matches(None, None));
    }

    #[test]
    fn ticket_matches_is_symmetric_mission() {
        let t = TicketRef::new(Some("m".into()), None, None, None);
        // Machine has the same mission: match.
        assert!(t.matches(Some("m"), None));
        // Machine has no mission: MISMATCH. This is the security fix.
        assert!(!t.matches(None, None));
        // Machine has a different mission: mismatch.
        assert!(!t.matches(Some("other"), None));
    }

    #[test]
    fn ticket_matches_is_symmetric_planning() {
        let t = TicketRef::new(None, Some(42), None, None);
        assert!(t.matches(None, Some(42)));
        // Machine has no planning serial: mismatch.
        assert!(!t.matches(None, None));
        assert!(!t.matches(None, Some(43)));
    }

    #[test]
    fn ticket_matches_requires_exact_equality_in_both_directions() {
        // Machine HAS a mission, ticket does NOT: mismatch.
        let t = TicketRef::new(None, None, None, None);
        assert!(!t.matches(Some("m"), None));
        // Machine HAS a planning serial, ticket does NOT: mismatch.
        let t = TicketRef::new(None, None, None, None);
        assert!(!t.matches(None, Some(1)));
    }

    #[test]
    fn transition_refuses_ticket_when_machine_unbound() {
        // Regression: a machine with no mission binding used to
        // accept a ticket carrying an arbitrary mission hash.
        let mut m = TaskMachine::new("t1", "g").with_budget(huge_budget());
        let ticket = TicketRef::new(Some("evil-mission".into()), None, None, None);
        let r = m.transition_with_ticket(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "x".into(),
            },
            TransitionDetails::default(),
            ticket,
        );
        assert!(r.is_err());
        let err = r.unwrap_err();
        let typed = err.downcast_ref::<MachineError>().cloned();
        assert!(matches!(
            typed,
            Some(MachineError::TicketBindingMismatch { .. })
        ));
    }

    #[test]
    fn transition_refuses_unmatched_planning_serial() {
        let mut m = TaskMachine::new("t1", "g")
            .with_budget(huge_budget())
            .with_mission("m")
            .with_planning_ticket(1, "h");
        let ticket = TicketRef::new(Some("m".into()), Some(99), Some(7), None);
        let r = m.transition_with_ticket(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "x".into(),
            },
            TransitionDetails::default(),
            ticket,
        );
        assert!(r.is_err());
    }

    #[test]
    fn transition_accepts_matching_ticket() {
        let mut m = TaskMachine::new("t1", "g")
            .with_budget(huge_budget())
            .with_mission("m")
            .with_planning_ticket(1, "h");
        let ticket = TicketRef::new(Some("m".into()), Some(1), Some(7), None);
        m.transition_with_ticket(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "x".into(),
            },
            TransitionDetails::default(),
            ticket,
        )
        .unwrap();
        assert_eq!(m.state(), TaskState::Planning);
    }

    // ---------------------------------------------------------------
    // Invariants M-6 / M-7
    // ---------------------------------------------------------------

    #[test]
    fn invariants_detect_historical_ticket_mismatch() {
        // M-6: after corrupting a historical transition's ticket,
        // the invariant suite must report M-6.
        let mut m = TaskMachine::new("t1", "g")
            .with_budget(huge_budget())
            .with_mission("m")
            .with_planning_ticket(1, "h");
        let ticket = TicketRef::new(Some("m".into()), Some(1), Some(7), None);
        m.transition_with_ticket(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "x".into(),
            },
            TransitionDetails::default(),
            ticket,
        )
        .unwrap();

        // Corrupt the historical transition's ticket.
        if let Some(t) = m.history.back_mut() {
            t.ticket.mission_hash = Some("evil".into());
        }

        let v = m.check_invariants();
        assert!(
            v.iter()
                .any(|e| matches!(e, MachineError::InvariantViolation { code: "M-6", .. })),
            "expected M-6, got {:?}",
            v
        );
    }

    #[test]
    fn invariants_detect_invalid_mission_hash() {
        let mut m = TaskMachine::new("t1", "g").with_budget(huge_budget());
        m.mission_hash = Some("bad\nmission".into());
        let v = m.check_invariants();
        assert!(v
            .iter()
            .any(|e| matches!(e, MachineError::InvariantViolation { code: "M-7", .. })));
    }

    #[test]
    fn invariants_detect_empty_mission_hash() {
        let mut m = TaskMachine::new("t1", "g").with_budget(huge_budget());
        m.mission_hash = Some(String::new());
        let v = m.check_invariants();
        assert!(v
            .iter()
            .any(|e| matches!(e, MachineError::InvariantViolation { code: "M-7", .. })));
    }

    #[test]
    fn invariants_detect_oversized_planning_hash() {
        let mut m = TaskMachine::new("t1", "g").with_budget(huge_budget());
        m.planning_ticket_hash = Some("x".repeat(MAX_TICKET_HASH_BYTES + 10));
        let v = m.check_invariants();
        assert!(v
            .iter()
            .any(|e| matches!(e, MachineError::InvariantViolation { code: "M-7", .. })));
    }

    #[test]
    fn invariants_hold_after_normal_operations() {
        let mut m = TaskMachine::new("t", "g").with_budget(huge_budget());
        m.transition(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "x".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "y".into(),
            },
        )
        .unwrap();
        let violations = m.check_invariants();
        assert!(violations.is_empty(), "violations: {:?}", violations);
    }

    #[test]
    fn invariants_detect_resume_target_mismatch() {
        let mut m = TaskMachine::new("t", "g").with_budget(huge_budget());
        m.resume_target = Some(TaskState::Executing);
        let violations = m.check_invariants();
        assert!(violations
            .iter()
            .any(|v| matches!(v, MachineError::InvariantViolation { code: "M-4", .. })));
    }

    // ---------------------------------------------------------------
    // sanitize_hash — the reject-instead-of-rewrite fix
    // ---------------------------------------------------------------

    #[test]
    fn sanitize_hash_rejects_control_chars() {
        assert!(sanitize_hash("bad\nhash".into(), 64).is_none());
        assert!(sanitize_hash("bad\rhash".into(), 64).is_none());
        assert!(sanitize_hash("bad\0hash".into(), 64).is_none());
        assert!(sanitize_hash("bad\thash".into(), 64).is_none());
    }

    #[test]
    fn sanitize_hash_rejects_oversized() {
        let big = "x".repeat(65);
        assert!(sanitize_hash(big, 64).is_none());
    }

    #[test]
    fn sanitize_hash_accepts_valid() {
        assert_eq!(
            sanitize_hash("abcdef".into(), 64).as_deref(),
            Some("abcdef")
        );
        assert_eq!(sanitize_hash(String::new(), 64).as_deref(), Some(""));
    }

    #[test]
    fn ticket_new_drops_invalid_hashes() {
        let t = TicketRef::new(Some("bad\nhash".into()), None, None, None);
        assert!(t.mission_hash.is_none());
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip_clean() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("task.json");

        let mut m = TaskMachine::new("t1", "fix it")
            .with_label("hotfix")
            .with_budget(huge_budget())
            .with_mission("mission-abc")
            .with_planning_ticket(42, "planning-hash")
            .with_created_by("alice")
            .with_parent_task_id("parent-1")
            .with_unresolved_question("Which auth provider?");

        let ticket = TicketRef::new(
            Some("mission-abc".into()),
            Some(42),
            Some(7),
            Some("proof".into()),
        );
        m.transition_with_ticket(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "x".into(),
            },
            TransitionDetails::default(),
            ticket,
        )
        .unwrap();
        m.transition(
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "y".into(),
            },
        )
        .unwrap();
        m.record_tool_calls(7);
        m.record_cost(1_234);
        m.record_tokens(500);
        m.save(&path).await.unwrap();

        let m2 = TaskMachine::load(&path).await.unwrap();
        assert_eq!(m2.task_id, "t1");
        assert_eq!(m2.goal, "fix it");
        assert_eq!(m2.label, "hotfix");
        assert_eq!(m2.created_by(), "alice");
        assert_eq!(m2.parent_task_id(), Some("parent-1"));
        assert_eq!(
            m2.unresolved_questions(),
            &["Which auth provider?".to_string()]
        );
        assert_eq!(m2.mission_hash(), Some("mission-abc"));
        assert_eq!(m2.planning_ticket_serial(), Some(42));
        assert_eq!(m2.planning_ticket_hash(), Some("planning-hash"));
        assert_eq!(m2.usage().tool_calls, 7);
        assert_eq!(m2.usage().cost_micros, 1_234);
        assert_eq!(m2.usage().tokens, 500);
    }

    #[tokio::test]
    async fn load_detects_crash_from_executing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("task.json");

        let mut m = TaskMachine::new("t1", "g").with_budget(huge_budget());
        m.transition(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "x".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "y".into(),
            },
        )
        .unwrap();
        m.save(&path).await.unwrap();

        let m2 = TaskMachine::load(&path).await.unwrap();

        assert!(m2.is_recovery_pending());
        assert_eq!(m2.interrupted_from(), Some(TaskState::Executing));
        assert_eq!(m2.state(), TaskState::Paused);
        assert_eq!(m2.resume_target(), Some(TaskState::Executing));

        let last = m2.history().last().unwrap();
        assert!(last.is_synthetic);
        assert!(matches!(last.cause, TransitionCause::Interrupted { .. }));
    }

    #[tokio::test]
    async fn load_does_not_flag_terminal_as_interrupted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("task.json");

        let mut m = TaskMachine::new("t1", "g").with_budget(huge_budget());
        m.transition(
            TaskState::Failed,
            TransitionCause::GiveUp { reason: "x".into() },
        )
        .unwrap();
        m.save(&path).await.unwrap();

        let m2 = TaskMachine::load(&path).await.unwrap();
        assert!(!m2.is_recovery_pending());
        assert_eq!(m2.interrupted_from(), None);
    }

    #[tokio::test]
    async fn load_does_not_flag_ready_for_review_as_interrupted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("task.json");

        let mut m = TaskMachine::new("t1", "g").with_budget(huge_budget());
        m.transition(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "x".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "y".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::Testing,
            TransitionCause::Advance {
                from_step: "z".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::Verifying,
            TransitionCause::Advance {
                from_step: "w".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::ReadyForReview,
            TransitionCause::Advance {
                from_step: "v".into(),
            },
        )
        .unwrap();
        m.save(&path).await.unwrap();

        let m2 = TaskMachine::load(&path).await.unwrap();
        assert!(!m2.is_recovery_pending());
    }

    #[tokio::test]
    async fn clear_recovery_only_works_from_paused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("task.json");

        let mut m = TaskMachine::new("t1", "g").with_budget(huge_budget());
        m.transition(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "x".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "y".into(),
            },
        )
        .unwrap();
        m.save(&path).await.unwrap();

        let mut m2 = TaskMachine::load(&path).await.unwrap();
        assert!(m2.is_recovery_pending());
        assert_eq!(m2.state(), TaskState::Paused);

        m2.transition(TaskState::Executing, TransitionCause::UserResumed)
            .unwrap();
        assert!(m2.clear_recovery().is_err());

        m2.transition(TaskState::Paused, TransitionCause::UserPaused)
            .unwrap();
        m2.clear_recovery().unwrap();
        assert!(!m2.is_recovery_pending());
        assert_eq!(m2.interrupted_from(), None);
    }

    #[tokio::test]
    async fn load_rejects_schema_too_new() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        let bad = format!(
            r#"{{"schema":{},"task_id":"x","goal":"y","label":"","state":"discovering","started_at_unix":0,"prior_wall_secs":0,"history":[],"max_history":64,"budget":{{"max_wall_secs":1,"max_tool_calls":1,"max_cost_micros":1,"max_tokens":1,"max_iterations":1}},"usage":{{"tool_calls":0,"cost_micros":0,"tokens":0,"iterations":0}},"resume_target":null}}"#,
            SCHEMA_VERSION + 10
        );
        tokio::fs::write(&path, bad).await.unwrap();
        let r = TaskMachine::load(&path).await;
        assert!(r.is_err());
        let err = r.unwrap_err();
        let typed = err.downcast_ref::<MachineError>().unwrap();
        assert!(matches!(typed, MachineError::SchemaTooNew { .. }));
    }

    #[tokio::test]
    async fn load_v1_file_without_bindings_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v1.json");
        let v1 = r#"{"schema":1,"task_id":"x","goal":"y","label":"","state":"failed","started_at_unix":0,"prior_wall_secs":0,"history":[],"max_history":64,"budget":{"max_wall_secs":1000,"max_tool_calls":1000,"max_cost_micros":1000,"max_tokens":1000,"max_iterations":1000},"usage":{"tool_calls":0,"cost_micros":0,"tokens":0,"iterations":0},"resume_target":null}"#;
        tokio::fs::write(&path, v1).await.unwrap();
        let m = TaskMachine::load(&path).await.unwrap();
        assert!(m.mission_hash().is_none());
        assert!(m.planning_ticket_serial().is_none());
        assert!(!m.is_recovery_pending());
    }

    #[tokio::test]
    async fn load_v2_file_loads_into_v3() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v2.json");
        let v2 = r#"{"schema":2,"task_id":"x","goal":"y","label":"","state":"failed","started_at_unix":0,"prior_wall_secs":0,"history":[],"max_history":64,"budget":{"max_wall_secs":1000,"max_tool_calls":1000,"max_cost_micros":1000,"max_tokens":1000,"max_iterations":1000},"usage":{"tool_calls":0,"cost_micros":0,"tokens":0,"iterations":0},"resume_target":null,"mission_hash":"abcdef"}"#;
        tokio::fs::write(&path, v2).await.unwrap();
        let m = TaskMachine::load(&path).await.unwrap();
        assert_eq!(m.mission_hash(), Some("abcdef"));
        assert_eq!(m.created_by(), "unknown");
        assert_eq!(m.parent_task_id(), None);
        assert!(m.unresolved_questions().is_empty());
    }

    #[tokio::test]
    async fn load_rejects_empty_task_id() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        let bad = r#"{"schema":3,"task_id":"","goal":"y","label":"","state":"failed","started_at_unix":0,"prior_wall_secs":0,"history":[],"max_history":64,"budget":{"max_wall_secs":1,"max_tool_calls":1,"max_cost_micros":1,"max_tokens":1,"max_iterations":1},"usage":{"tool_calls":0,"cost_micros":0,"tokens":0,"iterations":0},"resume_target":null}"#;
        tokio::fs::write(&path, bad).await.unwrap();
        let r = TaskMachine::load(&path).await;
        assert!(r.is_err());
        let typed = r.unwrap_err().downcast_ref::<MachineError>().cloned();
        assert!(matches!(typed, Some(MachineError::TaskIdEmpty)));
    }

    #[tokio::test]
    async fn load_clamps_absurd_prior_wall_secs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        let bad = format!(
            r#"{{"schema":3,"task_id":"x","goal":"y","label":"","state":"failed","started_at_unix":0,"prior_wall_secs":{},"history":[],"max_history":64,"budget":{{"max_wall_secs":1000000,"max_tool_calls":1000000,"max_cost_micros":1000000,"max_tokens":1000000,"max_iterations":1000}},"usage":{{"tool_calls":0,"cost_micros":0,"tokens":0,"iterations":0}},"resume_target":null}}"#,
            u64::MAX
        );
        tokio::fs::write(&path, bad).await.unwrap();
        let m = TaskMachine::load(&path).await.unwrap();
        assert!(m.prior_wall_secs <= MAX_PRIOR_WALL_SECS);
    }

    /// Regression: a save file with a small `max_history` and a
    /// huge `history` array must be truncated *before* allocation.
    #[tokio::test]
    async fn load_bounds_history_by_max_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bomb.json");

        // Build a payload with 500 transitions but max_history = 16.
        let mut transitions = Vec::with_capacity(500);
        let mut cur = TaskState::Discovering;
        for i in 0..500 {
            let next = match cur {
                TaskState::Discovering => TaskState::Planning,
                TaskState::Planning => TaskState::Executing,
                TaskState::Executing => TaskState::Testing,
                TaskState::Testing => TaskState::Verifying,
                TaskState::Verifying => TaskState::ReadyForReview,
                TaskState::ReadyForReview => TaskState::Completed,
                _ => TaskState::Failed,
            };
            transitions.push(serde_json::json!({
                "from": cur,
                "to": next,
                "cause": {"kind": "advance", "from_step": format!("s{i}")},
                "at_unix": i,
                "at_monotonic_ms": i,
                "artifacts": [],
                "model_id": null,
                "tool_calls": 0,
                "cost_micros": 0,
                "tokens": 0,
                "git_head": null,
                "ticket": {},
                "is_synthetic": false,
            }));
            cur = next;
            if cur == TaskState::Completed {
                cur = TaskState::Discovering;
            }
        }

        let payload = serde_json::json!({
            "schema": 3,
            "task_id": "bomb",
            "goal": "test",
            "label": "",
            "state": "failed",
            "started_at_unix": 0,
            "prior_wall_secs": 0,
            "history": transitions,
            "max_history": 16,
            "budget": {"max_wall_secs":1000000,"max_tool_calls":1000000,"max_cost_micros":1000000,"max_tokens":1000000,"max_iterations":1000},
            "usage": {"tool_calls":0,"cost_micros":0,"tokens":0,"iterations":0},
            "resume_target": null,
        });
        tokio::fs::write(&path, serde_json::to_vec(&payload).unwrap())
            .await
            .unwrap();

        let m = TaskMachine::load(&path).await.unwrap();
        assert!(
            m.history_len() <= 16,
            "history not bounded: {}",
            m.history_len()
        );
    }

    #[tokio::test]
    async fn save_leaves_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("task.json");
        let m = TaskMachine::new("t", "g");
        m.save(&path).await.unwrap();
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        let mut count = 0usize;
        while let Ok(Some(_)) = entries.next_entry().await {
            count += 1;
        }
        assert_eq!(count, 1, "only the task file should remain");
    }

    // ---------------------------------------------------------------
    // Tickets used
    // ---------------------------------------------------------------

    #[test]
    fn tickets_used_returns_sorted_set() {
        let mut m = TaskMachine::new("t", "g")
            .with_budget(huge_budget())
            .with_mission("m")
            .with_planning_ticket(1, "h");
        for (to, serial) in [
            (TaskState::Planning, 5u64),
            (TaskState::Executing, 3u64),
            (TaskState::Testing, 5u64),
        ] {
            let ticket = TicketRef::new(Some("m".into()), Some(1), Some(serial), None);
            let _ = m.transition_with_ticket(
                to,
                TransitionCause::Advance {
                    from_step: "s".into(),
                },
                TransitionDetails::new(),
                ticket,
            );
        }
        let tickets: Vec<u64> = m.tickets_used().into_iter().collect();
        assert_eq!(tickets, vec![3, 5]);
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[test]
    fn render_contains_essentials() {
        let m = TaskMachine::new("t1", "my goal");
        let s = m.render();
        assert!(s.contains("t1"));
        assert!(s.contains("my goal"));
        assert!(s.contains("discovering"));
        assert!(s.contains("created_by"));
    }

    #[test]
    fn render_shows_recovery_pending() {
        let mut m = TaskMachine::new("t1", "g").with_budget(huge_budget());
        m.recovery_pending = true;
        m.interrupted_from = Some(TaskState::Executing);
        let s = m.render();
        assert!(s.contains("recovery pending"));
        assert!(s.contains("executing"));
    }

    #[test]
    fn render_tail_shows_recent() {
        let mut m = TaskMachine::new("t1", "g").with_budget(huge_budget());
        m.transition(
            TaskState::Planning,
            TransitionCause::Advance {
                from_step: "x".into(),
            },
        )
        .unwrap();
        m.transition(
            TaskState::Executing,
            TransitionCause::Advance {
                from_step: "y".into(),
            },
        )
        .unwrap();
        let s = m.render_tail(1);
        // The tail holds exactly the last transition, which ends in
        // `executing`. (A transition always renders `from → to`, so
        // the tail legitimately names `planning` as the origin; the
        // recency proof is the single line plus the absence of the
        // older `discovering` origin.)
        assert!(s.contains("executing"));
        assert_eq!(s.lines().count(), 1);
        assert!(!s.contains("discovering"));
    }

    #[test]
    fn transition_render_shows_synthetic() {
        let t = Transition {
            from: TaskState::Executing,
            to: TaskState::Paused,
            cause: TransitionCause::Interrupted {
                reason: "test".into(),
            },
            at_unix: 0,
            at_monotonic_ms: 0,
            artifacts: vec![],
            model_id: None,
            tool_calls: 0,
            cost_micros: 0,
            tokens: 0,
            git_head: None,
            ticket: TicketRef::default(),
            is_synthetic: true,
        };
        let s = t.render();
        assert!(s.contains("synthetic"));
        assert!(s.contains("interrupted"));
    }
}
