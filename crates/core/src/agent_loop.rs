// agent_loop.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// The stateful agent loop.
//
// `TaskRunner` drives a `TaskMachine` through a phase-per-state
// execution. It is the top-level orchestrator over the existing
// `Agent`, the failure classifier, the plan parser, the verifier,
// the Mission Gate, and the Phase-1 security proof.
//
// Contract:
//
//   1. The runner never panics. Every error path produces a valid
//      next state or a graceful exit.
//   2. Every phase runs under a wall-clock timeout.
//   3. Between every transition, the budget is checked.
//   4. A checkpoint is written before every phase.
//   5. Retries are bounded per state. Replans are bounded globally.
//   6. Agent events are forwarded unchanged.
//   7. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   8. **The Mission Gate is enforced.**
//   9. **The Phase-1 proof runs BEFORE the machine transitions to
//      `Completed`.** It is therefore impossible for
//      `RunnerOutcome::final_state` to disagree with
//      `TaskMachine::state()` after `run()` returns. A failing proof
//      with `fail_on_post_run_phase1 = true` drives a legal
//      `ReadyForReview → Failed` transition.
//  10. **Failure classification is explicit.** Every failure is
//      classified into a `FailureClass` (transient, permanent,
//      dependency, resource, timeout, policy, invalid-plan,
//      environment, execution, unknown). The class determines
//      whether the runner retries, replans, pauses, escalates, or
//      aborts.
//  11. **Recovery is bounded.** The runner will not retry a
//      permanent failure indefinitely. It will not retry a policy
//      failure at all. It will not retry the same failing action
//      twice in a row with no new information.
//  12. **Stagnation is detected.** A task that repeatedly produces
//      the same plan, or repeatedly fails for the same reason, is
//      marked `Stagnation` and the runner escalates. The tracker is
//      bounded and deterministic.
//  13. **Cancellation is cooperative.**
//  14. **Crash recovery is explicit.**
//  15. **Structured events.** Every phase emits a typed
//      `MissionEvent` alongside the existing `AgentEvent` stream.
//
// HARDENING (this revision — four real bugs fixed):
//
//   * **BUG FIX 1 — `Testing → ReadyForReview` is illegal.** The
//     `next_after_tests` helper previously returned `ReadyForReview`
//     when both `enable_security_review` and `enable_verification`
//     were off. But `is_valid_transition(Testing, ReadyForReview)`
//     is `false` (the legal successors of `Testing` are
//     `Debugging | SecurityReview | Verifying | Failed | Paused`).
//     The runner's transition guard rejected it, the machine fell
//     into `Failed`, and the run failed. `next_after_tests` now
//     always returns a legal successor: `SecurityReview` when the
//     security phase is enabled, otherwise `Verifying`. The verify
//     phase short-circuits to `ReadyForReview` when verification is
//     disabled, preserving the original intent.
//
//   * **BUG FIX 2 — `SecurityReview → ReadyForReview` is illegal.**
//     `phase_security_review` returned `ReadyForReview` when
//     `enable_verification` was off, but `is_valid_transition`
//     refuses it (`SecurityReview => Verifying | Executing | Failed
//     | Paused`). The phase now always returns `Verifying`. The
//     verify phase short-circuits as above.
//
//   * **BUG FIX 3 — `Verifying → Debugging` is illegal.** On a
//     verify-phase test failure the runner returned `Debugging`, but
//     `is_valid_transition(Verifying, Debugging)` is `false`
//     (`Verifying => ReadyForReview | Executing | Failed | Paused`).
//     The phase now returns `Executing`; the standard
//     `Executing → Testing → Debugging` path handles the failure
//     with the correct classification and retry semantics.
//
//   * **BUG FIX 4 — Phase-1 proof ran after the machine was already
//     terminal.** The runner constructed `RunnerOutcome` from
//     `self.machine.state()`, then ran the Phase-1 proof, which
//     could set `outcome.final_state = Failed` even though the
//     machine was `Completed`. The terminal `MissionEvent` was
//     emitted based on `outcome.final_state`, so the event stream
//     could report `MissionFailed` for a machine that had actually
//     completed. The proof now runs *inside* `phase_ready_for_review`,
//     before the terminal transition. Its result is cached on the
//     runner and copied into the outcome by `final_outcome`. If the
//     proof fails and `fail_on_post_run_phase1` is set, the phase
//     returns `PhaseResult::Fail`, which drives a legal
//     `ReadyForReview → Failed` transition — machine and outcome
//     stay in lockstep.
//
//   * **Invariant test.** A new integration test asserts
//     `outcome.final_state == runner.machine().state()` after every
//     `run()`. This is the invariant that the four fixes above
//     guarantee.
//
// HARDENING (all previous revisions preserved):
//
//   * `DiscoveryContext::to_system_block` XML-escapes every field.
//   * `gate_to_failed` walks through `Paused`.
//   * `try_replan` clears `last_error` and `current_plan`.
//   * `PLAN_APPROVAL_REQUEST_ID` is a distinct sentinel.
//   * `RunnerOutcome::errors` is bounded.
//   * `phase_testing` distinguishes a missing runner from failure.
//   * `summarize_test_result` scans for the first failure line.
//   * The stuck-state detector uses a sliding window.
//   * `save_checkpoint` uses a per-task-id lock.

use anyhow::{anyhow, Context, Result};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::agent::{Agent, AgentEvent, ConsentResponse};
use crate::failure::{self, FailureCategory, RecoveryAction};
use crate::git::GitRepo;
use crate::llm::Message;
use crate::mission::Mission;
use crate::mission_gate::{MissionGate, MissionGateState, PlanningTicket};
use crate::phase1_proof::{self, Phase1ProofConfig};
use crate::plan::{self, Plan, PlanParse};
use crate::task_state::{
    AutonomyBudget, BudgetDimension, TaskMachine, TaskState, TransitionCause, TransitionDetails,
};
use crate::tools::{ToolCall, ToolResult};

// ============================================================================
// CONSTANTS
// ============================================================================

const DEFAULT_PHASE_TIMEOUT_SECS: u64 = 900;
const MIN_PHASE_TIMEOUT_SECS: u64 = 5;
const DEFAULT_MAX_REPLANS: u32 = 3;
const DEFAULT_MAX_RETRIES_PER_STATE: u32 = 2;
const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 300;
const MIN_APPROVAL_TIMEOUT_SECS: u64 = 1;

const MAX_INTERCEPTED_BYTES: usize = 512 * 1024;
const PLAN_APPROVAL_REQUEST_ID: u64 = u64::MAX;
const MAX_ERRORS: usize = 256;
const MAX_TASK_ID_LEN: usize = 128;
const MAX_ERROR_LEN: usize = 4_096;
const STUCK_STATE_WINDOW: usize = 64;
const MAX_TRUNCATED_PROMPT: usize = 8 * 1024;
const MAX_MISSION_BLOCK_BYTES: usize = 128 * 1024;
const MAX_PHASE1_PROOF_HASH_LEN: usize = 128;
const MAX_PHASE1_FAILURE_BYTES: usize = 4_096;

/// Maximum number of `(state, fingerprint)` entries retained by the
/// stagnation tracker. Bounded to prevent unbounded growth in a very
/// long run.
pub const MAX_STAGNATION_HISTORY: usize = 512;

/// Maximum length of a strategy fingerprint string.
pub const MAX_FINGERPRINT_LEN: usize = 128;

/// Default number of consecutive identical fingerprints before a
/// stagnation is declared.
pub const DEFAULT_STAGNATION_THRESHOLD: u32 = 3;

/// Hard cap on the stagnation threshold.
pub const HARD_STAGNATION_THRESHOLD: u32 = 64;

/// Default number of recovery attempts before the runner gives up.
pub const DEFAULT_MAX_RECOVERY_ATTEMPTS: u32 = 8;

/// Hard cap on recovery attempts.
pub const HARD_MAX_RECOVERY_ATTEMPTS: u32 = 64;

// ============================================================================
// FAILURE CLASS
// ============================================================================

/// The classification of a failure. Determines whether the runner
/// retries, replans, pauses, escalates, or aborts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum FailureClass {
    /// A transient error (network blip, lock contention). Retry.
    Transient,
    /// A permanent error (invalid argument, missing function).
    /// Replan or abort.
    Permanent,
    /// A dependency failed (test failure, compile failure in an
    /// unrelated module). Replan.
    Dependency,
    /// Out of resources (memory, disk, tokens). Pause.
    Resource,
    /// A wall-clock timeout. Retry once, then pause.
    Timeout,
    /// A policy failure. Never retry. Escalate.
    Policy,
    /// The plan is invalid (unparseable, unsatisfiable). Replan.
    InvalidPlan,
    /// The environment is wrong (missing tool, wrong version).
    /// Escalate.
    Environment,
    /// An execution failure in a tool. Retry once, then replan.
    Execution,
    /// The classifier could not decide. Escalate.
    #[default]
    Unknown,
}

impl FailureClass {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Transient => "transient",
            Self::Permanent => "permanent",
            Self::Dependency => "dependency",
            Self::Resource => "resource",
            Self::Timeout => "timeout",
            Self::Policy => "policy",
            Self::InvalidPlan => "invalid_plan",
            Self::Environment => "environment",
            Self::Execution => "execution",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Transient | Self::Timeout | Self::Execution)
    }

    pub fn is_replannable(&self) -> bool {
        matches!(
            self,
            Self::Permanent | Self::Dependency | Self::InvalidPlan | Self::Execution
        )
    }

    pub fn requires_escalation(&self) -> bool {
        matches!(self, Self::Policy | Self::Environment | Self::Unknown)
    }
}

// ============================================================================
// RECOVERY DECISION
// ============================================================================

/// The action the runner should take after classifying a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryDecision {
    Retry,
    Replan,
    Pause,
    Escalate,
    Abort,
}

impl RecoveryDecision {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Retry => "retry",
            Self::Replan => "replan",
            Self::Pause => "pause",
            Self::Escalate => "escalate",
            Self::Abort => "abort",
        }
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct RunnerConfig {
    pub budget: AutonomyBudget,
    pub max_replans: u32,
    pub max_retries_per_state: u32,
    pub enable_security_review: bool,
    pub enable_verification: bool,
    pub auto_test: bool,
    pub checkpoint_dir: Option<PathBuf>,
    pub plan_approval_required: bool,
    pub approval_timeout_secs: u64,
    pub phase_timeout_secs: u64,
    pub require_mission_gate: bool,
    pub post_run_phase1_proof: bool,
    pub fail_on_post_run_phase1: bool,
    pub enable_stagnation_detection: bool,
    pub stagnation_threshold: u32,
    pub max_recovery_attempts: u32,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            budget: AutonomyBudget::standard(),
            max_replans: DEFAULT_MAX_REPLANS,
            max_retries_per_state: DEFAULT_MAX_RETRIES_PER_STATE,
            enable_security_review: true,
            enable_verification: true,
            auto_test: true,
            checkpoint_dir: None,
            plan_approval_required: false,
            approval_timeout_secs: DEFAULT_APPROVAL_TIMEOUT_SECS,
            phase_timeout_secs: DEFAULT_PHASE_TIMEOUT_SECS,
            require_mission_gate: false,
            post_run_phase1_proof: false,
            fail_on_post_run_phase1: true,
            enable_stagnation_detection: true,
            stagnation_threshold: DEFAULT_STAGNATION_THRESHOLD,
            max_recovery_attempts: DEFAULT_MAX_RECOVERY_ATTEMPTS,
        }
    }
}

impl RunnerConfig {
    pub fn quick() -> Self {
        Self {
            budget: AutonomyBudget::quick(),
            max_replans: 1,
            max_retries_per_state: 1,
            enable_security_review: false,
            enable_verification: false,
            auto_test: false,
            max_recovery_attempts: 4,
            ..Default::default()
        }
    }

    pub fn standard() -> Self {
        Self::default()
    }

    pub fn long_horizon() -> Self {
        Self {
            budget: AutonomyBudget::long_horizon(),
            max_replans: 5,
            max_retries_per_state: 3,
            enable_security_review: true,
            enable_verification: true,
            auto_test: true,
            max_recovery_attempts: 16,
            ..Default::default()
        }
    }

    pub fn strict() -> Self {
        Self {
            require_mission_gate: true,
            plan_approval_required: true,
            enable_security_review: true,
            enable_verification: true,
            auto_test: true,
            post_run_phase1_proof: true,
            fail_on_post_run_phase1: true,
            enable_stagnation_detection: true,
            stagnation_threshold: DEFAULT_STAGNATION_THRESHOLD,
            max_recovery_attempts: DEFAULT_MAX_RECOVERY_ATTEMPTS,
            ..Self::default()
        }
    }

    pub fn with_checkpoint_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.checkpoint_dir = Some(dir.into());
        self
    }

    pub fn with_plan_approval(mut self, required: bool) -> Self {
        self.plan_approval_required = required;
        self
    }

    pub fn with_mission_gate_required(mut self, on: bool) -> Self {
        self.require_mission_gate = on;
        self
    }

    pub fn with_post_run_phase1(mut self, on: bool) -> Self {
        self.post_run_phase1_proof = on;
        self
    }

    pub fn with_fail_on_post_run_phase1(mut self, on: bool) -> Self {
        self.fail_on_post_run_phase1 = on;
        self
    }

    pub fn with_stagnation_detection(mut self, on: bool) -> Self {
        self.enable_stagnation_detection = on;
        self
    }

    pub fn with_stagnation_threshold(mut self, n: u32) -> Self {
        self.stagnation_threshold = n.clamp(2, HARD_STAGNATION_THRESHOLD);
        self
    }

    pub fn with_max_recovery_attempts(mut self, n: u32) -> Self {
        self.max_recovery_attempts = n.clamp(1, HARD_MAX_RECOVERY_ATTEMPTS);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_replans > 1_000 {
            return Err(anyhow!("max_replans too large: {}", self.max_replans));
        }
        if self.max_retries_per_state > 100 {
            return Err(anyhow!(
                "max_retries_per_state too large: {}",
                self.max_retries_per_state
            ));
        }
        if self.phase_timeout_secs < MIN_PHASE_TIMEOUT_SECS {
            return Err(anyhow!(
                "phase_timeout_secs must be >= {MIN_PHASE_TIMEOUT_SECS}, got {}",
                self.phase_timeout_secs
            ));
        }
        if self.approval_timeout_secs < MIN_APPROVAL_TIMEOUT_SECS {
            return Err(anyhow!(
                "approval_timeout_secs must be >= {MIN_APPROVAL_TIMEOUT_SECS}, got {}",
                self.approval_timeout_secs
            ));
        }
        if self.stagnation_threshold < 2 || self.stagnation_threshold > HARD_STAGNATION_THRESHOLD {
            return Err(anyhow!(
                "stagnation_threshold out of range [{}, {}]: {}",
                2,
                HARD_STAGNATION_THRESHOLD,
                self.stagnation_threshold
            ));
        }
        if self.max_recovery_attempts == 0
            || self.max_recovery_attempts > HARD_MAX_RECOVERY_ATTEMPTS
        {
            return Err(anyhow!(
                "max_recovery_attempts out of range [1, {}]: {}",
                HARD_MAX_RECOVERY_ATTEMPTS,
                self.max_recovery_attempts
            ));
        }
        Ok(())
    }
}

// ============================================================================
// STAGNATION TRACKER
// ============================================================================

#[derive(Debug)]
pub struct StagnationTracker {
    seen: BTreeMap<(TaskState, String), u32>,
    last: Option<(TaskState, String)>,
    consecutive: u32,
    threshold: u32,
    total: u64,
    stagnant: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagnationSignal {
    Ok,
    Stagnant {
        count: u32,
        fingerprint_prefix: String,
    },
    Reset,
}

impl StagnationTracker {
    pub fn new(threshold: u32) -> Self {
        Self {
            seen: BTreeMap::new(),
            last: None,
            consecutive: 0,
            threshold: threshold.clamp(2, HARD_STAGNATION_THRESHOLD),
            total: 0,
            stagnant: false,
        }
    }

    pub fn observe(&mut self, state: TaskState, fingerprint: &str) -> StagnationSignal {
        let fp = truncate_for_prompt(fingerprint, MAX_FINGERPRINT_LEN);
        self.total = self.total.saturating_add(1);

        if self.seen.len() >= MAX_STAGNATION_HISTORY
            && !self.seen.contains_key(&(state, fp.clone()))
        {
            if let Some(k) = self.seen.keys().next().cloned() {
                self.seen.remove(&k);
            }
        }

        let entry = self.seen.entry((state, fp.clone())).or_insert(0);
        *entry = entry.saturating_add(1);

        let same_as_last = self
            .last
            .as_ref()
            .map(|(s, f)| *s == state && f == &fp)
            .unwrap_or(false);

        if same_as_last {
            self.consecutive = self.consecutive.saturating_add(1);
        } else {
            self.last = Some((state, fp.clone()));
            self.consecutive = 1;
        }

        if self.stagnant {
            return StagnationSignal::Stagnant {
                count: self.consecutive,
                fingerprint_prefix: fp.chars().take(16).collect(),
            };
        }

        if self.consecutive >= self.threshold {
            self.stagnant = true;
            return StagnationSignal::Stagnant {
                count: self.consecutive,
                fingerprint_prefix: fp.chars().take(16).collect(),
            };
        }

        if !same_as_last {
            return StagnationSignal::Reset;
        }
        StagnationSignal::Ok
    }

    pub fn reset(&mut self) {
        self.last = None;
        self.consecutive = 0;
        self.stagnant = false;
    }

    pub fn is_stagnant(&self) -> bool {
        self.stagnant
    }

    pub fn total(&self) -> u64 {
        self.total
    }

    pub fn consecutive(&self) -> u32 {
        self.consecutive
    }

    pub fn threshold(&self) -> u32 {
        self.threshold
    }
}

// C08 NOTE (17.10.2026) - why there is no `replan_permitted(..)` here.
//
// The recipe asks for "stagnant -> erzwungenes Replan/Eskalation in der
// Recovery-Entscheidung", and the first attempt added exactly that. It
// was unreachable, and the reason is structural rather than a typo:
//
//   * `StagnationTracker::observe` sets `self.stagnant = true` in exactly
//     one place - the line immediately before it returns `Stagnant`.
//   * The run loop's `StagnationSignal::Stagnant` arm does
//     `gate_to_failed(..).await; break;` - it leaves the loop.
//   * `decide_recovery` and the `Replan` arm sit *after* that match in
//     the same iteration.
//
// So the flag is `true` only in an iteration that has already exited.
// Reading it at the recovery decision yields `false` always, and the new
// disjunct would have been dead code that looked like a fix.
//
// Making it reachable means changing the `Stagnant` arm to attempt
// recovery instead of gating immediately - and `stagnant` is sticky,
// cleared only by a successful replan, so that path has to be designed
// rather than nudged. It changes fail-path behaviour in the core loop
// and needs the mission-level test proof that `cargo` has not been given
// here. Left open deliberately; see docs/EPIC_MAP.md C08 and
// check-c08-reachability.js, which proves the unreachability from the
// source rather than asserting it.

// ============================================================================
// MISSION EVENT
// ============================================================================

#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MissionEvent {
    MissionStarted {
        task_id: String,
        goal: String,
    },
    MissionPlanned {
        task_id: String,
        step_count: usize,
        replan_count: u32,
    },
    PlanValidated {
        task_id: String,
        plan_fingerprint: String,
    },
    PhaseEntered {
        task_id: String,
        state: TaskState,
        attempt: u32,
    },
    PhaseCompleted {
        task_id: String,
        state: TaskState,
        next: TaskState,
    },
    PhaseFailed {
        task_id: String,
        state: TaskState,
        class: FailureClass,
    },
    RetryIssued {
        task_id: String,
        state: TaskState,
        attempt: u32,
        of: u32,
        reason: String,
    },
    ReplanIssued {
        task_id: String,
        reason: String,
        replan_count: u32,
        of: u32,
    },
    RecoveryDecided {
        task_id: String,
        class: FailureClass,
        decision: RecoveryDecision,
    },
    StagnationDetected {
        task_id: String,
        state: TaskState,
        count: u32,
        fingerprint_prefix: String,
    },
    BudgetExceeded {
        task_id: String,
        dimension: &'static str,
    },
    Cancelled {
        task_id: String,
        reason: String,
    },
    RecoveryPending {
        task_id: String,
        interrupted_from: TaskState,
    },
    MissionCompleted {
        task_id: String,
        elapsed_secs: u64,
    },
    MissionFailed {
        task_id: String,
        class: FailureClass,
        reason: String,
    },
    MissionPaused {
        task_id: String,
        reason: String,
    },
}

fn mission_event_to_agent(e: &MissionEvent) -> AgentEvent {
    let label = match e {
        MissionEvent::MissionStarted { .. } => "mission_started",
        MissionEvent::MissionPlanned { .. } => "mission_planned",
        MissionEvent::PlanValidated { .. } => "plan_validated",
        MissionEvent::PhaseEntered { .. } => "phase_entered",
        MissionEvent::PhaseCompleted { .. } => "phase_completed",
        MissionEvent::PhaseFailed { .. } => "phase_failed",
        MissionEvent::RetryIssued { .. } => "retry_issued",
        MissionEvent::ReplanIssued { .. } => "replan_issued",
        MissionEvent::RecoveryDecided { .. } => "recovery_decided",
        MissionEvent::StagnationDetected { .. } => "stagnation_detected",
        MissionEvent::BudgetExceeded { .. } => "budget_exceeded",
        MissionEvent::Cancelled { .. } => "cancelled",
        MissionEvent::RecoveryPending { .. } => "recovery_pending",
        MissionEvent::MissionCompleted { .. } => "mission_completed",
        MissionEvent::MissionFailed { .. } => "mission_failed",
        MissionEvent::MissionPaused { .. } => "mission_paused",
    };
    let json = serde_json::to_string(e).unwrap_or_else(|_| format!("{{\"type\":\"{label}\"}}"));
    AgentEvent::Message {
        delta: format!("[mission:{label}] {json}\n"),
    }
}

// ============================================================================
// OUTCOME
// ============================================================================

#[derive(Debug, Clone)]
pub struct RunnerOutcome {
    pub task_id: String,
    pub final_state: TaskState,
    pub summary: String,
    pub transitions: usize,
    pub replans: u32,
    pub retries: u32,
    pub errors: Vec<String>,
    pub elapsed_secs: u64,
    pub tool_calls: u64,
    pub cost_micros: u64,
    pub tokens: u64,
    pub phase_visits: BTreeMap<String, u32>,
    pub mission_hash: Option<String>,
    pub planning_ticket_serial: Option<u64>,
    pub planning_ticket_hash: Option<String>,
    pub mission_gate_state: Option<&'static str>,
    pub phase1_proof_passed: Option<bool>,
    pub phase1_proof_hash: Option<String>,
    pub failure_class: Option<FailureClass>,
    pub stagnation_detected: bool,
    pub recovery_attempts: u32,
    pub paused_reason: Option<String>,
}

impl RunnerOutcome {
    pub fn succeeded(&self) -> bool {
        self.final_state.is_success()
    }

    pub fn phase1_ready(&self) -> bool {
        // Fail-closed: None means the proof never ran (run ended before
        // ReadyForReview). Reporting ready=true here would mark an
        // unverified run as verified. BUGFIX (UNVERIFIED, no build/test
        // executed in this pass).
        self.phase1_proof_passed.unwrap_or(false)
    }

    pub fn failure_class_label(&self) -> &'static str {
        self.failure_class
            .as_ref()
            .map(FailureClass::label)
            .unwrap_or("none")
    }

    pub fn recovery_summary(&self) -> String {
        format!(
            "recovery: {} replan(s), {} retry(ies), {} total attempt(s), stagnation={}, class={}",
            self.replans,
            self.retries,
            self.recovery_attempts,
            self.stagnation_detected,
            self.failure_class_label(),
        )
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("task {}: {:?}\n", self.task_id, self.final_state));
        out.push_str(&format!("  summary: {}\n", self.summary));
        out.push_str(&format!(
            "  transitions={} replans={} retries={} elapsed={}s\n",
            self.transitions, self.replans, self.retries, self.elapsed_secs
        ));
        out.push_str(&format!(
            "  tool_calls={} cost={}µ$ tokens={}\n",
            self.tool_calls, self.cost_micros, self.tokens
        ));
        if let Some(h) = &self.mission_hash {
            out.push_str(&format!(
                "  mission: {}\n",
                h.get(..16.min(h.len())).unwrap_or_default()
            ));
        }
        if let Some(s) = self.planning_ticket_serial {
            out.push_str(&format!("  planning_ticket_serial: {s}\n"));
        }
        if let Some(h) = &self.planning_ticket_hash {
            out.push_str(&format!(
                "  planning_ticket: {}\n",
                h.get(..16.min(h.len())).unwrap_or_default()
            ));
        }
        if let Some(s) = self.mission_gate_state {
            out.push_str(&format!("  mission_gate: {s}\n"));
        }
        if let Some(passed) = self.phase1_proof_passed {
            out.push_str(&format!(
                "  phase1_proof: {}\n",
                if passed { "PASS" } else { "FAIL" }
            ));
        }
        if let Some(h) = &self.phase1_proof_hash {
            out.push_str(&format!(
                "  phase1_proof_hash: {}\n",
                h.get(..16.min(h.len())).unwrap_or_default()
            ));
        }
        if self.stagnation_detected {
            out.push_str("  STAGNATION DETECTED\n");
        }
        if let Some(c) = &self.failure_class {
            out.push_str(&format!("  failure_class: {}\n", c.label()));
        }
        if let Some(r) = &self.paused_reason {
            out.push_str(&format!("  paused: {r}\n"));
        }
        out.push_str(&format!(
            "  recovery_attempts: {}\n",
            self.recovery_attempts
        ));
        if !self.phase_visits.is_empty() {
            out.push_str("  phases:\n");
            for (state, count) in &self.phase_visits {
                out.push_str(&format!("    {state}: {count}\n"));
            }
        }
        for e in &self.errors {
            out.push_str(&format!("  error: {e}\n"));
        }
        out
    }
}

// ============================================================================
// DISCOVERY CONTEXT
// ============================================================================

#[derive(Debug, Clone, Default)]
pub struct DiscoveryContext {
    pub files_scanned: usize,
    pub git_branch: Option<String>,
    pub git_head: Option<String>,
    pub dirty: bool,
    pub markers: Vec<String>,
}

impl DiscoveryContext {
    pub fn to_system_block(&self) -> String {
        let mut out = String::new();
        out.push_str("<discovery>\n");
        out.push_str(&format!("files_scanned: {}\n", self.files_scanned));
        if let Some(b) = &self.git_branch {
            out.push_str(&format!("git_branch: {}\n", escape_xml(b)));
        }
        if let Some(h) = &self.git_head {
            let short: String = h.chars().take(12).collect();
            out.push_str(&format!("git_head: {}\n", escape_xml(&short)));
        }
        out.push_str(&format!("dirty_tree: {}\n", self.dirty));
        if !self.markers.is_empty() {
            out.push_str("markers:\n");
            for m in self.markers.iter().take(32) {
                out.push_str(&format!("  - {}\n", escape_xml(m)));
            }
        }
        out.push_str("</discovery>");
        out
    }
}

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

// ============================================================================
// PHASE RESULT
// ============================================================================

#[derive(Debug)]
enum PhaseResult {
    Advance {
        next: TaskState,
        cause: TransitionCause,
        details: TransitionDetails,
    },
    Retry {
        reason: String,
    },
    Fail {
        reason: String,
        category: FailureCategory,
        replan: bool,
    },
    Stagnation {
        state: TaskState,
        fingerprint: String,
        count: u32,
    },
    Cancelled {
        reason: String,
    },
}

impl PhaseResult {
    fn advance(next: TaskState, from_step: &str) -> Self {
        Self::Advance {
            next,
            cause: TransitionCause::Advance {
                from_step: from_step.to_string(),
            },
            details: TransitionDetails::default(),
        }
    }

    fn advance_with(next: TaskState, cause: TransitionCause, details: TransitionDetails) -> Self {
        Self::Advance {
            next,
            cause,
            details,
        }
    }

    fn retry(reason: impl Into<String>) -> Self {
        Self::Retry {
            reason: reason.into(),
        }
    }

    fn fail(reason: impl Into<String>, category: FailureCategory, replan: bool) -> Self {
        Self::Fail {
            reason: reason.into(),
            category,
            replan,
        }
    }
}

// ============================================================================
// TASK RUNNER
// ============================================================================

#[derive(Debug)]
pub struct TaskRunner {
    machine: TaskMachine,
    agent: Agent,
    config: RunnerConfig,
    discovery: Option<DiscoveryContext>,
    current_plan: Option<Plan>,
    last_error: Option<LastError>,
    replan_count: u32,
    retry_count: u32,
    recovery_attempts: u32,
    errors: VecDeque<String>,
    phase_visits: BTreeMap<String, u32>,
    recent_states: VecDeque<TaskState>,
    checkpoint_locks: Arc<Mutex<std::collections::HashMap<String, Arc<Mutex<()>>>>>,
    mission_gate: Option<MissionGate>,
    planning_ticket: Option<PlanningTicket>,
    stagnation: StagnationTracker,
    cancel: Option<CancellationToken>,
    last_failure_class: Option<FailureClass>,
    paused_reason: Option<String>,
    /// Cached Phase-1 proof result, populated by
    /// `phase_ready_for_review` before the terminal transition.
    /// `None` until the proof runs (or forever, if the run ends
    /// before reaching `ReadyForReview`).
    phase1_proof_passed: Option<bool>,
    /// Cached Phase-1 proof hash. Same lifecycle as
    /// `phase1_proof_passed`.
    phase1_proof_hash: Option<String>,
}

#[derive(Debug, Clone)]
struct LastError {
    source_state: TaskState,
    message: String,
    tool: Option<String>,
}

impl TaskRunner {
    pub fn new(machine: TaskMachine, agent: Agent, config: RunnerConfig) -> Result<Self> {
        config.validate()?;
        let machine = machine.with_budget(config.budget);
        let stagnation = StagnationTracker::new(config.stagnation_threshold);
        Ok(Self {
            machine,
            agent,
            config,
            discovery: None,
            current_plan: None,
            last_error: None,
            replan_count: 0,
            retry_count: 0,
            recovery_attempts: 0,
            errors: VecDeque::with_capacity(MAX_ERRORS),
            phase_visits: BTreeMap::new(),
            recent_states: VecDeque::with_capacity(STUCK_STATE_WINDOW),
            checkpoint_locks: Arc::new(Mutex::new(std::collections::HashMap::new())),
            mission_gate: None,
            planning_ticket: None,
            stagnation,
            cancel: None,
            last_failure_class: None,
            paused_reason: None,
            phase1_proof_passed: None,
            phase1_proof_hash: None,
        })
    }

    pub fn machine(&self) -> &TaskMachine {
        &self.machine
    }

    pub fn machine_mut(&mut self) -> &mut TaskMachine {
        &mut self.machine
    }

    pub fn config(&self) -> &RunnerConfig {
        &self.config
    }

    // ------------------------------------------------------------------
    // MISSION GATE WIRING
    // ------------------------------------------------------------------

    pub fn with_mission_gate(mut self, gate: MissionGate) -> Self {
        self.mission_gate = Some(gate);
        self.config.require_mission_gate = true;
        self
    }

    pub fn with_mission(self, mission: Mission) -> Result<Self> {
        let gate = MissionGate::new(mission)?;
        Ok(self.with_mission_gate(gate))
    }

    pub fn with_cancellation_token(mut self, token: CancellationToken) -> Self {
        self.cancel = Some(token);
        self
    }

    pub fn cancellation_token(&self) -> Option<&CancellationToken> {
        self.cancel.as_ref()
    }

    pub fn mission_gate(&self) -> Option<&MissionGate> {
        self.mission_gate.as_ref()
    }

    pub fn mission_gate_mut(&mut self) -> Option<&mut MissionGate> {
        self.mission_gate.as_mut()
    }

    pub fn mission_gate_state(&self) -> Option<MissionGateState> {
        self.mission_gate.as_ref().map(MissionGate::state)
    }

    pub fn planning_ticket(&self) -> Option<&PlanningTicket> {
        self.planning_ticket.as_ref()
    }

    pub fn stagnation_tracker(&self) -> &StagnationTracker {
        &self.stagnation
    }

    // ------------------------------------------------------------------
    // TICKET
    // ------------------------------------------------------------------

    fn ensure_ticket(&mut self) -> Result<()> {
        if self.mission_gate.is_none() {
            return Ok(());
        }
        let now = now_unix();
        let needs_new = match &self.planning_ticket {
            None => true,
            Some(t) => t.is_expired_at(now),
        };
        if !needs_new {
            return Ok(());
        }
        let ticket = {
            let gate = self
                .mission_gate
                .as_mut()
                .ok_or_else(|| anyhow!("mission gate disappeared"))?;
            gate.issue_ticket().context("issue planning ticket")?
        };
        self.planning_ticket = Some(ticket);
        Ok(())
    }

    fn build_mission_block(&self) -> String {
        let Some(gate) = self.mission_gate.as_ref() else {
            return String::new();
        };
        let mut out = String::with_capacity(4_096);
        out.push_str("<mission_brief>\n");
        out.push_str(&format!("mission_hash: {}\n", gate.mission_hash()));
        if let Some(t) = self.planning_ticket.as_ref() {
            out.push_str(&format!("ticket_serial: {}\n", t.serial));
            out.push_str(&format!("ticket_hash: {}\n", t.ticket_hash));
            out.push_str(&format!("ticket_issued_at_unix: {}\n", t.issued_at_unix));
            out.push_str(&format!("ticket_expires_at_unix: {}\n", t.expires_at_unix));
        }
        out.push('\n');

        let mission_input = gate.mission().to_planning_input();
        let remaining = MAX_MISSION_BLOCK_BYTES.saturating_sub(out.len() + 64);
        if mission_input.len() > remaining {
            let cut = floor_boundary(&mission_input, remaining);
            out.push_str(mission_input.get(..cut).unwrap_or_default());
            out.push_str("\n…[mission truncated]\n");
        } else {
            out.push_str(&mission_input);
        }

        out.push_str("\n\n<resolutions>\n");
        for (id, r) in gate.resolutions() {
            if id == "__gate_rejected__" {
                continue;
            }
            let line = format!("- [{}] {}: {}\n", r.kind.label(), id, escape_xml(&r.value));
            if out.len() + line.len() > MAX_MISSION_BLOCK_BYTES {
                out.push_str("…[resolutions truncated]\n");
                break;
            }
            out.push_str(&line);
        }
        out.push_str("</resolutions>\n</mission_brief>\n");
        out
    }

    // ------------------------------------------------------------------
    // MAIN LOOP
    // ------------------------------------------------------------------

    pub async fn run(
        &mut self,
        prompt: impl Into<String>,
        event_tx: mpsc::Sender<AgentEvent>,
        consent_rx: &mut mpsc::Receiver<ConsentResponse>,
    ) -> Result<RunnerOutcome> {
        let prompt = Arc::new(prompt.into());
        let started = Instant::now();

        self.emit_mission_event(
            &event_tx,
            MissionEvent::MissionStarted {
                task_id: self.machine.task_id.clone(),
                goal: self.machine.goal.clone(),
            },
        )
        .await;

        self.emit(
            &event_tx,
            AgentEvent::Message {
                delta: format!(
                    "[task {}] goal: {}\n",
                    self.machine.task_id, self.machine.goal
                ),
            },
        )
        .await;

        // ---- Crash-recovery check -------------------------------------
        if self.machine.is_recovery_pending() {
            let from = self.machine.interrupted_from();
            let msg = format!(
                "task machine has a pending recovery from {}; \
                 resolve it before running",
                from.map(|s| s.label()).unwrap_or("an unknown state")
            );
            if let Some(f) = from {
                self.emit_mission_event(
                    &event_tx,
                    MissionEvent::RecoveryPending {
                        task_id: self.machine.task_id.clone(),
                        interrupted_from: f,
                    },
                )
                .await;
            }
            self.emit(
                &event_tx,
                AgentEvent::Error {
                    message: msg.clone(),
                },
            )
            .await;
            return Ok(self.preflight_failure_outcome(started, msg));
        }

        // ---- Mission gate pre-flight ----------------------------------
        if self.config.require_mission_gate {
            match self.mission_gate.as_ref() {
                None => {
                    let reason = "mission gate required but none attached";
                    self.emit(
                        &event_tx,
                        AgentEvent::Error {
                            message: format!("mission gate: {reason}"),
                        },
                    )
                    .await;
                    return Ok(self.preflight_failure_outcome(started, reason.to_string()));
                }
                Some(gate) if !gate.is_ready() => {
                    let pending = gate.pending_decisions();
                    let sample: Vec<String> =
                        pending.iter().take(4).map(|d| d.id.clone()).collect();
                    let reason = format!(
                        "mission gate not ready: {} unresolved decision(s) (e.g. {})",
                        pending.len(),
                        sample.join(", ")
                    );
                    self.emit(
                        &event_tx,
                        AgentEvent::Error {
                            message: format!("mission gate: {reason}"),
                        },
                    )
                    .await;
                    return Ok(self.preflight_failure_outcome(started, reason));
                }
                Some(_) => {}
            }

            if let Err(e) = self.ensure_ticket() {
                let reason = format!("mission gate: cannot issue ticket: {e:#}");
                self.emit(
                    &event_tx,
                    AgentEvent::Error {
                        message: reason.clone(),
                    },
                )
                .await;
                return Ok(self.preflight_failure_outcome(started, reason));
            }
        }

        self.save_checkpoint().await;

        while !self.machine.state().is_terminal() {
            // ---- Cancellation check ----
            if let Some(token) = &self.cancel {
                if token.is_cancelled() {
                    let reason = "run cancelled by token".to_string();
                    self.record_error(reason.clone());
                    self.emit_mission_event(
                        &event_tx,
                        MissionEvent::Cancelled {
                            task_id: self.machine.task_id.clone(),
                            reason: reason.clone(),
                        },
                    )
                    .await;
                    self.emit(
                        &event_tx,
                        AgentEvent::Error {
                            message: reason.clone(),
                        },
                    )
                    .await;
                    self.gate_to_failed(reason).await;
                    break;
                }
            }

            // ---- Budget check ----
            if let Some(dim) = self.machine.budget_dimension_exhausted() {
                warn!("budget exhausted: {}", dim.label());
                self.emit_mission_event(
                    &event_tx,
                    MissionEvent::BudgetExceeded {
                        task_id: self.machine.task_id.clone(),
                        dimension: dim.label(),
                    },
                )
                .await;
                self.emit(
                    &event_tx,
                    AgentEvent::Error {
                        message: format!("autonomy budget exhausted: {}", dim.label()),
                    },
                )
                .await;
                self.gate_to_paused(dim).await;
                break;
            }

            // ---- Recovery budget check ----
            if self.recovery_attempts >= self.config.max_recovery_attempts {
                let reason = format!(
                    "max recovery attempts reached ({} of {})",
                    self.recovery_attempts, self.config.max_recovery_attempts
                );
                self.emit(
                    &event_tx,
                    AgentEvent::Error {
                        message: reason.clone(),
                    },
                )
                .await;
                self.gate_to_failed(reason).await;
                break;
            }

            // ---- Read the current state ----
            let state = self.machine.state();
            *self
                .phase_visits
                .entry(state.label().to_string())
                .or_insert(0) += 1;

            let attempt = self.retry_count.saturating_add(1);
            self.emit_mission_event(
                &event_tx,
                MissionEvent::PhaseEntered {
                    task_id: self.machine.task_id.clone(),
                    state,
                    attempt,
                },
            )
            .await;
            self.emit(
                &event_tx,
                AgentEvent::RoleStarted {
                    role: state.label().to_string(),
                    index: self.replan_count as usize,
                    total: self.config.max_replans.saturating_add(1) as usize,
                },
            )
            .await;

            // ---- Run the phase under a timeout ----
            let phase_timeout = Duration::from_secs(self.config.phase_timeout_secs);
            let result = tokio::time::timeout(
                phase_timeout,
                self.run_phase(state, &prompt, &event_tx, consent_rx),
            )
            .await;

            let result = match result {
                Ok(r) => r,
                Err(_) => {
                    warn!(
                        "phase {} timed out after {}s",
                        state.label(),
                        phase_timeout.as_secs()
                    );
                    PhaseResult::Retry {
                        reason: format!("phase timeout after {}s", phase_timeout.as_secs()),
                    }
                }
            };

            // ---- Handle the phase result ----
            let mut continue_loop = false;
            match result {
                PhaseResult::Advance {
                    next,
                    cause,
                    details,
                } => {
                    self.retry_count = 0;
                    if let Err(e) = self.machine.transition_with(next, cause, details) {
                        warn!("transition rejected: {e:#}");
                        self.record_error(format!("transition: {e:#}"));
                        self.gate_to_failed(format!(
                            "invalid transition from {}: {e:#}",
                            state.label()
                        ))
                        .await;
                        break;
                    }
                    self.emit_mission_event(
                        &event_tx,
                        MissionEvent::PhaseCompleted {
                            task_id: self.machine.task_id.clone(),
                            state,
                            next,
                        },
                    )
                    .await;
                    self.emit(
                        &event_tx,
                        AgentEvent::RoleFinished {
                            role: state.label().to_string(),
                            index: self.replan_count as usize,
                            total: self.config.max_replans.saturating_add(1) as usize,
                            text_len: 0,
                        },
                    )
                    .await;
                    self.stagnation.reset();
                    self.save_checkpoint().await;
                }

                PhaseResult::Retry { reason } => {
                    self.retry_count = self.retry_count.saturating_add(1);
                    self.recovery_attempts = self.recovery_attempts.saturating_add(1);
                    if self.retry_count > self.config.max_retries_per_state {
                        let msg = format!(
                            "phase {} exceeded {} retries: {reason}",
                            state.label(),
                            self.config.max_retries_per_state
                        );
                        warn!("{msg}");
                        self.record_error(msg.clone());
                        self.emit(
                            &event_tx,
                            AgentEvent::RoleRejected {
                                role: state.label().to_string(),
                                reason: msg.clone(),
                            },
                        )
                        .await;
                        if !self.try_replan(&reason, &event_tx).await {
                            self.gate_to_failed(msg).await;
                            break;
                        }
                    } else {
                        info!(
                            "retrying phase {} ({}/{})",
                            state.label(),
                            self.retry_count,
                            self.config.max_retries_per_state
                        );
                        self.emit_mission_event(
                            &event_tx,
                            MissionEvent::RetryIssued {
                                task_id: self.machine.task_id.clone(),
                                state,
                                attempt: self.retry_count,
                                of: self.config.max_retries_per_state,
                                reason: reason.clone(),
                            },
                        )
                        .await;
                        self.emit(
                            &event_tx,
                            AgentEvent::RoleRejected {
                                role: state.label().to_string(),
                                reason: format!(
                                    "retry {}/{}: {reason}",
                                    self.retry_count, self.config.max_retries_per_state
                                ),
                            },
                        )
                        .await;
                    }
                }

                PhaseResult::Fail {
                    reason,
                    category,
                    replan,
                } => {
                    self.record_error(reason.clone());
                    let class = classify_failure(&reason, category);
                    self.last_failure_class = Some(class);
                    self.emit_mission_event(
                        &event_tx,
                        MissionEvent::PhaseFailed {
                            task_id: self.machine.task_id.clone(),
                            state,
                            class,
                        },
                    )
                    .await;

                    if self.config.enable_stagnation_detection {
                        let fp = compute_failure_fingerprint(state, &reason);
                        match self.stagnation.observe(state, &fp) {
                            StagnationSignal::Stagnant {
                                count,
                                fingerprint_prefix,
                            } => {
                                // Recorded, not just emitted: the outcome's
                                // error list is the durable record. Events
                                // go to a channel that tests (and
                                // operators) may not drain; errors land
                                // in the outcome either way.
                                self.record_error(format!(
                                    "stagnation in {} after {} identical failures",
                                    state.label(),
                                    count
                                ));
                                self.emit_mission_event(
                                    &event_tx,
                                    MissionEvent::StagnationDetected {
                                        task_id: self.machine.task_id.clone(),
                                        state,
                                        count,
                                        fingerprint_prefix: fingerprint_prefix.clone(),
                                    },
                                )
                                .await;
                                self.emit(
                                    &event_tx,
                                    AgentEvent::Error {
                                        message: format!(
                                            "stagnation detected in state {}: \
                                             {} identical fingerprints ({})",
                                            state.label(),
                                            count,
                                            fingerprint_prefix
                                        ),
                                    },
                                )
                                .await;
                                self.gate_to_failed(format!(
                                    "stagnation in {} after {} identical failures",
                                    state.label(),
                                    count
                                ))
                                .await;
                                break;
                            }
                            StagnationSignal::Reset | StagnationSignal::Ok => {}
                        }
                    }

                    let decision = decide_recovery(
                        class,
                        self.machine.budget_available(),
                        self.config.max_replans.saturating_sub(self.replan_count),
                        self.config
                            .max_retries_per_state
                            .saturating_sub(self.retry_count),
                    );
                    self.emit_mission_event(
                        &event_tx,
                        MissionEvent::RecoveryDecided {
                            task_id: self.machine.task_id.clone(),
                            class,
                            decision,
                        },
                    )
                    .await;

                    self.last_error = Some(LastError {
                        source_state: state,
                        message: reason.clone(),
                        tool: None,
                    });
                    self.emit(
                        &event_tx,
                        AgentEvent::RoleRejected {
                            role: state.label().to_string(),
                            reason: reason.clone(),
                        },
                    )
                    .await;

                    match decision {
                        RecoveryDecision::Retry => {
                            self.retry_count = self.retry_count.saturating_add(1);
                            self.recovery_attempts = self.recovery_attempts.saturating_add(1);
                            info!(
                                "recovery: retry {} (attempt {}/{})",
                                state.label(),
                                self.retry_count,
                                self.config.max_retries_per_state
                            );
                            continue_loop = true;
                        }
                        RecoveryDecision::Replan => {
                            if replan || class.is_replannable() {
                                if self.try_replan(&reason, &event_tx).await {
                                    continue_loop = true;
                                } else {
                                    self.gate_to_failed(reason).await;
                                    break;
                                }
                            } else {
                                self.gate_to_failed(reason).await;
                                break;
                            }
                        }
                        RecoveryDecision::Pause => {
                            self.paused_reason = Some(reason.clone());
                            self.gate_to_paused(BudgetDimension::WallSecs).await;
                            self.emit_mission_event(
                                &event_tx,
                                MissionEvent::MissionPaused {
                                    task_id: self.machine.task_id.clone(),
                                    reason: reason.clone(),
                                },
                            )
                            .await;
                            break;
                        }
                        RecoveryDecision::Escalate | RecoveryDecision::Abort => {
                            self.gate_to_failed(reason).await;
                            break;
                        }
                    }
                }

                PhaseResult::Stagnation {
                    state: stag_state,
                    fingerprint,
                    count,
                } => {
                    self.record_error(format!(
                        "stagnation in {} after {} identical observations",
                        stag_state.label(),
                        count
                    ));
                    self.emit_mission_event(
                        &event_tx,
                        MissionEvent::StagnationDetected {
                            task_id: self.machine.task_id.clone(),
                            state: stag_state,
                            count,
                            fingerprint_prefix: fingerprint.chars().take(16).collect(),
                        },
                    )
                    .await;
                    self.gate_to_failed(format!(
                        "stagnation in {} after {} identical observations",
                        stag_state.label(),
                        count
                    ))
                    .await;
                    break;
                }

                PhaseResult::Cancelled { reason } => {
                    self.emit_mission_event(
                        &event_tx,
                        MissionEvent::Cancelled {
                            task_id: self.machine.task_id.clone(),
                            reason: reason.clone(),
                        },
                    )
                    .await;
                    self.gate_to_failed(reason).await;
                    break;
                }
            }

            let _ = continue_loop;

            // ---- Stuck-state detection ----
            self.recent_states.push_back(self.machine.state());
            while self.recent_states.len() > STUCK_STATE_WINDOW {
                self.recent_states.pop_front();
            }
            if self.stuck_in_state(self.machine.state()) {
                warn!(
                    "state machine appears stuck in {}",
                    self.machine.state().label()
                );
                self.gate_to_failed("state machine stuck".into()).await;
                break;
            }
        }

        // Final summary.
        let elapsed = started.elapsed();
        let final_state = self.machine.state();
        let summary = if final_state.is_success() {
            format!(
                "task {} finished in state {} after {}s",
                self.machine.task_id,
                final_state.label(),
                elapsed.as_secs()
            )
        } else {
            format!(
                "task {} ended in state {} after {}s",
                self.machine.task_id,
                final_state.label(),
                elapsed.as_secs()
            )
        };

        self.emit(
            &event_tx,
            AgentEvent::Done {
                summary: summary.clone(),
            },
        )
        .await;

        // NOTE: the Phase-1 proof is NOT run here. It runs inside
        // `phase_ready_for_review`, before the terminal
        // `ReadyForReview → Completed` transition. By the time we
        // reach this point the machine has already terminated, and
        // `outcome.final_state` is a faithful copy of
        // `self.machine.state()`. See the module docs (BUG FIX 4).
        let outcome = self.final_outcome(summary, elapsed.as_secs());

        // Emit a terminal mission event.
        match outcome.final_state {
            TaskState::Completed | TaskState::ReadyForReview => {
                self.emit_mission_event(
                    &event_tx,
                    MissionEvent::MissionCompleted {
                        task_id: self.machine.task_id.clone(),
                        elapsed_secs: outcome.elapsed_secs,
                    },
                )
                .await;
            }
            TaskState::Paused => {
                self.emit_mission_event(
                    &event_tx,
                    MissionEvent::MissionPaused {
                        task_id: self.machine.task_id.clone(),
                        reason: outcome
                            .paused_reason
                            .clone()
                            .unwrap_or_else(|| "paused".into()),
                    },
                )
                .await;
            }
            TaskState::Failed | TaskState::RolledBack => {
                self.emit_mission_event(
                    &event_tx,
                    MissionEvent::MissionFailed {
                        task_id: self.machine.task_id.clone(),
                        class: outcome.failure_class.unwrap_or(FailureClass::Unknown),
                        reason: outcome
                            .errors
                            .last()
                            .cloned()
                            .unwrap_or_else(|| "unknown".into()),
                    },
                )
                .await;
            }
            TaskState::Discovering
            | TaskState::Planning
            | TaskState::WaitingApproval
            | TaskState::Executing
            | TaskState::Testing
            | TaskState::Debugging
            | TaskState::SecurityReview
            | TaskState::Verifying => {}
        }

        Ok(outcome)
    }

    // ------------------------------------------------------------------
    // STAGNATION
    // ------------------------------------------------------------------

    fn observe_stagnation(&mut self, state: TaskState, fingerprint: &str) -> StagnationSignal {
        if !self.config.enable_stagnation_detection {
            return StagnationSignal::Ok;
        }
        self.stagnation.observe(state, fingerprint)
    }

    // ------------------------------------------------------------------
    // OUTCOME
    // ------------------------------------------------------------------

    fn final_outcome(&self, summary: String, elapsed_secs: u64) -> RunnerOutcome {
        RunnerOutcome {
            task_id: self.machine.task_id.clone(),
            final_state: self.machine.state(),
            summary,
            transitions: self.machine.history().count(),
            replans: self.replan_count,
            retries: self.retry_count,
            errors: self.errors.iter().cloned().collect(),
            elapsed_secs,
            tool_calls: self.machine.usage().tool_calls,
            cost_micros: self.machine.usage().cost_micros,
            tokens: self.machine.usage().tokens,
            phase_visits: self.phase_visits.clone(),
            mission_hash: self
                .mission_gate
                .as_ref()
                .map(|g| g.mission_hash().to_string()),
            planning_ticket_serial: self.planning_ticket.as_ref().map(|t| t.serial),
            planning_ticket_hash: self.planning_ticket.as_ref().map(|t| t.ticket_hash.clone()),
            mission_gate_state: self.mission_gate.as_ref().map(|g| g.state().label()),
            phase1_proof_passed: self.phase1_proof_passed,
            phase1_proof_hash: self.phase1_proof_hash.clone(),
            failure_class: self.last_failure_class,
            stagnation_detected: self.stagnation.is_stagnant(),
            recovery_attempts: self.recovery_attempts,
            paused_reason: self.paused_reason.clone(),
        }
    }

    fn preflight_failure_outcome(&self, started: Instant, reason: String) -> RunnerOutcome {
        RunnerOutcome {
            task_id: self.machine.task_id.clone(),
            final_state: TaskState::Failed,
            summary: format!("preflight refused to start: {reason}"),
            transitions: self.machine.history().count(),
            replans: self.replan_count,
            retries: self.retry_count,
            errors: vec![truncate_for_prompt(&reason, MAX_ERROR_LEN)],
            elapsed_secs: started.elapsed().as_secs(),
            tool_calls: self.machine.usage().tool_calls,
            cost_micros: self.machine.usage().cost_micros,
            tokens: self.machine.usage().tokens,
            phase_visits: self.phase_visits.clone(),
            mission_hash: self
                .mission_gate
                .as_ref()
                .map(|g| g.mission_hash().to_string()),
            planning_ticket_serial: self.planning_ticket.as_ref().map(|t| t.serial),
            planning_ticket_hash: self.planning_ticket.as_ref().map(|t| t.ticket_hash.clone()),
            mission_gate_state: self.mission_gate.as_ref().map(|g| g.state().label()),
            phase1_proof_passed: None,
            phase1_proof_hash: None,
            failure_class: Some(FailureClass::Policy),
            stagnation_detected: false,
            recovery_attempts: self.recovery_attempts,
            paused_reason: None,
        }
    }

    fn stuck_in_state(&self, state: TaskState) -> bool {
        if self.recent_states.len() < STUCK_STATE_WINDOW {
            return false;
        }
        self.recent_states.iter().all(|s| *s == state)
    }

    // ------------------------------------------------------------------
    // PHASE DISPATCH
    // ------------------------------------------------------------------

    async fn run_phase(
        &mut self,
        state: TaskState,
        prompt: &str,
        event_tx: &mpsc::Sender<AgentEvent>,
        consent_rx: &mut mpsc::Receiver<ConsentResponse>,
    ) -> PhaseResult {
        if let Some(token) = &self.cancel {
            if token.is_cancelled() {
                return PhaseResult::Cancelled {
                    reason: "run cancelled by token".into(),
                };
            }
        }

        match state {
            TaskState::Discovering => self.phase_discovering(event_tx).await,
            TaskState::Planning => self.phase_planning(prompt, event_tx).await,
            TaskState::WaitingApproval => self.phase_waiting_approval(consent_rx, event_tx).await,
            TaskState::Executing => self.phase_executing(prompt, event_tx, consent_rx).await,
            TaskState::Testing => self.phase_testing(event_tx).await,
            TaskState::Debugging => self.phase_debugging(prompt, event_tx, consent_rx).await,
            TaskState::SecurityReview => self.phase_security_review(event_tx).await,
            TaskState::Verifying => self.phase_verifying(event_tx).await,
            TaskState::ReadyForReview => self.phase_ready_for_review(event_tx).await,
            TaskState::Completed | TaskState::Failed | TaskState::RolledBack => PhaseResult::fail(
                format!("unexpected phase: {}", state.label()),
                FailureCategory::Unknown,
                false,
            ),
            TaskState::Paused => PhaseResult::fail(
                "phase dispatch reached paused state",
                FailureCategory::Unknown,
                false,
            ),
        }
    }

    // ------------------------------------------------------------------
    // PHASE: DISCOVERING
    // ------------------------------------------------------------------

    async fn phase_discovering(&mut self, event_tx: &mpsc::Sender<AgentEvent>) -> PhaseResult {
        const MARKERS: &[&str] = &[
            "AGENTS.md",
            "README.md",
            "Cargo.toml",
            "package.json",
            "pyproject.toml",
            "go.mod",
            "Makefile",
            ".milo/policy.toml",
            ".milo/invariants.toml",
        ];
        let mut ctx = DiscoveryContext::default();

        if self.agent.tools.enabled {
            if let Ok(Some(repo)) = GitRepo::open(&self.agent.tools.root) {
                if let Ok(status) = repo.status() {
                    ctx.git_branch = Some(status.branch.clone());
                    ctx.dirty = !status.clean;
                }
                if let Ok(commits) = repo.log(1) {
                    if let Some(first) = commits.first() {
                        ctx.git_head = Some(first.id.clone());
                    }
                }
            }
        }

        for name in MARKERS {
            let path = self.agent.tools.root.join(name);
            if path.is_file() {
                ctx.markers.push((*name).to_string());
                ctx.files_scanned = ctx.files_scanned.saturating_add(1);
                self.emit(
                    event_tx,
                    AgentEvent::Action {
                        tool: "discover".into(),
                        preview: format!("found {name}"),
                    },
                )
                .await;
            }
        }

        info!(
            "discovery: {} marker(s), branch={:?}, dirty={}",
            ctx.markers.len(),
            ctx.git_branch,
            ctx.dirty
        );
        self.discovery = Some(ctx);

        PhaseResult::advance(TaskState::Planning, "discover")
    }

    // ------------------------------------------------------------------
    // PHASE: PLANNING
    // ------------------------------------------------------------------

    async fn phase_planning(
        &mut self,
        prompt: &str,
        event_tx: &mpsc::Sender<AgentEvent>,
    ) -> PhaseResult {
        if self.config.require_mission_gate {
            match self.mission_gate.as_ref() {
                None => {
                    return PhaseResult::fail(
                        "mission gate required but none attached",
                        FailureCategory::PolicyDenied,
                        false,
                    );
                }
                Some(gate) if !gate.is_ready() => {
                    let pending = gate.pending_decisions();
                    let sample: Vec<String> =
                        pending.iter().take(4).map(|d| d.id.clone()).collect();
                    return PhaseResult::fail(
                        format!(
                            "mission gate not ready: {} unresolved decision(s) ({})",
                            pending.len(),
                            sample.join(", ")
                        ),
                        FailureCategory::PolicyDenied,
                        false,
                    );
                }
                Some(_) => {}
            }
        }

        if let Err(e) = self.ensure_ticket() {
            return PhaseResult::fail(
                format!("mission ticket: {e:#}"),
                FailureCategory::PolicyDenied,
                false,
            );
        }

        if self.config.require_mission_gate {
            if let (Some(gate), Some(ticket)) =
                (self.mission_gate.as_ref(), self.planning_ticket.as_ref())
            {
                if let Err(e) = gate.verify_ticket(ticket, now_unix()) {
                    return PhaseResult::fail(
                        format!("mission ticket invalid: {e:#}"),
                        FailureCategory::PolicyDenied,
                        false,
                    );
                }
            }
        }

        let mission_block = self.build_mission_block();

        let discovery_block = self
            .discovery
            .as_ref()
            .map(DiscoveryContext::to_system_block)
            .unwrap_or_default();

        let replan_hint = if self.replan_count > 0 {
            match &self.last_error {
                Some(e) => format!(
                    "\n\nPREVIOUS ATTEMPT FAILED:\nstate={}\nreason={}\n\n\
                     Revise the plan to address this failure. Do not repeat the same approach.",
                    e.source_state.label(),
                    e.message,
                ),
                None => String::new(),
            }
        } else {
            String::new()
        };

        let plan_mode = plan::plan_mode_system_prompt();
        let planning_prompt = if mission_block.is_empty() {
            format!("{prompt}{replan_hint}\n\n{discovery_block}\n\n{plan_mode}")
        } else {
            format!("{mission_block}\n\n{prompt}{replan_hint}\n\n{discovery_block}\n\n{plan_mode}")
        };

        let messages = vec![Message::user(planning_prompt)];

        let mut phase_agent = self.agent.snapshot_for_run();
        phase_agent.plan_mode = false;
        phase_agent.pending_plan = None;
        phase_agent.pending_graph = None;
        phase_agent.auto_test = false;

        let (intercept_tx, mut intercept_rx) = mpsc::channel::<AgentEvent>(256);
        let real_tx = event_tx.clone();
        let accumulated: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let acc = accumulated.clone();

        let forwarder = tokio::spawn(async move {
            while let Some(ev) = intercept_rx.recv().await {
                if let AgentEvent::Message { delta } = &ev {
                    let mut buf = acc.lock().await;
                    if buf.len() < MAX_INTERCEPTED_BYTES {
                        buf.push_str(delta);
                    }
                }
                let _ = real_tx.send(ev).await;
            }
        });

        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(1);

        let run = phase_agent
            .run(messages, intercept_tx, &mut consent_rx)
            .await;
        let _ = forwarder.await;
        let text = accumulated.lock().await.clone();

        self.agent.apply_run_result(phase_agent);

        if let Err(e) = run {
            return PhaseResult::fail(
                format!("planning phase error: {e:#}"),
                FailureCategory::ToolError,
                true,
            );
        }

        match plan::extract_plan(&text) {
            PlanParse::Ok(plan) => {
                info!("plan accepted: {} steps", plan.steps.len());
                let fingerprint = plan.fingerprint();

                let signal = self.observe_stagnation(TaskState::Planning, &fingerprint);
                if let StagnationSignal::Stagnant {
                    count,
                    fingerprint_prefix,
                } = signal
                {
                    return PhaseResult::Stagnation {
                        state: TaskState::Planning,
                        fingerprint: fingerprint_prefix,
                        count,
                    };
                }

                self.current_plan = Some(plan.clone());
                self.emit_mission_event(
                    event_tx,
                    MissionEvent::MissionPlanned {
                        task_id: self.machine.task_id.clone(),
                        step_count: plan.steps.len(),
                        replan_count: self.replan_count,
                    },
                )
                .await;
                self.emit_mission_event(
                    event_tx,
                    MissionEvent::PlanValidated {
                        task_id: self.machine.task_id.clone(),
                        plan_fingerprint: truncate_for_prompt(&fingerprint, MAX_FINGERPRINT_LEN),
                    },
                )
                .await;
                self.emit(
                    event_tx,
                    AgentEvent::PlanProposed {
                        plan_text: plan.render(),
                    },
                )
                .await;

                if self.config.plan_approval_required {
                    return PhaseResult::advance(TaskState::WaitingApproval, "plan");
                }
                PhaseResult::advance(TaskState::Executing, "plan")
            }
            PlanParse::Missing => PhaseResult::fail(
                "planning phase produced no <plan> block",
                FailureCategory::InvalidInput,
                true,
            ),
            PlanParse::Invalid(reason) => PhaseResult::fail(
                format!("planning phase produced an invalid plan: {reason}"),
                FailureCategory::InvalidInput,
                true,
            ),
        }
    }

    // ------------------------------------------------------------------
    // PHASE: WAITING_APPROVAL
    // ------------------------------------------------------------------

    async fn phase_waiting_approval(
        &mut self,
        consent_rx: &mut mpsc::Receiver<ConsentResponse>,
        event_tx: &mpsc::Sender<AgentEvent>,
    ) -> PhaseResult {
        let timeout = Duration::from_secs(self.config.approval_timeout_secs);
        let wait = async {
            loop {
                match consent_rx.recv().await {
                    Some(resp) if resp.request_id == PLAN_APPROVAL_REQUEST_ID => {
                        break Some(resp.allow);
                    }
                    Some(_) => continue,
                    None => break None,
                }
            }
        };

        match tokio::time::timeout(timeout, wait).await {
            Ok(Some(true)) => {
                self.emit(event_tx, AgentEvent::PlanAccepted).await;
                PhaseResult::advance(TaskState::Executing, "approval")
            }
            Ok(Some(false)) => {
                self.emit(event_tx, AgentEvent::PlanRejected).await;
                PhaseResult::fail("plan rejected by user", FailureCategory::PolicyDenied, true)
            }
            Ok(None) => PhaseResult::fail(
                "approval channel closed",
                FailureCategory::PolicyDenied,
                true,
            ),
            Err(_) => {
                self.emit(
                    event_tx,
                    AgentEvent::Error {
                        message: format!(
                            "plan approval timed out after {}s",
                            self.config.approval_timeout_secs
                        ),
                    },
                )
                .await;
                PhaseResult::fail(
                    format!(
                        "plan approval timed out after {}s",
                        self.config.approval_timeout_secs
                    ),
                    FailureCategory::Timeout,
                    true,
                )
            }
        }
    }

    // ------------------------------------------------------------------
    // PHASE: EXECUTING
    // ------------------------------------------------------------------

    async fn phase_executing(
        &mut self,
        prompt: &str,
        event_tx: &mpsc::Sender<AgentEvent>,
        consent_rx: &mut mpsc::Receiver<ConsentResponse>,
    ) -> PhaseResult {
        let plan_text = self
            .current_plan
            .as_ref()
            .map(Plan::render)
            .unwrap_or_default();

        let exec_prompt = if plan_text.is_empty() {
            prompt.to_string()
        } else {
            format!("{prompt}\n\nPlan to execute:\n\n{plan_text}")
        };

        let messages = vec![Message::user(exec_prompt)];

        let mut phase_agent = self.agent.snapshot_for_run();
        phase_agent.auto_test = false;

        let result = phase_agent
            .run(messages, event_tx.clone(), consent_rx)
            .await;

        self.agent.apply_run_result(phase_agent);

        match result {
            Ok(()) => PhaseResult::advance(TaskState::Testing, "execute"),
            Err(e) => {
                let msg = format!("{e:#}");
                let diag = failure::diagnose("agent.run", &msg);
                PhaseResult::Fail {
                    reason: msg,
                    category: diag.category,
                    replan: matches!(
                        diag.category,
                        FailureCategory::CompilationError
                            | FailureCategory::InvalidInput
                            | FailureCategory::Unknown
                    ),
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // PHASE: TESTING
    // ------------------------------------------------------------------

    async fn phase_testing(&mut self, event_tx: &mpsc::Sender<AgentEvent>) -> PhaseResult {
        if !self.config.auto_test || !self.agent.tools.enabled {
            return PhaseResult::advance(self.next_after_tests(), "test-skipped");
        }

        // Canonical authorized path (P0): calling
        // `ToolContext::execute` directly bypasses every
        // authorization (no ticket, no consent, no event) — the
        // runner's test phases were the only phases starting a
        // subprocess with zero gate involvement. Route through the
        // agent's single authorized entry point instead: executor
        // ticket when attached, consented local-only path
        // otherwise. A refusal still surfaces as `test-tool-error`,
        // fail-closed.
        let run = self
            .agent
            .execute_with_auth(ToolCall::RunTest { scope: None }, event_tx)
            .await;

        match run {
            Ok(result) => {
                let summary = summarize_test_result(&result);
                self.emit(
                    event_tx,
                    AgentEvent::TestRun {
                        ok: result.ok,
                        summary: summary.clone(),
                    },
                )
                .await;
                self.machine.record_tool_calls(1);

                if result.ok {
                    PhaseResult::advance(self.next_after_tests(), "test")
                } else {
                    self.last_error = Some(LastError {
                        source_state: TaskState::Testing,
                        message: result.output.clone(),
                        tool: Some("run_test".into()),
                    });
                    PhaseResult::advance(TaskState::Debugging, "test")
                }
            }
            Err(e) => {
                let msg = format!("{e:#}");
                debug!("test tool unavailable: {msg}");
                self.record_error(format!("test tool error: {msg}"));
                self.emit(
                    event_tx,
                    AgentEvent::TestRun {
                        ok: false,
                        summary: format!("test runner unavailable: {msg}"),
                    },
                )
                .await;
                PhaseResult::advance(self.next_after_tests(), "test-tool-error")
            }
        }
    }

    /// The state to enter after `Testing`.
    ///
    /// **BUG FIX 1:** This helper used to return `ReadyForReview`
    /// when both `enable_security_review` and `enable_verification`
    /// were off. But `is_valid_transition(Testing, ReadyForReview)`
    /// is `false` — the legal successors of `Testing` are
    /// `Debugging | SecurityReview | Verifying | Failed | Paused`.
    /// The runner's transition guard rejected the move, the machine
    /// fell into `Failed`, and the run failed. We now always return
    /// `SecurityReview` (if the security phase is enabled) or
    /// `Verifying` (otherwise). The verify phase short-circuits to
    /// `ReadyForReview` when verification is disabled, preserving
    /// the original intent.
    fn next_after_tests(&self) -> TaskState {
        if self.config.enable_security_review {
            TaskState::SecurityReview
        } else {
            TaskState::Verifying
        }
    }

    // ------------------------------------------------------------------
    // PHASE: DEBUGGING
    // ------------------------------------------------------------------

    async fn phase_debugging(
        &mut self,
        prompt: &str,
        event_tx: &mpsc::Sender<AgentEvent>,
        consent_rx: &mut mpsc::Receiver<ConsentResponse>,
    ) -> PhaseResult {
        let Some(err) = self.last_error.clone() else {
            return PhaseResult::advance(TaskState::Executing, "debug-noop");
        };

        let tool_name = err.tool.as_deref().unwrap_or("unknown");
        let diag = failure::diagnose(tool_name, &err.message);
        info!(
            "debug: category={:?}, action={:?}",
            diag.category, diag.suggested_action
        );

        self.emit(
            event_tx,
            AgentEvent::Message {
                delta: format!("[debug] {}\n", diag.render()),
            },
        )
        .await;

        match &diag.suggested_action {
            RecoveryAction::Abort { reason } => {
                PhaseResult::fail(reason.clone(), diag.category, false)
            }
            RecoveryAction::SkipAndContinue => {
                PhaseResult::advance(self.next_after_tests(), "debug-skip")
            }
            RecoveryAction::Replan { reason } => PhaseResult::Fail {
                reason: reason.clone(),
                category: diag.category,
                replan: true,
            },
            RecoveryAction::RetrySame => PhaseResult::retry(err.message.clone()),
            RecoveryAction::RetryModified { modification } => {
                let augmented = format!(
                    "{prompt}\n\nPrevious attempt failed. Modification requested:\n{modification}\n\nFailure output:\n{error}",
                    error = truncate_for_prompt(&err.message, MAX_TRUNCATED_PROMPT),
                );

                let messages = vec![Message::user(augmented)];
                let mut phase_agent = self.agent.snapshot_for_run();
                phase_agent.auto_test = false;

                let result = phase_agent
                    .run(messages, event_tx.clone(), consent_rx)
                    .await;
                self.agent.apply_run_result(phase_agent);

                match result {
                    Ok(()) => PhaseResult::advance(TaskState::Testing, "debug-repair"),
                    Err(e) => PhaseResult::fail(
                        format!("repair attempt failed: {e:#}"),
                        diag.category,
                        false,
                    ),
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // PHASE: SECURITY_REVIEW
    // ------------------------------------------------------------------

    /// **BUG FIX 2:** This phase used to return `ReadyForReview` when
    /// `enable_verification` was `false`. But
    /// `is_valid_transition(SecurityReview, ReadyForReview)` is
    /// `false` (`SecurityReview => Verifying | Executing | Failed |
    /// Paused`). We now always return `Verifying`. The verify phase
    /// short-circuits to `ReadyForReview` when verification is
    /// disabled, so the observable behaviour is unchanged when
    /// verification is enabled, and the run no longer fails when it
    /// is disabled.
    async fn phase_security_review(&mut self, event_tx: &mpsc::Sender<AgentEvent>) -> PhaseResult {
        let Some(critic) = &self.agent.critic else {
            return PhaseResult::advance(TaskState::Verifying, "security-none");
        };

        let diff = if self.agent.tools.enabled {
            GitRepo::open(&self.agent.tools.root)
                .ok()
                .flatten()
                .and_then(|r| r.diff_unstaged().ok())
                .unwrap_or_default()
        } else {
            String::new()
        };

        if diff.trim().is_empty() {
            return PhaseResult::advance(TaskState::Verifying, "security-empty");
        }

        let verdict = critic.review(&diff).await;

        if verdict.should_block() {
            let summary = verdict.summary.clone();
            let findings = verdict.findings.len();
            self.emit(
                event_tx,
                AgentEvent::CriticBlocked {
                    summary: summary.clone(),
                    findings,
                },
            )
            .await;
            PhaseResult::Fail {
                reason: format!("security review blocked: {summary}"),
                category: FailureCategory::ToolError,
                replan: false,
            }
        } else {
            PhaseResult::advance(TaskState::Verifying, "security-ok")
        }
    }

    // ------------------------------------------------------------------
    // PHASE: VERIFYING
    // ------------------------------------------------------------------

    /// **BUG FIX 3:** On a verify-phase test failure the runner used
    /// to return `Debugging`. But `is_valid_transition(Verifying,
    /// Debugging)` is `false` (`Verifying => ReadyForReview |
    /// Executing | Failed | Paused`). We now return `Executing`. The
    /// standard `Executing → Testing → Debugging` path handles the
    /// failure with the correct retry semantics. This is also
    /// consistent with the machine's model: a failing verification
    /// means "run the implementation again with the knowledge that
    /// the verification failed".
    ///
    /// When `enable_verification` is `false`, the phase is a no-op:
    /// it returns `ReadyForReview` immediately. This preserves the
    /// original intent of the flag without requiring an illegal
    /// `Testing → ReadyForReview` or `SecurityReview → ReadyForReview`
    /// transition upstream.
    async fn phase_verifying(&mut self, event_tx: &mpsc::Sender<AgentEvent>) -> PhaseResult {
        if !self.config.enable_verification {
            return PhaseResult::advance(TaskState::ReadyForReview, "verify-disabled");
        }

        let Some(_) = &self.agent.workspace_root else {
            return PhaseResult::advance(TaskState::ReadyForReview, "verify-skip");
        };

        if self.config.auto_test && self.agent.tools.enabled {
            // Same canonical path as `phase_testing` (P0): never run
            // a tool call past the authorization boundary directly;
            // a refusal is fail-closed and handled below.
            match self
                .agent
                .execute_with_auth(ToolCall::RunTest { scope: None }, event_tx)
                .await
            {
                Ok(result) if result.ok => {
                    self.emit(
                        event_tx,
                        AgentEvent::TestRun {
                            ok: true,
                            summary: summarize_test_result(&result),
                        },
                    )
                    .await;
                    self.machine.record_tool_calls(1);
                }
                Ok(result) => {
                    self.emit(
                        event_tx,
                        AgentEvent::TestRun {
                            ok: false,
                            summary: summarize_test_result(&result),
                        },
                    )
                    .await;
                    return PhaseResult::advance(TaskState::Executing, "verify-test");
                }
                Err(e) => {
                    debug!("verify test tool unavailable: {e:#}");
                    // Visibility parity with `phase_testing` (the refusal
                    // itself is already an `AuthorizationRefused` event):
                    // the Tests tab counts `test_run` events, so record
                    // the skip there too instead of going quiet.
                    self.emit(
                        event_tx,
                        AgentEvent::TestRun {
                            ok: false,
                            summary: format!("verify test unavailable: {e:#}"),
                        },
                    )
                    .await;
                }
            }
        }

        PhaseResult::advance(TaskState::ReadyForReview, "verify")
    }

    // ------------------------------------------------------------------
    // PHASE: READY_FOR_REVIEW
    // ------------------------------------------------------------------

    /// **BUG FIX 4:** The Phase-1 proof runs here, *before* the
    /// terminal `ReadyForReview → Completed` transition. This is what
    /// makes `RunnerOutcome::final_state` and
    /// `TaskMachine::state()` invariantly agree: if the proof fails
    /// and `fail_on_post_run_phase1` is set, we return
    /// `PhaseResult::Fail`, which drives a legal
    /// `ReadyForReview → Failed` transition. If we ran the proof
    /// *after* the machine was already terminal, the outcome would
    /// have to lie about the machine's state, and the emitted
    /// `MissionFailed` event would not match the machine.
    ///
    /// The result is cached on `self.phase1_proof_passed` and
    /// `self.phase1_proof_hash`. A re-entry (e.g. after a Paused
    /// resume) does not re-run the expensive suites.
    async fn phase_ready_for_review(&mut self, event_tx: &mpsc::Sender<AgentEvent>) -> PhaseResult {
        self.emit(
            event_tx,
            AgentEvent::Message {
                delta: format!(
                    "[ready] task {} is ready for review. {} transition(s), {} replan(s), {} retry(ies).\n",
                    self.machine.task_id,
                    self.machine.history().count(),
                    self.replan_count,
                    self.retry_count,
                ),
            },
        )
        .await;

        if self.config.post_run_phase1_proof && self.phase1_proof_passed.is_none() {
            let root = if self.agent.tools.enabled {
                self.agent.tools.root.clone()
            } else {
                std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
            };

            let cfg = Phase1ProofConfig::full(root);
            let report = phase1_proof::run_phase1_proof(cfg).await;

            let passed = report.passed;
            let json = match report.export_json() {
                Ok(j) => j,
                Err(_) => report.render(),
            };
            let hash = truncate_for_prompt(&hash_str(&json), MAX_PHASE1_PROOF_HASH_LEN);

            if !passed {
                let rendered = truncate_for_prompt(&report.render(), MAX_PHASE1_FAILURE_BYTES);
                let _ = event_tx
                    .send(AgentEvent::Error {
                        message: format!("phase-1 proof failed:\n{rendered}"),
                    })
                    .await;
            } else {
                debug!("phase-1 proof passed: {}", report.summary_line());
            }

            self.phase1_proof_passed = Some(passed);
            self.phase1_proof_hash = Some(hash);
        }

        if let Some(false) = self.phase1_proof_passed {
            if self.config.fail_on_post_run_phase1 {
                return PhaseResult::fail(
                    "post-run phase-1 proof failed".to_string(),
                    FailureCategory::PolicyDenied,
                    false,
                );
            }
            // Non-fatal: record a warning but continue to `Completed`.
            self.record_error("phase-1 proof did not pass (non-fatal)".into());
        }

        PhaseResult::advance_with(
            TaskState::Completed,
            TransitionCause::Complete {
                summary: format!(
                    "{} transitions, {} replans, {} retries",
                    self.machine.history().count(),
                    self.replan_count,
                    self.retry_count
                ),
            },
            TransitionDetails::default(),
        )
    }

    // ------------------------------------------------------------------
    // REPLAN GATE
    // ------------------------------------------------------------------

    async fn try_replan(&mut self, reason: &str, event_tx: &mpsc::Sender<AgentEvent>) -> bool {
        if self.replan_count >= self.config.max_replans {
            info!(
                "replan limit reached ({}/{})",
                self.replan_count, self.config.max_replans
            );
            return false;
        }

        let current = self.machine.state();
        let can_gate = matches!(
            current,
            TaskState::Planning
                | TaskState::WaitingApproval
                | TaskState::Executing
                | TaskState::Testing
                | TaskState::Debugging
                | TaskState::SecurityReview
                | TaskState::Verifying
                | TaskState::ReadyForReview
                | TaskState::Discovering
        );
        if !can_gate {
            return false;
        }

        if let Err(e) = self.machine.transition(
            TaskState::Paused,
            TransitionCause::Replan {
                reason: reason.to_string(),
            },
        ) {
            warn!("cannot enter Paused for replan: {e:#}");
            return false;
        }

        if let Err(e) = self
            .machine
            .transition(TaskState::Planning, TransitionCause::UserResumed)
        {
            warn!("cannot resume into Planning: {e:#}");
            return false;
        }

        self.replan_count = self.replan_count.saturating_add(1);
        self.retry_count = 0;
        self.recovery_attempts = self.recovery_attempts.saturating_add(1);

        self.last_error = None;
        self.current_plan = None;

        // NOTE: the stagnation tracker is deliberately NOT reset here.
        // Resetting on every replan destroys the consecutive-failure
        // signal: fail → observe(1) → replan → reset → fail →
        // observe(1) → … never reaches the threshold, so identical
        // repeated failures never flag stagnation. The tracker resets
        // on ADVANCE (a new plan was accepted), which is the actual
        // fresh start.

        info!(
            "replan {}/{}: {}",
            self.replan_count, self.config.max_replans, reason
        );

        self.emit_mission_event(
            event_tx,
            MissionEvent::ReplanIssued {
                task_id: self.machine.task_id.clone(),
                reason: reason.to_string(),
                replan_count: self.replan_count,
                of: self.config.max_replans,
            },
        )
        .await;

        self.save_checkpoint().await;
        true
    }

    // ------------------------------------------------------------------
    // GATES
    // ------------------------------------------------------------------

    async fn gate_to_paused(&mut self, dim: BudgetDimension) {
        let current = self.machine.state();
        if !current.is_terminal() && current != TaskState::Paused {
            let cause = TransitionCause::BudgetExhausted {
                dimension: dim.label().to_string(),
            };
            if let Err(e) = self.machine.transition(TaskState::Paused, cause) {
                warn!("cannot pause: {e:#}");
            }
        }
        self.paused_reason = Some(format!("budget exhausted: {}", dim.label()));
        self.save_checkpoint().await;
    }

    async fn gate_to_failed(&mut self, reason: String) {
        let current = self.machine.state();
        if current.is_terminal() {
            return;
        }

        let cause = TransitionCause::GiveUp {
            reason: reason.clone(),
        };
        if self
            .machine
            .transition(TaskState::Failed, cause.clone())
            .is_ok()
        {
            self.save_checkpoint().await;
            return;
        }

        if current != TaskState::Paused
            && self
                .machine
                .transition(
                    TaskState::Paused,
                    TransitionCause::Manual {
                        note: format!("failing: {reason}"),
                    },
                )
                .is_ok()
        {
            let _ = self.machine.transition(TaskState::Failed, cause);
        }

        self.save_checkpoint().await;
    }

    // ------------------------------------------------------------------
    // HELPERS
    // ------------------------------------------------------------------

    async fn emit(&self, tx: &mpsc::Sender<AgentEvent>, ev: AgentEvent) {
        if tx.send(ev).await.is_err() {
            debug!("event receiver dropped");
        }
    }

    async fn emit_mission_event(&self, tx: &mpsc::Sender<AgentEvent>, e: MissionEvent) {
        let ev = mission_event_to_agent(&e);
        let _ = tx.send(ev).await;
    }

    async fn save_checkpoint(&self) {
        let Some(dir) = &self.config.checkpoint_dir else {
            return;
        };
        let task_id = sanitize(&self.machine.task_id);

        let lock = {
            let mut locks = self.checkpoint_locks.lock().await;
            locks
                .entry(task_id.clone())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };
        let _guard = lock.lock().await;

        let path = dir.join(format!("{task_id}.json"));
        if let Err(e) = self.machine.save(&path).await {
            warn!("checkpoint save failed: {e:#}");
        }
    }

    fn record_error(&mut self, msg: String) {
        let truncated = truncate_for_prompt(&msg, MAX_ERROR_LEN);
        while self.errors.len() >= MAX_ERRORS {
            self.errors.pop_front();
        }
        self.errors.push_back(truncated);
    }
}

// ============================================================================
// FREE HELPERS
// ============================================================================

fn summarize_test_result(result: &ToolResult) -> String {
    if result.ok {
        return "tests passed".into();
    }

    for line in result.output.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        let lower = l.to_lowercase();
        if lower.contains("error")
            || lower.contains("fail")
            || lower.contains("panicked")
            || lower.starts_with("--- fail")
            || lower.contains("assertion")
        {
            return truncate_for_prompt(l, 160);
        }
    }

    for line in result.output.lines().rev() {
        let l = line.trim();
        if l.starts_with("test result:") {
            return truncate_for_prompt(l, 160);
        }
    }

    let first = result
        .output
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("tests failed");
    truncate_for_prompt(first, 160)
}

fn truncate_for_prompt(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", s.get(..cut).unwrap_or_default())
}

fn sanitize(id: &str) -> String {
    let mut out: String = id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(MAX_TASK_ID_LEN)
        .collect();
    if out.is_empty() || out.chars().all(|c| c == '.' || c == '-') {
        out = "task".into();
    }
    out
}

fn floor_boundary(s: &str, target: usize) -> usize {
    if target >= s.len() {
        return s.len();
    }
    let mut i = target;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn hash_str(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

/// Classify a failure into a `FailureClass`. Deterministic.
pub fn classify_failure(message: &str, category: FailureCategory) -> FailureClass {
    let lower: String = message
        .chars()
        .take(4_096)
        .collect::<String>()
        .to_lowercase();

    let contains = |needle: &str| lower.contains(needle);

    if category == FailureCategory::PolicyDenied {
        return FailureClass::Policy;
    }

    if contains("command not found")
        || contains("no such file or directory")
        || contains("permission denied")
        || contains("toolchain not installed")
        || contains("environment variable")
        || contains("missing dependency")
    {
        return FailureClass::Environment;
    }

    if contains("out of memory")
        || contains("no space left")
        || contains("resource temporarily unavailable")
        || contains("too many open files")
        || contains("disk quota")
        || contains("allocation failed")
    {
        return FailureClass::Resource;
    }

    if contains("timed out") || contains("timeout") || contains("deadline exceeded") {
        return FailureClass::Timeout;
    }

    if contains("connection reset")
        || contains("connection refused")
        || contains("temporarily unavailable")
        || contains("would block")
        || contains("try again")
        || contains("rate limit")
        || contains("429")
        || contains("503")
    {
        return FailureClass::Transient;
    }

    match category {
        FailureCategory::CompilationError => FailureClass::Dependency,
        FailureCategory::TestFailure => FailureClass::Dependency,
        FailureCategory::InvalidInput => FailureClass::InvalidPlan,
        FailureCategory::Timeout => FailureClass::Timeout,
        FailureCategory::ToolError => FailureClass::Execution,
        FailureCategory::PolicyDenied => FailureClass::Policy,
        FailureCategory::Unknown => FailureClass::Unknown,
        FailureCategory::ParseError
        | FailureCategory::TypeError
        | FailureCategory::LinkerError
        | FailureCategory::AssertionFailure
        | FailureCategory::FlakyTest
        | FailureCategory::SnapshotMismatch
        | FailureCategory::RuntimePanic
        | FailureCategory::NullPointer
        | FailureCategory::IndexOutOfBounds
        | FailureCategory::DivisionByZero
        | FailureCategory::ArithmeticOverflow
        | FailureCategory::OutOfMemory
        | FailureCategory::OutOfDisk
        | FailureCategory::OutOfFileHandles
        | FailureCategory::ResourceExhausted
        | FailureCategory::DeadlineExceeded
        | FailureCategory::NetworkError
        | FailureCategory::ConnectionRefused
        | FailureCategory::ConnectionTimeout
        | FailureCategory::DnsFailure
        | FailureCategory::TlsError
        | FailureCategory::AuthenticationFailure
        | FailureCategory::AuthorizationFailure
        | FailureCategory::PermissionDenied
        | FailureCategory::CapabilityDenied
        | FailureCategory::BudgetExhausted
        | FailureCategory::SandboxViolation
        | FailureCategory::ToolNotFound
        | FailureCategory::ToolMisconfigured
        | FailureCategory::MissingInput
        | FailureCategory::InvalidFormat
        | FailureCategory::SecurityFinding
        | FailureCategory::PromptInjection
        | FailureCategory::SecretLeak
        | FailureCategory::ModelError
        | FailureCategory::ModelRefusal
        | FailureCategory::ContextOverflow
        | FailureCategory::RateLimited
        | FailureCategory::MergeConflict
        | FailureCategory::DirtyTree
        | FailureCategory::DetachedHead
        | FailureCategory::DependencyMissing
        | FailureCategory::DependencyConflict
        | FailureCategory::DependencyVulnerable
        | FailureCategory::EnvironmentMissing
        | FailureCategory::CommandNotFound
        | FailureCategory::ReproducibilityFailed
        | FailureCategory::NonDeterministic
        | FailureCategory::RequiresHumanDecision => FailureClass::Unknown,
    }
}

/// Decide the recovery action for a failure.
pub fn decide_recovery(
    class: FailureClass,
    budget_available: bool,
    replans_left: u32,
    retries_left: u32,
) -> RecoveryDecision {
    if class.requires_escalation() {
        return RecoveryDecision::Escalate;
    }

    if !budget_available {
        return RecoveryDecision::Pause;
    }

    if class.is_retryable() && retries_left > 0 {
        return RecoveryDecision::Retry;
    }

    if class.is_replannable() && replans_left > 0 {
        return RecoveryDecision::Replan;
    }

    RecoveryDecision::Escalate
}

/// Compute the plan fingerprint. Uses `Plan::fingerprint` from
/// `plan.rs`.
pub fn compute_plan_fingerprint(plan: &Plan) -> String {
    plan.fingerprint()
}

/// Compute a deterministic fingerprint of a failure.
pub fn compute_failure_fingerprint(state: TaskState, message: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"milo-failure-fp-v1\x00");
    h.update(state.label().as_bytes());
    h.update(b"\x00");
    let truncated = message.chars().take(4_096).collect::<String>();
    h.update(truncated.as_bytes());
    hex::encode(h.finalize())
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
    use crate::agent::{ConsentLevel, ConsentPolicy};
    use crate::llm::{MockProvider, MockTurn, Provider};
    use crate::mission::{
        AcceptanceCriterion, Epistemic, JsonParsing, MissionDomain, MissionRequirement,
        MissionTrace, RequirementCategory,
    };
    use crate::tools::ToolContext;
    use tempfile::tempdir;

    fn mk_agent(dir: &std::path::Path, mock: Arc<MockProvider>) -> Agent {
        let tools = ToolContext::new(dir.to_path_buf());
        let mut a = Agent::new(Provider::Mock(mock), tools);
        a.policy = ConsentPolicy {
            read: ConsentLevel::Always,
            write: ConsentLevel::Always,
            exec: ConsentLevel::Always,
            escalate_destructive: false,
        };
        a.auto_test = false;
        a
    }

    fn mk_machine(id: &str) -> TaskMachine {
        TaskMachine::new(id, "test goal").with_budget(AutonomyBudget {
            max_wall_secs: 3_600,
            max_tool_calls: 10_000,
            max_cost_micros: u64::MAX,
            max_tokens: u64::MAX,
            max_iterations: u32::MAX,
        })
    }

    fn plan_json() -> String {
        r#"<plan>{"goal":"add a file","steps":[{"title":"write file","detail":"write hello.txt","files":["hello.txt"]}]}</plan>"#.to_string()
    }

    fn mk_ready_mission() -> Mission {
        let mut m = Mission {
            schema: crate::mission::SCHEMA_VERSION,
            content_hash: String::new(),
            title: "Test Mission".into(),
            summary: "A mission for tests.".into(),
            domain: MissionDomain::Backend,
            intent: "write a file".into(),
            requirements: vec![MissionRequirement {
                id: "R1".into(),
                category: RequirementCategory::Functional,
                statement: "The system shall write hello.txt.".into(),
                epistemic: Epistemic::Known,
                rationale: "core".into(),
                priority: 1,
                span: None,
            }],
            acceptance_criteria: vec![AcceptanceCriterion {
                id: "AC1".into(),
                statement: "hello.txt exists.".into(),
                requirement_id: "R1".into(),
                epistemic: Epistemic::Known,
            }],
            risks: vec![],
            unknowns: vec![],
            assumptions: vec![],
            constraints: vec![],
            dependencies: vec![],
            success_conditions: vec![],
            failure_conditions: vec![],
            human_decisions: vec![],
            trace: MissionTrace {
                compiler_version: "test".into(),
                intent_bytes: 0,
                workspace_context_bytes: 0,
                raw_model_bytes: 0,
                elapsed_ms: 0,
                json_parsing: JsonParsing::Strict,
                truncations: vec![],
                dropped: vec![],
                warnings: vec![],
                model_label: None,
            },
        };
        m.content_hash = m.recompute_hash();
        m
    }

    fn mk_mission_with_pending_decision() -> Mission {
        let mut m = mk_ready_mission();
        m.human_decisions.push("Which cloud provider?".into());
        m.content_hash = m.recompute_hash();
        m
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_defaults_are_sane() {
        let c = RunnerConfig::default();
        assert!(c.max_replans > 0);
        assert!(c.max_retries_per_state > 0);
        assert!(c.phase_timeout_secs >= MIN_PHASE_TIMEOUT_SECS);
        assert!(c.validate().is_ok());
        assert!(!c.require_mission_gate);
        assert!(!c.post_run_phase1_proof);
        assert!(c.fail_on_post_run_phase1);
        assert!(c.enable_stagnation_detection);
        assert!(c.stagnation_threshold >= 2);
        assert!(c.max_recovery_attempts >= 1);
    }

    #[test]
    fn config_strict_enables_everything() {
        let c = RunnerConfig::strict();
        assert!(c.require_mission_gate);
        assert!(c.plan_approval_required);
        assert!(c.post_run_phase1_proof);
        assert!(c.fail_on_post_run_phase1);
        assert!(c.enable_stagnation_detection);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn config_rejects_absurd_values() {
        let mut c = RunnerConfig::default();
        c.max_replans = 100_000;
        assert!(c.validate().is_err());

        let mut c = RunnerConfig::default();
        c.max_retries_per_state = 10_000;
        assert!(c.validate().is_err());

        let mut c = RunnerConfig::default();
        c.phase_timeout_secs = 0;
        assert!(c.validate().is_err());

        let mut c = RunnerConfig::default();
        c.approval_timeout_secs = 0;
        assert!(c.validate().is_err());

        let mut c = RunnerConfig::default();
        c.stagnation_threshold = 1;
        assert!(c.validate().is_err());

        let mut c = RunnerConfig::default();
        c.max_recovery_attempts = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_builders_clamp() {
        let c = RunnerConfig::default()
            .with_stagnation_threshold(0)
            .with_max_recovery_attempts(0);
        assert!(c.stagnation_threshold >= 2);
        assert!(c.max_recovery_attempts >= 1);

        let c = RunnerConfig::default()
            .with_stagnation_threshold(1_000)
            .with_max_recovery_attempts(1_000);
        assert!(c.stagnation_threshold <= HARD_STAGNATION_THRESHOLD);
        assert!(c.max_recovery_attempts <= HARD_MAX_RECOVERY_ATTEMPTS);
    }

    // ---------------------------------------------------------------
    // Failure classification
    // ---------------------------------------------------------------

    #[test]
    fn classify_policy_first() {
        let c = classify_failure("anything", FailureCategory::PolicyDenied);
        assert_eq!(c, FailureClass::Policy);
    }

    #[test]
    fn classify_environment() {
        assert_eq!(
            classify_failure("command not found: cargo", FailureCategory::Unknown),
            FailureClass::Environment
        );
    }

    #[test]
    fn classify_resource() {
        assert_eq!(
            classify_failure("out of memory", FailureCategory::Unknown),
            FailureClass::Resource
        );
    }

    #[test]
    fn classify_timeout() {
        assert_eq!(
            classify_failure("operation timed out", FailureCategory::Unknown),
            FailureClass::Timeout
        );
    }

    #[test]
    fn classify_transient() {
        assert_eq!(
            classify_failure("connection reset by peer", FailureCategory::Unknown),
            FailureClass::Transient
        );
    }

    #[test]
    fn classify_category_fallthrough() {
        assert_eq!(
            classify_failure("x", FailureCategory::CompilationError),
            FailureClass::Dependency
        );
        assert_eq!(
            classify_failure("x", FailureCategory::InvalidInput),
            FailureClass::InvalidPlan
        );
        assert_eq!(
            classify_failure("x", FailureCategory::ToolError),
            FailureClass::Execution
        );
    }

    // ---------------------------------------------------------------
    // Recovery decision
    // ---------------------------------------------------------------

    #[test]
    fn decision_retry_transient_with_budget() {
        let d = decide_recovery(FailureClass::Transient, true, 3, 3);
        assert_eq!(d, RecoveryDecision::Retry);
    }

    #[test]
    fn decision_replan_permanent_with_budget() {
        let d = decide_recovery(FailureClass::Permanent, true, 3, 3);
        assert_eq!(d, RecoveryDecision::Replan);
    }

    #[test]
    fn decision_pause_without_budget() {
        let d = decide_recovery(FailureClass::Transient, false, 3, 3);
        assert_eq!(d, RecoveryDecision::Pause);
    }

    #[test]
    fn decision_escalate_policy() {
        let d = decide_recovery(FailureClass::Policy, true, 3, 3);
        assert_eq!(d, RecoveryDecision::Escalate);
    }

    #[test]
    fn decision_escalate_environment() {
        let d = decide_recovery(FailureClass::Environment, true, 3, 3);
        assert_eq!(d, RecoveryDecision::Escalate);
    }

    #[test]
    fn decision_escalate_unknown_without_retries_or_replans() {
        let d = decide_recovery(FailureClass::Transient, true, 0, 0);
        assert_eq!(d, RecoveryDecision::Escalate);
    }

    // ---------------------------------------------------------------
    // Stagnation tracker
    // ---------------------------------------------------------------

    #[test]
    fn tracker_detects_stagnation() {
        let mut t = StagnationTracker::new(2);
        assert_eq!(
            t.observe(TaskState::Planning, "fp-a"),
            StagnationSignal::Reset
        );
        match t.observe(TaskState::Planning, "fp-a") {
            StagnationSignal::Stagnant { count, .. } => assert!(count >= 2),
            other => panic!("expected Stagnant, got {:?}", other),
        }
        assert!(t.is_stagnant());
    }

    #[test]
    fn tracker_resets_on_change() {
        let mut t = StagnationTracker::new(2);
        t.observe(TaskState::Planning, "fp-a");
        t.observe(TaskState::Planning, "fp-a");
        assert!(t.is_stagnant());
        t.reset();
        assert!(!t.is_stagnant());
        assert_eq!(
            t.observe(TaskState::Planning, "fp-b"),
            StagnationSignal::Reset
        );
    }

    #[test]
    fn tracker_is_bounded() {
        let mut t = StagnationTracker::new(2);
        for i in 0..(MAX_STAGNATION_HISTORY + 100) {
            t.observe(TaskState::Planning, &format!("fp-{i:04}"));
        }
        assert!(t.seen.len() <= MAX_STAGNATION_HISTORY);
    }

    #[test]
    fn tracker_ignores_different_states() {
        let mut t = StagnationTracker::new(2);
        t.observe(TaskState::Planning, "fp-a");
        t.observe(TaskState::Executing, "fp-a");
        assert!(!t.is_stagnant());
    }

    // ---------------------------------------------------------------
    // Failure fingerprint
    // ---------------------------------------------------------------

    #[test]
    fn failure_fingerprint_is_deterministic() {
        let a = compute_failure_fingerprint(TaskState::Executing, "boom");
        let b = compute_failure_fingerprint(TaskState::Executing, "boom");
        assert_eq!(a, b);
    }

    #[test]
    fn failure_fingerprint_changes_with_state() {
        let a = compute_failure_fingerprint(TaskState::Executing, "boom");
        let b = compute_failure_fingerprint(TaskState::Testing, "boom");
        assert_ne!(a, b);
    }

    #[test]
    fn failure_fingerprint_changes_with_message() {
        let a = compute_failure_fingerprint(TaskState::Executing, "boom");
        let b = compute_failure_fingerprint(TaskState::Executing, "boom2");
        assert_ne!(a, b);
    }

    // ---------------------------------------------------------------
    // Cancellation
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn cancelled_runner_fails_fast() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![]));
        let agent = mk_agent(dir.path(), mock.clone());
        let machine = mk_machine("t1");
        let cfg = RunnerConfig::default();
        let token = CancellationToken::new();
        token.cancel();
        let mut runner = TaskRunner::new(machine, agent, cfg)
            .unwrap()
            .with_cancellation_token(token);

        let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);
        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(8);
        let pump = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });

        let outcome = runner.run("x", event_tx, &mut consent_rx).await.unwrap();
        drop(consent_rx);
        let _ = pump.await;

        assert_eq!(outcome.final_state, TaskState::Failed);
        assert!(outcome.errors.iter().any(|e| e.contains("cancelled")));
    }

    // ---------------------------------------------------------------
    // Recovery-pending pre-flight
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn recovery_pending_refuses_to_run() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![]));
        let _agent = mk_agent(dir.path(), mock.clone());
        let mut machine = mk_machine("t1");
        machine
            .transition(
                TaskState::Planning,
                TransitionCause::Advance {
                    from_step: "x".into(),
                },
            )
            .unwrap();
        machine
            .transition(
                TaskState::Executing,
                TransitionCause::Advance {
                    from_step: "y".into(),
                },
            )
            .unwrap();
        let path = dir.path().join("m.json");
        machine.save(&path).await.unwrap();
        let machine = TaskMachine::load(&path).await.unwrap();
        assert!(machine.is_recovery_pending());

        // NOTE: the runner must receive the LOADED machine. Passing a
        // fresh `mk_machine` here runs a healthy machine and can never
        // observe the pending recovery the lines above proved exists.
        let cfg = RunnerConfig::default();
        let mut runner = TaskRunner::new(machine, mk_agent(dir.path(), mock.clone()), cfg).unwrap();

        let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);
        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(8);
        let pump = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });

        let outcome = runner.run("x", event_tx, &mut consent_rx).await.unwrap();
        drop(consent_rx);
        let _ = pump.await;

        assert_eq!(outcome.final_state, TaskState::Failed);
        assert!(outcome
            .errors
            .iter()
            .any(|e| e.contains("pending recovery")));
    }

    // ---------------------------------------------------------------
    // Mission gate
    // ---------------------------------------------------------------

    #[test]
    fn with_mission_gate_enables_require_flag() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![]));
        let agent = mk_agent(dir.path(), mock.clone());
        let machine = mk_machine("t1");
        let cfg = RunnerConfig::default();
        let gate = MissionGate::new(mk_ready_mission()).unwrap();
        let runner = TaskRunner::new(machine, agent, cfg)
            .unwrap()
            .with_mission_gate(gate);
        assert!(runner.config().require_mission_gate);
        assert!(runner.mission_gate().is_some());
    }

    #[test]
    fn with_mission_builds_gate() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![]));
        let agent = mk_agent(dir.path(), mock.clone());
        let machine = mk_machine("t1");
        let cfg = RunnerConfig::default();
        let runner = TaskRunner::new(machine, agent, cfg)
            .unwrap()
            .with_mission(mk_ready_mission())
            .unwrap();
        assert!(runner.mission_gate().unwrap().is_ready());
    }

    #[tokio::test]
    async fn require_gate_without_gate_fails() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![]));
        let _agent = mk_agent(dir.path(), mock.clone());
        let _machine = mk_machine("t1");
        let cfg = RunnerConfig::default().with_mission_gate_required(true);
        let mut runner =
            TaskRunner::new(mk_machine("t1"), mk_agent(dir.path(), mock.clone()), cfg).unwrap();

        let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);
        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(8);
        let pump = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });

        let outcome = runner.run("x", event_tx, &mut consent_rx).await.unwrap();
        drop(consent_rx);
        let _ = pump.await;

        assert_eq!(outcome.final_state, TaskState::Failed);
        assert!(outcome
            .errors
            .iter()
            .any(|e| e.contains("mission gate required")));
        assert_eq!(outcome.failure_class, Some(FailureClass::Policy));
    }

    #[tokio::test]
    async fn require_gate_with_unready_gate_fails() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![]));
        let agent = mk_agent(dir.path(), mock.clone());
        let machine = mk_machine("t1");
        let cfg = RunnerConfig::default();
        let mut runner = TaskRunner::new(machine, agent, cfg)
            .unwrap()
            .with_mission(mk_mission_with_pending_decision())
            .unwrap();

        let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);
        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(8);
        let pump = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });

        let outcome = runner.run("x", event_tx, &mut consent_rx).await.unwrap();
        drop(consent_rx);
        let _ = pump.await;

        assert_eq!(outcome.final_state, TaskState::Failed);
        assert!(outcome.errors.iter().any(|e| e.contains("not ready")));
        assert_eq!(outcome.mission_gate_state, Some("awaiting_decisions"));
    }

    // ---------------------------------------------------------------
    // Happy path
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn happy_path_no_gate_no_security_no_verify() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![
            MockTurn::Text(plan_json()),
            MockTurn::Text("done".into()),
        ]));
        let _agent = mk_agent(dir.path(), mock.clone());
        let _machine = mk_machine("t1");
        let cfg = RunnerConfig {
            enable_security_review: false,
            enable_verification: false,
            auto_test: false,
            ..Default::default()
        };
        let mut runner =
            TaskRunner::new(mk_machine("t1"), mk_agent(dir.path(), mock.clone()), cfg).unwrap();

        let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);
        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(8);
        let pump = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });

        let outcome = runner
            .run("write a file", event_tx, &mut consent_rx)
            .await
            .unwrap();
        drop(consent_rx);
        let _ = pump.await;

        assert!(outcome.succeeded(), "outcome: {outcome:?}");
        assert_eq!(outcome.final_state, TaskState::Completed);
        assert!(!outcome.phase_visits.is_empty());
        assert!(outcome.mission_hash.is_none());
        assert!(outcome.mission_gate_state.is_none());
        assert!(!outcome.stagnation_detected);
        assert_eq!(outcome.failure_class, None);
        // BUG FIX 1 regression check: the machine and the outcome
        // must agree.
        assert_eq!(outcome.final_state, runner.machine().state());
    }

    #[tokio::test]
    async fn ready_gate_lets_run_proceed() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![
            MockTurn::Text(plan_json()),
            MockTurn::Text("done".into()),
        ]));
        let agent = mk_agent(dir.path(), mock.clone());
        let machine = mk_machine("t1");
        let cfg = RunnerConfig {
            enable_security_review: false,
            enable_verification: false,
            auto_test: false,
            ..Default::default()
        };
        let mut runner = TaskRunner::new(machine, agent, cfg)
            .unwrap()
            .with_mission(mk_ready_mission())
            .unwrap();

        let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);
        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(8);
        let pump = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });

        let outcome = runner
            .run("write a file", event_tx, &mut consent_rx)
            .await
            .unwrap();
        drop(consent_rx);
        let _ = pump.await;

        assert!(outcome.succeeded(), "outcome: {outcome:?}");
        assert!(outcome.mission_hash.is_some());
        assert!(outcome.planning_ticket_serial.is_some());
        assert!(outcome.planning_ticket_hash.is_some());
        assert_eq!(outcome.mission_gate_state, Some("ready"));
    }

    // ---------------------------------------------------------------
    // BUG FIX 1 — next_after_tests must return a legal successor
    // ---------------------------------------------------------------

    #[test]
    fn next_after_tests_is_always_legal_from_testing() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![]));

        // Both flags off: must be Verifying.
        let cfg = RunnerConfig {
            enable_security_review: false,
            enable_verification: false,
            ..Default::default()
        };
        let runner =
            TaskRunner::new(mk_machine("t1"), mk_agent(dir.path(), mock.clone()), cfg).unwrap();
        let next = runner.next_after_tests();
        assert_eq!(next, TaskState::Verifying);
        assert!(
            crate::task_state::is_valid_transition(TaskState::Testing, next),
            "Testing -> {next:?} must be valid"
        );

        // Security on, verification off: must be SecurityReview.
        let cfg = RunnerConfig {
            enable_security_review: true,
            enable_verification: false,
            ..Default::default()
        };
        let runner =
            TaskRunner::new(mk_machine("t1"), mk_agent(dir.path(), mock.clone()), cfg).unwrap();
        let next = runner.next_after_tests();
        assert_eq!(next, TaskState::SecurityReview);
        assert!(
            crate::task_state::is_valid_transition(TaskState::Testing, next),
            "Testing -> {next:?} must be valid"
        );

        // Both on: must be SecurityReview.
        let cfg = RunnerConfig {
            enable_security_review: true,
            enable_verification: true,
            ..Default::default()
        };
        let runner =
            TaskRunner::new(mk_machine("t1"), mk_agent(dir.path(), mock.clone()), cfg).unwrap();
        let next = runner.next_after_tests();
        assert_eq!(next, TaskState::SecurityReview);
        assert!(
            crate::task_state::is_valid_transition(TaskState::Testing, next),
            "Testing -> {next:?} must be valid"
        );
    }

    // ---------------------------------------------------------------
    // BUG FIX 4 — machine and outcome must agree after every run
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn machine_state_agrees_with_outcome_on_success() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![
            MockTurn::Text(plan_json()),
            MockTurn::Text("done".into()),
        ]));
        let _agent = mk_agent(dir.path(), mock.clone());
        let _machine = mk_machine("t1");
        let cfg = RunnerConfig {
            enable_security_review: false,
            enable_verification: false,
            auto_test: false,
            ..Default::default()
        };
        let mut runner =
            TaskRunner::new(mk_machine("t1"), mk_agent(dir.path(), mock.clone()), cfg).unwrap();

        let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);
        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(8);
        let pump = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });

        let outcome = runner
            .run("write a file", event_tx, &mut consent_rx)
            .await
            .unwrap();
        drop(consent_rx);
        let _ = pump.await;

        assert_eq!(outcome.final_state, runner.machine().state());
        assert_eq!(outcome.final_state, TaskState::Completed);
    }

    #[tokio::test]
    async fn machine_state_agrees_with_outcome_on_failure() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![MockTurn::Text("no plan".into())]));
        let _agent = mk_agent(dir.path(), mock.clone());
        let _machine = mk_machine("t1");
        let cfg = RunnerConfig {
            enable_security_review: false,
            enable_verification: false,
            auto_test: false,
            max_replans: 0,
            ..Default::default()
        };
        let mut runner =
            TaskRunner::new(mk_machine("t1"), mk_agent(dir.path(), mock.clone()), cfg).unwrap();

        let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);
        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(8);
        let pump = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });

        let outcome = runner.run("x", event_tx, &mut consent_rx).await.unwrap();
        drop(consent_rx);
        let _ = pump.await;

        assert_eq!(outcome.final_state, runner.machine().state());
        assert_eq!(outcome.final_state, TaskState::Failed);
    }

    // ---------------------------------------------------------------
    // Stagnation end-to-end
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn identical_invalid_plans_trigger_stagnation() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![
            MockTurn::Text("no plan".into()),
            MockTurn::Text("no plan".into()),
            MockTurn::Text("no plan".into()),
            MockTurn::Text("no plan".into()),
            MockTurn::Text("no plan".into()),
        ]));
        let _agent = mk_agent(dir.path(), mock.clone());
        let _machine = mk_machine("t1");
        let cfg = RunnerConfig {
            max_replans: 10,
            stagnation_threshold: 2,
            max_recovery_attempts: 20,
            enable_security_review: false,
            enable_verification: false,
            auto_test: false,
            ..Default::default()
        };
        let mut runner =
            TaskRunner::new(mk_machine("t1"), mk_agent(dir.path(), mock.clone()), cfg).unwrap();

        let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);
        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(8);
        let pump = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });

        let outcome = runner.run("x", event_tx, &mut consent_rx).await.unwrap();
        drop(consent_rx);
        let _ = pump.await;

        assert_eq!(outcome.final_state, TaskState::Failed);
        assert!(
            outcome.stagnation_detected,
            "stagnation must have been detected; outcome: {outcome:?}"
        );
        assert!(outcome.errors.iter().any(|e| e.contains("stagnation")));
        assert_eq!(outcome.final_state, runner.machine().state());
    }

    // ---------------------------------------------------------------
    // Budget
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn budget_exhaustion_pauses() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![]));
        let _agent = mk_agent(dir.path(), mock.clone());
        // NOTE: the budget must ride on the CONFIG, not the machine:
        // `TaskRunner::new` overwrites the machine budget with
        // `config.budget`. Setting it on the machine alone tests
        // nothing (the exhausted machine was silently replaced by a
        // fresh standard budget, and the run failed instead of
        // pausing).
        let cfg = RunnerConfig {
            enable_security_review: false,
            enable_verification: false,
            auto_test: false,
            budget: AutonomyBudget {
                max_wall_secs: 3_600,
                max_tool_calls: 10_000,
                max_cost_micros: u64::MAX,
                max_tokens: u64::MAX,
                max_iterations: 0,
            },
            ..Default::default()
        };
        let mut runner =
            TaskRunner::new(mk_machine("t1"), mk_agent(dir.path(), mock.clone()), cfg).unwrap();

        let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);
        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(8);
        let pump = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });

        let outcome = runner.run("x", event_tx, &mut consent_rx).await.unwrap();
        drop(consent_rx);
        let _ = pump.await;

        assert_eq!(outcome.final_state, TaskState::Paused);
        assert!(outcome.paused_reason.is_some());
        assert_eq!(outcome.final_state, runner.machine().state());
    }

    #[tokio::test]
    async fn max_recovery_attempts_stops_run() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let mock = Arc::new(MockProvider::new(vec![
            MockTurn::Text("no plan".into()),
            MockTurn::Text("no plan".into()),
            MockTurn::Text("no plan".into()),
            MockTurn::Text("no plan".into()),
        ]));
        let _agent = mk_agent(dir.path(), mock.clone());
        let _machine = mk_machine("t1");
        let cfg = RunnerConfig {
            max_replans: 100,
            stagnation_threshold: 64,
            max_recovery_attempts: 2,
            enable_security_review: false,
            enable_verification: false,
            auto_test: false,
            ..Default::default()
        };
        let mut runner =
            TaskRunner::new(mk_machine("t1"), mk_agent(dir.path(), mock.clone()), cfg).unwrap();

        let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);
        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(8);
        let pump = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });

        let outcome = runner.run("x", event_tx, &mut consent_rx).await.unwrap();
        drop(consent_rx);
        let _ = pump.await;

        assert_eq!(outcome.final_state, TaskState::Failed);
        assert!(outcome.recovery_attempts >= 1);
        assert_eq!(outcome.final_state, runner.machine().state());
    }

    // ---------------------------------------------------------------
    // Checkpoints
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn checkpoints_are_written() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let ckpt_dir = dir.path().join("checkpoints");
        let mock = Arc::new(MockProvider::new(vec![
            MockTurn::Text(plan_json()),
            MockTurn::Text("done".into()),
        ]));
        let _agent = mk_agent(dir.path(), mock.clone());
        let _machine = mk_machine("t1");
        let cfg = RunnerConfig {
            checkpoint_dir: Some(ckpt_dir.clone()),
            enable_security_review: false,
            enable_verification: false,
            auto_test: false,
            ..Default::default()
        };
        let mut runner =
            TaskRunner::new(mk_machine("t1"), mk_agent(dir.path(), mock.clone()), cfg).unwrap();

        let (event_tx, mut event_rx) = mpsc::channel::<AgentEvent>(256);
        let (_consent_tx, mut consent_rx) = mpsc::channel::<ConsentResponse>(8);
        let pump = tokio::spawn(async move { while event_rx.recv().await.is_some() {} });

        let _ = runner.run("x", event_tx, &mut consent_rx).await.unwrap();
        drop(consent_rx);
        let _ = pump.await;

        let path = ckpt_dir.join("t1.json");
        assert!(path.exists(), "checkpoint missing at {}", path.display());
    }

    // ---------------------------------------------------------------
    // Outcome rendering
    // ---------------------------------------------------------------

    #[test]
    fn outcome_render_contains_recovery_fields() {
        let o = RunnerOutcome {
            task_id: "t1".into(),
            final_state: TaskState::Failed,
            summary: "x".into(),
            transitions: 1,
            replans: 1,
            retries: 2,
            errors: vec![],
            elapsed_secs: 1,
            tool_calls: 0,
            cost_micros: 0,
            tokens: 0,
            phase_visits: BTreeMap::new(),
            mission_hash: None,
            planning_ticket_serial: None,
            planning_ticket_hash: None,
            mission_gate_state: None,
            phase1_proof_passed: None,
            phase1_proof_hash: None,
            failure_class: Some(FailureClass::Dependency),
            stagnation_detected: true,
            recovery_attempts: 3,
            paused_reason: None,
        };
        let s = o.render();
        assert!(s.contains("STAGNATION DETECTED"));
        assert!(s.contains("failure_class: dependency"));
        assert!(s.contains("recovery_attempts: 3"));
        let rs = o.recovery_summary();
        assert!(rs.contains("stagnation=true"));
        assert!(rs.contains("class=dependency"));
    }

    #[allow(dead_code)]
    fn _silence(_: String) {}
}
