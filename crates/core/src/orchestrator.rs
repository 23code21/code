// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Multi-role orchestrator.
//
// A single request is processed by a sequence of role-specialized
// agents. Roles run in a fixed order; each role gets a system prompt
// tailored to its job. This is not a multi-agent swarm: it is a
// pipeline with adversarial cross-checks.
//
// PRODUCTION HARDENING (this revision):
//
//   * **FIXED (correctness): a pipeline with zero roles was marked
//     `Completed`.** The lifecycle classifier ran
//     `outcome.verdicts.iter().all(|(_, v)| *v != Verdict::Reject)`,
//     and `Iterator::all` returns `true` for an empty iterator. A
//     caller who built an `Orchestrator` with an empty `steps`
//     vector got a `Completed` lifecycle and an `all_accepted()` of
//     `true` for a run that never executed a single role. The
//     pipeline now refuses a zero-step configuration at the start of
//     `run_pipeline` with a structured `Aborted` outcome.
//
//   * **FIXED (audit trail): `role_ticket` was reported for roles
//     whose executor never ran.** The `RoleTicketInfo` was assigned
//     *before* `AuthorizedExecutor::new(...)`. On the (rare) failure
//     of executor construction, the function returned a
//     `RoleExecutionResult` that carried the ticket as if the role
//     had used it. A post-mortem audit saw a ticket in
//     `outcome.role_tickets` that was registered with the consumer
//     but never wired into an executor. The assignment is now
//     performed only after the executor is successfully built.
//
//   * **FIXED (dead state): `RoleExecutionResult::run_result`.** The
//     field was set to `Err(anyhow!("role stagnated"))` on
//     stagnation while `text` still held the last model response.
//     Callers who checked `run_result.is_ok()` saw the error, but
//     callers who inspected `text` saw a response that was never
//     accepted. The field was never read by `run_pipeline`. It, and
//     the `success()` helper that used it, are removed. The canonical
//     signals are `final_outcome`, `text`, and `last_failure`.
//
//   * **FIXED (diagnostics): the attempt-log was truncated
//     silently.** `run_pipeline` caps `outcome.role_attempts` at
//     `MAX_ROLE_ATTEMPTS`. A long pipeline with many retries could
//     produce more attempts than the cap and the excess was dropped
//     without any signal. The outcome now carries
//     `role_attempts_suppressed: u32`, and the truncation is logged
//     at debug level with the suppressed count.
//
//   * **FIXED (bounds): `Role::build_scope` could exceed the ticket
//     capability cap.** An `Implementer` with the maximum permitted
//     `write_allowlist` (128 entries) generated 282 capabilities.
//     The ticket layer caps at 256. `issuer.issue()` failed with an
//     opaque error mid-pipeline. A new `Role::try_build_scope`
//     returns `Result` and refuses a scope that exceeds
//     `MAX_ROLE_SCOPE_CAPABILITIES` (240, matching
//     `agent_wiring_v2::MAX_SCOPE_CAPABILITIES`).
//
//   * **FIXED (dead code): `RoleExecutionResult::success()` was
//     `#[allow(dead_code)]`.** Removed along with `run_result`.
//
// All previous hardening preserved:
//
//   * **Idempotent `run()`.** The orchestrator carries an
//     `OrchestratorLifecycle`. `run()` transitions Ready → Running
//     under an atomic compare-exchange. A second `run()` on the same
//     instance fails fast; it never re-executes a completed run.
//   * **Structured role attempts.** Every execution of every role
//     produces a `RoleAttempt`.
//   * **Bounded retry with strategy change.** Each role has a
//     `RoleRetryConfig` with `max_attempts`. A retry always presents
//     a *different* prompt: the previous failure is embedded in a
//     `<previous_attempt>` block. A retry whose prompt fingerprint
//     matches a previous attempt is a stagnation and aborts the
//     pipeline.
//   * **Structured events.**
//   * **One execution ticket per role.**
//   * **Terminal lifecycle.**
//   * **Backward-compatible.** `max_attempts = 1` (the default)
//     reproduces the previous single-shot behaviour.
//   * Per-role transcript cap.
//   * Total transcript cap.
//   * `build_messages` byte-cap.
//   * `MAX_PIPELINE_STEPS`.
//   * `MAX_ERRORS` / `MAX_VERDICTS` / `MAX_ATTACK_FINDINGS`.
//   * `OrchestratorOutcome::render` is byte-capped.
//   * `summarize_rejection` is byte-capped.
//   * `parse_verdict` requires a word boundary.
//   * `Role::default_max_iterations` is clamped on use.
//   * `finalize_outcome` is fast on an empty transcript.
//   * Gate refusal produces a structured, non-panicking outcome.
//   * Mission gate + execution tickets + post-run Phase-1 proof.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, Mutex};
use tracing::debug;

use crate::adversarial::{parse_findings as parse_attack_findings, AttackFinding};
use crate::agent::{Agent, AgentEvent, ConsentLevel, ConsentResponse};
use crate::authorized_executor::{AuthorizedExecutor, ExecutorConfig, ExecutorPolicy};
use crate::evidence::{ClaimKind, EvidenceStore};
use crate::execution_ticket::{
    Capability, ExecutionLedger, TicketConsumer, TicketConsumerConfig, TicketIssuer,
    TicketIssuerConfig,
};
use crate::llm::{Message, Provider};
use crate::mission_gate::{MissionGate, MissionGateState, PlanningTicket};
use crate::phase1_proof::{self, Phase1ProofConfig};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const MAX_PIPELINE_STEPS: usize = 16;
const HARD_MAX_ITERATIONS: usize = 256;
const MAX_TRANSCRIPT_ENTRY_BYTES: usize = 128 * 1024;
const MAX_TRANSCRIPT_TOTAL_BYTES: usize = 512 * 1024;
const MAX_MESSAGE_BYTES: usize = 256 * 1024;
const MAX_REJECTION_REASON_BYTES: usize = 240;
const MAX_RENDER_BYTES: usize = 32 * 1024;
const MAX_ERRORS: usize = 16;
const MAX_VERDICTS: usize = 16;
const MAX_ATTACK_FINDINGS: usize = 64;
const MAX_ROLE_TICKETS: usize = MAX_PIPELINE_STEPS;
const EVENT_CHANNEL_CAPACITY: usize = 256;
const MAX_MISSION_BRIEF_BYTES: usize = 128 * 1024;
const MAX_RESOLUTION_LINE_BYTES: usize = 8 * 1024;
const MAX_REFUSAL_REASON_BYTES: usize = 4 * 1024;
const MAX_PHASE1_PROOF_HASH_LEN: usize = 128;
const MAX_PHASE1_FAILURE_BYTES: usize = 4_096;

/// Maximum number of `RoleAttempt` records retained in the outcome.
pub const MAX_ROLE_ATTEMPTS: usize = MAX_PIPELINE_STEPS * 8;

/// Maximum length of a strategy fingerprint string.
pub const MAX_FINGERPRINT_LEN: usize = 128;

/// Hard cap on retry attempts per role.
pub const HARD_MAX_ATTEMPTS_PER_ROLE: u32 = 16;

/// Default max attempts per role (1 = no retries).
pub const DEFAULT_MAX_ATTEMPTS_PER_ROLE: u32 = 1;

/// Hard cap on `attempt_timeout_secs`. Zero means no timeout.
pub const HARD_ATTEMPT_TIMEOUT_SECS: u64 = 3_600;

/// Default lifetime for role-level execution tickets.
pub const DEFAULT_ROLE_TICKET_LIFETIME_SECS: u64 = 900;
pub const DEFAULT_ROLE_TICKET_MAX_USES: u32 = 10_000;
pub const HARD_MAX_WRITE_ALLOWLIST: usize = 128;
pub const MAX_WRITE_PATTERN_BYTES: usize = 512;

/// Soft cap on the capabilities we will try to build into a single
/// role-level execution ticket. The underlying ticket layer caps at
/// 256; we leave a small margin so that internal additions to the
/// `Role::build_scope` implementation don't silently overflow.
///
/// Matches `agent_wiring_v2::MAX_SCOPE_CAPABILITIES`.
pub const MAX_ROLE_SCOPE_CAPABILITIES: usize = 240;

pub const DEFAULT_WRITE_ALLOWLIST: &[&str] = &[
    "src/**",
    "lib/**",
    "tests/**",
    "test/**",
    "benches/**",
    "examples/**",
    "docs/**",
    "doc/**",
    "crates/**",
    "apps/**",
    "packages/**",
    "cmd/**",
    "internal/**",
    "pkg/**",
    "Cargo.toml",
    "Cargo.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "tsconfig.json",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "go.mod",
    "go.sum",
    "Makefile",
    "justfile",
    "README.md",
    "CHANGELOG.md",
    "LICENSE",
    "LICENSE.md",
];

const TOOLCHAIN_COMMANDS: &[&str] = &[
    "cargo *",
    "rustc *",
    "npm *",
    "yarn *",
    "pnpm *",
    "node *",
    "go *",
    "pytest *",
    "python -m pytest *",
    "python -m unittest *",
    "make *",
    "cmake *",
    "just *",
    "gradle *",
    "mvn *",
];

const GIT_READ_COMMANDS: &[&str] = &[
    "git status",
    "git diff *",
    "git log *",
    "git branch",
    "git rev-parse *",
    "git show *",
    "git blame *",
];

// ============================================================================
// LIFECYCLE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum OrchestratorLifecycle {
    #[default]
    Ready,
    Running,
    Completed,
    Aborted,
    Failed,
}

impl OrchestratorLifecycle {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Aborted => "aborted",
            Self::Failed => "failed",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Completed | Self::Aborted | Self::Failed)
    }

    fn as_u8(self) -> u8 {
        match self {
            Self::Ready => 0,
            Self::Running => 1,
            Self::Completed => 2,
            Self::Aborted => 3,
            Self::Failed => 4,
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Ready,
            1 => Self::Running,
            2 => Self::Completed,
            3 => Self::Aborted,
            _ => Self::Failed,
        }
    }
}

// ============================================================================
// ROLE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Planner,
    Critic,
    Implementer,
    Verifier,
    Attacker,
    Security,
}

impl Role {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Planner => "planner",
            Self::Critic => "critic",
            Self::Implementer => "implementer",
            Self::Verifier => "verifier",
            Self::Attacker => "attacker",
            Self::Security => "security",
        }
    }

    pub fn system_prompt(&self) -> &'static str {
        match self {
            Self::Planner => PLANNER_PROMPT,
            Self::Critic => CRITIC_PROMPT,
            Self::Implementer => IMPLEMENTER_PROMPT,
            Self::Verifier => VERIFIER_PROMPT,
            Self::Attacker => ATTACKER_PROMPT,
            Self::Security => SECURITY_PROMPT,
        }
    }

    pub fn can_veto(&self) -> bool {
        matches!(self, Self::Critic | Self::Attacker | Self::Security)
    }

    pub fn can_write(&self) -> bool {
        matches!(self, Self::Implementer)
    }

    pub fn default_max_iterations(&self) -> usize {
        match self {
            Self::Planner => 20,
            Self::Critic => 8,
            Self::Implementer => 40,
            Self::Verifier => 8,
            Self::Attacker => 8,
            Self::Security => 8,
        }
    }

    /// Build the capability scope for this role.
    ///
    /// **Checked variant.** Returns an error when the scope exceeds
    /// `MAX_ROLE_SCOPE_CAPABILITIES`. `execute_role_with_retry` calls
    /// this before `issuer.issue()` so a role whose scope cannot fit
    /// in a ticket fails with a clear diagnostic instead of an opaque
    /// ticket-layer error.
    pub fn try_build_scope(&self, config: &RoleScopeConfig) -> Result<Vec<Capability>> {
        let mut caps: Vec<Capability> = Vec::new();
        caps.push(Capability::read_file("**"));
        caps.push(Capability::symbol_query("*"));
        match self {
            Self::Planner | Self::Critic => {}
            Self::Implementer => {
                for pat in &config.write_allowlist {
                    caps.push(Capability::write_file(pat.clone()));
                    caps.push(Capability::delete_file(pat.clone()));
                }
                caps.push(Capability::run_test(""));
                for cmd in TOOLCHAIN_COMMANDS {
                    caps.push(Capability::run_command(*cmd));
                }
                for cmd in GIT_READ_COMMANDS {
                    caps.push(Capability::run_command(*cmd));
                }
                if config.allow_commit {
                    caps.push(Capability::git_commit("milo/*"));
                }
                caps.push(Capability::memory_write("*"));
            }
            Self::Verifier => {
                caps.push(Capability::run_test(""));
                for cmd in TOOLCHAIN_COMMANDS {
                    caps.push(Capability::run_command(*cmd));
                }
                for cmd in GIT_READ_COMMANDS {
                    caps.push(Capability::run_command(*cmd));
                }
            }
            Self::Attacker | Self::Security => {
                for cmd in GIT_READ_COMMANDS {
                    caps.push(Capability::run_command(*cmd));
                }
            }
        }
        if caps.len() > MAX_ROLE_SCOPE_CAPABILITIES {
            return Err(anyhow!(
                "role {} scope has {} capabilities, cap is {}",
                self.label(),
                caps.len(),
                MAX_ROLE_SCOPE_CAPABILITIES,
            ));
        }
        Ok(caps)
    }

    /// Legacy builder. Never fails; returns an empty scope on overflow.
    ///
    /// New code should use `try_build_scope`. This method exists for
    /// callers that need the old infallible signature and can tolerate
    /// an empty scope (which will fail at `issuer.issue()`).
    pub fn build_scope(&self, config: &RoleScopeConfig) -> Vec<Capability> {
        self.try_build_scope(config).unwrap_or_default()
    }
}

// ============================================================================
// STEP
// ============================================================================

#[derive(Debug, Clone)]
pub struct Step {
    pub role: Role,
    pub provider: Option<Provider>,
    pub system_prompt: Option<String>,
    pub max_iterations: Option<usize>,
}

impl Step {
    pub fn new(role: Role) -> Self {
        Self {
            role,
            provider: None,
            system_prompt: None,
            max_iterations: None,
        }
    }
    pub fn with_provider(mut self, p: Provider) -> Self {
        self.provider = Some(p);
        self
    }
    pub fn with_system_prompt(mut self, s: impl Into<String>) -> Self {
        self.system_prompt = Some(s.into());
        self
    }
    pub fn with_max_iterations(mut self, n: usize) -> Self {
        self.max_iterations = Some(n);
        self
    }
}

// ============================================================================
// ROLE SCOPE CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct RoleScopeConfig {
    pub write_allowlist: Vec<String>,
    pub allow_commit: bool,
}

impl Default for RoleScopeConfig {
    fn default() -> Self {
        Self {
            write_allowlist: DEFAULT_WRITE_ALLOWLIST
                .iter()
                .map(ToString::to_string)
                .collect(),
            allow_commit: false,
        }
    }
}

impl RoleScopeConfig {
    pub fn validate(&self) -> Result<()> {
        if self.write_allowlist.len() > HARD_MAX_WRITE_ALLOWLIST {
            return Err(anyhow!(
                "write_allowlist has {} patterns, cap is {}",
                self.write_allowlist.len(),
                HARD_MAX_WRITE_ALLOWLIST
            ));
        }
        for p in &self.write_allowlist {
            if p.trim().is_empty() {
                return Err(anyhow!("write_allowlist entry is empty"));
            }
            if p.len() > MAX_WRITE_PATTERN_BYTES {
                return Err(anyhow!("write_allowlist entry too long"));
            }
            if p.chars().any(char::is_control) {
                return Err(anyhow!("write_allowlist entry contains control characters"));
            }
        }
        Ok(())
    }
}

// ============================================================================
// ROLE RETRY CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct RoleRetryConfig {
    pub max_attempts: u32,
    pub attempt_timeout_secs: u64,
}

impl Default for RoleRetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_MAX_ATTEMPTS_PER_ROLE,
            attempt_timeout_secs: 0,
        }
    }
}

impl RoleRetryConfig {
    pub fn new(max_attempts: u32) -> Self {
        Self {
            max_attempts: max_attempts.clamp(1, HARD_MAX_ATTEMPTS_PER_ROLE),
            attempt_timeout_secs: 0,
        }
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.attempt_timeout_secs = secs.min(HARD_ATTEMPT_TIMEOUT_SECS);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_attempts == 0 || self.max_attempts > HARD_MAX_ATTEMPTS_PER_ROLE {
            return Err(anyhow!(
                "max_attempts out of range [1, {}]: {}",
                HARD_MAX_ATTEMPTS_PER_ROLE,
                self.max_attempts
            ));
        }
        if self.attempt_timeout_secs > HARD_ATTEMPT_TIMEOUT_SECS {
            return Err(anyhow!(
                "attempt_timeout_secs out of range [0, {}]: {}",
                HARD_ATTEMPT_TIMEOUT_SECS,
                self.attempt_timeout_secs
            ));
        }
        Ok(())
    }
}

// ============================================================================
// ROLE ATTEMPT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleAttemptOutcome {
    Accepted,
    Rejected,
    Failed,
    Stagnant,
    Timeout,
}

impl RoleAttemptOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Failed => "failed",
            Self::Stagnant => "stagnant",
            Self::Timeout => "timeout",
        }
    }

    pub fn is_success(&self) -> bool {
        matches!(self, Self::Accepted)
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Failed | Self::Stagnant | Self::Timeout)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleAttempt {
    pub role: Role,
    pub attempt_number: u32,
    pub strategy_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_failure: Option<String>,
    pub started_at_unix: i64,
    pub elapsed_ms: u64,
    pub verdict: Verdict,
    pub text_len: usize,
    pub outcome: RoleAttemptOutcome,
}

impl RoleAttempt {
    pub fn render(&self) -> String {
        format!(
            "  attempt {:<2} {} {:>7}ms verdict={:?}{}{}",
            self.attempt_number,
            self.outcome.label(),
            self.elapsed_ms,
            self.verdict,
            if self.previous_failure.is_some() {
                " (after failure)"
            } else {
                ""
            },
            if self.strategy_fingerprint.is_empty() {
                String::new()
            } else {
                format!(
                    " fp={}",
                    self.strategy_fingerprint
                        .get(..self.strategy_fingerprint.len().min(16))
                        .unwrap_or_default()
                )
            },
        )
    }
}

// ============================================================================
// ORCHESTRATOR EVENT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OrchestratorEvent {
    Started {
        prompt_bytes: usize,
        total_roles: usize,
    },
    EmptyPipeline {
        reason: String,
    },
    RoleStarted {
        role: Role,
        index: usize,
        total: usize,
        attempt: u32,
    },
    RoleAccepted {
        role: Role,
        index: usize,
        attempt: u32,
        text_len: usize,
    },
    RoleRejected {
        role: Role,
        index: usize,
        attempt: u32,
        reason: String,
    },
    RoleFailed {
        role: Role,
        index: usize,
        attempt: u32,
        reason: String,
    },
    RoleStagnant {
        role: Role,
        index: usize,
        attempt: u32,
        fingerprint_prefix: String,
    },
    RoleTimedOut {
        role: Role,
        index: usize,
        attempt: u32,
        timeout_secs: u64,
    },
    Veto {
        role: Role,
        reason: String,
    },
    MissionGateReady {
        mission_hash: String,
        ticket_serial: u64,
    },
    MissionGateRefused {
        reason: String,
        state: Option<String>,
    },
    PlanningTicketIssued {
        serial: u64,
        ticket_hash: String,
    },
    ExecutionTicketIssued {
        role: Role,
        serial: u64,
    },
    Phase1ProofPassed {
        hash_prefix: String,
    },
    Phase1ProofFailed {
        hash_prefix: String,
        reason: String,
    },
    Completed {
        accepted: usize,
        rejected: usize,
        failed: usize,
        elapsed_ms: u64,
    },
    Aborted {
        reason: String,
        elapsed_ms: u64,
    },
    Failed {
        reason: String,
        elapsed_ms: u64,
    },
}

fn orchestrator_event_to_agent(e: &OrchestratorEvent) -> AgentEvent {
    let label = match e {
        OrchestratorEvent::Started { .. } => "orch_started",
        OrchestratorEvent::EmptyPipeline { .. } => "orch_empty_pipeline",
        OrchestratorEvent::RoleStarted { .. } => "orch_role_started",
        OrchestratorEvent::RoleAccepted { .. } => "orch_role_accepted",
        OrchestratorEvent::RoleRejected { .. } => "orch_role_rejected",
        OrchestratorEvent::RoleFailed { .. } => "orch_role_failed",
        OrchestratorEvent::RoleStagnant { .. } => "orch_role_stagnant",
        OrchestratorEvent::RoleTimedOut { .. } => "orch_role_timed_out",
        OrchestratorEvent::Veto { .. } => "orch_veto",
        OrchestratorEvent::MissionGateReady { .. } => "orch_gate_ready",
        OrchestratorEvent::MissionGateRefused { .. } => "orch_gate_refused",
        OrchestratorEvent::PlanningTicketIssued { .. } => "orch_planning_ticket",
        OrchestratorEvent::ExecutionTicketIssued { .. } => "orch_execution_ticket",
        OrchestratorEvent::Phase1ProofPassed { .. } => "orch_phase1_pass",
        OrchestratorEvent::Phase1ProofFailed { .. } => "orch_phase1_fail",
        OrchestratorEvent::Completed { .. } => "orch_completed",
        OrchestratorEvent::Aborted { .. } => "orch_aborted",
        OrchestratorEvent::Failed { .. } => "orch_failed",
    };
    let json = serde_json::to_string(e).unwrap_or_else(|_| format!("{{\"type\":\"{label}\"}}"));
    AgentEvent::Message {
        delta: format!("[orchestrator:{label}] {json}\n"),
    }
}

// ============================================================================
// ORCHESTRATOR
// ============================================================================

#[derive(Debug)]
pub struct Orchestrator {
    pub steps: Vec<Step>,
    pub default_provider: Provider,
    pub shared_context: Option<String>,
    pub strict_veto: bool,
    pub require_mission_gate: bool,
    pub use_execution_tickets: bool,
    pub execution_ticket_lifetime_secs: u64,
    pub execution_ticket_max_uses: u32,
    pub role_scope: RoleScopeConfig,
    pub role_retry: RoleRetryConfig,
    pub post_run_phase1_proof: bool,
    pub fail_on_post_run_phase1: bool,
    lifecycle: AtomicU8,
    mission_gate: Option<Arc<Mutex<MissionGate>>>,
    execution_ledger: Option<Arc<Mutex<ExecutionLedger>>>,
    /// Optional evidence store consulted when a Verifier role ends
    /// without a verdict. See `map_role_verdict`.
    evidence: Option<Arc<Mutex<EvidenceStore>>>,
}

impl Orchestrator {
    pub fn canonical(provider: Provider) -> Self {
        Self {
            steps: vec![
                Step::new(Role::Planner),
                Step::new(Role::Critic),
                Step::new(Role::Implementer),
                Step::new(Role::Verifier),
                Step::new(Role::Attacker),
                Step::new(Role::Security),
            ],
            default_provider: provider,
            shared_context: None,
            strict_veto: true,
            require_mission_gate: false,
            use_execution_tickets: false,
            execution_ticket_lifetime_secs: DEFAULT_ROLE_TICKET_LIFETIME_SECS,
            execution_ticket_max_uses: DEFAULT_ROLE_TICKET_MAX_USES,
            role_scope: RoleScopeConfig::default(),
            role_retry: RoleRetryConfig::default(),
            post_run_phase1_proof: false,
            fail_on_post_run_phase1: true,
            lifecycle: AtomicU8::new(OrchestratorLifecycle::Ready.as_u8()),
            mission_gate: None,
            execution_ledger: None,
            evidence: None,
        }
    }

    pub fn plan_and_implement(provider: Provider) -> Self {
        Self {
            steps: vec![Step::new(Role::Planner), Step::new(Role::Implementer)],
            default_provider: provider,
            shared_context: None,
            strict_veto: false,
            require_mission_gate: false,
            use_execution_tickets: false,
            execution_ticket_lifetime_secs: DEFAULT_ROLE_TICKET_LIFETIME_SECS,
            execution_ticket_max_uses: DEFAULT_ROLE_TICKET_MAX_USES,
            role_scope: RoleScopeConfig::default(),
            role_retry: RoleRetryConfig::default(),
            post_run_phase1_proof: false,
            fail_on_post_run_phase1: true,
            lifecycle: AtomicU8::new(OrchestratorLifecycle::Ready.as_u8()),
            mission_gate: None,
            execution_ledger: None,
            evidence: None,
        }
    }

    pub fn strict(provider: Provider) -> Self {
        let mut o = Self::canonical(provider);
        o.strict_veto = true;
        o.require_mission_gate = true;
        o.use_execution_tickets = true;
        o.role_scope.allow_commit = false;
        o.role_retry = RoleRetryConfig::new(3);
        o.post_run_phase1_proof = true;
        o.fail_on_post_run_phase1 = true;
        o
    }

    pub fn with_shared_context(mut self, s: impl Into<String>) -> Self {
        self.shared_context = Some(s.into());
        self
    }

    pub fn with_strict_veto(mut self, on: bool) -> Self {
        self.strict_veto = on;
        self
    }

    pub fn with_role_retry(mut self, retry: RoleRetryConfig) -> Self {
        self.role_retry = retry;
        self
    }

    pub fn with_attacker(mut self, on: bool) -> Self {
        if on {
            if self.steps.iter().any(|s| s.role == Role::Attacker) {
                return self;
            }
            if self.steps.len() >= MAX_PIPELINE_STEPS {
                return self;
            }
            let insert_at = self
                .steps
                .iter()
                .position(|s| s.role == Role::Security)
                .unwrap_or(self.steps.len());
            self.steps.insert(insert_at, Step::new(Role::Attacker));
        } else {
            self.steps.retain(|s| s.role != Role::Attacker);
        }
        self
    }

    pub fn has_attacker(&self) -> bool {
        self.steps.iter().any(|s| s.role == Role::Attacker)
    }

    pub fn with_mission_gate(mut self, gate: MissionGate) -> Self {
        self.mission_gate = Some(Arc::new(Mutex::new(gate)));
        self.require_mission_gate = true;
        self
    }

    pub fn with_mission(self, mission: crate::mission::Mission) -> Result<Self> {
        let gate = MissionGate::new(mission)?;
        Ok(self.with_mission_gate(gate))
    }

    pub fn with_execution_ledger(mut self, ledger: Arc<Mutex<ExecutionLedger>>) -> Self {
        self.execution_ledger = Some(ledger);
        self
    }

    /// Attach an evidence store. When a Verifier role finishes
    /// without a machine-readable verdict, the store decides: a
    /// hard-passing `TestsPass` claim accepts the role, anything
    /// else rejects it. Without a store, the legacy behavior
    /// (Unknown counts as Accepted) applies and is reported.
    pub fn with_evidence_store(mut self, store: Arc<Mutex<EvidenceStore>>) -> Self {
        self.evidence = Some(store);
        self
    }

    pub fn with_execution_tickets(mut self, on: bool) -> Self {
        self.use_execution_tickets = on;
        if on {
            self.require_mission_gate = true;
        }
        self
    }

    pub fn with_write_allowlist(mut self, patterns: Vec<String>) -> Self {
        self.role_scope.write_allowlist = patterns;
        self
    }

    pub fn with_commit_allowed(mut self, on: bool) -> Self {
        self.role_scope.allow_commit = on;
        self
    }

    pub fn require_mission_gate(mut self, on: bool) -> Self {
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

    pub fn lifecycle(&self) -> OrchestratorLifecycle {
        OrchestratorLifecycle::from_u8(self.lifecycle.load(Ordering::Acquire))
    }

    /// Whether the attached evidence store hard-passes `TestsPass`
    /// (a `Supported` claim). `false` without a store: absence of
    /// evidence is not evidence.
    async fn verifier_evidence_ok(&self) -> bool {
        let Some(store) = &self.evidence else {
            return false;
        };
        let g = store.lock().await;
        g.claims_for_kind(ClaimKind::TestsPass)
            .iter()
            .any(|c| c.status.is_hard_pass())
    }

    pub async fn mission_gate_state(&self) -> Option<MissionGateState> {
        match &self.mission_gate {
            Some(g) => Some(g.lock().await.state()),
            None => None,
        }
    }

    pub async fn is_ready(&self) -> bool {
        match &self.mission_gate {
            Some(g) => g.lock().await.is_ready(),
            None => !self.require_mission_gate,
        }
    }

    async fn emit_event(&self, tx: &mpsc::Sender<AgentEvent>, e: OrchestratorEvent) {
        let ev = orchestrator_event_to_agent(&e);
        let _ = tx.send(ev).await;
    }

    // ------------------------------------------------------------------
    // PRE-FLIGHT
    // ------------------------------------------------------------------

    async fn prepare_mission(
        &self,
    ) -> std::result::Result<Option<(PlanningTicket, String)>, GateRefusal> {
        if !self.require_mission_gate {
            return Ok(None);
        }
        let Some(gate_arc) = &self.mission_gate else {
            return Err(GateRefusal {
                reason: "mission gate required but none attached".into(),
                state: None,
            });
        };
        let mut gate = gate_arc.lock().await;
        if !gate.is_ready() {
            let pending = gate.pending_decisions();
            let sample: Vec<String> = pending.iter().take(4).map(|d| d.id.clone()).collect();
            let reason = format!(
                "mission gate not ready: {} unresolved decision(s) (e.g. {})",
                pending.len(),
                sample.join(", ")
            );
            return Err(GateRefusal {
                reason,
                state: Some(gate.state()),
            });
        }
        let ticket = match gate.issue_ticket() {
            Ok(t) => t,
            Err(e) => {
                return Err(GateRefusal {
                    reason: format!("cannot issue planning ticket: {e:#}"),
                    state: Some(gate.state()),
                });
            }
        };
        let brief = render_mission_brief(&gate, &ticket);
        Ok(Some((ticket, brief)))
    }

    // ------------------------------------------------------------------
    // MAIN ENTRY
    // ------------------------------------------------------------------

    /// Run the pipeline.
    ///
    /// Idempotency: the orchestrator can only be run once. A second
    /// call on the same instance returns an error.
    pub async fn run(
        &self,
        base: &Agent,
        user_prompt: &str,
        event_tx: mpsc::Sender<AgentEvent>,
        consent_rx: &mut mpsc::Receiver<ConsentResponse>,
    ) -> Result<OrchestratorOutcome> {
        // ---- Idempotency guard ----
        let prev = self
            .lifecycle
            .swap(OrchestratorLifecycle::Running.as_u8(), Ordering::AcqRel);
        if prev != OrchestratorLifecycle::Ready.as_u8() {
            return Err(anyhow!(
                "orchestrator already consumed (lifecycle={})",
                OrchestratorLifecycle::from_u8(prev).label()
            ));
        }

        let started = Instant::now();

        self.emit_event(
            &event_tx,
            OrchestratorEvent::Started {
                prompt_bytes: user_prompt.len(),
                total_roles: self.steps.len().min(MAX_PIPELINE_STEPS),
            },
        )
        .await;

        let mut outcome = self
            .run_pipeline(base, user_prompt, event_tx.clone(), consent_rx)
            .await;

        // Terminal lifecycle.
        #[allow(clippy::if_same_then_else)]
        let lifecycle = if outcome.gate_refused() {
            OrchestratorLifecycle::Aborted
        } else if outcome.aborted {
            OrchestratorLifecycle::Aborted
        } else if outcome.errors.is_empty()
            && outcome.verdicts.iter().all(|(_, v)| *v != Verdict::Reject)
        {
            OrchestratorLifecycle::Completed
        } else {
            OrchestratorLifecycle::Failed
        };
        self.lifecycle.store(lifecycle.as_u8(), Ordering::Release);
        outcome.lifecycle = Some(lifecycle);
        outcome.elapsed_ms =
            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);

        // Emit terminal event.
        match lifecycle {
            OrchestratorLifecycle::Completed => {
                let accepted = outcome
                    .verdicts
                    .iter()
                    .filter(|(_, v)| *v == Verdict::Accept)
                    .count();
                let rejected = outcome
                    .verdicts
                    .iter()
                    .filter(|(_, v)| *v == Verdict::Reject)
                    .count();
                self.emit_event(
                    &event_tx,
                    OrchestratorEvent::Completed {
                        accepted,
                        rejected,
                        failed: outcome.errors.len(),
                        elapsed_ms: outcome.elapsed_ms,
                    },
                )
                .await;
            }
            OrchestratorLifecycle::Aborted => {
                self.emit_event(
                    &event_tx,
                    OrchestratorEvent::Aborted {
                        reason: outcome
                            .gate_refusal_reason
                            .clone()
                            .unwrap_or_else(|| "aborted".into()),
                        elapsed_ms: outcome.elapsed_ms,
                    },
                )
                .await;
            }
            OrchestratorLifecycle::Failed => {
                self.emit_event(
                    &event_tx,
                    OrchestratorEvent::Failed {
                        reason: outcome
                            .errors
                            .last()
                            .cloned()
                            .unwrap_or_else(|| "unknown".into()),
                        elapsed_ms: outcome.elapsed_ms,
                    },
                )
                .await;
            }
            OrchestratorLifecycle::Ready | OrchestratorLifecycle::Running => {}
        }

        Ok(outcome)
    }

    // ------------------------------------------------------------------
    // PIPELINE
    // ------------------------------------------------------------------

    async fn run_pipeline(
        &self,
        base: &Agent,
        user_prompt: &str,
        event_tx: mpsc::Sender<AgentEvent>,
        consent_rx: &mut mpsc::Receiver<ConsentResponse>,
    ) -> OrchestratorOutcome {
        let mut outcome = OrchestratorOutcome::default();

        // ---- Pre-flight: refuse an empty pipeline ----
        //
        // A zero-step orchestrator would otherwise produce an empty
        // `verdicts` vector, and `iter().all(...)` on an empty
        // iterator is `true`, so `run()` would classify the run as
        // `Completed`. That is a false success. We refuse explicitly.
        if self.steps.is_empty() {
            let reason = "orchestrator has no roles configured".to_string();
            let _ = event_tx
                .send(AgentEvent::Error {
                    message: format!("orchestrator: {reason}"),
                })
                .await;
            self.emit_event(
                &event_tx,
                OrchestratorEvent::EmptyPipeline {
                    reason: reason.clone(),
                },
            )
            .await;
            outcome.gate_refusal_reason = Some(truncate_utf8(&reason, MAX_REFUSAL_REASON_BYTES));
            outcome.aborted = true;
            finalize_outcome(&mut outcome);
            return outcome;
        }

        // ---- Pre-flight: mission gate ----
        let mission_payload = match self.prepare_mission().await {
            Ok(p) => p,
            Err(refusal) => {
                let _ = event_tx
                    .send(AgentEvent::Error {
                        message: format!("mission gate: {}", refusal.reason),
                    })
                    .await;
                self.emit_event(
                    &event_tx,
                    OrchestratorEvent::MissionGateRefused {
                        reason: refusal.reason.clone(),
                        state: refusal.state.map(|s| s.label().to_string()),
                    },
                )
                .await;
                outcome.gate_refusal_reason =
                    Some(truncate_utf8(&refusal.reason, MAX_REFUSAL_REASON_BYTES));
                outcome.mission_gate_state = refusal.state.map(|s| s.label().to_string());
                outcome.aborted = true;
                finalize_outcome(&mut outcome);
                return outcome;
            }
        };

        let (ticket_meta, mission_brief) = match mission_payload {
            Some((ticket, brief)) => {
                outcome.mission_hash = Some(ticket.mission_hash.clone());
                outcome.planning_ticket_serial = Some(ticket.serial);
                outcome.planning_ticket_hash = Some(ticket.ticket_hash.clone());
                outcome.mission_gate_state = Some(MissionGateState::Ready.label().to_string());
                self.emit_event(
                    &event_tx,
                    OrchestratorEvent::MissionGateReady {
                        mission_hash: ticket.mission_hash.clone(),
                        ticket_serial: ticket.serial,
                    },
                )
                .await;
                self.emit_event(
                    &event_tx,
                    OrchestratorEvent::PlanningTicketIssued {
                        serial: ticket.serial,
                        ticket_hash: ticket.ticket_hash.clone(),
                    },
                )
                .await;
                (Some(ticket), brief)
            }
            None => (None, String::new()),
        };

        // ---- Pre-flight: execution ticket infra ----
        let ticket_infra = if self.use_execution_tickets {
            let Some(ticket) = ticket_meta.as_ref() else {
                outcome.gate_refusal_reason =
                    Some("execution tickets require a planning ticket".into());
                outcome.aborted = true;
                finalize_outcome(&mut outcome);
                return outcome;
            };
            let Some(ledger) = self.execution_ledger.as_ref() else {
                outcome.gate_refusal_reason =
                    Some("execution tickets enabled but no ledger attached".into());
                outcome.aborted = true;
                finalize_outcome(&mut outcome);
                return outcome;
            };
            if let Err(e) = self.role_scope.validate() {
                outcome.gate_refusal_reason = Some(format!("role scope invalid: {e:#}"));
                outcome.aborted = true;
                finalize_outcome(&mut outcome);
                return outcome;
            }
            let issuer = match TicketIssuer::new(
                ticket.mission_hash.clone(),
                ticket.ticket_hash.clone(),
                TicketIssuerConfig::default(),
                ledger.clone(),
            ) {
                Ok(i) => i,
                Err(e) => {
                    outcome.gate_refusal_reason =
                        Some(format!("cannot create ticket issuer: {e:#}"));
                    outcome.aborted = true;
                    finalize_outcome(&mut outcome);
                    return outcome;
                }
            };
            let consumer = match TicketConsumer::new(
                TicketConsumerConfig::for_mission(ticket.mission_hash.clone()),
                ledger.clone(),
                "orchestrator",
            ) {
                Ok(c) => Arc::new(c),
                Err(e) => {
                    outcome.gate_refusal_reason =
                        Some(format!("cannot create ticket consumer: {e:#}"));
                    outcome.aborted = true;
                    finalize_outcome(&mut outcome);
                    return outcome;
                }
            };
            Some((issuer, consumer))
        } else {
            None
        };

        // ---- Cap the pipeline ----
        let steps: &[Step] = if self.steps.len() > MAX_PIPELINE_STEPS {
            &self.steps[..MAX_PIPELINE_STEPS]
        } else {
            &self.steps
        };
        let total = steps.len();

        for (idx, step) in steps.iter().enumerate() {
            // Defensive: re-verify the gate state before each role.
            if self.require_mission_gate {
                if let Some(gate_arc) = &self.mission_gate {
                    let gate = gate_arc.lock().await;
                    if !gate.is_ready() {
                        let reason = format!(
                            "mission gate became unready before role {}",
                            step.role.label()
                        );
                        if outcome.errors.len() < MAX_ERRORS {
                            outcome
                                .errors
                                .push(truncate_utf8(&reason, MAX_REJECTION_REASON_BYTES));
                        }
                        outcome.gate_refusal_reason = Some(reason);
                        outcome.mission_gate_state = Some(gate.state().label().to_string());
                        outcome.aborted = true;
                        finalize_outcome(&mut outcome);
                        return outcome;
                    }
                }
            }

            // ---- Execute the role (with bounded retry) ----
            let exec = self
                .execute_role_with_retry(
                    base,
                    step,
                    idx,
                    total,
                    user_prompt,
                    &outcome.transcript,
                    ticket_infra.as_ref(),
                    consent_rx,
                    &event_tx,
                    &mission_brief,
                )
                .await;

            // ---- Record attempts (with truncation tracking) ----
            for a in &exec.attempts {
                if outcome.role_attempts.len() < MAX_ROLE_ATTEMPTS {
                    outcome.role_attempts.push(a.clone());
                } else {
                    outcome.role_attempts_suppressed =
                        outcome.role_attempts_suppressed.saturating_add(1);
                }
            }
            if outcome.role_attempts_suppressed > 0
                && outcome.role_attempts_suppressed
                    == u32::try_from(exec.attempts.len()).unwrap_or(u32::MAX)
            {
                // Only log once per role that had EVERY attempt
                // suppressed, to avoid log spam on a long pipeline.
                debug!(
                    "orchestrator: role {} produced {} attempt(s); \
                     all suppressed (cap {})",
                    step.role.label(),
                    exec.attempts.len(),
                    MAX_ROLE_ATTEMPTS
                );
            }
            if exec.attempts.len() > 1 {
                outcome.recovery_attempts = outcome
                    .recovery_attempts
                    .saturating_add(u32::try_from(exec.attempts.len()).unwrap_or(u32::MAX) - 1);
            }
            if exec.stagnated {
                outcome.stagnation_detected = true;
            }
            if let Some(info) = &exec.role_ticket {
                if outcome.role_tickets.len() < MAX_ROLE_TICKETS {
                    outcome.role_tickets.push(info.clone());
                }
                self.emit_event(
                    &event_tx,
                    OrchestratorEvent::ExecutionTicketIssued {
                        role: step.role,
                        serial: info.serial,
                    },
                )
                .await;
            }

            outcome.transcript.push((step.role, exec.text.clone()));

            // ---- Handle the final outcome of the role ----
            match exec.final_outcome {
                RoleAttemptOutcome::Failed => {
                    let err_msg = truncate_utf8(
                        &exec
                            .last_failure
                            .clone()
                            .unwrap_or_else(|| format!("{}: failed", step.role.label())),
                        MAX_REJECTION_REASON_BYTES,
                    );
                    if outcome.errors.len() < MAX_ERRORS {
                        outcome.errors.push(err_msg);
                    }
                    if step.role.can_veto() && self.strict_veto {
                        outcome.aborted = true;
                        self.emit_event(
                            &event_tx,
                            OrchestratorEvent::Veto {
                                role: step.role,
                                reason: exec
                                    .last_failure
                                    .clone()
                                    .unwrap_or_else(|| "failed".into()),
                            },
                        )
                        .await;
                        finalize_outcome(&mut outcome);
                        return outcome;
                    }
                    continue;
                }
                RoleAttemptOutcome::Stagnant => {
                    let msg = format!(
                        "role {} stagnated after {} attempt(s)",
                        step.role.label(),
                        exec.attempts.len()
                    );
                    if outcome.errors.len() < MAX_ERRORS {
                        outcome
                            .errors
                            .push(truncate_utf8(&msg, MAX_REJECTION_REASON_BYTES));
                    }
                    outcome.aborted = true;
                    finalize_outcome(&mut outcome);
                    return outcome;
                }
                RoleAttemptOutcome::Timeout => {
                    let msg = format!(
                        "role {} timed out after {} attempt(s)",
                        step.role.label(),
                        exec.attempts.len()
                    );
                    if outcome.errors.len() < MAX_ERRORS {
                        outcome
                            .errors
                            .push(truncate_utf8(&msg, MAX_REJECTION_REASON_BYTES));
                    }
                    if step.role.can_veto() && self.strict_veto {
                        outcome.aborted = true;
                        finalize_outcome(&mut outcome);
                        return outcome;
                    }
                    continue;
                }
                RoleAttemptOutcome::Accepted | RoleAttemptOutcome::Rejected => {
                    // Fall through: existing verdict handling.
                }
            }

            let verdict = parse_verdict(&exec.text);
            if outcome.verdicts.len() < MAX_VERDICTS {
                outcome.verdicts.push((step.role, verdict));
            }

            if verdict == Verdict::Reject && step.role.can_veto() {
                outcome.aborted = self.strict_veto;
                self.emit_event(
                    &event_tx,
                    OrchestratorEvent::Veto {
                        role: step.role,
                        reason: summarize_rejection(&exec.text),
                    },
                )
                .await;
                if self.strict_veto {
                    finalize_outcome(&mut outcome);
                    return outcome;
                }
            }
        }

        // Post-flight: verify the ticket has not expired mid-run.
        if self.require_mission_gate {
            if let (Some(gate_arc), Some(ticket)) = (&self.mission_gate, &ticket_meta) {
                let gate = gate_arc.lock().await;
                if let Err(e) = gate.verify_ticket(ticket, now_unix()) {
                    let msg = format!("post-flight ticket verification failed: {e:#}");
                    if outcome.errors.len() < MAX_ERRORS {
                        outcome
                            .errors
                            .push(truncate_utf8(&msg, MAX_REJECTION_REASON_BYTES));
                    }
                }
            }
        }

        // ---- Post-flight: Phase-1 security proof ----
        if self.post_run_phase1_proof {
            let root = if base.tools.enabled {
                base.tools.root.clone()
            } else {
                std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."))
            };
            let cfg = Phase1ProofConfig::full(root);
            let report = phase1_proof::run_phase1_proof(cfg).await;

            outcome.phase1_proof_passed = Some(report.passed);
            let json = match report.export_json() {
                Ok(j) => j,
                Err(_) => report.render(),
            };
            let hash = hash_str(&json);
            let hash = truncate_utf8(&hash, MAX_PHASE1_PROOF_HASH_LEN);
            outcome.phase1_proof_hash = Some(hash.clone());

            if report.passed {
                self.emit_event(
                    &event_tx,
                    OrchestratorEvent::Phase1ProofPassed {
                        hash_prefix: hash.chars().take(16).collect(),
                    },
                )
                .await;
            } else {
                let rendered = truncate_utf8(&report.render(), MAX_PHASE1_FAILURE_BYTES);
                let _ = event_tx
                    .send(AgentEvent::Error {
                        message: format!("phase-1 proof failed:\n{rendered}"),
                    })
                    .await;
                self.emit_event(
                    &event_tx,
                    OrchestratorEvent::Phase1ProofFailed {
                        hash_prefix: hash.chars().take(16).collect(),
                        reason: truncate_utf8(&report.summary_line(), MAX_REJECTION_REASON_BYTES),
                    },
                )
                .await;
                if outcome.errors.len() < MAX_ERRORS {
                    outcome.errors.push(truncate_utf8(
                        &format!("phase-1 proof did not pass: {}", report.summary_line()),
                        MAX_REJECTION_REASON_BYTES,
                    ));
                }
                if self.fail_on_post_run_phase1 {
                    outcome.aborted = true;
                    if outcome.gate_refusal_reason.is_none() {
                        outcome.gate_refusal_reason = Some(truncate_utf8(
                            &format!("post-run phase-1 proof failed:\n{rendered}"),
                            MAX_REFUSAL_REASON_BYTES,
                        ));
                    }
                }
            }
        }

        finalize_outcome(&mut outcome);
        outcome
    }

    // ------------------------------------------------------------------
    // ROLE EXECUTION WITH RETRY
    // ------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    async fn execute_role_with_retry(
        &self,
        base: &Agent,
        step: &Step,
        idx: usize,
        total: usize,
        user_prompt: &str,
        transcript_before: &[(Role, String)],
        ticket_infra: Option<&(TicketIssuer, Arc<TicketConsumer>)>,
        consent_rx: &mut mpsc::Receiver<ConsentResponse>,
        event_tx: &mpsc::Sender<AgentEvent>,
        mission_brief: &str,
    ) -> RoleExecutionResult {
        let max_attempts = self.role_retry.max_attempts.max(1);
        let mut attempts: Vec<RoleAttempt> = Vec::new();
        let mut current_extra = String::new();
        let mut last_failure_reason: Option<String> = None;
        let mut fingerprint_history: Vec<String> = Vec::new();
        let mut final_text = String::new();
        let mut final_outcome = RoleAttemptOutcome::Failed;
        let mut stagnated = false;
        let mut role_ticket: Option<RoleTicketInfo> = None;

        // ---- Issue one execution ticket per role (shared across
        //      all retries). ----
        //
        // The `role_ticket` field is assigned ONLY AFTER the
        // executor is successfully constructed. A role whose executor
        // construction fails is reported with `role_ticket: None`,
        // not with a ticket that was never wired up.
        let executor: Option<Arc<AuthorizedExecutor>> =
            if let Some((issuer, consumer)) = ticket_infra {
                let scope = match step.role.try_build_scope(&self.role_scope) {
                    Ok(s) => s,
                    Err(e) => {
                        let r = format!("role {} scope error: {e:#}", step.role.label());
                        last_failure_reason = Some(r.clone());
                        attempts.push(RoleAttempt {
                            role: step.role,
                            attempt_number: 1,
                            strategy_fingerprint: String::new(),
                            previous_failure: None,
                            started_at_unix: now_unix(),
                            elapsed_ms: 0,
                            verdict: Verdict::Unknown,
                            text_len: 0,
                            outcome: RoleAttemptOutcome::Failed,
                        });
                        return RoleExecutionResult {
                            text: String::new(),
                            attempts,
                            final_outcome,
                            last_failure: last_failure_reason,
                            stagnated: false,
                            role_ticket: None,
                        };
                    }
                };
                let step_text = format!(
                    "role={} idx={} prompt_hash={}",
                    step.role.label(),
                    idx,
                    short_hash(user_prompt.as_bytes())
                );
                let step_id = format!("role-{}-{}", step.role.label(), idx);
                let ticket = match issuer
                    .issue(
                        step_id,
                        &step_text,
                        scope,
                        self.execution_ticket_max_uses,
                        self.execution_ticket_lifetime_secs,
                    )
                    .await
                {
                    Ok(t) => t,
                    Err(e) => {
                        let r = format!(
                            "cannot issue execution ticket for role {}: {e:#}",
                            step.role.label()
                        );
                        last_failure_reason = Some(r.clone());
                        attempts.push(RoleAttempt {
                            role: step.role,
                            attempt_number: 1,
                            strategy_fingerprint: String::new(),
                            previous_failure: None,
                            started_at_unix: now_unix(),
                            elapsed_ms: 0,
                            verdict: Verdict::Unknown,
                            text_len: 0,
                            outcome: RoleAttemptOutcome::Failed,
                        });
                        return RoleExecutionResult {
                            text: String::new(),
                            attempts,
                            final_outcome,
                            last_failure: last_failure_reason,
                            stagnated: false,
                            role_ticket: None,
                        };
                    }
                };

                if let Err(e) = consumer.register(ticket.clone()).await {
                    let r = format!(
                        "cannot register execution ticket for role {}: {e:#}",
                        step.role.label()
                    );
                    last_failure_reason = Some(r.clone());
                    attempts.push(RoleAttempt {
                        role: step.role,
                        attempt_number: 1,
                        strategy_fingerprint: String::new(),
                        previous_failure: None,
                        started_at_unix: now_unix(),
                        elapsed_ms: 0,
                        verdict: Verdict::Unknown,
                        text_len: 0,
                        outcome: RoleAttemptOutcome::Failed,
                    });
                    return RoleExecutionResult {
                        text: String::new(),
                        attempts,
                        final_outcome,
                        last_failure: last_failure_reason,
                        stagnated: false,
                        role_ticket: None,
                    };
                }

                let cfg = ExecutorConfig {
                    policy: ExecutorPolicy::Strict,
                    current_branch: current_git_branch(&base.tools.root),
                    log_refusals: true,
                };
                match AuthorizedExecutor::new(base.tools.clone(), consumer.clone(), cfg) {
                    Ok(e) => {
                        // Only NOW is the ticket considered "used".
                        role_ticket = Some(RoleTicketInfo {
                            role: step.role,
                            serial: ticket.serial,
                            ticket_hash: ticket.ticket_hash.clone(),
                        });
                        Some(Arc::new(e))
                    }
                    Err(e) => {
                        let r = format!(
                            "cannot create authorized executor for role {}: {e:#}",
                            step.role.label()
                        );
                        last_failure_reason = Some(r.clone());
                        attempts.push(RoleAttempt {
                            role: step.role,
                            attempt_number: 1,
                            strategy_fingerprint: String::new(),
                            previous_failure: None,
                            started_at_unix: now_unix(),
                            elapsed_ms: 0,
                            verdict: Verdict::Unknown,
                            text_len: 0,
                            outcome: RoleAttemptOutcome::Failed,
                        });
                        return RoleExecutionResult {
                            text: String::new(),
                            attempts,
                            final_outcome,
                            last_failure: last_failure_reason,
                            stagnated: false,
                            role_ticket: None,
                        };
                    }
                }
            } else {
                None
            };

        // ---- Retry loop ----
        for attempt_number in 1..=max_attempts {
            self.emit_event(
                event_tx,
                OrchestratorEvent::RoleStarted {
                    role: step.role,
                    index: idx,
                    total,
                    attempt: attempt_number,
                },
            )
            .await;

            // Build the fingerprint of the (role, effective prompt).
            let effective_prompt = if current_extra.is_empty() {
                user_prompt.to_string()
            } else {
                format!("{user_prompt}\n\n{current_extra}")
            };
            let fingerprint = role_attempt_fingerprint(step.role, &effective_prompt);

            // Stagnation check: identical fingerprint as a previous
            // attempt.
            if fingerprint_history.iter().any(|f| f == &fingerprint) {
                attempts.push(RoleAttempt {
                    role: step.role,
                    attempt_number,
                    strategy_fingerprint: fingerprint.clone(),
                    previous_failure: last_failure_reason.clone(),
                    started_at_unix: now_unix(),
                    elapsed_ms: 0,
                    verdict: Verdict::Unknown,
                    text_len: 0,
                    outcome: RoleAttemptOutcome::Stagnant,
                });
                final_outcome = RoleAttemptOutcome::Stagnant;
                stagnated = true;
                self.emit_event(
                    event_tx,
                    OrchestratorEvent::RoleStagnant {
                        role: step.role,
                        index: idx,
                        attempt: attempt_number,
                        fingerprint_prefix: fingerprint.chars().take(16).collect(),
                    },
                )
                .await;
                return RoleExecutionResult {
                    text: final_text,
                    attempts,
                    final_outcome,
                    last_failure: last_failure_reason,
                    stagnated,
                    role_ticket,
                };
            }
            fingerprint_history.push(fingerprint.clone());

            // Build the agent for this attempt.
            let mut agent = base.snapshot_for_run();
            agent.provider = step
                .provider
                .clone()
                .unwrap_or_else(|| self.default_provider.clone());
            agent.max_iterations = step
                .max_iterations
                .unwrap_or_else(|| step.role.default_max_iterations())
                .clamp(1, HARD_MAX_ITERATIONS);
            if !step.role.can_write() {
                agent.policy.write = ConsentLevel::Never;
                agent.policy.exec = ConsentLevel::Never;
            }
            if let Some(exec) = &executor {
                agent.authorized_executor = Some(exec.clone());
            }

            let role_prompt = step
                .system_prompt
                .clone()
                .unwrap_or_else(|| step.role.system_prompt().to_string());
            let mut extra = String::new();
            if let Some(shared) = &self.shared_context {
                extra.push_str(shared);
                extra.push_str("\n\n");
            }
            if !mission_brief.is_empty() {
                extra.push_str(mission_brief);
                extra.push_str("\n\n");
            }
            if !current_extra.is_empty() {
                extra.push_str(&current_extra);
                extra.push_str("\n\n");
            }
            extra.push_str(&role_prompt);
            agent.extra_system = Some(extra);

            let mut messages = build_messages(user_prompt, transcript_before);
            if !current_extra.is_empty() {
                messages.push(Message::system(current_extra.clone()));
            }

            let _ = event_tx
                .send(AgentEvent::RoleStarted {
                    role: step.role.label().into(),
                    index: idx,
                    total,
                })
                .await;

            let (intercept_tx, mut intercept_rx) =
                mpsc::channel::<AgentEvent>(EVENT_CHANNEL_CAPACITY);
            let event_tx_clone = event_tx.clone();
            let collector = Arc::new(Mutex::new(String::new()));
            let collector_clone = collector.clone();

            let forwarder = tokio::spawn(async move {
                let mut dropped = false;
                while let Some(ev) = intercept_rx.recv().await {
                    if let AgentEvent::Message { delta } = &ev {
                        let mut g = collector_clone.lock().await;
                        if g.len() < MAX_TRANSCRIPT_ENTRY_BYTES {
                            let remaining = MAX_TRANSCRIPT_ENTRY_BYTES.saturating_sub(g.len());
                            let chunk = truncate_utf8(delta, remaining);
                            g.push_str(&chunk);
                            if chunk.len() < delta.len() {
                                dropped = true;
                            }
                        } else {
                            dropped = true;
                        }
                    }
                    let _ = event_tx_clone.send(ev).await;
                }
                if dropped {
                    let mut g = collector_clone.lock().await;
                    if g.len() < MAX_TRANSCRIPT_ENTRY_BYTES + 32 {
                        g.push_str("\n…[truncated]");
                    }
                }
            });

            let started_attempt = Instant::now();
            let step_result = if self.role_retry.attempt_timeout_secs > 0 {
                match tokio::time::timeout(
                    Duration::from_secs(self.role_retry.attempt_timeout_secs),
                    agent.run(messages, intercept_tx, consent_rx),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => {
                        let _ = forwarder.await;
                        let text = collector.lock().await.clone();
                        let elapsed = u64::try_from(
                            started_attempt.elapsed().as_millis().min(u64::MAX as u128),
                        )
                        .unwrap_or(u64::MAX);
                        attempts.push(RoleAttempt {
                            role: step.role,
                            attempt_number,
                            strategy_fingerprint: fingerprint.clone(),
                            previous_failure: last_failure_reason.clone(),
                            started_at_unix: now_unix(),
                            elapsed_ms: elapsed,
                            verdict: Verdict::Unknown,
                            text_len: text.len(),
                            outcome: RoleAttemptOutcome::Timeout,
                        });
                        final_text = text;
                        final_outcome = RoleAttemptOutcome::Timeout;
                        self.emit_event(
                            event_tx,
                            OrchestratorEvent::RoleTimedOut {
                                role: step.role,
                                index: idx,
                                attempt: attempt_number,
                                timeout_secs: self.role_retry.attempt_timeout_secs,
                            },
                        )
                        .await;
                        return RoleExecutionResult {
                            text: final_text,
                            attempts,
                            final_outcome,
                            last_failure: last_failure_reason,
                            stagnated,
                            role_ticket,
                        };
                    }
                }
            } else {
                agent.run(messages, intercept_tx, consent_rx).await
            };

            let _ = forwarder.await;
            let text = collector.lock().await.clone();
            let elapsed =
                u64::try_from(started_attempt.elapsed().as_millis().min(u64::MAX as u128))
                    .unwrap_or(u64::MAX);

            let _ = event_tx
                .send(AgentEvent::RoleFinished {
                    role: step.role.label().into(),
                    index: idx,
                    total,
                    text_len: text.len(),
                })
                .await;

            let (attempt_outcome, verdict, reason) = match &step_result {
                Ok(()) => {
                    let v = parse_verdict(&text);
                    // A Verifier that states no verdict proves nothing.
                    // With an evidence store attached, only a
                    // hard-passing `TestsPass` claim accepts the role;
                    // without one the role is rejected as unverified.
                    // Other roles keep the legacy mapping (Unknown
                    // counts as Accepted); their verdicts are
                    // advisory, the verifier's is authoritative.
                    if v == Verdict::Unknown && step.role == Role::Verifier {
                        if self.verifier_evidence_ok().await {
                            (RoleAttemptOutcome::Accepted, v, String::new())
                        } else {
                            (
                                RoleAttemptOutcome::Rejected,
                                v,
                                "verifier verdict unknown and no supporting test evidence"
                                    .to_string(),
                            )
                        }
                    } else {
                        match v {
                            Verdict::Accept | Verdict::Unknown => {
                                (RoleAttemptOutcome::Accepted, v, String::new())
                            }
                            Verdict::Reject => {
                                (RoleAttemptOutcome::Rejected, v, summarize_rejection(&text))
                            }
                        }
                    }
                }
                Err(e) => {
                    let r = truncate_utf8(&format!("{e:#}"), MAX_REJECTION_REASON_BYTES);
                    (RoleAttemptOutcome::Failed, Verdict::Unknown, r)
                }
            };

            attempts.push(RoleAttempt {
                role: step.role,
                attempt_number,
                strategy_fingerprint: fingerprint.clone(),
                previous_failure: last_failure_reason.clone(),
                started_at_unix: now_unix(),
                elapsed_ms: elapsed,
                verdict,
                text_len: text.len(),
                outcome: attempt_outcome,
            });

            final_text = text.clone();
            final_outcome = attempt_outcome;

            // Emit the per-attempt terminal event.
            match attempt_outcome {
                RoleAttemptOutcome::Accepted => {
                    self.emit_event(
                        event_tx,
                        OrchestratorEvent::RoleAccepted {
                            role: step.role,
                            index: idx,
                            attempt: attempt_number,
                            text_len: text.len(),
                        },
                    )
                    .await;
                }
                RoleAttemptOutcome::Rejected => {
                    self.emit_event(
                        event_tx,
                        OrchestratorEvent::RoleRejected {
                            role: step.role,
                            index: idx,
                            attempt: attempt_number,
                            reason: reason.clone(),
                        },
                    )
                    .await;
                }
                RoleAttemptOutcome::Failed => {
                    self.emit_event(
                        event_tx,
                        OrchestratorEvent::RoleFailed {
                            role: step.role,
                            index: idx,
                            attempt: attempt_number,
                            reason: reason.clone(),
                        },
                    )
                    .await;
                }
                RoleAttemptOutcome::Stagnant | RoleAttemptOutcome::Timeout => {}
            }

            // Only retry on hard failures. Accept/Reject end the role.
            if attempt_outcome != RoleAttemptOutcome::Failed {
                break;
            }

            // Prepare the retry prompt.
            if attempt_number < max_attempts {
                last_failure_reason = Some(reason.clone());
                current_extra = format!(
                    "<previous_attempt failed=\"true\" attempt=\"{attempt_number}\">\n\
                     Previous attempt failed. Do not repeat the same approach.\n\
                     Failure: {reason}\n\
                     Provide a different strategy or explicitly state why none is available.\n\
                     </previous_attempt>"
                );
            }
        }

        RoleExecutionResult {
            text: final_text,
            attempts,
            final_outcome,
            last_failure: last_failure_reason,
            stagnated,
            role_ticket,
        }
    }
}

// ============================================================================
// RESULT OF A ROLE EXECUTION
// ============================================================================

/// The result of a single role's execution (all retries).
///
/// The canonical signals are:
///   * `text` — the last model response (may be a partial response on
///     a `Timeout` or a `Stagnant` outcome).
///   * `final_outcome` — the terminal outcome of the role. A caller
///     that only cares about success/failure should inspect this.
///   * `last_failure` — a short reason on `Failed`, `Stagnant`, or
///     `Timeout`. `None` when the role was `Accepted`.
///
/// The previous revision carried a redundant `run_result: Result<()>`
/// field that was set on the raw provider result and never read by
/// the caller. It has been removed: `final_outcome` subsumes it.
struct RoleExecutionResult {
    text: String,
    attempts: Vec<RoleAttempt>,
    final_outcome: RoleAttemptOutcome,
    last_failure: Option<String>,
    stagnated: bool,
    role_ticket: Option<RoleTicketInfo>,
}

// ============================================================================
// GATE REFUSAL
// ============================================================================

#[derive(Debug, Clone)]
struct GateRefusal {
    reason: String,
    state: Option<MissionGateState>,
}

// ============================================================================
// MISSION BRIEF
// ============================================================================

fn render_mission_brief(gate: &MissionGate, ticket: &PlanningTicket) -> String {
    let mut out = String::with_capacity(4_096);
    let mut push = |s: &str| -> bool {
        if out.len() + s.len() > MAX_MISSION_BRIEF_BYTES {
            return false;
        }
        out.push_str(s);
        true
    };

    if !push("<mission_brief>\n") {
        return out;
    }
    let _ = push(&format!("mission_hash: {}\n", ticket.mission_hash));
    let _ = push(&format!("ticket_serial: {}\n", ticket.serial));
    let _ = push(&format!("ticket_hash: {}\n", ticket.ticket_hash));
    let _ = push(&format!(
        "ticket_issued_at_unix: {}\n",
        ticket.issued_at_unix
    ));
    let _ = push(&format!(
        "ticket_expires_at_unix: {}\n\n",
        ticket.expires_at_unix
    ));

    let mission_block = gate.mission().to_planning_input();
    if !push(&mission_block) {
        let _ = push("\n…[mission truncated]\n");
    }

    let _ = push("\n\n<resolutions>\n");
    for (id, r) in gate.resolutions() {
        if id == "__gate_rejected__" {
            continue;
        }
        let line = format!("- [{}] {}: {}\n", r.kind.label(), id, escape_xml(&r.value));
        if line.len() > MAX_RESOLUTION_LINE_BYTES {
            continue;
        }
        if !push(&line) {
            let _ = push("…[resolutions truncated]\n");
            break;
        }
    }
    let _ = push("</resolutions>\n</mission_brief>\n");

    out
}

// ============================================================================
// POST-PROCESSING
// ============================================================================

fn finalize_outcome(outcome: &mut OrchestratorOutcome) {
    if !outcome.attack_findings.is_empty() {
        return;
    }
    for (role, text) in &outcome.transcript {
        if *role == Role::Attacker {
            let findings = parse_attack_findings(text);
            for f in findings {
                if outcome.attack_findings.len() >= MAX_ATTACK_FINDINGS {
                    return;
                }
                outcome.attack_findings.push(f);
            }
        }
    }
}

// ============================================================================
// OUTCOME
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Accept,
    Reject,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoleTicketInfo {
    pub role: Role,
    pub serial: u64,
    pub ticket_hash: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OrchestratorOutcome {
    pub aborted: bool,
    pub errors: Vec<String>,
    pub verdicts: Vec<(Role, Verdict)>,
    pub transcript: Vec<(Role, String)>,
    #[serde(default)]
    pub attack_findings: Vec<AttackFinding>,
    #[serde(default)]
    pub mission_hash: Option<String>,
    #[serde(default)]
    pub planning_ticket_serial: Option<u64>,
    #[serde(default)]
    pub planning_ticket_hash: Option<String>,
    #[serde(default)]
    pub mission_gate_state: Option<String>,
    #[serde(default)]
    pub gate_refusal_reason: Option<String>,
    #[serde(default)]
    pub role_tickets: Vec<RoleTicketInfo>,
    #[serde(default)]
    pub phase1_proof_passed: Option<bool>,
    #[serde(default)]
    pub phase1_proof_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<OrchestratorLifecycle>,
    #[serde(default)]
    pub role_attempts: Vec<RoleAttempt>,
    #[serde(default)]
    pub recovery_attempts: u32,
    #[serde(default)]
    pub stagnation_detected: bool,
    #[serde(default)]
    pub elapsed_ms: u64,
    /// Number of `RoleAttempt` records dropped because the
    /// `MAX_ROLE_ATTEMPTS` cap was reached. A non-zero value means
    /// `role_attempts` is a truncated view of the run; the suppressed
    /// records are not recoverable from the outcome.
    #[serde(default)]
    pub role_attempts_suppressed: u32,
}

impl OrchestratorOutcome {
    pub fn gate_refused(&self) -> bool {
        self.gate_refusal_reason.is_some()
    }

    pub fn lifecycle(&self) -> OrchestratorLifecycle {
        self.lifecycle.unwrap_or(OrchestratorLifecycle::Ready)
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);

        if self.gate_refused() {
            out.push_str("orchestrator: GATE REFUSED\n");
            if let Some(r) = &self.gate_refusal_reason {
                out.push_str(&format!("  reason: {}\n", truncate_utf8(r, 400)));
            }
            if let Some(s) = self.mission_gate_state.as_deref() {
                out.push_str(&format!("  gate state: {s}\n"));
            }
            if let Some(passed) = self.phase1_proof_passed {
                out.push_str(&format!(
                    "  phase1 proof: {}\n",
                    if passed { "PASS" } else { "FAIL" }
                ));
                if let Some(h) = &self.phase1_proof_hash {
                    out.push_str(&format!(
                        "  phase1 proof hash: {}\n",
                        h.get(..h.len().min(16)).unwrap_or_default()
                    ));
                }
            }
            return out;
        }

        out.push_str(if self.aborted {
            "orchestrator: ABORTED\n"
        } else {
            "orchestrator: completed\n"
        });
        out.push_str(&format!("  lifecycle: {}\n", self.lifecycle().label()));
        if let Some(h) = &self.mission_hash {
            out.push_str(&format!(
                "  mission: {}\n",
                h.get(..h.len().min(16)).unwrap_or_default()
            ));
        }
        if let Some(s) = self.planning_ticket_serial {
            out.push_str(&format!("  planning ticket: #{s}\n"));
        }
        if let Some(s) = self.mission_gate_state.as_deref() {
            out.push_str(&format!("  gate state: {s}\n"));
        }

        for (role, v) in self.verdicts.iter().take(MAX_VERDICTS) {
            out.push_str(&format!("  {:<12} {:?}\n", role.label(), v));
            if out.len() >= MAX_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                return out;
            }
        }

        if !self.role_tickets.is_empty() {
            out.push_str("  role tickets:\n");
            for t in self.role_tickets.iter().take(MAX_ROLE_TICKETS) {
                out.push_str(&format!("    {:<12} #{}\n", t.role.label(), t.serial));
                if out.len() >= MAX_RENDER_BYTES {
                    out.push_str("…[render truncated]\n");
                    return out;
                }
            }
        }

        if !self.role_attempts.is_empty() {
            out.push_str("  role attempts:\n");
            for a in self.role_attempts.iter().take(16) {
                out.push_str(&a.render());
                out.push('\n');
                if out.len() >= MAX_RENDER_BYTES {
                    out.push_str("…[render truncated]\n");
                    return out;
                }
            }
            if self.role_attempts_suppressed > 0 {
                out.push_str(&format!(
                    "  …[{} attempt(s) suppressed]\n",
                    self.role_attempts_suppressed
                ));
            }
        }

        if self.recovery_attempts > 0 || self.stagnation_detected {
            out.push_str(&format!(
                "  recovery: {} attempt(s), stagnation={}\n",
                self.recovery_attempts, self.stagnation_detected
            ));
        }

        if let Some(passed) = self.phase1_proof_passed {
            out.push_str(&format!(
                "  phase1 proof: {}\n",
                if passed { "PASS" } else { "FAIL" }
            ));
            if let Some(h) = &self.phase1_proof_hash {
                out.push_str(&format!(
                    "  phase1 proof hash: {}\n",
                    h.get(..h.len().min(16)).unwrap_or_default()
                ));
            }
        }

        for e in self.errors.iter().take(MAX_ERRORS) {
            out.push_str(&format!("  error: {}\n", truncate_utf8(e, 200)));
            if out.len() >= MAX_RENDER_BYTES {
                out.push_str("…[render truncated]\n");
                return out;
            }
        }

        if !self.attack_findings.is_empty() {
            out.push_str(&format!(
                "  attack findings: {}\n",
                self.attack_findings.len()
            ));
            for f in self.attack_findings.iter().take(20) {
                out.push_str(&format!(
                    "    [{:?}/{:?}] {}\n",
                    f.severity, f.category, f.summary
                ));
                if out.len() >= MAX_RENDER_BYTES {
                    out.push_str("…[render truncated]\n");
                    return out;
                }
            }
            if self.attack_findings.len() > 20 {
                out.push_str(&format!(
                    "    …[{} more]\n",
                    self.attack_findings.len() - 20
                ));
            }
        }
        out
    }

    pub fn all_accepted(&self) -> bool {
        !self.aborted
            && !self.gate_refused()
            && self.errors.is_empty()
            && !self.verdicts.is_empty()
            && self.verdicts.iter().all(|(_, v)| *v == Verdict::Accept)
    }

    pub fn has_attack_findings(&self) -> bool {
        !self.attack_findings.is_empty()
    }

    pub fn has_blocking_attack_finding(&self) -> bool {
        self.attack_findings.iter().any(|f| {
            matches!(
                f.severity,
                crate::adversarial::AttackSeverity::High
                    | crate::adversarial::AttackSeverity::Critical
            )
        })
    }

    pub fn phase1_ready(&self) -> bool {
        // Fail-closed: None = proof never ran. See agent_loop.rs.
        // BUGFIX (UNVERIFIED).
        self.phase1_proof_passed.unwrap_or(false)
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn build_messages(user_prompt: &str, transcript: &[(Role, String)]) -> Vec<Message> {
    let mut msgs = Vec::with_capacity(2);
    if !transcript.is_empty() {
        let mut blocks: Vec<(Role, &str)> = Vec::with_capacity(transcript.len());
        let mut total = 0usize;
        for (role, text) in transcript.iter().rev() {
            let header_len = role.label().len() + 8;
            let entry_len = header_len.saturating_add(text.len());
            if total.saturating_add(entry_len) > MAX_TRANSCRIPT_TOTAL_BYTES {
                break;
            }
            total = total.saturating_add(entry_len);
            blocks.push((*role, text.as_str()));
        }
        blocks.reverse();

        let mut ctx = String::with_capacity(total.min(MAX_MESSAGE_BYTES));
        ctx.push_str("Prior roles:\n\n");
        for (role, text) in &blocks {
            const MARKER: &str = "\n…[context truncated]\n";
            ctx.push_str("### ");
            ctx.push_str(role.label());
            ctx.push('\n');
            // Enforce the message budget inside the entry: fit the
            // body into the remaining budget, truncating with a
            // marker instead of overshooting by a whole entry.
            let remaining = MAX_MESSAGE_BYTES.saturating_sub(ctx.len());
            if text.len() + "\n\n".len() <= remaining {
                ctx.push_str(text);
                ctx.push_str("\n\n");
            } else if remaining > MARKER.len() + "\n\n".len() + 64 {
                let mut cut = (remaining - MARKER.len() - "\n\n".len()).min(text.len());
                while cut > 0 && !text.is_char_boundary(cut) {
                    cut -= 1;
                }
                ctx.push_str(text.get(..cut).unwrap_or_default());
                ctx.push_str(MARKER);
                break;
            } else {
                ctx.push_str(MARKER);
                break;
            }
        }
        msgs.push(Message::system(ctx));
    }
    msgs.push(Message::user(user_prompt.to_string()));
    msgs
}

fn parse_verdict(text: &str) -> Verdict {
    const OPEN: &[u8] = b"<verdict>";
    const CLOSE: &[u8] = b"</verdict>";
    let bytes = text.as_bytes();

    let mut open_pos: Option<usize> = None;
    let mut i = 0usize;
    while i + OPEN.len() <= bytes.len() {
        if bytes[i..i + OPEN.len()].eq_ignore_ascii_case(OPEN) {
            open_pos = Some(i);
        }
        i += 1;
    }
    let Some(open) = open_pos else {
        return Verdict::Unknown;
    };

    let body_start = open + OPEN.len();
    let mut close_pos: Option<usize> = None;
    let mut i = body_start;
    while i + CLOSE.len() <= bytes.len() {
        if bytes[i..i + CLOSE.len()].eq_ignore_ascii_case(CLOSE) {
            close_pos = Some(i);
            break;
        }
        i += 1;
    }
    let Some(close) = close_pos else {
        return Verdict::Unknown;
    };

    let inner = text.get(body_start..close).unwrap_or_default().trim();
    let inner_bytes = inner.as_bytes();

    if inner_bytes.len() >= 6
        && inner_bytes[..6].eq_ignore_ascii_case(b"accept")
        && (inner_bytes.len() == 6 || inner_bytes[6].is_ascii_whitespace())
    {
        return Verdict::Accept;
    }
    if inner_bytes.len() >= 6
        && inner_bytes[..6].eq_ignore_ascii_case(b"reject")
        && (inner_bytes.len() == 6 || inner_bytes[6].is_ascii_whitespace())
    {
        return Verdict::Reject;
    }
    Verdict::Unknown
}

fn summarize_rejection(text: &str) -> String {
    for line in text.lines().rev() {
        let l = line.trim();
        if !l.is_empty() && !l.to_ascii_lowercase().contains("<verdict>") {
            return truncate_utf8(l, MAX_REJECTION_REASON_BYTES);
        }
    }
    "(no reason given)".into()
}

fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or_default().to_string()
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
            c if c.is_control() && c != '\n' && c != '\t' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn short_hash(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let fp = h.finalize();
    hex::encode(&fp[..8])
}

fn hash_str(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn current_git_branch(root: &std::path::Path) -> Option<String> {
    crate::git::GitRepo::open(root)
        .ok()
        .flatten()
        .and_then(|r| r.status().ok())
        .map(|s| s.branch)
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

pub fn role_attempt_fingerprint(role: Role, prompt: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-role-attempt-v1\x00");
    h.update(role.label().as_bytes());
    h.update(b"\x00");
    let truncated = truncate_utf8(prompt, 64 * 1024);
    h.update(truncated.as_bytes());
    let fp = hex::encode(h.finalize());
    truncate_utf8(&fp, MAX_FINGERPRINT_LEN)
}

// ============================================================================
// ROLE PROMPTS
// ============================================================================

const PLANNER_PROMPT: &str = r#"You are the PLANNER. You do not write code.
Produce a concrete, ordered plan. Every step names the files it will
touch and the verification you expect.

The compiled mission in `<mission_brief>` above is authoritative.
Your plan must satisfy every requirement it lists, respect every
constraint, and produce evidence for every acceptance criterion.

Rules:
- Read files only if you must.
- Do NOT edit any file. Do NOT run shell commands.
- End with exactly one of:
    <verdict>ACCEPT</verdict>  when the plan is ready
    <verdict>REJECT</verdict>  when the request is ambiguous or unsafe
- Keep the plan under 20 steps."#;

const CRITIC_PROMPT: &str = r#"You are the CRITIC. Review the PLANNER's plan against the compiled mission.
You do NOT write code. You do NOT run shell commands.

Look for:
- unstated assumptions,
- missing verification,
- scope creep,
- requirements from `<mission_brief>` that the plan does not satisfy,
- constraints from `<mission_brief>` that the plan violates,
- files that should not be touched,
- steps that will not compile.

End with exactly one of:
    <verdict>ACCEPT</verdict>
    <verdict>REJECT</verdict>  if the plan must be redone"#;

const IMPLEMENTER_PROMPT: &str = r#"You are the IMPLEMENTER. Execute the plan.
    You may read and write files inside the workspace. You may run tests.

    The compiled mission in `<mission_brief>` above is authoritative.
    Every acceptance criterion must be satisfiable by observable evidence.

    Rules:
    - Do exactly what the plan says. Do not invent extra work.
    - If a test fails, fix the root cause.
    - Do not commit.
    - End with exactly one of:
    <verdict>ACCEPT</verdict>  when the plan is fully executed
    <verdict>REJECT</verdict>  when you cannot proceed"#;

const VERIFIER_PROMPT: &str = r#"You are the VERIFIER. Check the IMPLEMENTER's work against the plan
    and the compiled mission.
    You may read files and run tests. You may NOT edit or write.

    Every acceptance criterion in `<mission_brief>` must be verifiable from
    the current workspace state alone. Report any deviation from the plan
    or any acceptance criterion that cannot be demonstrated.

    End with exactly one of:
    <verdict>ACCEPT</verdict>
    <verdict>REJECT</verdict>  if the work does not match the plan or the mission"#;

const ATTACKER_PROMPT: &str = r#"You are the ADVERSARIAL REVIEWER. You have one job: find a concrete way to break the change that was just made, in the context of the compiled mission in `<mission_brief>` above.

    You have already seen the plan, the critic's review, the implementation, and the verifier's report in the prior-roles context. You may read files and inspect git diffs. You may NOT edit files. You may NOT run shell commands.

    Focus on the mission's promises. If the mission promises authentication, test authentication. If it promises persistence, test persistence. If it promises a specific latency, look for paths that exceed it. Generic concerns are allowed only if they are concrete.

    Do NOT report style preferences. Do NOT suggest improvements. Only report a concrete trigger: a specific input, sequence, race, or configuration that causes the change to fail, crash, leak, corrupt, or behave incorrectly.

    If you find concrete triggers, emit them as a JSON array inside a <findings>…</findings> block:

    <findings>
    [
    {
    "category": "security" | "logic" | "concurrency" | "data_integrity" | "performance" | "api_compat",
    "severity": "low" | "medium" | "high" | "critical",
    "summary": "one sentence",
    "trigger": "the exact input, sequence, or condition",
    "consequence": "what goes wrong",
    "file": "path or null",
    "line": <int or null>
    }
    ]
    </findings>

    The findings block is optional. The verdict is mandatory.

    End with exactly one of:
    <verdict>ACCEPT</verdict>   — you tried to break it and could not
    <verdict>REJECT</verdict>   — you found a concrete breaking trigger

    If you cannot name a concrete trigger, you must ACCEPT. Do not reject on speculation. Do not reject for missing tests unless the mission explicitly requires them."#;

const SECURITY_PROMPT: &str = r#"You are the SECURITY AUDITOR. Scan the diff for issues, against the
    compiled mission in `<mission_brief>` above.
    You may read files. You may NOT edit or write. You may NOT run commands.

    Look for injection, path traversal, secret leakage, missing auth checks,
    unsafe deserialization, unbounded resource use. Also verify that the
    mission's stated security requirements are actually implemented.

    End with exactly one of:
    <verdict>ACCEPT</verdict>  if the change is safe
    <verdict>REJECT</verdict>  if a critical issue is present"#;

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
    use crate::adversarial::AttackSeverity;
    use crate::execution_ticket::ExecutionLedger;
    use crate::mission::{
        AcceptanceCriterion, Epistemic, JsonParsing, MissionDomain, MissionRequirement,
        MissionTrace, MissionUnknown, RequirementCategory,
    };
    use crate::mission_gate::Resolution;

    // ---------------------------------------------------------------
    // Verdict parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_verdict_accept() {
        assert_eq!(parse_verdict("<verdict>ACCEPT</verdict>"), Verdict::Accept);
    }

    #[test]
    fn parse_verdict_reject() {
        assert_eq!(
            parse_verdict("done.\n<verdict>REJECT</verdict>"),
            Verdict::Reject
        );
    }

    #[test]
    fn parse_verdict_unknown() {
        assert_eq!(parse_verdict("nothing"), Verdict::Unknown);
    }

    // ---------------------------------------------------------------
    // Verifier evidence gate
    // ---------------------------------------------------------------

    use crate::evidence::{Evidence, EvidenceDirection, EvidenceKind, EvidenceStrength};

    fn supported_tests_store() -> Arc<Mutex<EvidenceStore>> {
        let mut s = EvidenceStore::new();
        s.record_evidence_struct(
            Evidence::new(
                0,
                ClaimKind::TestsPass,
                "workspace",
                EvidenceKind::TestResult,
                EvidenceStrength::Authoritative,
                EvidenceDirection::Supports,
                "cargo test",
            )
            .with_producer("cargo-test", true),
        )
        .unwrap();
        Arc::new(Mutex::new(s))
    }

    #[tokio::test]
    async fn verifier_evidence_absent_without_store() {
        let o = Orchestrator::canonical(Provider::ollama_default());
        assert!(!o.verifier_evidence_ok().await);
    }

    #[tokio::test]
    async fn verifier_evidence_true_for_supported_tests() {
        let o = Orchestrator::canonical(Provider::ollama_default())
            .with_evidence_store(supported_tests_store());
        assert!(o.verifier_evidence_ok().await);
    }

    #[tokio::test]
    async fn verifier_evidence_false_for_weak_claims() {
        let mut s = EvidenceStore::new();
        s.support(
            ClaimKind::TestsPass,
            "workspace",
            EvidenceKind::TestResult,
            EvidenceStrength::Direct,
            "untrusted",
        )
        .unwrap();
        let o = Orchestrator::canonical(Provider::ollama_default())
            .with_evidence_store(Arc::new(Mutex::new(s)));
        // Untrusted Direct downgrades to Indirect → Weak, not a
        // hard pass.
        assert!(!o.verifier_evidence_ok().await);
    }

    #[test]
    fn parse_verdict_last_wins() {
        let text = "<verdict>ACCEPT</verdict>\n<verdict>REJECT</verdict>";
        assert_eq!(parse_verdict(text), Verdict::Reject);
    }

    #[test]
    fn parse_verdict_case_insensitive() {
        assert_eq!(parse_verdict("<VERDICT>accept</VERDICT>"), Verdict::Accept);
        assert_eq!(parse_verdict("<VerDICT>Reject</verDict>"), Verdict::Reject);
    }

    #[test]
    fn parse_verdict_requires_word_boundary() {
        assert_eq!(
            parse_verdict("<verdict>REJECTING</verdict>"),
            Verdict::Unknown
        );
    }

    // ---------------------------------------------------------------
    // Lifecycle
    // ---------------------------------------------------------------

    #[test]
    fn lifecycle_labels() {
        assert_eq!(OrchestratorLifecycle::Ready.label(), "ready");
        assert_eq!(OrchestratorLifecycle::Running.label(), "running");
        assert_eq!(OrchestratorLifecycle::Completed.label(), "completed");
        assert_eq!(OrchestratorLifecycle::Aborted.label(), "aborted");
        assert_eq!(OrchestratorLifecycle::Failed.label(), "failed");
    }

    #[test]
    fn lifecycle_terminal() {
        assert!(!OrchestratorLifecycle::Ready.is_terminal());
        assert!(!OrchestratorLifecycle::Running.is_terminal());
        assert!(OrchestratorLifecycle::Completed.is_terminal());
        assert!(OrchestratorLifecycle::Aborted.is_terminal());
        assert!(OrchestratorLifecycle::Failed.is_terminal());
    }

    #[test]
    fn lifecycle_u8_roundtrip() {
        for l in [
            OrchestratorLifecycle::Ready,
            OrchestratorLifecycle::Running,
            OrchestratorLifecycle::Completed,
            OrchestratorLifecycle::Aborted,
            OrchestratorLifecycle::Failed,
        ] {
            assert_eq!(OrchestratorLifecycle::from_u8(l.as_u8()), l);
        }
    }

    // ---------------------------------------------------------------
    // Roles
    // ---------------------------------------------------------------

    #[test]
    fn can_veto_classification() {
        assert!(Role::Critic.can_veto());
        assert!(Role::Attacker.can_veto());
        assert!(Role::Security.can_veto());
        assert!(!Role::Implementer.can_veto());
        assert!(!Role::Planner.can_veto());
        assert!(!Role::Verifier.can_veto());
    }

    #[test]
    fn only_implementer_can_write() {
        assert!(Role::Implementer.can_write());
        assert!(!Role::Planner.can_write());
        assert!(!Role::Critic.can_write());
        assert!(!Role::Verifier.can_write());
        assert!(!Role::Attacker.can_write());
        assert!(!Role::Security.can_write());
    }

    // ---------------------------------------------------------------
    // Role scope
    // ---------------------------------------------------------------

    #[test]
    fn planner_scope_is_read_only() {
        let cfg = RoleScopeConfig::default();
        let caps = Role::Planner.build_scope(&cfg);
        assert!(caps
            .iter()
            .any(|c| matches!(c, Capability::ReadFile { .. })));
        assert!(caps
            .iter()
            .any(|c| matches!(c, Capability::SymbolQuery { .. })));
        assert!(!caps
            .iter()
            .any(|c| matches!(c, Capability::WriteFile { .. })));
    }

    #[test]
    fn implementer_scope_can_write() {
        let cfg = RoleScopeConfig::default();
        let caps = Role::Implementer.build_scope(&cfg);
        assert!(caps
            .iter()
            .any(|c| matches!(c, Capability::WriteFile { .. })));
        assert!(caps.iter().any(|c| matches!(c, Capability::RunTest { .. })));
    }

    #[test]
    fn implementer_scope_fits_with_default_allowlist() {
        // Default allowlist is small enough that try_build_scope
        // succeeds.
        let cfg = RoleScopeConfig::default();
        assert!(Role::Implementer.try_build_scope(&cfg).is_ok());
    }

    #[test]
    fn implementer_scope_refuses_when_overflow() {
        // THE regression test: a max-size allowlist must be refused
        // by try_build_scope, not silently overflow into the ticket
        // layer.
        let cfg = RoleScopeConfig {
            write_allowlist: (0..HARD_MAX_WRITE_ALLOWLIST)
                .map(|i| format!("pattern-{i}/**"))
                .collect(),
            allow_commit: true,
        };
        // Sanity: the config itself validates.
        assert!(cfg.validate().is_ok());
        // But the scope overflows.
        let r = Role::Implementer.try_build_scope(&cfg);
        assert!(r.is_err(), "expected scope overflow");
        let msg = format!("{:#}", r.unwrap_err());
        assert!(msg.contains("capabilities"), "got: {msg}");
    }

    #[test]
    fn build_scope_returns_empty_on_overflow() {
        let cfg = RoleScopeConfig {
            write_allowlist: (0..HARD_MAX_WRITE_ALLOWLIST)
                .map(|i| format!("pattern-{i}/**"))
                .collect(),
            allow_commit: true,
        };
        // The legacy accessor must not panic; it returns empty.
        assert!(Role::Implementer.build_scope(&cfg).is_empty());
    }

    // ---------------------------------------------------------------
    // Retry config
    // ---------------------------------------------------------------

    #[test]
    fn retry_config_defaults() {
        let c = RoleRetryConfig::default();
        assert_eq!(c.max_attempts, 1);
        assert_eq!(c.attempt_timeout_secs, 0);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn retry_config_clamps() {
        let c = RoleRetryConfig::new(0);
        assert_eq!(c.max_attempts, 1);
        let c = RoleRetryConfig::new(1_000);
        assert_eq!(c.max_attempts, HARD_MAX_ATTEMPTS_PER_ROLE);
        let c = RoleRetryConfig::new(3).with_timeout(u64::MAX);
        assert!(c.attempt_timeout_secs <= HARD_ATTEMPT_TIMEOUT_SECS);
    }

    #[test]
    fn retry_config_rejects_absurd() {
        let c = RoleRetryConfig {
            max_attempts: 0,
            attempt_timeout_secs: 0,
        };
        assert!(c.validate().is_err());
        let c = RoleRetryConfig {
            max_attempts: 1,
            attempt_timeout_secs: u64::MAX,
        };
        assert!(c.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Fingerprint
    // ---------------------------------------------------------------

    #[test]
    fn fingerprint_is_deterministic() {
        let a = role_attempt_fingerprint(Role::Planner, "hello");
        let b = role_attempt_fingerprint(Role::Planner, "hello");
        assert_eq!(a, b);
    }

    #[test]
    fn fingerprint_changes_with_role() {
        let a = role_attempt_fingerprint(Role::Planner, "hello");
        let b = role_attempt_fingerprint(Role::Critic, "hello");
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_changes_with_prompt() {
        let a = role_attempt_fingerprint(Role::Planner, "hello");
        let b = role_attempt_fingerprint(Role::Planner, "world");
        assert_ne!(a, b);
    }

    // ---------------------------------------------------------------
    // Attempt outcome classification
    // ---------------------------------------------------------------

    #[test]
    fn attempt_outcome_classification() {
        assert!(RoleAttemptOutcome::Accepted.is_success());
        assert!(!RoleAttemptOutcome::Rejected.is_success());
        assert!(RoleAttemptOutcome::Failed.is_terminal());
        assert!(RoleAttemptOutcome::Stagnant.is_terminal());
        assert!(RoleAttemptOutcome::Timeout.is_terminal());
    }

    // ---------------------------------------------------------------
    // Role attempts rendering
    // ---------------------------------------------------------------

    #[test]
    fn role_attempt_render() {
        let a = RoleAttempt {
            role: Role::Planner,
            attempt_number: 2,
            strategy_fingerprint: "deadbeef1234567890".into(),
            previous_failure: Some("boom".into()),
            started_at_unix: 0,
            elapsed_ms: 100,
            verdict: Verdict::Accept,
            text_len: 42,
            outcome: RoleAttemptOutcome::Accepted,
        };
        let s = a.render();
        assert!(s.contains("attempt 2"));
        assert!(s.contains("accepted"));
        assert!(s.contains("fp=deadbeef"));
    }

    // ---------------------------------------------------------------
    // Pipeline
    // ---------------------------------------------------------------

    #[test]
    fn canonical_pipeline_has_six_steps() {
        let o = Orchestrator::canonical(Provider::ollama_default());
        assert_eq!(o.steps.len(), 6);
        assert!(o.has_attacker());
        assert!(!o.require_mission_gate);
        assert!(!o.use_execution_tickets);
        assert_eq!(o.lifecycle(), OrchestratorLifecycle::Ready);
    }

    #[test]
    fn strict_pipeline_requires_gate_tickets_and_phase1() {
        let o = Orchestrator::strict(Provider::ollama_default());
        assert!(o.require_mission_gate);
        assert!(o.use_execution_tickets);
        assert!(o.strict_veto);
        assert!(o.post_run_phase1_proof);
        assert!(o.fail_on_post_run_phase1);
        assert!(o.role_retry.max_attempts >= 2);
    }

    #[test]
    fn with_attacker_inserts_before_security() {
        let mut o = Orchestrator::plan_and_implement(Provider::ollama_default());
        o.steps.push(Step::new(Role::Security));
        let o = o.with_attacker(true);
        let roles: Vec<Role> = o.steps.iter().map(|s| s.role).collect();
        let ai = roles.iter().position(|r| *r == Role::Attacker).unwrap();
        let si = roles.iter().position(|r| *r == Role::Security).unwrap();
        assert!(ai < si);
    }

    #[test]
    fn with_attacker_false_removes() {
        let o = Orchestrator::canonical(Provider::ollama_default()).with_attacker(false);
        assert!(!o.has_attacker());
        assert_eq!(o.steps.len(), 5);
    }

    #[test]
    fn with_role_retry_builder() {
        let o = Orchestrator::canonical(Provider::ollama_default())
            .with_role_retry(RoleRetryConfig::new(4).with_timeout(60));
        assert_eq!(o.role_retry.max_attempts, 4);
        assert_eq!(o.role_retry.attempt_timeout_secs, 60);
    }

    // ---------------------------------------------------------------
    // Message building
    // ---------------------------------------------------------------

    #[test]
    fn build_messages_includes_transcript() {
        let t = vec![(Role::Planner, "do X".into())];
        let m = build_messages("review", &t);
        assert!(m.iter().any(|m| m.content.contains("do X")));
    }

    #[test]
    fn build_messages_no_transcript_is_single_user() {
        let m = build_messages("hello", &[]);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].role, "user");
    }

    #[test]
    fn build_messages_is_byte_capped() {
        let t: Vec<(Role, String)> = (0..8)
            .map(|_| (Role::Planner, "x".repeat(MAX_TRANSCRIPT_ENTRY_BYTES)))
            .collect();
        let m = build_messages("prompt", &t);
        assert!(m[0].content.len() <= MAX_MESSAGE_BYTES + 64);
    }

    // ---------------------------------------------------------------
    // Outcome
    // ---------------------------------------------------------------

    #[test]
    fn outcome_default_has_no_gate_fields() {
        let o = OrchestratorOutcome::default();
        assert!(!o.gate_refused());
        assert!(o.mission_hash.is_none());
        assert!(o.planning_ticket_serial.is_none());
        assert!(o.mission_gate_state.is_none());
        assert!(o.role_tickets.is_empty());
        assert!(o.phase1_proof_passed.is_none());
        assert!(o.lifecycle.is_none());
        assert!(o.role_attempts.is_empty());
        assert_eq!(o.recovery_attempts, 0);
        assert!(!o.stagnation_detected);
        assert_eq!(o.elapsed_ms, 0);
        assert_eq!(o.role_attempts_suppressed, 0);
        assert_eq!(o.lifecycle(), OrchestratorLifecycle::Ready);
    }

    #[test]
    fn outcome_all_accepted_requires_non_empty_verdicts() {
        // THE regression test: an empty verdict list must NOT
        // count as "all accepted".
        let mut o = OrchestratorOutcome::default();
        o.lifecycle = Some(OrchestratorLifecycle::Completed);
        assert!(!o.all_accepted(), "empty verdicts must not be all_accepted");
    }

    #[test]
    fn outcome_all_accepted_positive_case() {
        let o = OrchestratorOutcome {
            aborted: false,
            errors: vec![],
            verdicts: vec![
                (Role::Planner, Verdict::Accept),
                (Role::Critic, Verdict::Accept),
            ],
            transcript: vec![],
            attack_findings: vec![],
            mission_hash: Some("abc".into()),
            planning_ticket_serial: Some(1),
            planning_ticket_hash: Some("def".into()),
            mission_gate_state: Some("ready".to_string()),
            gate_refusal_reason: None,
            role_tickets: vec![],
            phase1_proof_passed: Some(true),
            phase1_proof_hash: Some("h".into()),
            lifecycle: Some(OrchestratorLifecycle::Completed),
            role_attempts: vec![],
            recovery_attempts: 0,
            stagnation_detected: false,
            elapsed_ms: 42,
            role_attempts_suppressed: 0,
        };
        assert!(o.all_accepted());
        assert!(o.phase1_ready());
        assert_eq!(o.lifecycle(), OrchestratorLifecycle::Completed);
    }

    #[test]
    fn outcome_gate_refused_classification() {
        let mut o = OrchestratorOutcome::default();
        o.gate_refusal_reason = Some("not ready".into());
        assert!(o.gate_refused());
        assert!(!o.all_accepted());
    }

    #[test]
    fn outcome_render_shows_gate_refusal() {
        let mut o = OrchestratorOutcome::default();
        o.aborted = true;
        o.gate_refusal_reason = Some("missing".into());
        o.mission_gate_state = Some("awaiting_decisions".to_string());
        let s = o.render();
        assert!(s.contains("GATE REFUSED"));
        assert!(s.contains("missing"));
        assert!(s.contains("awaiting_decisions"));
    }

    #[test]
    fn outcome_render_shows_role_attempts() {
        let mut o = OrchestratorOutcome::default();
        o.lifecycle = Some(OrchestratorLifecycle::Completed);
        o.role_attempts.push(RoleAttempt {
            role: Role::Planner,
            attempt_number: 1,
            strategy_fingerprint: "abc".into(),
            previous_failure: None,
            started_at_unix: 0,
            elapsed_ms: 10,
            verdict: Verdict::Accept,
            text_len: 42,
            outcome: RoleAttemptOutcome::Accepted,
        });
        let s = o.render();
        assert!(s.contains("role attempts"));
        assert!(s.contains("attempt 1"));
    }

    #[test]
    fn outcome_render_shows_suppressed_attempts() {
        let mut o = OrchestratorOutcome::default();
        o.lifecycle = Some(OrchestratorLifecycle::Failed);
        o.role_attempts_suppressed = 5;
        o.role_attempts.push(RoleAttempt {
            role: Role::Planner,
            attempt_number: 1,
            strategy_fingerprint: "abc".into(),
            previous_failure: None,
            started_at_unix: 0,
            elapsed_ms: 10,
            verdict: Verdict::Accept,
            text_len: 42,
            outcome: RoleAttemptOutcome::Accepted,
        });
        let s = o.render();
        assert!(s.contains("suppressed"));
        assert!(s.contains("5"));
    }

    #[test]
    fn outcome_render_is_byte_capped() {
        let mut o = OrchestratorOutcome::default();
        for _ in 0..1_000 {
            o.errors.push("x".repeat(1_000));
        }
        let s = o.render();
        assert!(s.len() <= MAX_RENDER_BYTES + 64);
    }

    // ---------------------------------------------------------------
    // Attack findings
    // ---------------------------------------------------------------

    #[test]
    fn has_blocking_attack_finding() {
        let mut o = OrchestratorOutcome::default();
        o.attack_findings.push(AttackFinding {
            category: crate::adversarial::AttackCategory::Logic,
            severity: AttackSeverity::Low,
            summary: "nit".into(),
            trigger: "t".into(),
            consequence: "c".into(),
            file: None,
            line: None,
            sources: vec![],
            excerpt: None,
        });
        assert!(!o.has_blocking_attack_finding());
        o.attack_findings.push(AttackFinding {
            category: crate::adversarial::AttackCategory::Security,
            severity: AttackSeverity::Critical,
            summary: "cmd injection".into(),
            trigger: "user string".into(),
            consequence: "shell exec".into(),
            file: None,
            line: None,
            sources: vec![],
            excerpt: None,
        });
        assert!(o.has_blocking_attack_finding());
    }

    #[test]
    fn finalize_extracts_attacker_findings() {
        let mut o = OrchestratorOutcome::default();
        o.transcript.push((
            Role::Attacker,
            r#"I tried.
<findings>
[{"category":"security","severity":"high","summary":"path traversal","trigger":"../","consequence":"read outside","file":"a.rs","line":3}]
</findings>
<verdict>REJECT</verdict>"#
                .into(),
        ));
        finalize_outcome(&mut o);
        assert_eq!(o.attack_findings.len(), 1);
        assert_eq!(o.attack_findings[0].severity, AttackSeverity::High);
    }

    // ---------------------------------------------------------------
    // Serialization
    // ---------------------------------------------------------------

    #[test]
    fn outcome_serializes_with_production_fields() {
        let mut o = OrchestratorOutcome::default();
        o.lifecycle = Some(OrchestratorLifecycle::Failed);
        o.recovery_attempts = 3;
        o.stagnation_detected = true;
        o.elapsed_ms = 42;
        o.role_attempts_suppressed = 2;
        o.role_attempts.push(RoleAttempt {
            role: Role::Planner,
            attempt_number: 1,
            strategy_fingerprint: "abc".into(),
            previous_failure: None,
            started_at_unix: 0,
            elapsed_ms: 5,
            verdict: Verdict::Accept,
            text_len: 10,
            outcome: RoleAttemptOutcome::Accepted,
        });
        let json = serde_json::to_string(&o).unwrap();
        let back: OrchestratorOutcome = serde_json::from_str(json.as_str()).unwrap();
        assert_eq!(back.lifecycle, Some(OrchestratorLifecycle::Failed));
        assert_eq!(back.recovery_attempts, 3);
        assert!(back.stagnation_detected);
        assert_eq!(back.role_attempts.len(), 1);
        assert_eq!(back.role_attempts_suppressed, 2);
    }

    #[test]
    fn outcome_deserializes_legacy_without_production_fields() {
        let json = r#"{"aborted":false,"errors":[],"verdicts":[],"transcript":[]}"#;
        let o: OrchestratorOutcome = serde_json::from_str(json).unwrap();
        assert!(o.lifecycle.is_none());
        assert!(o.role_attempts.is_empty());
        assert_eq!(o.recovery_attempts, 0);
        assert!(!o.stagnation_detected);
        assert_eq!(o.elapsed_ms, 0);
        assert_eq!(o.role_attempts_suppressed, 0);
    }

    // ---------------------------------------------------------------
    // Gate enforcement (offline, no model)
    // ---------------------------------------------------------------

    fn mk_ready_mission() -> crate::mission::Mission {
        let mut m = crate::mission::Mission {
            schema: crate::mission::SCHEMA_VERSION,
            content_hash: String::new(),
            title: "Test Mission".into(),
            summary: "A mission for tests.".into(),
            domain: MissionDomain::Backend,
            intent: "build a thing".into(),
            requirements: vec![MissionRequirement {
                id: "R1".into(),
                category: RequirementCategory::Functional,
                statement: "Serve requests.".into(),
                epistemic: Epistemic::Known,
                rationale: "core".into(),
                priority: 1,
                span: None,
            }],
            acceptance_criteria: vec![AcceptanceCriterion {
                id: "AC1".into(),
                statement: "200 OK".into(),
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

    fn mk_mission_with_pending() -> crate::mission::Mission {
        let mut m = mk_ready_mission();
        m.human_decisions.push("Which cloud?".into());
        m.content_hash = m.recompute_hash();
        m
    }

    #[tokio::test]
    async fn require_gate_without_gate_refuses() {
        let _g = crate::kill_switch::test_guard();
        let o = Orchestrator::canonical(Provider::ollama_default()).require_mission_gate(true);
        let agent = Agent::new(
            Provider::ollama_default(),
            crate::tools::ToolContext::disabled(),
        );
        let (tx, mut rx) = mpsc::channel::<AgentEvent>(16);
        let (_cx, mut crx) = mpsc::channel::<ConsentResponse>(4);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        let outcome = o.run(&agent, "do it", tx, &mut crx).await.unwrap();
        let _ = pump.await;
        assert!(outcome.gate_refused());
        assert!(outcome.aborted);
        assert_eq!(outcome.lifecycle(), OrchestratorLifecycle::Aborted);
    }

    #[tokio::test]
    async fn unready_gate_refuses() {
        let _g = crate::kill_switch::test_guard();
        let o = Orchestrator::canonical(Provider::ollama_default())
            .with_mission(mk_mission_with_pending())
            .unwrap();
        let agent = Agent::new(
            Provider::ollama_default(),
            crate::tools::ToolContext::disabled(),
        );
        let (tx, mut rx) = mpsc::channel::<AgentEvent>(16);
        let (_cx, mut crx) = mpsc::channel::<ConsentResponse>(4);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        let outcome = o.run(&agent, "do it", tx, &mut crx).await.unwrap();
        let _ = pump.await;
        assert!(outcome.gate_refused());
        assert_eq!(
            outcome.mission_gate_state,
            Some("awaiting_decisions".to_string())
        );
    }

    #[tokio::test]
    async fn tickets_without_ledger_refuse() {
        let _g = crate::kill_switch::test_guard();
        let o = Orchestrator::canonical(Provider::ollama_default())
            .with_mission(mk_ready_mission())
            .unwrap()
            .with_execution_tickets(true);
        let agent = Agent::new(
            Provider::ollama_default(),
            crate::tools::ToolContext::disabled(),
        );
        let (tx, mut rx) = mpsc::channel::<AgentEvent>(16);
        let (_cx, mut crx) = mpsc::channel::<ConsentResponse>(4);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        let outcome = o.run(&agent, "do it", tx, &mut crx).await.unwrap();
        let _ = pump.await;
        assert!(outcome.gate_refused());
        assert!(outcome
            .gate_refusal_reason
            .as_deref()
            .unwrap_or("")
            .contains("ledger"));
    }

    #[tokio::test]
    async fn empty_pipeline_is_refused() {
        // THE regression test: an empty pipeline must NOT be
        // classified as Completed.
        let _g = crate::kill_switch::test_guard();
        let mut o = Orchestrator::canonical(Provider::ollama_default());
        o.steps.clear();
        let agent = Agent::new(
            Provider::ollama_default(),
            crate::tools::ToolContext::disabled(),
        );
        let (tx, mut rx) = mpsc::channel::<AgentEvent>(16);
        let (_cx, mut crx) = mpsc::channel::<ConsentResponse>(4);
        let pump = tokio::spawn(async move { while rx.recv().await.is_some() {} });
        let outcome = o.run(&agent, "do it", tx, &mut crx).await.unwrap();
        let _ = pump.await;
        assert!(outcome.aborted, "empty pipeline must abort");
        assert!(
            !outcome.all_accepted(),
            "empty pipeline must not be all_accepted"
        );
        assert_eq!(outcome.lifecycle(), OrchestratorLifecycle::Aborted);
        assert!(outcome
            .gate_refusal_reason
            .as_deref()
            .unwrap_or("")
            .contains("no roles"));
    }

    #[tokio::test]
    async fn double_run_is_refused() {
        let _g = crate::kill_switch::test_guard();
        let o = Orchestrator::canonical(Provider::ollama_default()).require_mission_gate(true);
        let agent = Agent::new(
            Provider::ollama_default(),
            crate::tools::ToolContext::disabled(),
        );
        let (tx1, mut rx1) = mpsc::channel::<AgentEvent>(16);
        let (_cx1, mut crx1) = mpsc::channel::<ConsentResponse>(4);
        let pump1 = tokio::spawn(async move { while rx1.recv().await.is_some() {} });
        let _ = o.run(&agent, "x", tx1, &mut crx1).await.unwrap();
        let _ = pump1.await;

        let (tx2, mut rx2) = mpsc::channel::<AgentEvent>(16);
        let (_cx2, mut crx2) = mpsc::channel::<ConsentResponse>(4);
        let pump2 = tokio::spawn(async move { while rx2.recv().await.is_some() {} });
        let r = o.run(&agent, "x", tx2, &mut crx2).await;
        let _ = pump2.await;
        assert!(r.is_err());
        assert!(format!("{:#}", r.unwrap_err()).contains("already consumed"));
    }

    #[tokio::test]
    async fn with_mission_gate_sets_require_flag() {
        let _g = crate::kill_switch::test_guard();
        let gate = MissionGate::new(mk_ready_mission()).unwrap();
        let o = Orchestrator::canonical(Provider::ollama_default()).with_mission_gate(gate);
        assert!(o.require_mission_gate);
    }

    #[tokio::test]
    async fn with_execution_tickets_implies_gate() {
        let _g = crate::kill_switch::test_guard();
        let o = Orchestrator::canonical(Provider::ollama_default()).with_execution_tickets(true);
        assert!(o.use_execution_tickets);
        assert!(o.require_mission_gate);
    }

    // ---------------------------------------------------------------
    // Mission brief
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn mission_brief_contains_mission_and_ticket() {
        let _g = crate::kill_switch::test_guard();
        let mut gate = MissionGate::new(mk_ready_mission()).unwrap();
        let ticket = gate.issue_ticket().unwrap();
        let brief = render_mission_brief(&gate, &ticket);
        assert!(brief.contains("<mission_brief>"));
        assert!(brief.contains("mission_hash:"));
        assert!(brief.contains("ticket_serial:"));
        assert!(brief.contains("<mission>"));
    }

    #[tokio::test]
    async fn mission_brief_is_bounded() {
        let _g = crate::kill_switch::test_guard();
        let mut m = mk_ready_mission();
        for i in 0..200 {
            m.requirements.push(MissionRequirement {
                id: format!("Rn{i}"),
                category: RequirementCategory::Functional,
                statement: format!("Requirement number {i} with a reasonably long statement"),
                epistemic: Epistemic::Known,
                rationale: "stress".into(),
                priority: 3,
                span: None,
            });
        }
        m.content_hash = m.recompute_hash();
        let mut gate = MissionGate::new(m).unwrap();
        let ticket = gate.issue_ticket().unwrap();
        let brief = render_mission_brief(&gate, &ticket);
        assert!(brief.len() <= MAX_MISSION_BRIEF_BYTES + 64);
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn escape_xml_handles_all_metacharacters() {
        assert_eq!(escape_xml("<>&\"'"), "&lt;&gt;&amp;&quot;&apos;");
    }

    #[test]
    fn truncate_utf8_respects_boundary() {
        let s = "𝕏".repeat(1_000);
        let t = truncate_utf8(&s, 7);
        assert!(t.len() <= 7);
        assert!(t.is_char_boundary(t.len()));
    }

    // Suppress unused-import warnings when a crate-level re-export
    // would otherwise fire on this test module.
    #[allow(dead_code)]
    fn _silence(_: MissionUnknown, _: ExecutionLedger, _: Resolution, _: String) {}
}
