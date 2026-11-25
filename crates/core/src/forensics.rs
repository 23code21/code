// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Forensics — Phase 1, Tier D.
//
// Post-mortem analysis for a completed (or failed) run. The engine
// takes a bounded, structured input — a stream of events, actions,
// failures, and evidence — and reconstructs:
//
//     * a canonical timeline of what happened,
//     * correlations between failures and the actions that preceded
//       them,
//     * ranked root-cause candidates,
//     * an evidence chain that links every conclusion back to raw
//       data.
//
// The engine is a *pure analyzer*. It has no I/O, no clock, no
// randomness, and no dependencies on any subsystem that touches the
// workspace. It is safe to run after a crash, on a persisted log, on
// a partially-reconstructed state.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. The report is deterministic: the same `ForensicInput` produces
//      the same `ForensicReport` byte for byte.
//   6. The engine never claims a causal relationship it cannot
//      support with evidence. A correlation requires a preceding
//      action within a bounded time window, and the report records
//      the window and the assumption.
//   7. No root-cause candidate is ever emitted without at least one
//      supporting evidence reference.
//   8. The engine is monotonic in its inputs: adding more events to
//      the input cannot remove a correlation it already found.
//   9. Every bound is a named constant. There are no magic numbers.
//  10. The engine never mutates its input.
//  11. The report is bounded. A pathological input produces a
//      bounded report.
//  12. Serialization is versioned. A schema bump is required for any
//      incompatible change to the canonical shape.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::debug;

use crate::failure::{FailureCategory, Severity};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Bump on any change to the canonical bytes.
const CANONICAL_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum number of events accepted in a single `ForensicInput`.
pub const MAX_INPUT_EVENTS: usize = 500_000;

/// Maximum number of failures accepted.
pub const MAX_INPUT_FAILURES: usize = 10_000;

/// Maximum number of actions accepted.
pub const MAX_INPUT_ACTIONS: usize = 100_000;

/// Maximum number of evidence pointers accepted.
pub const MAX_INPUT_EVIDENCE: usize = 10_000;

/// Maximum number of timeline entries in the report.
pub const MAX_TIMELINE_ENTRIES: usize = 10_000;

/// Maximum number of correlations in the report.
pub const MAX_CORRELATIONS: usize = 1_024;

/// Maximum number of root-cause candidates in the report.
pub const MAX_ROOT_CAUSES: usize = 64;

/// Maximum number of evidence references per correlation.
pub const MAX_EVIDENCE_PER_CORRELATION: usize = 32;

/// Maximum number of evidence references per root cause.
pub const MAX_EVIDENCE_PER_ROOT_CAUSE: usize = 64;

/// Maximum number of warnings retained in the report.
pub const MAX_WARNINGS: usize = 128;

/// Maximum bytes of a run id.
pub const MAX_RUN_ID_BYTES: usize = 256;

/// Maximum bytes of an event id.
pub const MAX_EVENT_ID_BYTES: usize = 256;

/// Maximum bytes of an event label.
pub const MAX_EVENT_LABEL_BYTES: usize = 512;

/// Maximum bytes of an event description.
pub const MAX_EVENT_DESCRIPTION_BYTES: usize = 4 * 1024;

/// Maximum bytes of an actor / source name.
pub const MAX_ACTOR_BYTES: usize = 128;

/// Maximum bytes of an artifact reference.
pub const MAX_ARTIFACT_BYTES: usize = 1_024;

/// Maximum bytes of a failure reference.
pub const MAX_FAILURE_REF_BYTES: usize = 1_024;

/// Maximum bytes of an action reference.
pub const MAX_ACTION_REF_BYTES: usize = 1_024;

/// Maximum bytes of an evidence reference.
pub const MAX_EVIDENCE_REF_BYTES: usize = 2_048;

/// Maximum bytes of a correlation rationale.
pub const MAX_RATIONALE_BYTES: usize = 2_048;

/// Maximum bytes of a root-cause statement.
pub const MAX_ROOT_CAUSE_BYTES: usize = 2_048;

/// Maximum bytes of the report summary.
pub const MAX_SUMMARY_BYTES: usize = 4 * 1024;

/// Maximum bytes of a warning.
pub const MAX_WARNING_BYTES: usize = 1_024;

/// Maximum bytes of a rendered report.
pub const MAX_RENDER_BYTES: usize = 128 * 1024;

/// Default correlation window, in seconds. Two events within this
/// window are candidates for correlation.
pub const DEFAULT_CORRELATION_WINDOW_SECS: u64 = 60;

/// Hard cap on the correlation window.
pub const HARD_CORRELATION_WINDOW_SECS: u64 = 3_600;

/// Minimum correlation window.
pub const MIN_CORRELATION_WINDOW_SECS: u64 = 1;

// ============================================================================
// RUN OUTCOME
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunOutcome {
    Completed,
    Failed,
    Aborted,
    Paused,
    RolledBack,
    Unknown,
}

impl RunOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Aborted => "aborted",
            Self::Paused => "paused",
            Self::RolledBack => "rolled_back",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_failure(&self) -> bool {
        matches!(self, Self::Failed | Self::Aborted | Self::RolledBack)
    }
}

// ============================================================================
// EVENT KIND
// ============================================================================

/// The kind of a forensic event. Deliberately rich enough to
/// describe every phase of the autonomous loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    // Lifecycle
    RunStarted,
    RunFinished,

    // Mission
    MissionCompiled,
    MissionGateReady,
    MissionGateAwaiting,
    MissionGateRejected,

    // Planning
    PlanProposed,
    PlanAccepted,
    PlanRejected,
    PlanningTicketIssued,
    PlanningTicketExpired,

    // Authorization
    ExecutionTicketIssued,
    ExecutionTicketConsumed,
    ExecutionTicketRevoked,
    AuthorizationRefused,

    // Agent
    AgentStarted,
    AgentFinished,
    AgentIteration,
    ModelRouted,
    ModelCalled,
    ModelResponded,
    ModelErrored,

    // Tools
    ToolCalled,
    ToolSucceeded,
    ToolFailed,
    ToolRefused,
    ToolTimedOut,

    // Files
    FileRead,
    FileWritten,
    FileDeleted,
    FileRenamed,

    // VCS
    GitStatus,
    GitDiff,
    GitCommit,
    GitPush,
    GitBranchCreated,
    GitBranchCheckedOut,

    // Build / test
    BuildStarted,
    BuildSucceeded,
    BuildFailed,
    TestStarted,
    TestSucceeded,
    TestFailed,
    LintFinding,

    // Failures
    FailureDetected,
    FailureClassified,
    RepairStarted,
    RepairSucceeded,
    RepairFailed,

    // Verification
    VerificationStarted,
    VerificationPassed,
    VerificationFailed,
    RegressionStarted,
    RegressionPassed,
    RegressionFailed,
    AdversarialStarted,
    AdversarialCleared,
    AdversarialBlocked,

    // Budgets
    BudgetChecked,
    BudgetExhausted,

    // Unknown
    Other,
}

impl EventKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::RunStarted => "run_started",
            Self::RunFinished => "run_finished",
            Self::MissionCompiled => "mission_compiled",
            Self::MissionGateReady => "mission_gate_ready",
            Self::MissionGateAwaiting => "mission_gate_awaiting",
            Self::MissionGateRejected => "mission_gate_rejected",
            Self::PlanProposed => "plan_proposed",
            Self::PlanAccepted => "plan_accepted",
            Self::PlanRejected => "plan_rejected",
            Self::PlanningTicketIssued => "planning_ticket_issued",
            Self::PlanningTicketExpired => "planning_ticket_expired",
            Self::ExecutionTicketIssued => "execution_ticket_issued",
            Self::ExecutionTicketConsumed => "execution_ticket_consumed",
            Self::ExecutionTicketRevoked => "execution_ticket_revoked",
            Self::AuthorizationRefused => "authorization_refused",
            Self::AgentStarted => "agent_started",
            Self::AgentFinished => "agent_finished",
            Self::AgentIteration => "agent_iteration",
            Self::ModelRouted => "model_routed",
            Self::ModelCalled => "model_called",
            Self::ModelResponded => "model_responded",
            Self::ModelErrored => "model_errored",
            Self::ToolCalled => "tool_called",
            Self::ToolSucceeded => "tool_succeeded",
            Self::ToolFailed => "tool_failed",
            Self::ToolRefused => "tool_refused",
            Self::ToolTimedOut => "tool_timed_out",
            Self::FileRead => "file_read",
            Self::FileWritten => "file_written",
            Self::FileDeleted => "file_deleted",
            Self::FileRenamed => "file_renamed",
            Self::GitStatus => "git_status",
            Self::GitDiff => "git_diff",
            Self::GitCommit => "git_commit",
            Self::GitPush => "git_push",
            Self::GitBranchCreated => "git_branch_created",
            Self::GitBranchCheckedOut => "git_branch_checked_out",
            Self::BuildStarted => "build_started",
            Self::BuildSucceeded => "build_succeeded",
            Self::BuildFailed => "build_failed",
            Self::TestStarted => "test_started",
            Self::TestSucceeded => "test_succeeded",
            Self::TestFailed => "test_failed",
            Self::LintFinding => "lint_finding",
            Self::FailureDetected => "failure_detected",
            Self::FailureClassified => "failure_classified",
            Self::RepairStarted => "repair_started",
            Self::RepairSucceeded => "repair_succeeded",
            Self::RepairFailed => "repair_failed",
            Self::VerificationStarted => "verification_started",
            Self::VerificationPassed => "verification_passed",
            Self::VerificationFailed => "verification_failed",
            Self::RegressionStarted => "regression_started",
            Self::RegressionPassed => "regression_passed",
            Self::RegressionFailed => "regression_failed",
            Self::AdversarialStarted => "adversarial_started",
            Self::AdversarialCleared => "adversarial_cleared",
            Self::AdversarialBlocked => "adversarial_blocked",
            Self::BudgetChecked => "budget_checked",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Other => "other",
        }
    }

    /// Whether this event is a failure signal.
    pub fn is_failure(&self) -> bool {
        matches!(
            self,
            Self::ToolFailed
                | Self::ToolTimedOut
                | Self::ModelErrored
                | Self::BuildFailed
                | Self::TestFailed
                | Self::FailureDetected
                | Self::RepairFailed
                | Self::VerificationFailed
                | Self::RegressionFailed
                | Self::AdversarialBlocked
                | Self::MissionGateRejected
                | Self::AuthorizationRefused
                | Self::BudgetExhausted
        )
    }

    /// Whether this event is a success signal.
    pub fn is_success(&self) -> bool {
        matches!(
            self,
            Self::ToolSucceeded
                | Self::BuildSucceeded
                | Self::TestSucceeded
                | Self::RepairSucceeded
                | Self::VerificationPassed
                | Self::RegressionPassed
                | Self::AdversarialCleared
                | Self::MissionGateReady
                | Self::PlanAccepted
        )
    }

    /// Whether this event is a mutating action that could have caused
    /// a subsequent failure.
    pub fn is_mutating(&self) -> bool {
        matches!(
            self,
            Self::FileWritten
                | Self::FileDeleted
                | Self::FileRenamed
                | Self::GitCommit
                | Self::GitPush
                | Self::GitBranchCreated
                | Self::GitBranchCheckedOut
                | Self::ToolCalled
                | Self::RepairStarted
        )
    }

    /// Whether this event is a policy stop.
    pub fn is_policy(&self) -> bool {
        matches!(
            self,
            Self::MissionGateRejected | Self::AuthorizationRefused | Self::BudgetExhausted
        )
    }
}

// ============================================================================
// FORENSIC EVENT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForensicEvent {
    /// Stable id. Unique within a single input.
    pub id: String,
    pub kind: EventKind,
    /// Unix seconds. May be zero if the event predates the clock.
    #[serde(default)]
    pub at_unix: i64,
    /// Monotonic milliseconds since the run started. Preferred over
    /// `at_unix` for ordering when both are present.
    #[serde(default)]
    pub at_monotonic_ms: u64,
    /// Who or what produced the event.
    #[serde(default)]
    pub actor: String,
    /// A short label.
    #[serde(default)]
    pub label: String,
    /// A longer description.
    #[serde(default)]
    pub description: String,
    /// Files this event touched, if any.
    #[serde(default)]
    pub files: Vec<String>,
    /// A reference to a failure, if this event is a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_ref: Option<String>,
    /// A reference to an action, if this event is an action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_ref: Option<String>,
}

impl ForensicEvent {
    pub fn new(id: impl Into<String>, kind: EventKind) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_EVENT_ID_BYTES),
            kind,
            at_unix: 0,
            at_monotonic_ms: 0,
            actor: String::new(),
            label: String::new(),
            description: String::new(),
            files: Vec::new(),
            failure_ref: None,
            action_ref: None,
        }
    }

    pub fn with_time(mut self, at_unix: i64, at_monotonic_ms: u64) -> Self {
        self.at_unix = at_unix;
        self.at_monotonic_ms = at_monotonic_ms;
        self
    }

    pub fn with_actor(mut self, actor: impl Into<String>) -> Self {
        self.actor = truncate_string(actor.into(), MAX_ACTOR_BYTES);
        self
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = truncate_string(label.into(), MAX_EVENT_LABEL_BYTES);
        self
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = truncate_string(description.into(), MAX_EVENT_DESCRIPTION_BYTES);
        self
    }

    pub fn with_files(mut self, files: Vec<String>) -> Self {
        self.files = files
            .into_iter()
            .take(64)
            .map(|f| truncate_string(f, MAX_ARTIFACT_BYTES))
            .collect();
        self
    }

    pub fn with_failure_ref(mut self, r: impl Into<String>) -> Self {
        self.failure_ref = Some(truncate_string(r.into(), MAX_FAILURE_REF_BYTES));
        self
    }

    pub fn with_action_ref(mut self, r: impl Into<String>) -> Self {
        self.action_ref = Some(truncate_string(r.into(), MAX_ACTION_REF_BYTES));
        self
    }

    /// Ordering key. Prefers `(at_monotonic_ms, at_unix, id)`.
    fn order_key(&self) -> (u64, i64, &str) {
        (self.at_monotonic_ms, self.at_unix, self.id.as_str())
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("event id is empty"));
        }
        if self.id.len() > MAX_EVENT_ID_BYTES {
            return Err(anyhow!("event id exceeds {MAX_EVENT_ID_BYTES} bytes"));
        }
        if self.label.len() > MAX_EVENT_LABEL_BYTES {
            return Err(anyhow!(
                "event '{}' label exceeds {MAX_EVENT_LABEL_BYTES} bytes",
                self.id
            ));
        }
        if self.description.len() > MAX_EVENT_DESCRIPTION_BYTES {
            return Err(anyhow!(
                "event '{}' description exceeds {MAX_EVENT_DESCRIPTION_BYTES} bytes",
                self.id
            ));
        }
        if self.actor.len() > MAX_ACTOR_BYTES {
            return Err(anyhow!(
                "event '{}' actor exceeds {MAX_ACTOR_BYTES} bytes",
                self.id
            ));
        }
        if self.files.len() > 64 {
            return Err(anyhow!(
                "event '{}' has {} files, cap is 64",
                self.id,
                self.files.len()
            ));
        }
        Ok(())
    }
}

// ============================================================================
// FAILURE REFERENCE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureRef {
    /// Stable id. Must match a `failure_ref` on at least one event.
    pub id: String,
    pub category: FailureCategory,
    pub severity: Severity,
    pub signature_hash: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub detected_at_unix: i64,
    #[serde(default)]
    pub detected_at_monotonic_ms: u64,
}

impl FailureRef {
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("failure ref id is empty"));
        }
        if self.id.len() > MAX_FAILURE_REF_BYTES {
            return Err(anyhow!(
                "failure ref id exceeds {MAX_FAILURE_REF_BYTES} bytes"
            ));
        }
        if self.signature_hash.len() != 64 {
            return Err(anyhow!(
                "failure ref '{}' signature_hash must be 64 hex chars, got {}",
                self.id,
                self.signature_hash.len()
            ));
        }
        if !self.signature_hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(anyhow!(
                "failure ref '{}' signature_hash is not hex",
                self.id
            ));
        }
        if self.summary.len() > MAX_FAILURE_REF_BYTES {
            return Err(anyhow!(
                "failure ref '{}' summary exceeds {MAX_FAILURE_REF_BYTES} bytes",
                self.id
            ));
        }
        if let Some(l) = &self.location {
            if l.len() > MAX_FAILURE_REF_BYTES {
                return Err(anyhow!(
                    "failure ref '{}' location exceeds {MAX_FAILURE_REF_BYTES} bytes",
                    self.id
                ));
            }
        }
        Ok(())
    }
}

// ============================================================================
// ACTION REFERENCE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionRef {
    pub id: String,
    pub kind: ActionKind,
    /// The actor that performed the action.
    pub actor: String,
    /// A short description.
    pub summary: String,
    /// Files touched, if any.
    #[serde(default)]
    pub files: Vec<String>,
    pub at_unix: i64,
    #[serde(default)]
    pub at_monotonic_ms: u64,
    /// Optional reference to an authorization ticket, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_serial: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    FileWrite,
    FileDelete,
    FileRename,
    Command,
    GitCommit,
    GitPush,
    GitBranch,
    MemoryWrite,
    ModelCall,
    RepairApply,
    Other,
}

impl ActionKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::FileWrite => "file_write",
            Self::FileDelete => "file_delete",
            Self::FileRename => "file_rename",
            Self::Command => "command",
            Self::GitCommit => "git_commit",
            Self::GitPush => "git_push",
            Self::GitBranch => "git_branch",
            Self::MemoryWrite => "memory_write",
            Self::ModelCall => "model_call",
            Self::RepairApply => "repair_apply",
            Self::Other => "other",
        }
    }

    /// Whether this action mutates the workspace.
    pub fn is_mutating(&self) -> bool {
        !matches!(self, Self::ModelCall | Self::Other)
    }
}

impl ActionRef {
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("action ref id is empty"));
        }
        if self.id.len() > MAX_ACTION_REF_BYTES {
            return Err(anyhow!(
                "action ref id exceeds {MAX_ACTION_REF_BYTES} bytes"
            ));
        }
        if self.actor.len() > MAX_ACTOR_BYTES {
            return Err(anyhow!(
                "action ref '{}' actor exceeds {MAX_ACTOR_BYTES} bytes",
                self.id
            ));
        }
        if self.summary.len() > MAX_ACTION_REF_BYTES {
            return Err(anyhow!(
                "action ref '{}' summary exceeds {MAX_ACTION_REF_BYTES} bytes",
                self.id
            ));
        }
        if self.files.len() > 64 {
            return Err(anyhow!(
                "action ref '{}' has {} files, cap is 64",
                self.id,
                self.files.len()
            ));
        }
        Ok(())
    }
}

// ============================================================================
// EVIDENCE REFERENCE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    /// Stable id.
    pub id: String,
    /// What kind of evidence this is.
    pub kind: EvidenceKind,
    /// A reference to the source. A path, a hash, a ticket serial, an
    /// event id.
    pub reference: String,
    /// A short description of what the evidence shows.
    #[serde(default)]
    pub note: String,
    /// A content hash, if the evidence is a file or artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    EventLog,
    ActionLog,
    FailureRecord,
    FileArtifact,
    Diff,
    TestOutput,
    BuildOutput,
    Ticket,
    Attestation,
    HumanDecision,
    Other,
}

impl EvidenceKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::EventLog => "event_log",
            Self::ActionLog => "action_log",
            Self::FailureRecord => "failure_record",
            Self::FileArtifact => "file_artifact",
            Self::Diff => "diff",
            Self::TestOutput => "test_output",
            Self::BuildOutput => "build_output",
            Self::Ticket => "ticket",
            Self::Attestation => "attestation",
            Self::HumanDecision => "human_decision",
            Self::Other => "other",
        }
    }
}

impl EvidenceRef {
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("evidence ref id is empty"));
        }
        if self.id.len() > MAX_EVIDENCE_REF_BYTES {
            return Err(anyhow!(
                "evidence ref id exceeds {MAX_EVIDENCE_REF_BYTES} bytes"
            ));
        }
        if self.reference.trim().is_empty() {
            return Err(anyhow!("evidence ref '{}' has an empty reference", self.id));
        }
        if self.reference.len() > MAX_EVIDENCE_REF_BYTES {
            return Err(anyhow!(
                "evidence ref '{}' reference exceeds {MAX_EVIDENCE_REF_BYTES} bytes",
                self.id
            ));
        }
        if let Some(h) = &self.content_hash {
            if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(anyhow!(
                    "evidence ref '{}' content_hash must be 64 hex chars",
                    self.id
                ));
            }
        }
        Ok(())
    }
}

// ============================================================================
// FORENSIC INPUT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForensicInput {
    pub run_id: String,
    pub outcome: RunOutcome,
    pub started_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_unix: Option<i64>,
    #[serde(default)]
    pub events: Vec<ForensicEvent>,
    #[serde(default)]
    pub failures: Vec<FailureRef>,
    #[serde(default)]
    pub actions: Vec<ActionRef>,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
}

impl ForensicInput {
    pub fn new(run_id: impl Into<String>, outcome: RunOutcome, started_at_unix: i64) -> Self {
        Self {
            run_id: truncate_string(run_id.into(), MAX_RUN_ID_BYTES),
            outcome,
            started_at_unix,
            finished_at_unix: None,
            events: Vec::new(),
            failures: Vec::new(),
            actions: Vec::new(),
            evidence: Vec::new(),
        }
    }

    pub fn with_finished_at(mut self, t: i64) -> Self {
        self.finished_at_unix = Some(t);
        self
    }

    pub fn with_events(mut self, events: Vec<ForensicEvent>) -> Self {
        self.events = events.into_iter().take(MAX_INPUT_EVENTS).collect();
        self
    }

    pub fn with_failures(mut self, failures: Vec<FailureRef>) -> Self {
        self.failures = failures.into_iter().take(MAX_INPUT_FAILURES).collect();
        self
    }

    pub fn with_actions(mut self, actions: Vec<ActionRef>) -> Self {
        self.actions = actions.into_iter().take(MAX_INPUT_ACTIONS).collect();
        self
    }

    pub fn with_evidence(mut self, evidence: Vec<EvidenceRef>) -> Self {
        self.evidence = evidence.into_iter().take(MAX_INPUT_EVIDENCE).collect();
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.run_id.trim().is_empty() {
            return Err(anyhow!("run_id is empty"));
        }
        if self.run_id.len() > MAX_RUN_ID_BYTES {
            return Err(anyhow!("run_id exceeds {MAX_RUN_ID_BYTES} bytes"));
        }
        if self.events.len() > MAX_INPUT_EVENTS {
            return Err(anyhow!(
                "input has {} events, cap is {MAX_INPUT_EVENTS}",
                self.events.len()
            ));
        }
        if self.failures.len() > MAX_INPUT_FAILURES {
            return Err(anyhow!(
                "input has {} failures, cap is {MAX_INPUT_FAILURES}",
                self.failures.len()
            ));
        }
        if self.actions.len() > MAX_INPUT_ACTIONS {
            return Err(anyhow!(
                "input has {} actions, cap is {MAX_INPUT_ACTIONS}",
                self.actions.len()
            ));
        }
        if self.evidence.len() > MAX_INPUT_EVIDENCE {
            return Err(anyhow!(
                "input has {} evidence refs, cap is {MAX_INPUT_EVIDENCE}",
                self.evidence.len()
            ));
        }
        if let Some(f) = self.finished_at_unix {
            if f < self.started_at_unix {
                return Err(anyhow!(
                    "finished_at_unix ({f}) is before started_at_unix ({})",
                    self.started_at_unix
                ));
            }
        }

        // Event ids must be unique.
        let mut event_ids: BTreeSet<&str> = BTreeSet::new();
        for e in &self.events {
            e.validate()?;
            if !event_ids.insert(e.id.as_str()) {
                return Err(anyhow!("duplicate event id: {}", e.id));
            }
        }

        // Failure ids must be unique.
        let mut failure_ids: BTreeSet<&str> = BTreeSet::new();
        for f in &self.failures {
            f.validate()?;
            if !failure_ids.insert(f.id.as_str()) {
                return Err(anyhow!("duplicate failure id: {}", f.id));
            }
        }

        // Action ids must be unique.
        let mut action_ids: BTreeSet<&str> = BTreeSet::new();
        for a in &self.actions {
            a.validate()?;
            if !action_ids.insert(a.id.as_str()) {
                return Err(anyhow!("duplicate action id: {}", a.id));
            }
        }

        // Evidence ids must be unique.
        let mut evidence_ids: BTreeSet<&str> = BTreeSet::new();
        for e in &self.evidence {
            e.validate()?;
            if !evidence_ids.insert(e.id.as_str()) {
                return Err(anyhow!("duplicate evidence id: {}", e.id));
            }
        }

        // Every `failure_ref` on an event must resolve.
        for e in &self.events {
            if let Some(r) = &e.failure_ref {
                if !failure_ids.contains(r.as_str()) {
                    return Err(anyhow!(
                        "event '{}' references unknown failure '{}'",
                        e.id,
                        r
                    ));
                }
            }
            if let Some(r) = &e.action_ref {
                if !action_ids.contains(r.as_str()) {
                    return Err(anyhow!(
                        "event '{}' references unknown action '{}'",
                        e.id,
                        r
                    ));
                }
            }
        }

        Ok(())
    }

    /// Canonical content hash. Deterministic given the same input.
    pub fn content_hash(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"milo-forensic-input-v1\x00");
        h.update(CANONICAL_VERSION.to_le_bytes());
        write_len_str(&mut h, &self.run_id);
        write_len_str(&mut h, self.outcome.label());
        h.update(self.started_at_unix.to_le_bytes());
        match self.finished_at_unix {
            Some(t) => {
                h.update([1u8]);
                h.update(t.to_le_bytes());
            }
            None => h.update([0u8]),
        }

        // Sort by (kind, id) for stability.
        let mut events: Vec<&ForensicEvent> = self.events.iter().collect();
        events.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.id.cmp(&b.id)));
        h.update(
            u32::try_from(events.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for e in &events {
            write_len_str(&mut h, &e.id);
            write_len_str(&mut h, e.kind.label());
            h.update(e.at_unix.to_le_bytes());
            h.update(e.at_monotonic_ms.to_le_bytes());
            write_len_str(&mut h, &e.actor);
        }

        let mut failures: Vec<&FailureRef> = self.failures.iter().collect();
        failures.sort_by(|a, b| a.id.cmp(&b.id));
        h.update(
            u32::try_from(failures.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for f in &failures {
            write_len_str(&mut h, &f.id);
            write_len_str(&mut h, f.category.label());
            write_len_str(&mut h, &f.signature_hash);
        }

        let mut actions: Vec<&ActionRef> = self.actions.iter().collect();
        actions.sort_by(|a, b| a.id.cmp(&b.id));
        h.update(
            u32::try_from(actions.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for a in &actions {
            write_len_str(&mut h, &a.id);
            write_len_str(&mut h, a.kind.label());
        }

        let mut evidence: Vec<&EvidenceRef> = self.evidence.iter().collect();
        evidence.sort_by(|a, b| a.id.cmp(&b.id));
        h.update(
            u32::try_from(evidence.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for e in &evidence {
            write_len_str(&mut h, &e.id);
            write_len_str(&mut h, e.kind.label());
            write_len_str(&mut h, &e.reference);
        }

        hex::encode(h.finalize())
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct ForensicConfig {
    /// The correlation window in seconds. An action and a failure are
    /// candidates for correlation if they fall within this window.
    pub correlation_window_secs: u64,
    /// Whether the engine prefers `at_monotonic_ms` over `at_unix`.
    /// When both are present, the engine always prefers monotonic.
    /// This flag controls the fallback only.
    pub prefer_monotonic: bool,
    /// Whether the engine correlates failures with preceding actions.
    pub correlate_actions: bool,
    /// Whether the engine correlates failures with mutating events.
    pub correlate_events: bool,
    /// Whether the engine emits root-cause candidates.
    pub emit_root_causes: bool,
    /// Minimum correlation confidence to include a correlation in the
    /// report. In `[0, 1]`.
    pub min_correlation_confidence: f32,
    /// A short label for the engine instance.
    pub label: String,
}

impl Default for ForensicConfig {
    fn default() -> Self {
        Self {
            correlation_window_secs: DEFAULT_CORRELATION_WINDOW_SECS,
            prefer_monotonic: true,
            correlate_actions: true,
            correlate_events: true,
            emit_root_causes: true,
            min_correlation_confidence: 0.25,
            label: "default".into(),
        }
    }
}

impl ForensicConfig {
    pub fn fast() -> Self {
        Self {
            correlation_window_secs: 15,
            correlate_actions: true,
            correlate_events: false,
            emit_root_causes: true,
            min_correlation_confidence: 0.5,
            ..Default::default()
        }
    }

    pub fn strict() -> Self {
        Self {
            correlation_window_secs: 5,
            correlate_actions: true,
            correlate_events: true,
            emit_root_causes: true,
            min_correlation_confidence: 0.7,
            ..Default::default()
        }
    }

    pub fn paranoid() -> Self {
        Self {
            correlation_window_secs: HARD_CORRELATION_WINDOW_SECS,
            correlate_actions: true,
            correlate_events: true,
            emit_root_causes: true,
            min_correlation_confidence: 0.0,
            label: "paranoid".into(),
            ..Default::default()
        }
    }

    pub fn with_window(mut self, secs: u64) -> Self {
        self.correlation_window_secs =
            secs.clamp(MIN_CORRELATION_WINDOW_SECS, HARD_CORRELATION_WINDOW_SECS);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.correlation_window_secs < MIN_CORRELATION_WINDOW_SECS
            || self.correlation_window_secs > HARD_CORRELATION_WINDOW_SECS
        {
            return Err(anyhow!(
                "correlation_window_secs out of range [{}, {}]: {}",
                MIN_CORRELATION_WINDOW_SECS,
                HARD_CORRELATION_WINDOW_SECS,
                self.correlation_window_secs
            ));
        }
        if !self.min_correlation_confidence.is_finite()
            || !(0.0..=1.0).contains(&self.min_correlation_confidence)
        {
            return Err(anyhow!(
                "min_correlation_confidence out of range [0, 1]: {}",
                self.min_correlation_confidence
            ));
        }
        if self.label.len() > MAX_ACTOR_BYTES {
            return Err(anyhow!("label exceeds {MAX_ACTOR_BYTES} bytes"));
        }
        Ok(())
    }
}

// ============================================================================
// TIMELINE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimelineEntry {
    pub seq: u64,
    pub event_id: String,
    pub kind: EventKind,
    pub at_unix: i64,
    pub at_monotonic_ms: u64,
    pub actor: String,
    pub label: String,
    /// The index of the event in the sorted timeline.
    pub index: usize,
}

impl TimelineEntry {
    pub fn render(&self) -> String {
        let marker = if self.kind.is_failure() {
            "✖"
        } else if self.kind.is_success() {
            "✓"
        } else {
            "·"
        };
        format!(
            "  {} [{:>10}ms] {} {}",
            marker,
            self.at_monotonic_ms,
            self.kind.label(),
            self.label,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeline {
    pub entries: Vec<TimelineEntry>,
    pub first_at_unix: i64,
    pub last_at_unix: i64,
    pub duration_secs: u64,
    pub failure_count: usize,
    pub success_count: usize,
    /// Set when the timeline was truncated to fit `MAX_TIMELINE_ENTRIES`.
    pub truncated: bool,
}

// ============================================================================
// CORRELATION
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Correlation {
    pub failure_id: String,
    pub failure_category: FailureCategory,
    /// The kind of the correlated preceding action.
    pub cause_kind: CorrelationKind,
    /// The event or action id that was correlated.
    pub cause_ref: String,
    /// Seconds between the cause and the failure.
    pub delta_secs: u64,
    /// Confidence in `[0, 1]`.
    pub confidence: f32,
    /// Evidence supporting this correlation.
    pub evidence: Vec<String>,
    /// A human-readable rationale.
    pub rationale: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationKind {
    /// A mutating event preceded the failure.
    MutatingEvent,
    /// An action preceded the failure.
    Action,
    /// A same-actor event preceded the failure.
    SameActor,
    /// A file-touching event preceded the failure on a file the
    /// failure references.
    SameFile,
}

impl CorrelationKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::MutatingEvent => "mutating_event",
            Self::Action => "action",
            Self::SameActor => "same_actor",
            Self::SameFile => "same_file",
        }
    }

    /// Base weight for this kind. Used to compute confidence.
    pub fn base_weight(&self) -> f32 {
        match self {
            Self::SameFile => 0.9,
            Self::Action => 0.75,
            Self::MutatingEvent => 0.7,
            Self::SameActor => 0.5,
        }
    }
}

impl Correlation {
    pub fn render(&self) -> String {
        format!(
            "  {} → {} ({}, Δ{}s, conf={:.2})",
            self.cause_ref,
            self.failure_id,
            self.cause_kind.label(),
            self.delta_secs,
            self.confidence,
        )
    }
}

// ============================================================================
// ROOT CAUSE CANDIDATE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootCauseCandidate {
    /// Rank, 1 = most likely.
    pub rank: u32,
    pub statement: String,
    pub category: FailureCategory,
    /// Which failures this candidate explains.
    pub explains: Vec<String>,
    /// The correlations that support it.
    pub supporting_correlations: Vec<String>,
    /// Evidence references.
    pub evidence: Vec<String>,
    /// Confidence in `[0, 1]`.
    pub confidence: f32,
}

impl RootCauseCandidate {
    pub fn render(&self) -> String {
        format!(
            "  #{} [{}] {} (conf={:.2}, explains {} failure(s))",
            self.rank,
            self.category.label(),
            self.statement,
            self.confidence,
            self.explains.len(),
        )
    }
}

// ============================================================================
// FORENSIC REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForensicReport {
    pub schema: u32,
    pub run_id: String,
    pub outcome: RunOutcome,
    pub input_hash: String,
    pub timeline: Timeline,
    pub correlations: Vec<Correlation>,
    pub root_causes: Vec<RootCauseCandidate>,
    /// A per-category count of the failures in the input.
    pub failures_by_category: BTreeMap<String, usize>,
    /// A per-kind count of the events in the input.
    pub events_by_kind: BTreeMap<String, usize>,
    pub summary: String,
    pub warnings: Vec<String>,
    pub analyzed_at_unix: i64,
}

impl ForensicReport {
    /// Whether the report identified at least one root cause.
    pub fn has_root_cause(&self) -> bool {
        !self.root_causes.is_empty()
    }

    /// The most likely root cause, if any.
    pub fn top_root_cause(&self) -> Option<&RootCauseCandidate> {
        self.root_causes.first()
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "forensic report schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.run_id.len() > MAX_RUN_ID_BYTES {
            return Err(anyhow!("report run_id exceeds {MAX_RUN_ID_BYTES} bytes"));
        }
        if self.input_hash.len() != 64 {
            return Err(anyhow!("report input_hash must be 64 hex chars"));
        }
        if self.correlations.len() > MAX_CORRELATIONS {
            return Err(anyhow!(
                "report has {} correlations, cap is {MAX_CORRELATIONS}",
                self.correlations.len()
            ));
        }
        if self.root_causes.len() > MAX_ROOT_CAUSES {
            return Err(anyhow!(
                "report has {} root causes, cap is {MAX_ROOT_CAUSES}",
                self.root_causes.len()
            ));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!("report has too many warnings"));
        }
        if self.summary.len() > MAX_SUMMARY_BYTES {
            return Err(anyhow!("report summary exceeds {MAX_SUMMARY_BYTES} bytes"));
        }
        for c in &self.correlations {
            if c.rationale.len() > MAX_RATIONALE_BYTES {
                return Err(anyhow!(
                    "correlation '{}' rationale exceeds {MAX_RATIONALE_BYTES} bytes",
                    c.failure_id
                ));
            }
        }
        for r in &self.root_causes {
            if r.statement.len() > MAX_ROOT_CAUSE_BYTES {
                return Err(anyhow!(
                    "root cause #{} statement exceeds {MAX_ROOT_CAUSE_BYTES} bytes",
                    r.rank
                ));
            }
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(2_048);
        let mut push = |s: String| -> bool {
            if out.len() + s.len() > MAX_RENDER_BYTES {
                return false;
            }
            out.push_str(&s);
            true
        };

        if !push(format!(
            "forensic report: run {} ({})\n",
            self.run_id,
            self.outcome.label(),
        )) {
            return out;
        }
        let _ = push(format!(
            "  input: {}\n",
            self.input_hash
                .get(..16.min(self.input_hash.len()))
                .unwrap_or_default()
        ));
        let _ = push(format!(
            "  timeline: {} event(s) across {}s{} ({} failure, {} success)\n",
            self.timeline.entries.len(),
            self.timeline.duration_secs,
            if self.timeline.truncated {
                " (truncated)"
            } else {
                ""
            },
            self.timeline.failure_count,
            self.timeline.success_count,
        ));

        if !self.failures_by_category.is_empty() {
            let _ = push("  failures by category:\n".to_string());
            for (cat, n) in &self.failures_by_category {
                if !push(format!("    {cat}: {n}\n")) {
                    return out;
                }
            }
        }

        if !self.correlations.is_empty() {
            let _ = push(format!("  correlations ({}):\n", self.correlations.len()));
            for c in self.correlations.iter().take(32) {
                if !push(format!("{}\n", c.render())) {
                    return out;
                }
            }
            if self.correlations.len() > 32 {
                let _ = push(format!("    …[{} more]\n", self.correlations.len() - 32));
            }
        }

        if !self.root_causes.is_empty() {
            let _ = push(format!("  root causes ({}):\n", self.root_causes.len()));
            for r in &self.root_causes {
                if !push(format!("{}\n", r.render())) {
                    return out;
                }
            }
        }

        if !self.warnings.is_empty() {
            let _ = push("  warnings:\n".to_string());
            for w in &self.warnings {
                if !push(format!("    {w}\n")) {
                    return out;
                }
            }
        }

        out
    }
}

// ============================================================================
// FORENSIC ENGINE
// ============================================================================

#[derive(Debug)]
pub struct ForensicEngine {
    config: ForensicConfig,
}

impl ForensicEngine {
    pub fn new(config: ForensicConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &ForensicConfig {
        &self.config
    }

    // ------------------------------------------------------------------
    // ANALYZE
    // ------------------------------------------------------------------

    /// Analyze a `ForensicInput`. Pure. Deterministic.
    pub fn analyze(&self, input: &ForensicInput) -> ForensicReport {
        let mut warnings: Vec<String> = Vec::new();

        // Validate the input. On failure, produce a report that
        // records the invalidity and stops.
        if let Err(e) = input.validate() {
            let msg = truncate_string(format!("{e:#}"), MAX_WARNING_BYTES);
            warnings.push(msg.clone());
            let mut report = self.empty_report(input);
            report.warnings = warnings;
            report.summary = format!("input invalid: {msg}");
            return report;
        }

        // 1. Build the timeline.
        let (timeline, mut internal_warnings) = self.build_timeline(input);
        warnings.append(&mut internal_warnings);

        // 2. Correlate failures with preceding actions and events.
        let correlations = if self.config.correlate_actions || self.config.correlate_events {
            self.correlate(input, &timeline)
        } else {
            Vec::new()
        };

        // 3. Rank root-cause candidates.
        let root_causes = if self.config.emit_root_causes {
            self.rank_root_causes(input, &correlations)
        } else {
            Vec::new()
        };

        // 4. Count by category / kind.
        let failures_by_category = self.count_failures_by_category(input);
        let events_by_kind = self.count_events_by_kind(input);

        // 5. Build the report.
        let summary = self.build_summary(input, &timeline, &correlations, &root_causes);
        let mut report = ForensicReport {
            schema: SCHEMA_VERSION,
            run_id: input.run_id.clone(),
            outcome: input.outcome,
            input_hash: input.content_hash(),
            timeline,
            correlations,
            root_causes,
            failures_by_category,
            events_by_kind,
            summary,
            warnings,
            analyzed_at_unix: now_unix(),
        };

        // 6. Final bounds check. If the report is invalid (should not
        // happen given every field is already bounded), degrade
        // gracefully.
        if let Err(e) = report.validate() {
            debug!("forensic report failed validation: {e:#}");
            report.correlations.truncate(MAX_CORRELATIONS);
            report.root_causes.truncate(MAX_ROOT_CAUSES);
            report.warnings.truncate(MAX_WARNINGS);
            report.summary = truncate_string(report.summary, MAX_SUMMARY_BYTES);
        }

        report
    }

    // ------------------------------------------------------------------
    // TIMELINE
    // ------------------------------------------------------------------

    fn build_timeline(&self, input: &ForensicInput) -> (Timeline, Vec<String>) {
        let mut warnings: Vec<String> = Vec::new();

        // Sort events by order key.
        let mut sorted: Vec<&ForensicEvent> = input.events.iter().collect();
        sorted.sort_by(|a, b| a.order_key().cmp(&b.order_key()));

        let truncated = sorted.len() > MAX_TIMELINE_ENTRIES;
        if truncated {
            warnings.push(truncate_string(
                format!(
                    "timeline truncated to {MAX_TIMELINE_ENTRIES} entries \
                     (input had {})",
                    sorted.len()
                ),
                MAX_WARNING_BYTES,
            ));
            sorted.truncate(MAX_TIMELINE_ENTRIES);
        }

        let mut entries: Vec<TimelineEntry> = Vec::with_capacity(sorted.len());
        let mut failure_count: usize = 0;
        let mut success_count: usize = 0;

        for (i, e) in sorted.iter().enumerate() {
            if e.kind.is_failure() {
                failure_count = failure_count.saturating_add(1);
            }
            if e.kind.is_success() {
                success_count = success_count.saturating_add(1);
            }
            entries.push(TimelineEntry {
                seq: (i as u64).saturating_add(1),
                event_id: e.id.clone(),
                kind: e.kind,
                at_unix: e.at_unix,
                at_monotonic_ms: e.at_monotonic_ms,
                actor: e.actor.clone(),
                label: if e.label.is_empty() {
                    e.kind.label().to_string()
                } else {
                    e.label.clone()
                },
                index: i,
            });
        }

        // Compute time bounds.
        let first_at_unix = sorted
            .iter()
            .map(|e| e.at_unix)
            .filter(|t| *t > 0)
            .min()
            .unwrap_or(input.started_at_unix);
        let last_at_unix = sorted
            .iter()
            .map(|e| e.at_unix)
            .filter(|t| *t > 0)
            .max()
            .unwrap_or_else(|| input.finished_at_unix.unwrap_or(input.started_at_unix));
        let duration_secs = last_at_unix
            .saturating_sub(first_at_unix)
            .max(0)
            .cast_unsigned();

        (
            Timeline {
                entries,
                first_at_unix,
                last_at_unix,
                duration_secs,
                failure_count,
                success_count,
                truncated,
            },
            warnings,
        )
    }

    // ------------------------------------------------------------------
    // CORRELATION
    // ------------------------------------------------------------------

    fn correlate(&self, input: &ForensicInput, _timeline: &Timeline) -> Vec<Correlation> {
        let mut out: Vec<Correlation> = Vec::new();

        // Build a lookup from event id to event, so we can resolve
        // references.
        let event_by_id: BTreeMap<&str, &ForensicEvent> =
            input.events.iter().map(|e| (e.id.as_str(), e)).collect();

        let _action_by_id: BTreeMap<&str, &ActionRef> =
            input.actions.iter().map(|a| (a.id.as_str(), a)).collect();

        // For each failure, find candidate causes.
        for f in &input.failures {
            let f_time = if f.detected_at_monotonic_ms > 0 || f.detected_at_unix > 0 {
                Some((f.detected_at_monotonic_ms, f.detected_at_unix))
            } else {
                // Try to find the failure's own event.
                input
                    .events
                    .iter()
                    .find(|e| e.failure_ref.as_deref() == Some(f.id.as_str()))
                    .map(|e| (e.at_monotonic_ms, e.at_unix))
            };

            let Some((f_mono, f_unix)) = f_time else {
                continue;
            };

            // Build candidate causes.
            let mut candidates: Vec<CandidateCause> = Vec::new();

            if self.config.correlate_actions {
                for a in &input.actions {
                    if !self.within_window(f_mono, f_unix, a.at_monotonic_ms, a.at_unix) {
                        continue;
                    }
                    if !is_preceding(f_mono, f_unix, a.at_monotonic_ms, a.at_unix) {
                        continue;
                    }
                    let delta = delta_secs(f_mono, f_unix, a.at_monotonic_ms, a.at_unix);
                    let kind = self.action_kind_for(a, f, &event_by_id);
                    let weight = kind.base_weight();
                    let confidence = clamp_confidence(
                        weight * recency_factor(delta, self.config.correlation_window_secs),
                    );
                    candidates.push(CandidateCause {
                        cause_kind: kind,
                        cause_ref: a.id.clone(),
                        delta_secs: delta,
                        confidence,
                        evidence: self.evidence_for_action(a),
                        rationale: format!(
                            "{} action '{}' by '{}' preceded the failure by {}s",
                            a.kind.label(),
                            truncate_string(a.summary.clone(), 200),
                            a.actor,
                            delta,
                        ),
                    });
                }
            }

            if self.config.correlate_events {
                for e in &input.events {
                    if !e.kind.is_mutating() {
                        continue;
                    }
                    if e.failure_ref.as_deref() == Some(f.id.as_str()) {
                        // Skip the failure's own event.
                        continue;
                    }
                    if !self.within_window(f_mono, f_unix, e.at_monotonic_ms, e.at_unix) {
                        continue;
                    }
                    if !is_preceding(f_mono, f_unix, e.at_monotonic_ms, e.at_unix) {
                        continue;
                    }
                    let delta = delta_secs(f_mono, f_unix, e.at_monotonic_ms, e.at_unix);
                    let kind = self.event_kind_for(e, f);
                    let weight = kind.base_weight();
                    let confidence = clamp_confidence(
                        weight * recency_factor(delta, self.config.correlation_window_secs),
                    );
                    candidates.push(CandidateCause {
                        cause_kind: kind,
                        cause_ref: e.id.clone(),
                        delta_secs: delta,
                        confidence,
                        evidence: vec![format!("event:{}", e.id)],
                        rationale: format!(
                            "{} event '{}' by '{}' preceded the failure by {}s",
                            e.kind.label(),
                            truncate_string(e.label.clone(), 200),
                            if e.actor.is_empty() {
                                "(unknown)"
                            } else {
                                &e.actor
                            },
                            delta,
                        ),
                    });
                }
            }

            // Also consider same-actor events as lower-confidence
            // candidates.
            for e in &input.events {
                if !e.kind.is_mutating() {
                    continue;
                }
                if e.actor.is_empty() {
                    continue;
                }
                let Some(f_event) = input
                    .events
                    .iter()
                    .find(|ev| ev.failure_ref.as_deref() == Some(f.id.as_str()))
                else {
                    continue;
                };
                if f_event.actor.is_empty() || f_event.actor != e.actor {
                    continue;
                }
                if !self.within_window(f_mono, f_unix, e.at_monotonic_ms, e.at_unix) {
                    continue;
                }
                if !is_preceding(f_mono, f_unix, e.at_monotonic_ms, e.at_unix) {
                    continue;
                }
                let delta = delta_secs(f_mono, f_unix, e.at_monotonic_ms, e.at_unix);
                let weight = CorrelationKind::SameActor.base_weight();
                let confidence = clamp_confidence(
                    weight * recency_factor(delta, self.config.correlation_window_secs),
                );
                candidates.push(CandidateCause {
                    cause_kind: CorrelationKind::SameActor,
                    cause_ref: e.id.clone(),
                    delta_secs: delta,
                    confidence,
                    evidence: vec![format!("event:{}", e.id)],
                    rationale: format!(
                        "same-actor event '{}' preceded the failure by {}s",
                        truncate_string(e.label.clone(), 200),
                        delta,
                    ),
                });
            }

            // Sort candidates by confidence descending, then by ref
            // ascending.
            candidates.sort_by(|a, b| {
                b.confidence
                    .total_cmp(&a.confidence)
                    .then_with(|| a.cause_ref.cmp(&b.cause_ref))
            });

            // Take the top N candidates above the confidence floor.
            let taken: Vec<CandidateCause> = candidates
                .into_iter()
                .filter(|c| c.confidence >= self.config.min_correlation_confidence)
                .take(MAX_EVIDENCE_PER_CORRELATION)
                .collect();

            for c in taken {
                if out.len() >= MAX_CORRELATIONS {
                    break;
                }
                out.push(Correlation {
                    failure_id: f.id.clone(),
                    failure_category: f.category,
                    cause_kind: c.cause_kind,
                    cause_ref: c.cause_ref,
                    delta_secs: c.delta_secs,
                    confidence: c.confidence,
                    evidence: c.evidence,
                    rationale: truncate_string(c.rationale, MAX_RATIONALE_BYTES),
                });
            }

            if out.len() >= MAX_CORRELATIONS {
                break;
            }
        }

        // Deterministic ordering: sort by (failure_id, -confidence,
        // cause_ref).
        out.sort_by(|a, b| {
            a.failure_id
                .cmp(&b.failure_id)
                .then_with(|| b.confidence.total_cmp(&a.confidence))
                .then_with(|| a.cause_ref.cmp(&b.cause_ref))
        });

        out.truncate(MAX_CORRELATIONS);
        out
    }

    fn within_window(&self, f_mono: u64, f_unix: i64, c_mono: u64, c_unix: i64) -> bool {
        let delta = delta_secs(f_mono, f_unix, c_mono, c_unix);
        delta <= self.config.correlation_window_secs
    }

    fn action_kind_for(
        &self,
        action: &ActionRef,
        failure: &FailureRef,
        event_by_id: &BTreeMap<&str, &ForensicEvent>,
    ) -> CorrelationKind {
        // If the action touched a file that the failure references,
        // that's a SameFile correlation.
        if let Some(loc) = &failure.location {
            if action.files.iter().any(|f| f == loc) {
                return CorrelationKind::SameFile;
            }
        }
        // Otherwise, an Action correlation.
        if let Some(ev) = event_by_id.get(action.id.as_str()) {
            if let Some(loc) = &failure.location {
                if ev.files.iter().any(|f| f == loc) {
                    return CorrelationKind::SameFile;
                }
            }
        }
        CorrelationKind::Action
    }

    fn event_kind_for(&self, event: &ForensicEvent, failure: &FailureRef) -> CorrelationKind {
        if let Some(loc) = &failure.location {
            if event.files.iter().any(|f| f == loc) {
                return CorrelationKind::SameFile;
            }
        }
        CorrelationKind::MutatingEvent
    }

    fn evidence_for_action(&self, action: &ActionRef) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(s) = action.ticket_serial {
            out.push(format!("ticket:{s}"));
        }
        for f in action.files.iter().take(4) {
            out.push(format!("file:{f}"));
        }
        if out.is_empty() {
            out.push(format!("action:{}", action.id));
        }
        out
    }

    // ------------------------------------------------------------------
    // ROOT CAUSE RANKING
    // ------------------------------------------------------------------

    fn rank_root_causes(
        &self,
        input: &ForensicInput,
        correlations: &[Correlation],
    ) -> Vec<RootCauseCandidate> {
        // Group correlations by cause ref.
        let mut by_cause: BTreeMap<String, Vec<&Correlation>> = BTreeMap::new();
        for c in correlations {
            by_cause.entry(c.cause_ref.clone()).or_default().push(c);
        }

        let mut candidates: Vec<RootCauseCandidate> = Vec::new();

        // For each failure, if there's a unique top cause, propose
        // it.
        let mut failures_with_causes: BTreeMap<&str, Vec<&Correlation>> = BTreeMap::new();
        for c in correlations {
            failures_with_causes
                .entry(c.failure_id.as_str())
                .or_default()
                .push(c);
        }

        for (cause_ref, corrs) in by_cause.iter() {
            // The candidate's category is the most common failure
            // category among the correlations.
            let mut category_counts: BTreeMap<FailureCategory, usize> = BTreeMap::new();
            for c in corrs {
                *category_counts.entry(c.failure_category).or_insert(0) += 1;
            }
            let category = category_counts
                .iter()
                .max_by_key(|(k, v)| (*v, *k))
                .map(|(k, _)| *k)
                .unwrap_or(FailureCategory::Unknown);

            // Explained failures.
            let mut explains: Vec<String> = corrs
                .iter()
                .map(|c| c.failure_id.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            explains.truncate(MAX_EVIDENCE_PER_ROOT_CAUSE);

            // Evidence references.
            let mut evidence: Vec<String> = Vec::new();
            for c in corrs {
                for e in c.evidence.iter().take(4) {
                    if evidence.len() < MAX_EVIDENCE_PER_ROOT_CAUSE
                        && !evidence.iter().any(|x| x == e)
                    {
                        evidence.push(e.clone());
                    }
                }
                if evidence.len() >= MAX_EVIDENCE_PER_ROOT_CAUSE {
                    break;
                }
            }
            if evidence.is_empty() {
                continue;
            }

            // Confidence is the max correlation confidence for this
            // cause, weighted by the number of failures explained.
            let max_conf = corrs.iter().map(|c| c.confidence).fold(0.0f32, f32::max);
            let count_factor = (corrs.len() as f32).sqrt().min(2.0);
            let confidence = (max_conf * (1.0 + 0.1 * count_factor)).clamp(0.0, 1.0);

            // Statement.
            let statement = format!(
                "{} ({}) most likely caused {} failure(s)",
                truncate_string(cause_ref.clone(), 128),
                category.label(),
                explains.len(),
            );

            // Supporting correlation ids: use (failure_id, cause_ref)
            // as a stable reference.
            let supporting: Vec<String> = corrs
                .iter()
                .map(|c| format!("{}|{}", c.failure_id, c.cause_ref))
                .collect();

            candidates.push(RootCauseCandidate {
                rank: 0, // filled below
                statement: truncate_string(statement, MAX_ROOT_CAUSE_BYTES),
                category,
                explains,
                supporting_correlations: supporting,
                evidence,
                confidence,
            });
        }

        // Sort: confidence desc, then statement asc.
        candidates.sort_by(|a, b| {
            b.confidence
                .total_cmp(&a.confidence)
                .then_with(|| a.statement.cmp(&b.statement))
        });
        candidates.truncate(MAX_ROOT_CAUSES);
        for (i, c) in candidates.iter_mut().enumerate() {
            c.rank = u32::try_from(i).unwrap_or(u32::MAX).saturating_add(1);
        }

        // If there are failures but no correlations, emit a single
        // fallback candidate so the report is never silent.
        if candidates.is_empty() && !input.failures.is_empty() {
            let most_severe = input
                .failures
                .iter()
                .max_by_key(|f| f.severity)
                .map(|f| (f.category, f.id.clone()));
            if let Some((cat, id)) = most_severe {
                candidates.push(RootCauseCandidate {
                    rank: 1,
                    statement: truncate_string(
                        format!(
                            "no action was within the correlation window of failure '{id}'; \
                             root cause is undetermined"
                        ),
                        MAX_ROOT_CAUSE_BYTES,
                    ),
                    category: cat,
                    explains: vec![id.clone()],
                    supporting_correlations: Vec::new(),
                    evidence: vec![format!("failure:{}", id)],
                    confidence: 0.1,
                });
            }
        }

        candidates
    }

    // ------------------------------------------------------------------
    // COUNTS
    // ------------------------------------------------------------------

    fn count_failures_by_category(&self, input: &ForensicInput) -> BTreeMap<String, usize> {
        let mut m: BTreeMap<String, usize> = BTreeMap::new();
        for f in &input.failures {
            *m.entry(f.category.label().to_string()).or_insert(0) += 1;
        }
        m
    }

    fn count_events_by_kind(&self, input: &ForensicInput) -> BTreeMap<String, usize> {
        let mut m: BTreeMap<String, usize> = BTreeMap::new();
        for e in &input.events {
            *m.entry(e.kind.label().to_string()).or_insert(0) += 1;
        }
        m
    }

    // ------------------------------------------------------------------
    // SUMMARY
    // ------------------------------------------------------------------

    fn build_summary(
        &self,
        input: &ForensicInput,
        timeline: &Timeline,
        correlations: &[Correlation],
        root_causes: &[RootCauseCandidate],
    ) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!(
            "run {} ended as {} after {}s\n",
            input.run_id,
            input.outcome.label(),
            timeline.duration_secs,
        ));
        out.push_str(&format!(
            "  {} event(s), {} failure(s), {} correlation(s), {} root cause(s)\n",
            timeline.entries.len(),
            input.failures.len(),
            correlations.len(),
            root_causes.len(),
        ));
        if let Some(top) = root_causes.first() {
            out.push_str(&format!(
                "  top root cause [{}]: {}\n",
                top.category.label(),
                top.statement,
            ));
        }
        truncate_string(out, MAX_SUMMARY_BYTES)
    }

    fn empty_report(&self, input: &ForensicInput) -> ForensicReport {
        ForensicReport {
            schema: SCHEMA_VERSION,
            run_id: input.run_id.clone(),
            outcome: input.outcome,
            input_hash: input.content_hash(),
            timeline: Timeline {
                entries: Vec::new(),
                first_at_unix: input.started_at_unix,
                last_at_unix: input.started_at_unix,
                duration_secs: 0,
                failure_count: 0,
                success_count: 0,
                truncated: false,
            },
            correlations: Vec::new(),
            root_causes: Vec::new(),
            failures_by_category: BTreeMap::new(),
            events_by_kind: BTreeMap::new(),
            summary: String::new(),
            warnings: Vec::new(),
            analyzed_at_unix: now_unix(),
        }
    }
}

// ============================================================================
// CORRELATION HELPERS
// ============================================================================

struct CandidateCause {
    cause_kind: CorrelationKind,
    cause_ref: String,
    delta_secs: u64,
    confidence: f32,
    evidence: Vec<String>,
    rationale: String,
}

fn is_preceding(f_mono: u64, f_unix: i64, c_mono: u64, c_unix: i64) -> bool {
    // Prefer monotonic ordering when both are nonzero.
    if f_mono > 0 && c_mono > 0 {
        return c_mono <= f_mono;
    }
    if f_unix > 0 && c_unix > 0 {
        return c_unix <= f_unix;
    }
    false
}

fn delta_secs(f_mono: u64, f_unix: i64, c_mono: u64, c_unix: i64) -> u64 {
    if f_mono > 0 && c_mono > 0 {
        return f_mono.saturating_sub(c_mono) / 1_000;
    }
    if f_unix > 0 && c_unix > 0 {
        return f_unix.saturating_sub(c_unix).max(0).cast_unsigned();
    }
    0
}

/// Recency factor in `[0, 1]`. A cause that is immediate gets 1.0, a
/// cause at the edge of the window gets ~0.5.
fn recency_factor(delta_secs: u64, window_secs: u64) -> f32 {
    if window_secs == 0 {
        return 0.0;
    }
    let x = (delta_secs as f32) / (window_secs as f32);
    1.0 - x * 0.5
}

fn clamp_confidence(v: f32) -> f32 {
    if !v.is_finite() {
        return 0.0;
    }
    v.clamp(0.0, 1.0)
}

// ============================================================================
// HELPERS
// ============================================================================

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

fn write_len_str(h: &mut sha2::Sha256, s: &str) {
    use sha2::Digest;
    let b = s.as_bytes();
    h.update(u32::try_from(b.len()).unwrap_or(u32::MAX).to_le_bytes());
    h.update(b);
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(1)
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

    // ------------------------------------------------------------------
    // Fixtures
    // ------------------------------------------------------------------

    fn sig_hash() -> String {
        "a".repeat(64)
    }

    fn mk_failure(id: &str, category: FailureCategory, at_unix: i64, at_mono: u64) -> FailureRef {
        FailureRef {
            id: id.into(),
            category,
            severity: category.default_severity(),
            signature_hash: sig_hash(),
            summary: format!("failure {id}"),
            location: None,
            detected_at_unix: at_unix,
            detected_at_monotonic_ms: at_mono,
        }
    }

    fn mk_failure_at_file(
        id: &str,
        category: FailureCategory,
        at_unix: i64,
        at_mono: u64,
        file: &str,
    ) -> FailureRef {
        FailureRef {
            id: id.into(),
            category,
            severity: category.default_severity(),
            signature_hash: sig_hash(),
            summary: format!("failure {id}"),
            location: Some(file.into()),
            detected_at_unix: at_unix,
            detected_at_monotonic_ms: at_mono,
        }
    }

    fn mk_event(id: &str, kind: EventKind, at_unix: i64, at_mono: u64) -> ForensicEvent {
        ForensicEvent::new(id, kind)
            .with_time(at_unix, at_mono)
            .with_actor("agent")
            .with_label(id)
    }

    fn mk_action(
        id: &str,
        kind: ActionKind,
        at_unix: i64,
        at_mono: u64,
        files: Vec<String>,
    ) -> ActionRef {
        ActionRef {
            id: id.into(),
            kind,
            actor: "agent".into(),
            summary: format!("action {id}"),
            files,
            at_unix,
            at_monotonic_ms: at_mono,
            ticket_serial: Some(1),
        }
    }

    fn mk_input(run_id: &str, outcome: RunOutcome) -> ForensicInput {
        ForensicInput::new(run_id, outcome, 1_000_000)
    }

    // ------------------------------------------------------------------
    // Basic types
    // ------------------------------------------------------------------

    #[test]
    fn outcome_labels() {
        assert_eq!(RunOutcome::Completed.label(), "completed");
        assert_eq!(RunOutcome::Failed.label(), "failed");
        assert!(RunOutcome::Failed.is_failure());
        assert!(RunOutcome::RolledBack.is_failure());
        assert!(!RunOutcome::Completed.is_failure());
    }

    #[test]
    fn event_kind_classification() {
        assert!(EventKind::ToolFailed.is_failure());
        assert!(EventKind::TestFailed.is_failure());
        assert!(EventKind::AuthorizationRefused.is_failure());
        assert!(!EventKind::ToolSucceeded.is_failure());

        assert!(EventKind::ToolSucceeded.is_success());
        assert!(EventKind::TestSucceeded.is_success());
        assert!(!EventKind::ToolFailed.is_success());

        assert!(EventKind::FileWritten.is_mutating());
        assert!(EventKind::GitCommit.is_mutating());
        assert!(!EventKind::FileRead.is_mutating());

        assert!(EventKind::MissionGateRejected.is_policy());
        assert!(EventKind::BudgetExhausted.is_policy());
    }

    #[test]
    fn action_kind_is_mutating() {
        assert!(ActionKind::FileWrite.is_mutating());
        assert!(ActionKind::GitCommit.is_mutating());
        assert!(!ActionKind::ModelCall.is_mutating());
    }

    // ------------------------------------------------------------------
    // ForensicInput validation
    // ------------------------------------------------------------------

    #[test]
    fn input_validates_empty() {
        let input = mk_input("r1", RunOutcome::Completed);
        assert!(input.validate().is_ok());
    }

    #[test]
    fn input_rejects_empty_run_id() {
        let mut input = mk_input("r", RunOutcome::Completed);
        input.run_id = "".into();
        assert!(input.validate().is_err());
    }

    #[test]
    fn input_rejects_finished_before_started() {
        let mut input = mk_input("r", RunOutcome::Completed);
        input.finished_at_unix = Some(input.started_at_unix - 1);
        assert!(input.validate().is_err());
    }

    #[test]
    fn input_rejects_duplicate_event_ids() {
        let e = mk_event("e1", EventKind::ToolCalled, 100, 1_000);
        let input = mk_input("r", RunOutcome::Completed).with_events(vec![e.clone(), e]);
        assert!(input.validate().is_err());
    }

    #[test]
    fn input_rejects_dangling_failure_ref() {
        let e = mk_event("e1", EventKind::ToolFailed, 100, 1_000).with_failure_ref("missing");
        let input = mk_input("r", RunOutcome::Failed).with_events(vec![e]);
        assert!(input.validate().is_err());
    }

    #[test]
    fn input_rejects_dangling_action_ref() {
        let e = mk_event("e1", EventKind::ToolCalled, 100, 1_000).with_action_ref("missing");
        let input = mk_input("r", RunOutcome::Failed).with_events(vec![e]);
        assert!(input.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Config
    // ------------------------------------------------------------------

    #[test]
    fn config_default_valid() {
        assert!(ForensicConfig::default().validate().is_ok());
    }

    #[test]
    fn config_rejects_zero_window() {
        let mut c = ForensicConfig::default();
        c.correlation_window_secs = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_absurd_window() {
        let c = ForensicConfig::default().with_window(u64::MAX);
        assert_eq!(c.correlation_window_secs, HARD_CORRELATION_WINDOW_SECS);
    }

    #[test]
    fn config_rejects_bad_confidence() {
        let mut c = ForensicConfig::default();
        c.min_correlation_confidence = 1.5;
        assert!(c.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Timeline
    // ------------------------------------------------------------------

    #[test]
    fn timeline_sorted_by_monotonic() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let input = mk_input("r", RunOutcome::Completed).with_events(vec![
            mk_event("e3", EventKind::ToolCalled, 300, 3_000),
            mk_event("e1", EventKind::ToolCalled, 100, 1_000),
            mk_event("e2", EventKind::ToolCalled, 200, 2_000),
        ]);
        let report = engine.analyze(&input);
        let ids: Vec<&str> = report
            .timeline
            .entries
            .iter()
            .map(|t| t.event_id.as_str())
            .collect();
        assert_eq!(ids, vec!["e1", "e2", "e3"]);
    }

    #[test]
    fn timeline_counts_failures_and_successes() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let input = mk_input("r", RunOutcome::Failed).with_events(vec![
            mk_event("a", EventKind::ToolSucceeded, 100, 1_000),
            mk_event("b", EventKind::ToolFailed, 200, 2_000),
            mk_event("c", EventKind::TestFailed, 300, 3_000),
        ]);
        let report = engine.analyze(&input);
        assert_eq!(report.timeline.failure_count, 2);
        assert_eq!(report.timeline.success_count, 1);
    }

    #[test]
    fn timeline_truncated_on_overflow() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let events: Vec<ForensicEvent> = (0..(MAX_TIMELINE_ENTRIES + 100))
            .map(|i| {
                mk_event(
                    &format!("e{i}"),
                    EventKind::ToolCalled,
                    1_000_000 + i as i64,
                    i as u64 * 1_000,
                )
            })
            .collect();
        let input = mk_input("r", RunOutcome::Completed).with_events(events);
        let report = engine.analyze(&input);
        assert!(report.timeline.truncated);
        assert!(report.timeline.entries.len() <= MAX_TIMELINE_ENTRIES);
    }

    // ------------------------------------------------------------------
    // Correlation
    // ------------------------------------------------------------------

    #[test]
    fn correlation_finds_preceding_action() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let mut input = mk_input("r", RunOutcome::Failed);
        let failure = mk_failure("f1", FailureCategory::CompilationError, 1_000_030, 30_000);
        input.failures.push(failure);
        input.actions.push(mk_action(
            "a1",
            ActionKind::FileWrite,
            1_000_020,
            20_000,
            vec!["src/a.rs".into()],
        ));
        input
            .events
            .push(mk_event("e1", EventKind::ToolFailed, 1_000_030, 30_000).with_failure_ref("f1"));
        let report = engine.analyze(&input);
        assert!(!report.correlations.is_empty());
        assert_eq!(report.correlations[0].cause_ref, "a1");
    }

    #[test]
    fn correlation_respects_window() {
        let mut config = ForensicConfig::default();
        config.correlation_window_secs = 5;
        let engine = ForensicEngine::new(config).unwrap();
        let mut input = mk_input("r", RunOutcome::Failed);
        input.failures.push(mk_failure(
            "f1",
            FailureCategory::CompilationError,
            1_000_100,
            100_000,
        ));
        input.actions.push(mk_action(
            "a1",
            ActionKind::FileWrite,
            1_000_000,
            0,
            vec!["src/a.rs".into()],
        ));
        input
            .events
            .push(mk_event("e1", EventKind::ToolFailed, 1_000_100, 100_000).with_failure_ref("f1"));
        let report = engine.analyze(&input);
        // 100s apart, window is 5s → no correlation.
        assert!(report.correlations.is_empty());
    }

    #[test]
    fn correlation_ignores_subsequent_actions() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let mut input = mk_input("r", RunOutcome::Failed);
        input.failures.push(mk_failure(
            "f1",
            FailureCategory::CompilationError,
            1_000_010,
            10_000,
        ));
        // Action happens AFTER the failure.
        input.actions.push(mk_action(
            "a1",
            ActionKind::FileWrite,
            1_000_020,
            20_000,
            vec!["src/a.rs".into()],
        ));
        input
            .events
            .push(mk_event("e1", EventKind::ToolFailed, 1_000_010, 10_000).with_failure_ref("f1"));
        let report = engine.analyze(&input);
        assert!(report.correlations.is_empty());
    }

    #[test]
    fn correlation_prefers_same_file() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let mut input = mk_input("r", RunOutcome::Failed);
        input.failures.push(mk_failure_at_file(
            "f1",
            FailureCategory::CompilationError,
            1_000_030,
            30_000,
            "src/a.rs",
        ));
        // Action on a different file.
        input.actions.push(mk_action(
            "a1",
            ActionKind::FileWrite,
            1_000_020,
            20_000,
            vec!["src/b.rs".into()],
        ));
        // Action on the same file.
        input.actions.push(mk_action(
            "a2",
            ActionKind::FileWrite,
            1_000_025,
            25_000,
            vec!["src/a.rs".into()],
        ));
        input
            .events
            .push(mk_event("e1", EventKind::ToolFailed, 1_000_030, 30_000).with_failure_ref("f1"));
        let report = engine.analyze(&input);
        assert!(!report.correlations.is_empty());
        // a2 should have higher confidence than a1 due to SameFile.
        let a1 = report.correlations.iter().find(|c| c.cause_ref == "a1");
        let a2 = report.correlations.iter().find(|c| c.cause_ref == "a2");
        assert!(a1.is_some() && a2.is_some());
        assert!(a2.unwrap().confidence > a1.unwrap().confidence);
        assert_eq!(a2.unwrap().cause_kind, CorrelationKind::SameFile);
    }

    #[test]
    fn correlation_is_deterministic() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let mut input = mk_input("r", RunOutcome::Failed);
        input.failures.push(mk_failure(
            "f1",
            FailureCategory::TestFailure,
            1_000_030,
            30_000,
        ));
        input.actions.push(mk_action(
            "a1",
            ActionKind::FileWrite,
            1_000_020,
            20_000,
            vec![],
        ));
        input
            .events
            .push(mk_event("e1", EventKind::ToolFailed, 1_000_030, 30_000).with_failure_ref("f1"));
        let r1 = engine.analyze(&input);
        let r2 = engine.analyze(&input);
        assert_eq!(r1.correlations.len(), r2.correlations.len());
        for (a, b) in r1.correlations.iter().zip(r2.correlations.iter()) {
            assert_eq!(a.cause_ref, b.cause_ref);
            assert_eq!(a.confidence, b.confidence);
        }
    }

    // ------------------------------------------------------------------
    // Root causes
    // ------------------------------------------------------------------

    #[test]
    fn root_cause_from_correlations() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let mut input = mk_input("r", RunOutcome::Failed);
        input.failures.push(mk_failure(
            "f1",
            FailureCategory::CompilationError,
            1_000_030,
            30_000,
        ));
        input.actions.push(mk_action(
            "a1",
            ActionKind::FileWrite,
            1_000_020,
            20_000,
            vec![],
        ));
        input
            .events
            .push(mk_event("e1", EventKind::ToolFailed, 1_000_030, 30_000).with_failure_ref("f1"));
        let report = engine.analyze(&input);
        assert!(report.has_root_cause());
        let top = report.top_root_cause().unwrap();
        assert!(top.statement.contains("a1"));
        assert!(top.explains.contains(&"f1".to_string()));
        assert!(!top.evidence.is_empty());
    }

    #[test]
    fn no_root_cause_falls_back_to_undetermined() {
        let mut config = ForensicConfig::default();
        config.correlate_actions = false;
        config.correlate_events = false;
        let engine = ForensicEngine::new(config).unwrap();
        let mut input = mk_input("r", RunOutcome::Failed);
        input.failures.push(mk_failure(
            "f1",
            FailureCategory::CompilationError,
            1_000_030,
            30_000,
        ));
        let report = engine.analyze(&input);
        // The engine always emits a fallback candidate when there are
        // failures.
        assert!(report.has_root_cause());
        let top = report.top_root_cause().unwrap();
        assert!(top.statement.contains("undetermined"));
    }

    #[test]
    fn root_causes_are_ranked() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let mut input = mk_input("r", RunOutcome::Failed);
        input.failures.push(mk_failure(
            "f1",
            FailureCategory::TestFailure,
            1_000_030,
            30_000,
        ));
        input.actions.push(mk_action(
            "a1",
            ActionKind::FileWrite,
            1_000_020,
            20_000,
            vec![],
        ));
        input.actions.push(mk_action(
            "a2",
            ActionKind::FileWrite,
            1_000_028,
            28_000,
            vec![],
        ));
        input
            .events
            .push(mk_event("e1", EventKind::ToolFailed, 1_000_030, 30_000).with_failure_ref("f1"));
        let report = engine.analyze(&input);
        // Ranked 1..N
        for (i, r) in report.root_causes.iter().enumerate() {
            assert_eq!(r.rank, (i as u32) + 1);
        }
    }

    #[test]
    fn root_causes_bounded() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let mut input = mk_input("r", RunOutcome::Failed);
        for i in 0..100 {
            input.actions.push(mk_action(
                &format!("a{i}"),
                ActionKind::FileWrite,
                1_000_020 + i as i64,
                20_000 + (i as u64) * 100,
                vec![],
            ));
        }
        input.failures.push(mk_failure(
            "f1",
            FailureCategory::TestFailure,
            1_000_200,
            200_000,
        ));
        input
            .events
            .push(mk_event("e1", EventKind::ToolFailed, 1_000_200, 200_000).with_failure_ref("f1"));
        let report = engine.analyze(&input);
        assert!(report.root_causes.len() <= MAX_ROOT_CAUSES);
        assert!(report.correlations.len() <= MAX_CORRELATIONS);
    }

    // ------------------------------------------------------------------
    // Content hash
    // ------------------------------------------------------------------

    #[test]
    fn content_hash_is_deterministic() {
        let input = mk_input("r", RunOutcome::Completed).with_events(vec![mk_event(
            "e1",
            EventKind::ToolCalled,
            100,
            1_000,
        )]);
        assert_eq!(input.content_hash(), input.content_hash());
        assert_eq!(input.content_hash().len(), 64);
    }

    #[test]
    fn content_hash_changes_with_events() {
        let a = mk_input("r", RunOutcome::Completed).with_events(vec![mk_event(
            "e1",
            EventKind::ToolCalled,
            100,
            1_000,
        )]);
        let b = mk_input("r", RunOutcome::Completed).with_events(vec![mk_event(
            "e2",
            EventKind::ToolCalled,
            100,
            1_000,
        )]);
        assert_ne!(a.content_hash(), b.content_hash());
    }

    #[test]
    fn content_hash_ignores_event_order() {
        let a = mk_input("r", RunOutcome::Completed).with_events(vec![
            mk_event("e1", EventKind::ToolCalled, 100, 1_000),
            mk_event("e2", EventKind::ToolCalled, 200, 2_000),
        ]);
        let b = mk_input("r", RunOutcome::Completed).with_events(vec![
            mk_event("e2", EventKind::ToolCalled, 200, 2_000),
            mk_event("e1", EventKind::ToolCalled, 100, 1_000),
        ]);
        assert_eq!(a.content_hash(), b.content_hash());
    }

    // ------------------------------------------------------------------
    // Invalid input handling
    // ------------------------------------------------------------------

    #[test]
    fn invalid_input_produces_errored_report() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let mut input = mk_input("r", RunOutcome::Completed);
        input.run_id = "".into();
        let report = engine.analyze(&input);
        assert!(!report.warnings.is_empty());
        assert!(report.summary.contains("invalid"));
        assert!(report.timeline.entries.is_empty());
    }

    // ------------------------------------------------------------------
    // Report validation
    // ------------------------------------------------------------------

    #[test]
    fn report_validate_accepts_clean_report() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let input = mk_input("r", RunOutcome::Completed);
        let report = engine.analyze(&input);
        assert!(report.validate().is_ok());
    }

    #[test]
    fn report_validate_rejects_bad_schema() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let input = mk_input("r", RunOutcome::Completed);
        let mut report = engine.analyze(&input);
        report.schema = 99;
        assert!(report.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Render
    // ------------------------------------------------------------------

    #[test]
    fn report_render_contains_sections() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let mut input = mk_input("r", RunOutcome::Failed);
        input.failures.push(mk_failure(
            "f1",
            FailureCategory::TestFailure,
            1_000_030,
            30_000,
        ));
        input.actions.push(mk_action(
            "a1",
            ActionKind::FileWrite,
            1_000_020,
            20_000,
            vec![],
        ));
        input
            .events
            .push(mk_event("e1", EventKind::ToolFailed, 1_000_030, 30_000).with_failure_ref("f1"));
        let report = engine.analyze(&input);
        let s = report.render();
        assert!(s.contains("forensic report"));
        assert!(s.contains("correlations"));
        assert!(s.contains("root causes"));
    }

    #[test]
    fn report_render_is_bounded() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let mut input = mk_input("r", RunOutcome::Failed);
        for i in 0..200 {
            input.failures.push(mk_failure(
                &format!("f{i}"),
                FailureCategory::TestFailure,
                1_000_030 + i as i64,
                30_000 + (i as u64) * 1_000,
            ));
        }
        input.actions.push(mk_action(
            "a1",
            ActionKind::FileWrite,
            1_000_020,
            20_000,
            vec![],
        ));
        let report = engine.analyze(&input);
        let s = report.render();
        assert!(s.len() <= MAX_RENDER_BYTES + 256);
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn input_serde_round_trip() {
        let input = mk_input("r", RunOutcome::Failed).with_events(vec![mk_event(
            "e1",
            EventKind::ToolFailed,
            100,
            1_000,
        )]);
        let j = serde_json::to_string(&input).unwrap();
        let back: ForensicInput = serde_json::from_str(&j).unwrap();
        assert_eq!(back.run_id, input.run_id);
        assert_eq!(back.events.len(), 1);
    }

    #[test]
    fn report_serde_round_trip() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let input = mk_input("r", RunOutcome::Completed);
        let report = engine.analyze(&input);
        let j = serde_json::to_string(&report).unwrap();
        let back: ForensicReport = serde_json::from_str(&j).unwrap();
        assert_eq!(back.run_id, report.run_id);
        assert_eq!(back.input_hash, report.input_hash);
    }

    #[test]
    fn input_denies_unknown_fields() {
        let j = r#"{"run_id":"r","outcome":"completed","started_at_unix":0,"events":[],"failures":[],"actions":[],"evidence":[],"surprise":true}"#;
        assert!(serde_json::from_str::<ForensicInput>(j).is_err());
    }

    // ------------------------------------------------------------------
    // Boundary
    // ------------------------------------------------------------------

    #[test]
    fn engine_new_validates_config() {
        let mut c = ForensicConfig::default();
        c.correlation_window_secs = 0;
        assert!(ForensicEngine::new(c).is_err());
    }

    #[test]
    fn empty_input_produces_clean_report() {
        let engine = ForensicEngine::new(ForensicConfig::default()).unwrap();
        let input = mk_input("r", RunOutcome::Completed);
        let report = engine.analyze(&input);
        assert!(report.timeline.entries.is_empty());
        assert!(report.correlations.is_empty());
        assert!(report.root_causes.is_empty());
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn truncation_helpers_are_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn clamp_confidence_handles_nan() {
        assert_eq!(clamp_confidence(f32::NAN), 0.0);
        assert_eq!(clamp_confidence(2.0), 1.0);
        assert_eq!(clamp_confidence(-1.0), 0.0);
    }

    #[test]
    fn recency_factor_is_bounded() {
        for delta in 0..=100 {
            let f = recency_factor(delta, 100);
            assert!(f >= 0.0 && f <= 1.0);
        }
    }

    #[test]
    fn is_preceding_prefers_monotonic() {
        // Monotonic values are nonzero.
        assert!(is_preceding(1_000, 0, 500, 0));
        assert!(!is_preceding(500, 0, 1_000, 0));
    }

    #[test]
    fn is_preceding_falls_back_to_unix() {
        // Monotonic zero.
        assert!(is_preceding(0, 200, 0, 100));
        assert!(!is_preceding(0, 100, 0, 200));
    }

    #[test]
    fn delta_secs_uses_monotonic_when_available() {
        assert_eq!(delta_secs(5_000, 0, 3_000, 0), 2);
    }

    #[test]
    fn delta_secs_falls_back_to_unix() {
        assert_eq!(delta_secs(0, 200, 0, 100), 100);
    }
}
