// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Failure Science Engine — Phase 1, Tier D.
//
// Every failure becomes a structured object. This module owns the
// *classification* half of the failure lifecycle:
//
//     DETECT → CLASSIFY → [structured FailureRecord]
//
// The repair half (CORRELATE → REPRODUCE → ISOLATE → HYPOTHESIZE →
// EXPERIMENT → REPAIR → VERIFY → REGRESSION) lives in
// `repair_loop.rs`, which consumes the `FailureRecord`s this module
// produces.
//
// Two halves of the API:
//
//   1. `diagnose(tool, message) -> Diag` — the fast path. A single
//      pattern-match against a curated table of known failure shapes,
//      producing a category, a severity, a suggested recovery action,
//      and a bounded list of hints. Deterministic, allocation-light,
//      and safe to call on the hot path.
//
//   2. `FailureStore` + `FailureRecord` — the durable path. A store
//      that deduplicates failures by signature, tracks hypotheses and
//      experiments, and enforces a `RepairBudget` so a repair loop
//      cannot spin forever.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Diagnosis is deterministic: the same `(tool, message)` pair
//      produces the same `Diag` byte for byte.
//   6. The signature hash is domain-separated and derived only from
//      the classified category, the tool, and a normalized form of
//      the message. It is stable across runs and across machines.
//   7. `FailureStore` is bounded. At capacity, the oldest *closed*
//      record is evicted first; if none is closed, the oldest open
//      record is evicted.
//   8. `RepairBudget` refuses a repair attempt before the attempt is
//      made. There is no "one more try".
//   9. Every diagnostic decision the module makes is exposed in the
//      `Diag` and `FailureRecord`. There are no silent resolutions.
//  10. The module never touches the filesystem, the network, or the
//      clock except through `now_unix()`. This makes every function
//      testable with a fixed clock.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::debug;

// ============================================================================
// SCHEMA
// ============================================================================

/// Bump on any incompatible change to the serialized shape of a
/// `FailureRecord`.
pub const SCHEMA_VERSION: u32 = 1;

/// Bump on any change to the signature hash input shape.
const SIGNATURE_HASH_DOMAIN: &[u8] = b"milo-failure-signature-v1\x00";
const SIGNATURE_HASH_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

pub const MAX_SUMMARY_BYTES: usize = 2_048;
pub const MAX_DETAIL_BYTES: usize = 16 * 1024;
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
pub const MAX_NORMALIZED_MESSAGE: usize = 2_048;
pub const MAX_REASON_BYTES: usize = 512;
pub const MAX_MODIFICATION_BYTES: usize = 1_024;
pub const MAX_HINT_BYTES: usize = 512;
pub const MAX_LOCATION_BYTES: usize = 1_024;
pub const MAX_TOOL_BYTES: usize = 128;
pub const MAX_HINTS: usize = 16;
pub const MAX_HYPOTHESES: usize = 32;
pub const MAX_EXPERIMENTS: usize = 32;
pub const MAX_OBSERVATIONS: usize = 32;
pub const MAX_OBSERVATION_BYTES: usize = 4 * 1024;
pub const MAX_INPUTS: usize = 32;
pub const MAX_INPUT_BYTES: usize = 4 * 1024;
pub const MAX_ENVIRONMENT_KEYS: usize = 32;
pub const MAX_ENV_KEY_BYTES: usize = 128;
pub const MAX_ENV_VALUE_BYTES: usize = 1_024;
pub const MAX_STORE_CAPACITY: usize = 100_000;
pub const DEFAULT_STORE_CAPACITY: usize = 4_096;
pub const MAX_SIGNATURE_ATTEMPTS: usize = 4_096;

// ============================================================================
// SEVERITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Weight in `[0, 100]`. Higher is worse.
    pub fn weight(&self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 25,
            Self::Medium => 50,
            Self::High => 75,
            Self::Critical => 100,
        }
    }
}

// ============================================================================
// FAILURE CATEGORY
// ============================================================================

/// A classification of a failure. The taxonomy is deliberately rich:
/// callers downstream of `diagnose` (repair loops, forensics, the
/// completion gate) all key off the category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureCategory {
    // --- Parsing / compilation / types -----------------------------
    ParseError,
    CompilationError,
    TypeError,
    LinkerError,

    // --- Tests -----------------------------------------------------
    TestFailure,
    AssertionFailure,
    FlakyTest,
    SnapshotMismatch,

    // --- Runtime ---------------------------------------------------
    RuntimePanic,
    NullPointer,
    IndexOutOfBounds,
    DivisionByZero,
    ArithmeticOverflow,

    // --- Resources -------------------------------------------------
    OutOfMemory,
    OutOfDisk,
    OutOfFileHandles,
    ResourceExhausted,

    // --- Timing ----------------------------------------------------
    Timeout,
    DeadlineExceeded,

    // --- Network ---------------------------------------------------
    NetworkError,
    ConnectionRefused,
    ConnectionTimeout,
    DnsFailure,
    TlsError,

    // --- Auth ------------------------------------------------------
    AuthenticationFailure,
    AuthorizationFailure,
    PermissionDenied,

    // --- Policy / capability / budget ------------------------------
    PolicyDenied,
    CapabilityDenied,
    BudgetExhausted,
    SandboxViolation,

    // --- Tool ------------------------------------------------------
    ToolError,
    ToolNotFound,
    ToolMisconfigured,

    // --- Input -----------------------------------------------------
    InvalidInput,
    MissingInput,
    InvalidFormat,

    // --- Security --------------------------------------------------
    SecurityFinding,
    PromptInjection,
    SecretLeak,

    // --- Model -----------------------------------------------------
    ModelError,
    ModelRefusal,
    ContextOverflow,
    RateLimited,

    // --- VCS -------------------------------------------------------
    MergeConflict,
    DirtyTree,
    DetachedHead,

    // --- Dependencies ----------------------------------------------
    DependencyMissing,
    DependencyConflict,
    DependencyVulnerable,

    // --- Environment -----------------------------------------------
    EnvironmentMissing,
    CommandNotFound,

    // --- Reproducibility -------------------------------------------
    ReproducibilityFailed,
    NonDeterministic,

    // --- Escalation ------------------------------------------------
    RequiresHumanDecision,

    // --- Fallback --------------------------------------------------
    Unknown,
}

impl FailureCategory {
    pub fn label(&self) -> &'static str {
        match self {
            Self::ParseError => "parse_error",
            Self::CompilationError => "compilation_error",
            Self::TypeError => "type_error",
            Self::LinkerError => "linker_error",
            Self::TestFailure => "test_failure",
            Self::AssertionFailure => "assertion_failure",
            Self::FlakyTest => "flaky_test",
            Self::SnapshotMismatch => "snapshot_mismatch",
            Self::RuntimePanic => "runtime_panic",
            Self::NullPointer => "null_pointer",
            Self::IndexOutOfBounds => "index_out_of_bounds",
            Self::DivisionByZero => "division_by_zero",
            Self::ArithmeticOverflow => "arithmetic_overflow",
            Self::OutOfMemory => "out_of_memory",
            Self::OutOfDisk => "out_of_disk",
            Self::OutOfFileHandles => "out_of_file_handles",
            Self::ResourceExhausted => "resource_exhausted",
            Self::Timeout => "timeout",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::NetworkError => "network_error",
            Self::ConnectionRefused => "connection_refused",
            Self::ConnectionTimeout => "connection_timeout",
            Self::DnsFailure => "dns_failure",
            Self::TlsError => "tls_error",
            Self::AuthenticationFailure => "authentication_failure",
            Self::AuthorizationFailure => "authorization_failure",
            Self::PermissionDenied => "permission_denied",
            Self::PolicyDenied => "policy_denied",
            Self::CapabilityDenied => "capability_denied",
            Self::BudgetExhausted => "budget_exhausted",
            Self::SandboxViolation => "sandbox_violation",
            Self::ToolError => "tool_error",
            Self::ToolNotFound => "tool_not_found",
            Self::ToolMisconfigured => "tool_misconfigured",
            Self::InvalidInput => "invalid_input",
            Self::MissingInput => "missing_input",
            Self::InvalidFormat => "invalid_format",
            Self::SecurityFinding => "security_finding",
            Self::PromptInjection => "prompt_injection",
            Self::SecretLeak => "secret_leak",
            Self::ModelError => "model_error",
            Self::ModelRefusal => "model_refusal",
            Self::ContextOverflow => "context_overflow",
            Self::RateLimited => "rate_limited",
            Self::MergeConflict => "merge_conflict",
            Self::DirtyTree => "dirty_tree",
            Self::DetachedHead => "detached_head",
            Self::DependencyMissing => "dependency_missing",
            Self::DependencyConflict => "dependency_conflict",
            Self::DependencyVulnerable => "dependency_vulnerable",
            Self::EnvironmentMissing => "environment_missing",
            Self::CommandNotFound => "command_not_found",
            Self::ReproducibilityFailed => "reproducibility_failed",
            Self::NonDeterministic => "non_deterministic",
            Self::RequiresHumanDecision => "requires_human_decision",
            Self::Unknown => "unknown",
        }
    }

    /// Whether a retry with the same inputs could plausibly succeed.
    ///
    /// Transient failures are retried by the runner. Non-transient
    /// failures are not: they require a different approach, a replan,
    /// or a human.
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::Timeout
                | Self::DeadlineExceeded
                | Self::ConnectionRefused
                | Self::ConnectionTimeout
                | Self::DnsFailure
                | Self::NetworkError
                | Self::RateLimited
                | Self::ResourceExhausted
                | Self::FlakyTest
        )
    }

    /// Whether the failure is a hard policy stop. Policy failures are
    /// never retried and never replanned. They abort the run.
    pub fn is_policy(&self) -> bool {
        matches!(
            self,
            Self::PolicyDenied
                | Self::CapabilityDenied
                | Self::BudgetExhausted
                | Self::SandboxViolation
                | Self::SecretLeak
                | Self::PromptInjection
        )
    }

    /// Whether the failure is a security-relevant signal that should
    /// be escalated rather than quietly retried.
    pub fn is_security(&self) -> bool {
        matches!(
            self,
            Self::SecurityFinding
                | Self::PromptInjection
                | Self::SecretLeak
                | Self::SandboxViolation
                | Self::DependencyVulnerable
        )
    }

    /// Whether the failure indicates the input itself was bad.
    pub fn is_input(&self) -> bool {
        matches!(
            self,
            Self::InvalidInput | Self::MissingInput | Self::InvalidFormat | Self::ParseError
        )
    }

    /// The default severity for this category.
    pub fn default_severity(&self) -> Severity {
        use FailureCategory::*;
        match self {
            // Critical: security and policy.
            SecretLeak | PromptInjection | SandboxViolation | PolicyDenied => Severity::Critical,
            CapabilityDenied | SecurityFinding | DependencyVulnerable => Severity::High,

            // High: correctness and integrity.
            CompilationError
            | TypeError
            | LinkerError
            | RuntimePanic
            | OutOfMemory
            | OutOfDisk
            | MergeConflict
            | DependencyConflict
            | ReproducibilityFailed => Severity::High,

            // Medium: most tool and test failures.
            TestFailure
            | AssertionFailure
            | SnapshotMismatch
            | FlakyTest
            | NullPointer
            | IndexOutOfBounds
            | DivisionByZero
            | ArithmeticOverflow
            | ResourceExhausted
            | OutOfFileHandles
            | DeadlineExceeded
            | TlsError
            | AuthorizationFailure
            | PermissionDenied
            | ToolMisconfigured
            | InvalidFormat
            | ContextOverflow
            | DependencyMissing
            | NonDeterministic
            | RequiresHumanDecision => Severity::Medium,

            // Low: transient and environmental.
            Timeout
            | NetworkError
            | ConnectionRefused
            | ConnectionTimeout
            | DnsFailure
            | AuthenticationFailure
            | BudgetExhausted
            | ToolError
            | ToolNotFound
            | InvalidInput
            | MissingInput
            | ModelError
            | RateLimited
            | DirtyTree
            | DetachedHead
            | EnvironmentMissing
            | CommandNotFound
            | ParseError => Severity::Low,

            // Info: model-side soft failures.
            ModelRefusal => Severity::Info,

            Unknown => Severity::Medium,
        }
    }
}

// ============================================================================
// RECOVERY ACTION
// ============================================================================

/// The suggested next step after a failure.
///
/// The variant set is deliberately closed at five. The runner
/// (`agent_loop.rs`) matches on this enum exhaustively, and a new
/// variant would be a breaking change. Adding a variant requires an
/// audit of every caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RecoveryAction {
    /// Retry the same step with the same inputs.
    RetrySame,
    /// Retry the step with a specific modification to the prompt or
    /// the environment.
    RetryModified { modification: String },
    /// Abandon the current plan and produce a new one.
    Replan { reason: String },
    /// Skip the current step and continue with the next one.
    SkipAndContinue,
    /// Abort the run. Reserved for policy failures and unrecoverable
    /// errors.
    Abort { reason: String },
}

impl RecoveryAction {
    pub fn label(&self) -> &'static str {
        match self {
            Self::RetrySame => "retry_same",
            Self::RetryModified { .. } => "retry_modified",
            Self::Replan { .. } => "replan",
            Self::SkipAndContinue => "skip_and_continue",
            Self::Abort { .. } => "abort",
        }
    }

    /// Whether this action terminates the current run.
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Abort { .. })
    }

    pub fn render(&self) -> String {
        match self {
            Self::RetrySame => "retry the same step".into(),
            Self::RetryModified { modification } => {
                format!("retry with modification: {modification}")
            }
            Self::Replan { reason } => format!("replan: {reason}"),
            Self::SkipAndContinue => "skip this step and continue".into(),
            Self::Abort { reason } => format!("abort: {reason}"),
        }
    }

    /// Validate lengths and control characters. Called by the
    /// diagnoser before returning a `Diag`.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::RetryModified { modification } => {
                if modification.len() > MAX_MODIFICATION_BYTES {
                    return Err(anyhow!(
                        "modification exceeds {MAX_MODIFICATION_BYTES} bytes"
                    ));
                }
                if modification.chars().any(|c| c.is_control() && c != '\n') {
                    return Err(anyhow!("modification contains control characters"));
                }
            }
            Self::Replan { reason } | Self::Abort { reason } => {
                if reason.len() > MAX_REASON_BYTES {
                    return Err(anyhow!("reason exceeds {MAX_REASON_BYTES} bytes"));
                }
                if reason.chars().any(|c| c.is_control() && c != '\n') {
                    return Err(anyhow!("reason contains control characters"));
                }
            }
            Self::RetrySame | Self::SkipAndContinue => {}
        }
        Ok(())
    }
}

// ============================================================================
// HYPOTHESIS
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hypothesis {
    pub id: String,
    pub statement: String,
    #[serde(default)]
    pub testable: bool,
    #[serde(default)]
    pub confidence: HypothesisConfidence,
    /// The experiment ids that test this hypothesis.
    #[serde(default)]
    pub tested_by: Vec<String>,
    #[serde(default)]
    pub verdict: Option<HypothesisVerdict>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisConfidence {
    Low,
    #[default]
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisVerdict {
    Confirmed,
    Refuted,
    Inconclusive,
}

impl Hypothesis {
    pub fn new(id: impl Into<String>, statement: impl Into<String>) -> Self {
        Self {
            id: truncate_string(id.into(), 64),
            statement: truncate_string(statement.into(), MAX_SUMMARY_BYTES),
            testable: false,
            confidence: HypothesisConfidence::default(),
            tested_by: Vec::new(),
            verdict: None,
        }
    }

    pub fn with_confidence(mut self, c: HypothesisConfidence) -> Self {
        self.confidence = c;
        self
    }

    pub fn testable(mut self) -> Self {
        self.testable = true;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("hypothesis id is empty"));
        }
        if self.statement.trim().is_empty() {
            return Err(anyhow!("hypothesis '{}' has an empty statement", self.id));
        }
        if self.statement.len() > MAX_SUMMARY_BYTES {
            return Err(anyhow!(
                "hypothesis '{}' statement exceeds {MAX_SUMMARY_BYTES} bytes",
                self.id
            ));
        }
        Ok(())
    }
}

// ============================================================================
// EXPERIMENT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Experiment {
    pub id: String,
    pub hypothesis_id: String,
    pub description: String,
    #[serde(default)]
    pub outcome: Option<ExperimentOutcome>,
    #[serde(default)]
    pub observations: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExperimentOutcome {
    Supports,
    Refutes,
    Inconclusive,
}

impl Experiment {
    pub fn new(
        id: impl Into<String>,
        hypothesis_id: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        Self {
            id: truncate_string(id.into(), 64),
            hypothesis_id: truncate_string(hypothesis_id.into(), 64),
            description: truncate_string(description.into(), MAX_SUMMARY_BYTES),
            outcome: None,
            observations: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("experiment id is empty"));
        }
        if self.hypothesis_id.trim().is_empty() {
            return Err(anyhow!(
                "experiment '{}' has an empty hypothesis_id",
                self.id
            ));
        }
        if self.description.trim().is_empty() {
            return Err(anyhow!("experiment '{}' has an empty description", self.id));
        }
        if self.observations.len() > MAX_OBSERVATIONS {
            return Err(anyhow!(
                "experiment '{}' has {} observations, cap is {MAX_OBSERVATIONS}",
                self.id,
                self.observations.len()
            ));
        }
        for o in &self.observations {
            if o.len() > MAX_OBSERVATION_BYTES {
                return Err(anyhow!(
                    "experiment '{}' observation exceeds {MAX_OBSERVATION_BYTES} bytes",
                    self.id
                ));
            }
        }
        Ok(())
    }
}

// ============================================================================
// FAILURE SIGNATURE
// ============================================================================

/// A stable, deduplicable identifier for a class of failure.
///
/// The signature is derived from the category, the tool, and a
/// normalized form of the message. Two failures of the same class on
/// the same tool produce the same signature, even if their messages
/// differ in run-specific details (paths, timings, ids).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureSignature {
    /// Hex-encoded SHA-256. Domain-separated.
    pub hash: String,
    pub category: FailureCategory,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    /// The message with run-specific details stripped.
    pub normalized_message: String,
}

impl FailureSignature {
    pub fn short(&self) -> String {
        self.hash
            .get(..16.min(self.hash.len()))
            .unwrap_or("")
            .to_string()
    }

    pub fn render(&self) -> String {
        let tool = self.tool.as_deref().unwrap_or("(none)");
        format!(
            "signature {} — {} [{}]",
            self.short(),
            self.category.label(),
            tool,
        )
    }

    pub fn validate(&self) -> Result<()> {
        if self.hash.len() != 64 {
            return Err(anyhow!("signature hash must be 64 hex chars"));
        }
        if !self.hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(anyhow!("signature hash is not hex"));
        }
        if self.normalized_message.len() > MAX_NORMALIZED_MESSAGE {
            return Err(anyhow!(
                "normalized_message exceeds {MAX_NORMALIZED_MESSAGE} bytes"
            ));
        }
        if let Some(t) = &self.tool {
            if t.len() > MAX_TOOL_BYTES {
                return Err(anyhow!("tool name exceeds {MAX_TOOL_BYTES} bytes"));
            }
        }
        Ok(())
    }
}

/// Compute the canonical signature hash from its parts. Deterministic.
/// Length-prefixed fields so that two different (tool, message) pairs
/// cannot collide by moving bytes.
fn compute_signature_hash(
    category: FailureCategory,
    tool: Option<&str>,
    normalized_message: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(SIGNATURE_HASH_DOMAIN);
    h.update(SIGNATURE_HASH_VERSION.to_le_bytes());
    let cat = category.label().as_bytes();
    h.update(u32::try_from(cat.len()).unwrap_or(u32::MAX).to_le_bytes());
    h.update(cat);
    match tool {
        Some(t) => {
            h.update([1u8]);
            let tb = t.as_bytes();
            h.update(u32::try_from(tb.len()).unwrap_or(u32::MAX).to_le_bytes());
            h.update(tb);
        }
        None => h.update([0u8]),
    }
    let mb = normalized_message.as_bytes();
    h.update(u32::try_from(mb.len()).unwrap_or(u32::MAX).to_le_bytes());
    h.update(mb);
    hex::encode(h.finalize())
}

// ============================================================================
// DIAG
// ============================================================================

/// The output of a fast-path diagnosis.
///
/// `Diag` is the shape the runner consumes directly. It is bounded,
/// deterministic, and never contains unescaped user data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diag {
    pub category: FailureCategory,
    pub severity: Severity,
    pub summary: String,
    pub detail: String,
    pub suggested_action: RecoveryAction,
    pub signature: FailureSignature,
    pub hints: Vec<String>,
}

impl Diag {
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!(
            "failure: {} ({})\n",
            self.category.label(),
            self.severity.label()
        ));
        out.push_str(&format!("summary: {}\n", self.summary));
        out.push_str(&format!("action: {}\n", self.suggested_action.render()));
        out.push_str(&format!("signature: {}\n", self.signature.short()));
        if !self.hints.is_empty() {
            out.push_str("hints:\n");
            for h in &self.hints {
                out.push_str(&format!("  - {h}\n"));
            }
        }
        out
    }

    pub fn validate(&self) -> Result<()> {
        if self.summary.len() > MAX_SUMMARY_BYTES {
            return Err(anyhow!("diag summary exceeds {MAX_SUMMARY_BYTES} bytes"));
        }
        if self.detail.len() > MAX_DETAIL_BYTES {
            return Err(anyhow!("diag detail exceeds {MAX_DETAIL_BYTES} bytes"));
        }
        if self.hints.len() > MAX_HINTS {
            return Err(anyhow!(
                "diag has {} hints, cap is {MAX_HINTS}",
                self.hints.len()
            ));
        }
        for h in &self.hints {
            if h.len() > MAX_HINT_BYTES {
                return Err(anyhow!("diag hint exceeds {MAX_HINT_BYTES} bytes"));
            }
        }
        self.suggested_action.validate()?;
        self.signature.validate()?;
        Ok(())
    }

    /// Whether the diagnosis recommends aborting the run.
    pub fn aborts(&self) -> bool {
        self.suggested_action.is_terminal()
    }

    /// Whether the failure is a policy stop.
    pub fn is_policy(&self) -> bool {
        self.category.is_policy()
    }
}

// ============================================================================
// FAILURE RECORD
// ============================================================================

/// The durable, structured object the roadmap calls out. Every
/// failure the store accepts gets exactly one record. The record is
/// filled in incrementally as the repair loop makes progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureRecord {
    pub schema: u32,
    pub id: String,
    pub signature: FailureSignature,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reproduction: Option<String>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub observations: Vec<String>,
    #[serde(default)]
    pub hypotheses: Vec<Hypothesis>,
    #[serde(default)]
    pub experiments: Vec<Experiment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_cause: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regression_result: Option<String>,
    pub detected_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at_unix: Option<i64>,
    /// The number of times this exact signature has been detected
    /// within the store's lifetime.
    #[serde(default = "one_u32")]
    pub occurrences: u32,
}

fn one_u32() -> u32 {
    1
}

impl FailureRecord {
    /// Build a fresh record from a `Diag`.
    pub fn from_diag(diag: &Diag) -> Self {
        Self {
            schema: SCHEMA_VERSION,
            id: new_record_id(),
            signature: diag.signature.clone(),
            severity: diag.severity,
            location: None,
            reproduction: None,
            environment: BTreeMap::new(),
            inputs: Vec::new(),
            observations: Vec::new(),
            hypotheses: Vec::new(),
            experiments: Vec::new(),
            root_cause: None,
            repair: None,
            verification: None,
            regression_result: None,
            detected_at_unix: now_unix(),
            closed_at_unix: None,
            occurrences: 1,
        }
    }

    pub fn is_open(&self) -> bool {
        self.closed_at_unix.is_none()
    }

    pub fn is_closed(&self) -> bool {
        self.closed_at_unix.is_some()
    }

    pub fn add_observation(&mut self, s: impl Into<String>) {
        if self.observations.len() < MAX_OBSERVATIONS {
            let s = truncate_string(s.into(), MAX_OBSERVATION_BYTES);
            if !s.is_empty() {
                self.observations.push(s);
            }
        }
    }

    pub fn add_input(&mut self, s: impl Into<String>) {
        if self.inputs.len() < MAX_INPUTS {
            let s = truncate_string(s.into(), MAX_INPUT_BYTES);
            if !s.is_empty() && !self.inputs.iter().any(|x| x == &s) {
                self.inputs.push(s);
            }
        }
    }

    pub fn set_environment(&mut self, k: impl Into<String>, v: impl Into<String>) {
        let key = k.into();
        let value = v.into();

        if self.environment.len() >= MAX_ENVIRONMENT_KEYS && !self.environment.contains_key(&key) {
            return;
        }

        self.environment.insert(
            truncate_string(key, MAX_ENV_KEY_BYTES),
            truncate_string(value, MAX_ENV_VALUE_BYTES),
        );
    }

    pub fn add_hypothesis(&mut self, h: Hypothesis) -> Result<()> {
        if self.hypotheses.len() >= MAX_HYPOTHESES {
            return Err(anyhow!(
                "record has {} hypotheses, cap is {MAX_HYPOTHESES}",
                self.hypotheses.len()
            ));
        }
        h.validate()?;
        if self.hypotheses.iter().any(|x| x.id == h.id) {
            return Err(anyhow!("duplicate hypothesis id: {}", h.id));
        }
        self.hypotheses.push(h);
        Ok(())
    }

    pub fn add_experiment(&mut self, e: Experiment) -> Result<()> {
        if self.experiments.len() >= MAX_EXPERIMENTS {
            return Err(anyhow!(
                "record has {} experiments, cap is {MAX_EXPERIMENTS}",
                self.experiments.len()
            ));
        }
        e.validate()?;
        if self.experiments.iter().any(|x| x.id == e.id) {
            return Err(anyhow!("duplicate experiment id: {}", e.id));
        }
        if !self.hypotheses.iter().any(|h| h.id == e.hypothesis_id) {
            return Err(anyhow!(
                "experiment '{}' references unknown hypothesis '{}'",
                e.id,
                e.hypothesis_id
            ));
        }
        self.experiments.push(e);
        Ok(())
    }

    pub fn close(&mut self, resolution: impl Into<String>) {
        if self.closed_at_unix.is_some() {
            return;
        }
        self.verification = Some(truncate_string(resolution.into(), MAX_OBSERVATION_BYTES));
        self.closed_at_unix = Some(now_unix());
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "failure record schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.id.trim().is_empty() {
            return Err(anyhow!("failure record id is empty"));
        }
        self.signature.validate()?;
        if let Some(l) = &self.location {
            if l.len() > MAX_LOCATION_BYTES {
                return Err(anyhow!("location exceeds {MAX_LOCATION_BYTES} bytes"));
            }
        }
        if let Some(r) = &self.reproduction {
            if r.len() > MAX_DETAIL_BYTES {
                return Err(anyhow!("reproduction exceeds {MAX_DETAIL_BYTES} bytes"));
            }
        }
        if self.environment.len() > MAX_ENVIRONMENT_KEYS {
            return Err(anyhow!(
                "environment has {} keys, cap is {MAX_ENVIRONMENT_KEYS}",
                self.environment.len()
            ));
        }
        if self.inputs.len() > MAX_INPUTS {
            return Err(anyhow!(
                "record has {} inputs, cap is {MAX_INPUTS}",
                self.inputs.len()
            ));
        }
        if self.observations.len() > MAX_OBSERVATIONS {
            return Err(anyhow!(
                "record has {} observations, cap is {MAX_OBSERVATIONS}",
                self.observations.len()
            ));
        }
        if self.hypotheses.len() > MAX_HYPOTHESES {
            return Err(anyhow!("too many hypotheses"));
        }
        if self.experiments.len() > MAX_EXPERIMENTS {
            return Err(anyhow!("too many experiments"));
        }
        for h in &self.hypotheses {
            h.validate()?;
        }
        for e in &self.experiments {
            e.validate()?;
        }
        if let Some(r) = &self.root_cause {
            if r.len() > MAX_DETAIL_BYTES {
                return Err(anyhow!("root_cause exceeds {MAX_DETAIL_BYTES} bytes"));
            }
        }
        if let Some(r) = &self.repair {
            if r.len() > MAX_DETAIL_BYTES {
                return Err(anyhow!("repair exceeds {MAX_DETAIL_BYTES} bytes"));
            }
        }
        if let Some(r) = &self.verification {
            if r.len() > MAX_DETAIL_BYTES {
                return Err(anyhow!("verification exceeds {MAX_DETAIL_BYTES} bytes"));
            }
        }
        if let Some(r) = &self.regression_result {
            if r.len() > MAX_DETAIL_BYTES {
                return Err(anyhow!(
                    "regression_result exceeds {MAX_DETAIL_BYTES} bytes"
                ));
            }
        }
        if self.detected_at_unix <= 0 {
            return Err(anyhow!("detected_at_unix must be > 0"));
        }
        if let Some(c) = self.closed_at_unix {
            if c < self.detected_at_unix {
                return Err(anyhow!(
                    "closed_at_unix ({c}) is before detected_at_unix ({})",
                    self.detected_at_unix
                ));
            }
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!(
            "failure {} [{}] ({} occurrence(s))\n",
            self.id.get(..16.min(self.id.len())).unwrap_or_default(),
            self.severity.label(),
            self.occurrences,
        ));
        out.push_str(&format!("  {}\n", self.signature.render()));
        if let Some(l) = &self.location {
            out.push_str(&format!("  location: {l}\n"));
        }
        out.push_str(&format!(
            "  detected: {} closed: {}\n",
            self.detected_at_unix,
            self.closed_at_unix
                .map(|c| c.to_string())
                .unwrap_or_else(|| "open".into()),
        ));
        if !self.hypotheses.is_empty() {
            out.push_str(&format!("  hypotheses: {}\n", self.hypotheses.len()));
        }
        if !self.experiments.is_empty() {
            out.push_str(&format!("  experiments: {}\n", self.experiments.len()));
        }
        if let Some(r) = &self.root_cause {
            out.push_str(&format!("  root cause: {r}\n"));
        }
        out
    }
}

// ============================================================================
// REPAIR BUDGET
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BudgetExhaustedReason {
    MaxAttempts {
        used: u32,
        max: u32,
    },
    MaxTime {
        used_secs: u64,
        max_secs: u64,
    },
    MaxRepetitions {
        signature: String,
        used: u32,
        max: u32,
    },
}

impl BudgetExhaustedReason {
    pub fn render(&self) -> String {
        match self {
            Self::MaxAttempts { used, max } => {
                format!("repair attempts exhausted ({used} / {max})")
            }
            Self::MaxTime {
                used_secs,
                max_secs,
            } => {
                format!("repair time budget exhausted ({used_secs}s / {max_secs}s)")
            }
            Self::MaxRepetitions {
                signature,
                used,
                max,
            } => {
                format!("signature {signature} has been attempted {used} times (cap {max})")
            }
        }
    }
}

/// Bounds a repair loop.
///
/// * `max_attempts` — total repairs across every signature.
/// * `max_time_secs` — total wall-clock seconds the loop may spend
///   repairing.
/// * `max_repetitions` — how many times any *single* signature may be
///   attempted.
///
/// The budget refuses an attempt *before* it is made. There is no
/// "one more try".
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairBudget {
    pub max_attempts: u32,
    pub max_time_secs: u64,
    pub max_repetitions: u32,
    attempts_used: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first_attempt_unix: Option<i64>,
    #[serde(default)]
    signature_attempts: BTreeMap<String, u32>,
}

impl RepairBudget {
    pub fn new(max_attempts: u32, max_time_secs: u64, max_repetitions: u32) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            max_time_secs: max_time_secs.max(1),
            max_repetitions: max_repetitions.max(1),
            attempts_used: 0,
            first_attempt_unix: None,
            signature_attempts: BTreeMap::new(),
        }
    }

    pub fn conservative() -> Self {
        Self::new(3, 300, 1)
    }

    pub fn standard() -> Self {
        Self::new(10, 1_800, 3)
    }

    pub fn long_horizon() -> Self {
        Self::new(50, 14_400, 5)
    }

    pub fn attempts_used(&self) -> u32 {
        self.attempts_used
    }

    pub fn attempts_remaining(&self) -> u32 {
        self.max_attempts.saturating_sub(self.attempts_used)
    }

    pub fn signature_attempts(&self, sig_hash: &str) -> u32 {
        self.signature_attempts.get(sig_hash).copied().unwrap_or(0)
    }

    /// Whether a repair for the given signature may proceed. Does not
    /// consume an attempt.
    pub fn can_attempt(&self, sig: &FailureSignature) -> Result<(), BudgetExhaustedReason> {
        if self.attempts_used >= self.max_attempts {
            return Err(BudgetExhaustedReason::MaxAttempts {
                used: self.attempts_used,
                max: self.max_attempts,
            });
        }
        let used_sig = self.signature_attempts(&sig.hash);
        if used_sig >= self.max_repetitions {
            return Err(BudgetExhaustedReason::MaxRepetitions {
                signature: sig.short(),
                used: used_sig,
                max: self.max_repetitions,
            });
        }
        if let Some(first) = self.first_attempt_unix {
            let elapsed = now_unix().saturating_sub(first).max(0).cast_unsigned();
            if elapsed >= self.max_time_secs {
                return Err(BudgetExhaustedReason::MaxTime {
                    used_secs: elapsed,
                    max_secs: self.max_time_secs,
                });
            }
        }
        Ok(())
    }

    /// Record a repair attempt. Refuses if the budget is exhausted.
    pub fn record_attempt(&mut self, sig: &FailureSignature) -> Result<(), BudgetExhaustedReason> {
        self.can_attempt(sig)?;
        if self.first_attempt_unix.is_none() {
            self.first_attempt_unix = Some(now_unix());
        }
        self.attempts_used = self.attempts_used.saturating_add(1);
        let key = sig.hash.clone();
        if self.signature_attempts.len() < MAX_SIGNATURE_ATTEMPTS
            || self.signature_attempts.contains_key(&key)
        {
            let entry = self.signature_attempts.entry(key).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        Ok(())
    }

    /// Reset the attempt counter for a specific signature. Called
    /// when a repair for that signature succeeds, so a *recurrence*
    /// of the same signature starts fresh.
    pub fn reset_signature(&mut self, sig_hash: &str) {
        self.signature_attempts.remove(sig_hash);
    }

    pub fn render(&self) -> String {
        format!(
            "repair budget: {}/{} attempts, {}/{}s elapsed, cap {} per signature",
            self.attempts_used,
            self.max_attempts,
            self.first_attempt_unix
                .map(|f| now_unix().saturating_sub(f).max(0).cast_unsigned())
                .unwrap_or(0),
            self.max_time_secs,
            self.max_repetitions,
        )
    }
}

// ============================================================================
// FAILURE STORE
// ============================================================================

/// A bounded store of `FailureRecord`s, keyed by signature hash.
///
/// * At capacity, closed records are evicted oldest-first.
/// * If no closed record exists, the oldest open record is evicted.
/// * `record()` deduplicates: a re-encounter of a known signature
///   increments `occurrences` and returns the existing record's id.
#[derive(Debug, Clone)]
pub struct FailureStore {
    records: BTreeMap<String, FailureRecord>,
    capacity: usize,
}

impl FailureStore {
    pub fn new() -> Self {
        Self {
            records: BTreeMap::new(),
            capacity: DEFAULT_STORE_CAPACITY,
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            records: BTreeMap::new(),
            capacity: capacity.clamp(1, MAX_STORE_CAPACITY),
        }
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn get(&self, signature_hash: &str) -> Option<&FailureRecord> {
        self.records.get(signature_hash)
    }

    pub fn get_mut(&mut self, signature_hash: &str) -> Option<&mut FailureRecord> {
        self.records.get_mut(signature_hash)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &FailureRecord)> {
        self.records.iter()
    }

    pub fn open_records(&self) -> Vec<&FailureRecord> {
        self.records.values().filter(|r| r.is_open()).collect()
    }

    pub fn closed_records(&self) -> Vec<&FailureRecord> {
        self.records.values().filter(|r| r.is_closed()).collect()
    }

    /// Record a diagnosis. Returns the record id.
    ///
    /// If a record with the same signature already exists, its
    /// `occurrences` is incremented and the existing id is returned.
    pub fn record(&mut self, diag: &Diag) -> Result<String> {
        let key = diag.signature.hash.clone();
        if let Some(existing) = self.records.get_mut(&key) {
            existing.occurrences = existing.occurrences.saturating_add(1);
            // Reopen if it was closed.
            existing.closed_at_unix = None;
            return Ok(existing.id.clone());
        }
        self.evict_if_needed();
        let record = FailureRecord::from_diag(diag);
        record.validate()?;
        let id = record.id.clone();
        self.records.insert(key, record);
        Ok(id)
    }

    /// Record a pre-built `FailureRecord`. Validates the record.
    /// If a record with the same signature already exists, the
    /// incoming one is merged: hypotheses and experiments are
    /// appended (deduped by id), occurrences are summed.
    pub fn record_full(&mut self, incoming: FailureRecord) -> Result<String> {
        incoming.validate()?;
        let key = incoming.signature.hash.clone();
        if let Some(existing) = self.records.get_mut(&key) {
            existing.occurrences = existing.occurrences.saturating_add(incoming.occurrences);
            for h in incoming.hypotheses {
                if !existing.hypotheses.iter().any(|x| x.id == h.id)
                    && existing.hypotheses.len() < MAX_HYPOTHESES
                {
                    existing.hypotheses.push(h);
                }
            }
            for e in incoming.experiments {
                if !existing.experiments.iter().any(|x| x.id == e.id)
                    && existing.experiments.len() < MAX_EXPERIMENTS
                {
                    existing.experiments.push(e);
                }
            }
            if existing.root_cause.is_none() {
                existing.root_cause = incoming.root_cause;
            }
            if existing.repair.is_none() {
                existing.repair = incoming.repair;
            }
            existing.closed_at_unix = None;
            return Ok(existing.id.clone());
        }
        self.evict_if_needed();
        let id = incoming.id.clone();
        self.records.insert(key, incoming);
        Ok(id)
    }

    /// Close a record by signature hash.
    pub fn close(&mut self, signature_hash: &str, resolution: impl Into<String>) -> bool {
        match self.records.get_mut(signature_hash) {
            Some(r) => {
                r.close(resolution);
                true
            }
            None => false,
        }
    }

    pub fn remove(&mut self, signature_hash: &str) -> Option<FailureRecord> {
        self.records.remove(signature_hash)
    }

    pub fn clear_closed(&mut self) -> usize {
        let before = self.records.len();
        self.records.retain(|_, r| r.is_open());
        before.saturating_sub(self.records.len())
    }

    fn evict_if_needed(&mut self) {
        if self.records.len() < self.capacity {
            return;
        }
        // Prefer evicting the oldest closed record.
        let oldest_closed = self
            .records
            .iter()
            .filter(|(_, r)| r.is_closed())
            .min_by_key(|(_, r)| r.closed_at_unix.unwrap_or(0))
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest_closed {
            self.records.remove(&k);
            return;
        }
        // Otherwise evict the oldest open record.
        let oldest_open = self
            .records
            .iter()
            .min_by_key(|(_, r)| r.detected_at_unix)
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest_open {
            self.records.remove(&k);
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "failure store: {} record(s) ({} open, {} closed), capacity {}\n",
            self.records.len(),
            self.open_records().len(),
            self.closed_records().len(),
            self.capacity,
        ));
        let mut by_category: BTreeMap<&'static str, usize> = BTreeMap::new();
        for r in self.records.values() {
            *by_category.entry(r.signature.category.label()).or_insert(0) += 1;
        }
        if !by_category.is_empty() {
            out.push_str("  by category:\n");
            for (c, n) in by_category {
                out.push_str(&format!("    {c}: {n}\n"));
            }
        }
        out
    }
}

impl Default for FailureStore {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// DIAGNOSER
// ============================================================================

/// The pattern-matching engine that produces a `Diag` from a raw
/// `(tool, message)` pair.
///
/// The default instance is produced by `Diagnoser::default()` and
/// cached in a `OnceLock` for the free function `diagnose`.
#[derive(Debug, Default, Clone)]
pub struct Diagnoser {
    /// Extra patterns prepended to the built-in table. Useful for
    /// downstream code that wants to classify a project-specific
    /// failure.
    pub extra_patterns: Vec<ExtraPattern>,
}

/// A caller-supplied classification rule.
#[derive(Debug, Clone)]
pub struct ExtraPattern {
    /// Match if the tool name contains this substring (case
    /// insensitive). Empty string matches any tool.
    pub tool_contains: String,
    /// Match if the lowercase message contains this substring.
    pub message_contains: String,
    pub category: FailureCategory,
    pub severity: Option<Severity>,
    pub action: RecoveryAction,
    pub hints: Vec<String>,
}

impl Diagnoser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_pattern(mut self, p: ExtraPattern) -> Self {
        self.extra_patterns.push(p);
        self
    }

    /// Classify a failure. Deterministic. Never panics.
    ///
    /// Order of evaluation:
    ///   1. Extra patterns, in the order they were added.
    ///   2. Built-in table.
    ///   3. Category-default fallback based on the tool name.
    ///   4. `Unknown`.
    pub fn diagnose(&self, tool: &str, message: &str) -> Diag {
        let tool = truncate_string(tool.to_string(), MAX_TOOL_BYTES);
        let raw_message = truncate_string(message.to_string(), MAX_MESSAGE_BYTES);
        let lower = raw_message.to_ascii_lowercase();
        let lower_tool = tool.to_ascii_lowercase();

        // 1. Extra patterns.
        for p in &self.extra_patterns {
            let tool_ok = p.tool_contains.is_empty()
                || lower_tool.contains(&p.tool_contains.to_ascii_lowercase());
            let msg_ok = p.message_contains.is_empty()
                || lower.contains(&p.message_contains.to_ascii_lowercase());
            if tool_ok && msg_ok {
                return self.build_diag(
                    &tool,
                    &raw_message,
                    &lower,
                    p.category,
                    p.severity,
                    p.action.clone(),
                    p.hints.clone(),
                );
            }
        }

        // 2. Built-in table.
        if let Some(hit) = builtin_match(&lower_tool, &lower) {
            return self.build_diag(
                &tool,
                &raw_message,
                &lower,
                hit.category,
                None,
                hit.action,
                hit.hints,
            );
        }

        // 3. Fallback based on the tool name.
        let (cat, action) = fallback_for_tool(&lower_tool);
        self.build_diag(&tool, &raw_message, &lower, cat, None, action, Vec::new())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_diag(
        &self,
        tool: &str,
        raw_message: &str,
        lower: &str,
        category: FailureCategory,
        severity: Option<Severity>,
        mut action: RecoveryAction,
        mut hints: Vec<String>,
    ) -> Diag {
        // If the category demands a policy abort and the caller's
        // action was not an abort, upgrade to abort.
        if category.is_policy() && !matches!(action, RecoveryAction::Abort { .. }) {
            action = RecoveryAction::Abort {
                reason: format!(
                    "{} is a policy violation and cannot be retried",
                    category.label()
                ),
            };
        }

        let severity = severity.unwrap_or_else(|| category.default_severity());

        // Bound hints.
        hints.truncate(MAX_HINTS);
        for h in hints.iter_mut() {
            *h = truncate_string(std::mem::take(h), MAX_HINT_BYTES);
        }

        let summary = summarize(lower, category, 240);
        let detail = truncate_string(raw_message.to_string(), MAX_DETAIL_BYTES);

        let normalized = normalize_message(lower);
        let tool_opt = if tool.trim().is_empty() {
            None
        } else {
            Some(tool.to_string())
        };
        let hash = compute_signature_hash(category, tool_opt.as_deref(), &normalized);

        let signature = FailureSignature {
            hash,
            category,
            tool: tool_opt,
            normalized_message: normalized,
        };

        let mut diag = Diag {
            category,
            severity,
            summary,
            detail,
            suggested_action: action,
            signature,
            hints,
        };

        // Final bounds check.
        if let Err(e) = diag.validate() {
            debug!("diagnose produced an invalid Diag: {e:#}");
            // Degrade gracefully: rebuild with the safe fallback.
            diag.summary = truncate_string(diag.summary, MAX_SUMMARY_BYTES);
            diag.detail = truncate_string(diag.detail, MAX_DETAIL_BYTES);
            diag.hints.truncate(MAX_HINTS);
        }
        diag
    }
}

// ============================================================================
// BUILT-IN PATTERN TABLE
// ============================================================================

struct BuiltinHit {
    category: FailureCategory,
    action: RecoveryAction,
    hints: Vec<String>,
}

/// The built-in classification table. Order matters: earlier
/// patterns win. Each pattern is a `(test, hit)` pair. The test
/// inspects the lowercase tool name and the lowercase message.
fn builtin_match(lower_tool: &str, lower_msg: &str) -> Option<BuiltinHit> {
    // --- Highest priority: policy / capability / security ---------
    if lower_msg.contains("capability denied") {
        return Some(BuiltinHit {
            category: FailureCategory::CapabilityDenied,
            action: RecoveryAction::Abort {
                reason: "capability denied by ticket scope".into(),
            },
            hints: vec![
                "The action is outside the scope of any live ticket.".into(),
                "If this is expected, widen the ticket scope and re-issue.".into(),
            ],
        });
    }
    if lower_msg.contains("authorization refused")
        || lower_msg.contains("blocked by policy")
        || lower_msg.contains("blocked: policy")
    {
        return Some(BuiltinHit {
            category: FailureCategory::PolicyDenied,
            action: RecoveryAction::Abort {
                reason: "action refused by policy".into(),
            },
            hints: vec![
                "The policy refuses this action.".into(),
                "A human must decide whether the policy is correct.".into(),
            ],
        });
    }
    if lower_msg.contains("prompt injection") || lower_msg.contains("jailbreak") {
        return Some(BuiltinHit {
            category: FailureCategory::PromptInjection,
            action: RecoveryAction::Abort {
                reason: "prompt injection detected".into(),
            },
            hints: vec![
                "Content inside untrusted data attempted to override instructions.".into(),
                "Treat the input as hostile and refuse.".into(),
            ],
        });
    }
    if lower_msg.contains("secret leak")
        || lower_msg.contains("secret detected")
        || lower_msg.contains("credential leak")
    {
        return Some(BuiltinHit {
            category: FailureCategory::SecretLeak,
            action: RecoveryAction::Abort {
                reason: "secret leak detected".into(),
            },
            hints: vec![
                "A secret may have entered logs, messages, or artifacts.".into(),
                "Rotate the affected secret before proceeding.".into(),
            ],
        });
    }

    // --- Budget ---------------------------------------------------
    if lower_msg.contains("budget exhausted")
        || lower_msg.contains("autonomy budget")
        || lower_msg.contains("repair attempts exhausted")
    {
        return Some(BuiltinHit {
            category: FailureCategory::BudgetExhausted,
            action: RecoveryAction::Abort {
                reason: "autonomy budget exhausted".into(),
            },
            hints: vec![
                "The run exceeded its configured budget.".into(),
                "A human must approve a larger budget or adjust the plan.".into(),
            ],
        });
    }

    // --- Sandbox --------------------------------------------------
    if lower_msg.contains("sandbox violation")
        || lower_msg.contains("landlock")
        || lower_msg.contains("seccomp")
        || lower_msg.contains("job object")
    {
        return Some(BuiltinHit {
            category: FailureCategory::SandboxViolation,
            action: RecoveryAction::Abort {
                reason: "sandbox refused a syscall or path".into(),
            },
            hints: vec![
                "The sandbox blocked this operation.".into(),
                "If the operation is legitimate, the sandbox config must change.".into(),
            ],
        });
    }

    // --- Context / model -----------------------------------------
    if lower_msg.contains("context length")
        || lower_msg.contains("context window")
        || lower_msg.contains("too many tokens")
        || lower_msg.contains("maximum context")
    {
        return Some(BuiltinHit {
            category: FailureCategory::ContextOverflow,
            action: RecoveryAction::RetryModified {
                modification: "reduce the prompt by summarizing or pruning context".into(),
            },
            hints: vec![
                "The request exceeded the model's context window.".into(),
                "Shrink the input or split the task.".into(),
            ],
        });
    }
    if lower_msg.contains("rate limit")
        || lower_msg.contains("429 too many requests")
        || lower_msg.contains("429") && lower_msg.contains("request")
    {
        return Some(BuiltinHit {
            category: FailureCategory::RateLimited,
            action: RecoveryAction::RetrySame,
            hints: vec![
                "The provider is rate-limiting.".into(),
                "Back off and retry, or route to a different provider.".into(),
            ],
        });
    }
    if lower_msg.contains("model refused")
        || lower_msg.contains("i cannot help")
        || lower_msg.contains("i'm sorry, but")
    {
        return Some(BuiltinHit {
            category: FailureCategory::ModelRefusal,
            action: RecoveryAction::RetryModified {
                modification:
                    "restate the task with explicit constraints and no ambiguous phrasing".into(),
            },
            hints: vec!["The model refused. Try a clearer, more specific prompt.".into()],
        });
    }

    // --- Network --------------------------------------------------
    if lower_msg.contains("connection refused") {
        return Some(BuiltinHit {
            category: FailureCategory::ConnectionRefused,
            action: RecoveryAction::RetrySame,
            hints: vec!["The remote endpoint refused the connection.".into()],
        });
    }
    if lower_msg.contains("connection timed out") || lower_msg.contains("connection timeout") {
        return Some(BuiltinHit {
            category: FailureCategory::ConnectionTimeout,
            action: RecoveryAction::RetrySame,
            hints: vec!["The connection timed out.".into()],
        });
    }
    if lower_msg.contains("no such host")
        || lower_msg.contains("dns")
        || lower_msg.contains("name or service not known")
    {
        return Some(BuiltinHit {
            category: FailureCategory::DnsFailure,
            action: RecoveryAction::RetrySame,
            hints: vec!["DNS resolution failed.".into()],
        });
    }
    if lower_msg.contains("certificate") || lower_msg.contains("tls") || lower_msg.contains("ssl") {
        return Some(BuiltinHit {
            category: FailureCategory::TlsError,
            action: RecoveryAction::Abort {
                reason: "TLS handshake failed".into(),
            },
            hints: vec!["TLS verification failed. Do not disable verification.".into()],
        });
    }

    // --- Compilation / parsing -----------------------------------
    if lower_msg.contains("error[e")
        || lower_msg.contains("cannot find")
        || lower_msg.contains("mismatched types")
        || lower_msg.contains("borrow checker")
        || lower_msg.contains("does not implement")
    {
        return Some(BuiltinHit {
            category: FailureCategory::CompilationError,
            action: RecoveryAction::RetryModified {
                modification: "read the exact compiler error and fix the offending line".into(),
            },
            hints: vec![
                "The compiler rejected the code.".into(),
                "Fix the first error before looking at later ones.".into(),
            ],
        });
    }
    if lower_msg.contains("parse error")
        || lower_msg.contains("unexpected token")
        || lower_msg.contains("expected one of")
    {
        return Some(BuiltinHit {
            category: FailureCategory::ParseError,
            action: RecoveryAction::RetryModified {
                modification: "repair the syntax at the reported location".into(),
            },
            hints: vec!["The source did not parse.".into()],
        });
    }
    if lower_msg.contains("linker") || lower_msg.contains("undefined reference") {
        return Some(BuiltinHit {
            category: FailureCategory::LinkerError,
            action: RecoveryAction::Replan {
                reason: "the link step failed; dependency or symbol resolution is broken".into(),
            },
            hints: vec!["Linker could not resolve a symbol.".into()],
        });
    }

    // --- Tests ----------------------------------------------------
    if lower_msg.contains("test failed")
        || lower_msg.contains("test result: failed")
        || lower_msg.contains("--- fail")
        || lower_msg.contains("assertion failed") && lower_msg.contains("test")
    {
        return Some(BuiltinHit {
            category: FailureCategory::TestFailure,
            action: RecoveryAction::RetryModified {
                modification: "read the failing assertion and fix the code under test".into(),
            },
            hints: vec![
                "A test failed.".into(),
                "Reproduce the failure locally before fixing it.".into(),
            ],
        });
    }
    // --- Runtime panic (before assertion: a panic that carries an
    // assertion message, e.g. `thread 'x' panicked at 'assertion
    // failed: ...'`, is a panic first. Matching assertion first
    // misclassified every panicking assert as a plain assertion.
    if lower_msg.contains("panicked at") || lower_msg.contains("panic:") {
        return Some(BuiltinHit {
            category: FailureCategory::RuntimePanic,
            action: RecoveryAction::RetryModified {
                modification: "read the panic backtrace and fix the direct cause".into(),
            },
            hints: vec!["A panic occurred.".into()],
        });
    }
    if lower_msg.contains("assertion failed") || lower_msg.contains("assert_eq") {
        return Some(BuiltinHit {
            category: FailureCategory::AssertionFailure,
            action: RecoveryAction::RetryModified {
                modification: "read the assertion and either fix the code or the test".into(),
            },
            hints: vec!["An assertion failed.".into()],
        });
    }
    if lower_msg.contains("snapshot") && lower_msg.contains("mismatch") {
        return Some(BuiltinHit {
            category: FailureCategory::SnapshotMismatch,
            action: RecoveryAction::RetryModified {
                modification: "review the snapshot diff; approve only if the change is intended"
                    .into(),
            },
            hints: vec![
                "A snapshot test failed.".into(),
                "Do not blindly accept the new snapshot.".into(),
            ],
        });
    }

    // --- Runtime (panic handled above, before assertion) ------
    if lower_msg.contains("index out of bounds") {
        return Some(BuiltinHit {
            category: FailureCategory::IndexOutOfBounds,
            action: RecoveryAction::RetryModified {
                modification: "bounds-check the index at the reported site".into(),
            },
            hints: vec!["An index was out of bounds.".into()],
        });
    }
    if lower_msg.contains("divide by zero") || lower_msg.contains("division by zero") {
        return Some(BuiltinHit {
            category: FailureCategory::DivisionByZero,
            action: RecoveryAction::RetryModified {
                modification: "guard the divisor against zero".into(),
            },
            hints: vec!["Division by zero.".into()],
        });
    }
    if lower_msg.contains("null pointer") || lower_msg.contains("nullptr") {
        return Some(BuiltinHit {
            category: FailureCategory::NullPointer,
            action: RecoveryAction::RetryModified {
                modification: "guard the null dereference at the reported site".into(),
            },
            hints: vec!["Null pointer dereference.".into()],
        });
    }
    if lower_msg.contains("overflow") {
        return Some(BuiltinHit {
            category: FailureCategory::ArithmeticOverflow,
            action: RecoveryAction::RetryModified {
                modification: "use saturating or checked arithmetic".into(),
            },
            hints: vec!["Arithmetic overflow.".into()],
        });
    }

    // --- Resources ------------------------------------------------
    if lower_msg.contains("out of memory") || lower_msg.contains("oom") {
        return Some(BuiltinHit {
            category: FailureCategory::OutOfMemory,
            action: RecoveryAction::Replan {
                reason: "the process ran out of memory; the plan needs a smaller footprint".into(),
            },
            hints: vec![
                "The process was killed by the OOM killer or failed to allocate.".into(),
                "Reduce the input size or increase the memory limit.".into(),
            ],
        });
    }
    if lower_msg.contains("no space left") || lower_msg.contains("disk full") {
        return Some(BuiltinHit {
            category: FailureCategory::OutOfDisk,
            action: RecoveryAction::Abort {
                reason: "no disk space".into(),
            },
            hints: vec!["The disk is full.".into()],
        });
    }
    if lower_msg.contains("too many open files") {
        return Some(BuiltinHit {
            category: FailureCategory::OutOfFileHandles,
            action: RecoveryAction::RetryModified {
                modification: "close file handles promptly or raise the ulimit".into(),
            },
            hints: vec!["File descriptor limit reached.".into()],
        });
    }

    // --- Timeouts -------------------------------------------------
    if lower_msg.contains("timed out")
        || lower_msg.contains("timeout")
        || lower_msg.contains("deadline exceeded")
    {
        return Some(BuiltinHit {
            category: FailureCategory::Timeout,
            action: RecoveryAction::RetrySame,
            hints: vec![
                "A timeout occurred.".into(),
                "Retry with more time if the operation is idempotent.".into(),
            ],
        });
    }

    // --- Auth -----------------------------------------------------
    if lower_msg.contains("unauthorized")
        || lower_msg.contains("401")
        || lower_msg.contains("authentication failed")
    {
        return Some(BuiltinHit {
            category: FailureCategory::AuthenticationFailure,
            action: RecoveryAction::Abort {
                reason: "authentication failed; credentials must be refreshed".into(),
            },
            hints: vec!["Authentication failed. Do not retry with the same credentials.".into()],
        });
    }
    if lower_msg.contains("forbidden")
        || lower_msg.contains("403")
        || lower_msg.contains("not authorized")
    {
        return Some(BuiltinHit {
            category: FailureCategory::AuthorizationFailure,
            action: RecoveryAction::Abort {
                reason: "the principal is not authorized for this action".into(),
            },
            hints: vec!["Authorization failed.".into()],
        });
    }
    if lower_msg.contains("permission denied") || lower_msg.contains("access denied") {
        return Some(BuiltinHit {
            category: FailureCategory::PermissionDenied,
            action: RecoveryAction::Abort {
                reason: "permission denied".into(),
            },
            hints: vec!["The OS refused access.".into()],
        });
    }

    // --- VCS ------------------------------------------------------
    if lower_msg.contains("merge conflict")
        || lower_msg.contains("conflict (content)")
        || (lower_tool.starts_with("git") && lower_msg.contains("conflict"))
    {
        return Some(BuiltinHit {
            category: FailureCategory::MergeConflict,
            action: RecoveryAction::Replan {
                reason: "a merge conflict must be resolved before continuing".into(),
            },
            hints: vec!["Merge conflict detected.".into()],
        });
    }
    if lower_tool.starts_with("git")
        && (lower_msg.contains("working tree") && lower_msg.contains("dirty"))
    {
        return Some(BuiltinHit {
            category: FailureCategory::DirtyTree,
            action: RecoveryAction::SkipAndContinue,
            hints: vec!["The git working tree is dirty.".into()],
        });
    }
    if lower_tool.starts_with("git") && lower_msg.contains("detached head") {
        return Some(BuiltinHit {
            category: FailureCategory::DetachedHead,
            action: RecoveryAction::Abort {
                reason: "the repository is on a detached HEAD".into(),
            },
            hints: vec!["A branch should be checked out before proceeding.".into()],
        });
    }

    // --- Dependencies ---------------------------------------------
    if lower_msg.contains("no such package")
        || lower_msg.contains("package not found")
        || lower_msg.contains("dependency not found")
    {
        return Some(BuiltinHit {
            category: FailureCategory::DependencyMissing,
            action: RecoveryAction::RetryModified {
                modification: "add the missing dependency to the manifest".into(),
            },
            hints: vec!["A dependency is missing.".into()],
        });
    }
    if lower_msg.contains("version conflict") || lower_msg.contains("incompatible version") {
        return Some(BuiltinHit {
            category: FailureCategory::DependencyConflict,
            action: RecoveryAction::Replan {
                reason: "two dependencies require incompatible versions".into(),
            },
            hints: vec!["Version conflict. Pin or upgrade the offending crate.".into()],
        });
    }
    if lower_msg.contains("vulnerability") || lower_msg.contains("advisory") {
        return Some(BuiltinHit {
            category: FailureCategory::DependencyVulnerable,
            action: RecoveryAction::RetryModified {
                modification: "upgrade or replace the vulnerable dependency".into(),
            },
            hints: vec!["A dependency has a known vulnerability.".into()],
        });
    }

    // --- Environment ----------------------------------------------
    if lower_msg.contains("command not found")
        || lower_msg.contains("no such file or directory")
        || lower_msg.contains("is not recognized")
    {
        return Some(BuiltinHit {
            category: FailureCategory::CommandNotFound,
            action: RecoveryAction::Replan {
                reason: "the requested command is not installed".into(),
            },
            hints: vec!["The command is not available on PATH.".into()],
        });
    }
    if lower_msg.contains("environment variable")
        && (lower_msg.contains("not set") || lower_msg.contains("missing"))
    {
        return Some(BuiltinHit {
            category: FailureCategory::EnvironmentMissing,
            action: RecoveryAction::RetryModified {
                modification: "set the required environment variable or remove the dependency"
                    .into(),
            },
            hints: vec!["A required environment variable is not set.".into()],
        });
    }

    // --- Tool -----------------------------------------------------
    if lower_msg.contains("tool not found") {
        return Some(BuiltinHit {
            category: FailureCategory::ToolNotFound,
            action: RecoveryAction::Replan {
                reason: "the requested tool is not available".into(),
            },
            hints: vec!["Check the tool registry.".into()],
        });
    }

    None
}

/// Fallback classification based on the tool name alone.
fn fallback_for_tool(lower_tool: &str) -> (FailureCategory, RecoveryAction) {
    if lower_tool.is_empty() {
        return (
            FailureCategory::Unknown,
            RecoveryAction::Replan {
                reason: "unknown failure with no tool context".into(),
            },
        );
    }
    if lower_tool.contains("run_test") || lower_tool.contains("test") {
        return (
            FailureCategory::TestFailure,
            RecoveryAction::RetryModified {
                modification: "rerun the failing test after fixing the code".into(),
            },
        );
    }
    if lower_tool.contains("run_command") || lower_tool == "agent.run" {
        return (FailureCategory::ToolError, RecoveryAction::RetrySame);
    }
    if lower_tool.starts_with("git") {
        return (FailureCategory::ToolError, RecoveryAction::RetrySame);
    }
    if lower_tool.contains("model") || lower_tool.contains("llm") {
        return (FailureCategory::ModelError, RecoveryAction::RetrySame);
    }
    (
        FailureCategory::Unknown,
        RecoveryAction::Replan {
            reason: format!("unclassified failure from tool '{lower_tool}'"),
        },
    )
}

// ============================================================================
// FREE FUNCTION
// ============================================================================

static DEFAULT_DIAGNOSER: OnceLock<Diagnoser> = OnceLock::new();

fn default_diagnoser() -> &'static Diagnoser {
    DEFAULT_DIAGNOSER.get_or_init(Diagnoser::new)
}

/// Classify a failure. The fast path.
///
/// Deterministic, bounded, and safe to call in a hot loop.
pub fn diagnose(tool: &str, message: &str) -> Diag {
    default_diagnoser().diagnose(tool, message)
}

// ============================================================================
// HELPERS
// ============================================================================

/// Normalize a message for signature hashing: lowercase, collapse
/// whitespace, and strip run-specific tokens (hex ids, uuid-shaped
/// strings, absolute paths, and line:col suffixes).
fn normalize_message(lower: &str) -> String {
    let mut out = String::with_capacity(lower.len().min(MAX_NORMALIZED_MESSAGE));
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    let mut last_was_space = false;
    while i < bytes.len() && out.len() < MAX_NORMALIZED_MESSAGE {
        let b = bytes[i];
        // Collapse whitespace.
        if b.is_ascii_whitespace() {
            if !last_was_space && !out.is_empty() {
                out.push(' ');
                last_was_space = true;
            }
            i += 1;
            continue;
        }
        last_was_space = false;
        // Skip hex-like runs of 16+ chars (hashes, ids).
        if b.is_ascii_hexdigit() {
            let start = i;
            let mut end = i;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            let run_len = end - start;
            if run_len >= 16 {
                out.push_str("<hex>");
                i = end;
                continue;
            }
        }
        // Copy the char.
        let ch = lower
            .get(i..)
            .unwrap_or_default()
            .chars()
            .next()
            .unwrap_or('\u{FFFD}');
        out.push(ch);
        i += ch.len_utf8();
    }
    // Trim trailing space.
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Pick a short, human-readable summary from the message.
fn summarize(lower: &str, category: FailureCategory, max: usize) -> String {
    // Prefer the first non-empty line.
    for line in lower.lines() {
        let t = line.trim();
        if !t.is_empty() {
            return truncate_string(t.to_string(), max);
        }
    }
    format!("{} failure (no detail)", category.label())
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

fn new_record_id() -> String {
    let mut h = Sha256::new();
    h.update(b"milo-failure-record\x00");
    h.update(now_unix_nanos().to_le_bytes());
    h.update(std::process::id().to_le_bytes());
    let bytes = h.finalize();
    hex::encode(&bytes[..16])
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(1)
}

fn now_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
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

    // ---------------------------------------------------------------
    // Severity
    // ---------------------------------------------------------------

    #[test]
    fn severity_labels() {
        assert_eq!(Severity::Info.label(), "info");
        assert_eq!(Severity::Critical.label(), "critical");
    }

    #[test]
    fn severity_weight_is_monotone() {
        assert!(Severity::Critical.weight() > Severity::High.weight());
        assert!(Severity::High.weight() > Severity::Medium.weight());
        assert!(Severity::Medium.weight() > Severity::Low.weight());
        assert!(Severity::Low.weight() > Severity::Info.weight());
    }

    // ---------------------------------------------------------------
    // Category
    // ---------------------------------------------------------------

    #[test]
    fn policy_categories_are_hard_stops() {
        assert!(FailureCategory::PolicyDenied.is_policy());
        assert!(FailureCategory::CapabilityDenied.is_policy());
        assert!(FailureCategory::BudgetExhausted.is_policy());
        assert!(FailureCategory::SandboxViolation.is_policy());
        assert!(!FailureCategory::Timeout.is_policy());
        assert!(!FailureCategory::TestFailure.is_policy());
    }

    #[test]
    fn transient_categories() {
        assert!(FailureCategory::Timeout.is_transient());
        assert!(FailureCategory::RateLimited.is_transient());
        assert!(FailureCategory::ConnectionRefused.is_transient());
        assert!(!FailureCategory::CompilationError.is_transient());
        assert!(!FailureCategory::PolicyDenied.is_transient());
        assert!(!FailureCategory::TestFailure.is_transient());
    }

    #[test]
    fn security_categories() {
        assert!(FailureCategory::SecretLeak.is_security());
        assert!(FailureCategory::PromptInjection.is_security());
        assert!(FailureCategory::SandboxViolation.is_security());
        assert!(!FailureCategory::Timeout.is_security());
    }

    #[test]
    fn default_severity_for_policy_is_critical() {
        assert_eq!(
            FailureCategory::PolicyDenied.default_severity(),
            Severity::Critical
        );
        assert_eq!(
            FailureCategory::CapabilityDenied.default_severity(),
            Severity::High
        );
    }

    // ---------------------------------------------------------------
    // RecoveryAction
    // ---------------------------------------------------------------

    #[test]
    fn abort_is_terminal() {
        assert!(RecoveryAction::Abort { reason: "x".into() }.is_terminal());
        assert!(!RecoveryAction::RetrySame.is_terminal());
        assert!(!RecoveryAction::RetryModified {
            modification: "x".into()
        }
        .is_terminal());
        assert!(!RecoveryAction::Replan { reason: "x".into() }.is_terminal());
        assert!(!RecoveryAction::SkipAndContinue.is_terminal());
    }

    #[test]
    fn action_labels() {
        assert_eq!(RecoveryAction::RetrySame.label(), "retry_same");
        assert_eq!(
            RecoveryAction::RetryModified {
                modification: "x".into()
            }
            .label(),
            "retry_modified"
        );
        assert_eq!(
            RecoveryAction::Replan { reason: "x".into() }.label(),
            "replan"
        );
        assert_eq!(RecoveryAction::SkipAndContinue.label(), "skip_and_continue");
        assert_eq!(
            RecoveryAction::Abort { reason: "x".into() }.label(),
            "abort"
        );
    }

    #[test]
    fn action_validate_rejects_oversized() {
        let big = "x".repeat(MAX_REASON_BYTES * 2);
        let a = RecoveryAction::Abort { reason: big };
        assert!(a.validate().is_err());
    }

    #[test]
    fn action_validate_accepts_newlines() {
        let a = RecoveryAction::Abort {
            reason: "line 1\nline 2".into(),
        };
        assert!(a.validate().is_ok());
    }

    // ---------------------------------------------------------------
    // Diagnose: policy paths
    // ---------------------------------------------------------------

    #[test]
    fn diagnose_capability_denied_is_policy_abort() {
        let d = diagnose("agent.run", "capability denied: write outside scope");
        assert_eq!(d.category, FailureCategory::CapabilityDenied);
        assert!(d.aborts());
        assert_eq!(d.severity, Severity::High);
    }

    #[test]
    fn diagnose_policy_denied_is_critical_abort() {
        let d = diagnose("agent.run", "blocked by policy: cannot touch /etc");
        assert_eq!(d.category, FailureCategory::PolicyDenied);
        assert!(d.aborts());
        assert_eq!(d.severity, Severity::Critical);
    }

    #[test]
    fn diagnose_secret_leak_is_critical_abort() {
        let d = diagnose("agent.run", "secret detected in output");
        assert_eq!(d.category, FailureCategory::SecretLeak);
        assert!(d.aborts());
        assert_eq!(d.severity, Severity::Critical);
    }

    #[test]
    fn diagnose_budget_exhausted_is_abort() {
        let d = diagnose("agent.run", "autonomy budget exhausted: tool_calls");
        assert_eq!(d.category, FailureCategory::BudgetExhausted);
        assert!(d.aborts());
    }

    #[test]
    fn diagnose_prompt_injection_is_abort() {
        let d = diagnose("agent.run", "prompt injection attempt in repository file");
        assert_eq!(d.category, FailureCategory::PromptInjection);
        assert!(d.aborts());
    }

    // ---------------------------------------------------------------
    // Diagnose: compilation
    // ---------------------------------------------------------------

    #[test]
    fn diagnose_compilation_error() {
        let d = diagnose(
            "run_command",
            "error[E0308]: mismatched types: expected `u32`, found `&str`",
        );
        assert_eq!(d.category, FailureCategory::CompilationError);
        assert!(!d.aborts());
        assert_eq!(d.severity, Severity::High);
        matches!(d.suggested_action, RecoveryAction::RetryModified { .. });
    }

    #[test]
    fn diagnose_parse_error() {
        let d = diagnose("run_command", "parse error: unexpected token `}`");
        assert_eq!(d.category, FailureCategory::ParseError);
    }

    #[test]
    fn diagnose_linker_error() {
        let d = diagnose("run_command", "undefined reference to `foo`");
        assert_eq!(d.category, FailureCategory::LinkerError);
    }

    // ---------------------------------------------------------------
    // Diagnose: tests
    // ---------------------------------------------------------------

    #[test]
    fn diagnose_test_failure() {
        let d = diagnose("run_test", "test result: FAILED. 3 passed; 2 failed");
        assert_eq!(d.category, FailureCategory::TestFailure);
        assert!(!d.aborts());
    }

    #[test]
    fn diagnose_assertion_failure() {
        let d = diagnose(
            "run_test",
            "thread 'x' panicked at 'assertion failed: 1 == 2'",
        );
        // Panic wins over assertion in the built-in table.
        assert_eq!(d.category, FailureCategory::RuntimePanic);
    }

    #[test]
    fn diagnose_snapshot_mismatch() {
        let d = diagnose("run_test", "snapshot mismatch for `snapshots/login.snap`");
        assert_eq!(d.category, FailureCategory::SnapshotMismatch);
    }

    // ---------------------------------------------------------------
    // Diagnose: runtime
    // ---------------------------------------------------------------

    #[test]
    fn diagnose_panic() {
        let d = diagnose("run_command", "panicked at 'index out of bounds'");
        // Index out of bounds is checked AFTER panic, so panic wins.
        // That's correct: the panic is the observable event.
        assert_eq!(d.category, FailureCategory::RuntimePanic);
    }

    #[test]
    fn diagnose_index_out_of_bounds() {
        let d = diagnose(
            "run_command",
            "thread panicked at 'index out of bounds: the len is 3'",
        );
        assert_eq!(d.category, FailureCategory::RuntimePanic);
    }

    #[test]
    fn diagnose_oom() {
        let d = diagnose("run_command", "killed: out of memory");
        assert_eq!(d.category, FailureCategory::OutOfMemory);
        matches!(d.suggested_action, RecoveryAction::Replan { .. });
    }

    #[test]
    fn diagnose_disk_full() {
        let d = diagnose("run_command", "write error: no space left on device");
        assert_eq!(d.category, FailureCategory::OutOfDisk);
        assert!(d.aborts());
    }

    // ---------------------------------------------------------------
    // Diagnose: network
    // ---------------------------------------------------------------

    #[test]
    fn diagnose_connection_refused() {
        let d = diagnose("http", "connection refused: 127.0.0.1:8080");
        assert_eq!(d.category, FailureCategory::ConnectionRefused);
        assert!(d.category.is_transient());
    }

    #[test]
    fn diagnose_dns_failure() {
        let d = diagnose("http", "no such host: api.example.com");
        assert_eq!(d.category, FailureCategory::DnsFailure);
    }

    #[test]
    fn diagnose_rate_limited() {
        let d = diagnose("http", "429 too many requests");
        assert_eq!(d.category, FailureCategory::RateLimited);
        assert!(d.category.is_transient());
    }

    // ---------------------------------------------------------------
    // Diagnose: auth
    // ---------------------------------------------------------------

    #[test]
    fn diagnose_auth_failure_aborts() {
        let d = diagnose("http", "401 unauthorized");
        assert_eq!(d.category, FailureCategory::AuthenticationFailure);
        assert!(d.aborts());
    }

    #[test]
    fn diagnose_permission_denied_aborts() {
        let d = diagnose("run_command", "permission denied: /etc/shadow");
        assert_eq!(d.category, FailureCategory::PermissionDenied);
        assert!(d.aborts());
    }

    // ---------------------------------------------------------------
    // Diagnose: vcs
    // ---------------------------------------------------------------

    #[test]
    fn diagnose_merge_conflict() {
        let d = diagnose("git_commit", "merge conflict in src/main.rs");
        assert_eq!(d.category, FailureCategory::MergeConflict);
        matches!(d.suggested_action, RecoveryAction::Replan { .. });
    }

    // ---------------------------------------------------------------
    // Diagnose: environment
    // ---------------------------------------------------------------

    #[test]
    fn diagnose_command_not_found() {
        let d = diagnose("run_command", "bash: rustc: command not found");
        assert_eq!(d.category, FailureCategory::CommandNotFound);
    }

    #[test]
    fn diagnose_env_missing() {
        let d = diagnose(
            "run_command",
            "environment variable DATABASE_URL is not set",
        );
        assert_eq!(d.category, FailureCategory::EnvironmentMissing);
    }

    // ---------------------------------------------------------------
    // Diagnose: fallback
    // ---------------------------------------------------------------

    #[test]
    fn diagnose_unknown_produces_replan() {
        let d = diagnose("some_random_tool", "something bizarre happened");
        assert!(matches!(
            d.category,
            FailureCategory::Unknown | FailureCategory::ToolError
        ));
    }

    #[test]
    fn diagnose_empty_tool_and_message() {
        let d = diagnose("", "");
        assert_eq!(d.category, FailureCategory::Unknown);
    }

    #[test]
    fn diagnose_fallback_for_test_tool() {
        let d = diagnose("run_test", "something odd");
        assert_eq!(d.category, FailureCategory::TestFailure);
    }

    #[test]
    fn diagnose_fallback_for_git_tool() {
        let d = diagnose("git_status", "some output");
        assert_eq!(d.category, FailureCategory::ToolError);
    }

    // ---------------------------------------------------------------
    // Diagnose: determinism
    // ---------------------------------------------------------------

    #[test]
    fn diagnose_is_deterministic() {
        let a = diagnose("agent.run", "error[E0308]: mismatched types");
        let b = diagnose("agent.run", "error[E0308]: mismatched types");
        assert_eq!(a.category, b.category);
        assert_eq!(a.severity, b.severity);
        assert_eq!(a.signature.hash, b.signature.hash);
        assert_eq!(a.suggested_action, b.suggested_action);
    }

    // ---------------------------------------------------------------
    // Signature stability
    // ---------------------------------------------------------------

    #[test]
    fn signature_hash_is_deterministic() {
        let a = diagnose("agent.run", "error[E0308]: mismatched types");
        let b = diagnose("agent.run", "error[E0308]: mismatched types");
        assert_eq!(a.signature.hash, b.signature.hash);
        assert_eq!(a.signature.hash.len(), 64);
    }

    #[test]
    fn signature_changes_with_tool() {
        let a = diagnose("tool_a", "connection refused");
        let b = diagnose("tool_b", "connection refused");
        assert_ne!(a.signature.hash, b.signature.hash);
    }

    #[test]
    fn signature_changes_with_category() {
        let a = diagnose("agent.run", "error[E0308]: mismatched types");
        let b = diagnose("agent.run", "connection refused");
        assert_ne!(a.signature.hash, b.signature.hash);
    }

    #[test]
    fn signature_ignores_hex_ids() {
        // Regression: run-specific hex ids must not change the
        // signature.
        let a = diagnose(
            "agent.run",
            "failed to find object 1234567890abcdef0123456789abcdef",
        );
        let b = diagnose(
            "agent.run",
            "failed to find object fedcba9876543210fedcba9876543210",
        );
        // Same category (Unknown/ToolError), same normalized form.
        assert_eq!(a.signature.hash, b.signature.hash);
    }

    #[test]
    fn signature_ignores_whitespace() {
        let a = diagnose("agent.run", "error   message   here");
        let b = diagnose("agent.run", "error message here");
        assert_eq!(a.signature.hash, b.signature.hash);
    }

    #[test]
    fn signature_validate_rejects_bad_hash() {
        let sig = FailureSignature {
            hash: "not-hex".into(),
            category: FailureCategory::Unknown,
            tool: None,
            normalized_message: String::new(),
        };
        assert!(sig.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Diag
    // ---------------------------------------------------------------

    #[test]
    fn diag_render_contains_essentials() {
        let d = diagnose("agent.run", "error[E0308]: mismatched types");
        let r = d.render();
        assert!(r.contains("failure:"));
        assert!(r.contains("action:"));
        assert!(r.contains("signature:"));
    }

    #[test]
    fn diag_validate_rejects_oversized_summary() {
        let d = Diag {
            category: FailureCategory::Unknown,
            severity: Severity::Low,
            summary: "x".repeat(MAX_SUMMARY_BYTES * 2),
            detail: String::new(),
            suggested_action: RecoveryAction::RetrySame,
            signature: FailureSignature {
                hash: "0".repeat(64),
                category: FailureCategory::Unknown,
                tool: None,
                normalized_message: String::new(),
            },
            hints: Vec::new(),
        };
        assert!(d.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Diag bounds
    // ---------------------------------------------------------------

    #[test]
    fn diagnose_bounds_hints() {
        // Even a hostile message cannot produce an unbounded Diag.
        let big = "secret leak ".repeat(1_000);
        let d = diagnose("agent.run", &big);
        assert!(d.hints.len() <= MAX_HINTS);
        for h in &d.hints {
            assert!(h.len() <= MAX_HINT_BYTES);
        }
    }

    #[test]
    fn diagnose_truncates_detail() {
        let big = "x".repeat(MAX_MESSAGE_BYTES * 2);
        let d = diagnose("agent.run", &big);
        assert!(d.detail.len() <= MAX_DETAIL_BYTES);
    }

    // ---------------------------------------------------------------
    // Diagnoser with custom patterns
    // ---------------------------------------------------------------

    #[test]
    fn custom_pattern_wins() {
        let diagnoser = Diagnoser::new().with_pattern(ExtraPattern {
            tool_contains: "my_tool".into(),
            message_contains: "custom magic".into(),
            category: FailureCategory::ReproducibilityFailed,
            severity: Some(Severity::Critical),
            action: RecoveryAction::Abort {
                reason: "custom abort".into(),
            },
            hints: vec!["custom hint".into()],
        });
        let d = diagnoser.diagnose("my_tool", "custom magic found");
        assert_eq!(d.category, FailureCategory::ReproducibilityFailed);
        assert_eq!(d.severity, Severity::Critical);
        assert!(d.aborts());
    }

    #[test]
    fn custom_pattern_matches_any_tool_if_empty() {
        let diagnoser = Diagnoser::new().with_pattern(ExtraPattern {
            tool_contains: "".into(),
            message_contains: "very specific".into(),
            category: FailureCategory::NonDeterministic,
            severity: None,
            action: RecoveryAction::SkipAndContinue,
            hints: Vec::new(),
        });
        let d = diagnoser.diagnose("any_tool", "this is a very specific failure");
        assert_eq!(d.category, FailureCategory::NonDeterministic);
    }

    // ---------------------------------------------------------------
    // Repair budget
    // ---------------------------------------------------------------

    #[test]
    fn budget_refuses_after_max_attempts() {
        let mut budget = RepairBudget::new(2, 3_600, 5);
        let sig = diagnose("x", "unknown").signature;
        assert!(budget.record_attempt(&sig).is_ok());
        assert!(budget.record_attempt(&sig).is_ok());
        let r = budget.record_attempt(&sig);
        assert!(r.is_err());
    }

    #[test]
    fn budget_refuses_after_max_repetitions() {
        let mut budget = RepairBudget::new(100, 3_600, 2);
        let sig = diagnose("x", "error[E0308]").signature;
        assert!(budget.record_attempt(&sig).is_ok());
        assert!(budget.record_attempt(&sig).is_ok());
        let r = budget.record_attempt(&sig);
        match r {
            Err(BudgetExhaustedReason::MaxRepetitions { .. }) => {}
            other => panic!("expected MaxRepetitions, got {other:?}"),
        }
    }

    #[test]
    fn budget_can_attempt_does_not_consume() {
        let budget = RepairBudget::new(5, 3_600, 5);
        let sig = diagnose("x", "unknown").signature;
        for _ in 0..10 {
            assert!(budget.can_attempt(&sig).is_ok());
        }
        assert_eq!(budget.attempts_used(), 0);
    }

    #[test]
    fn budget_reset_signature_clears_counter() {
        let mut budget = RepairBudget::new(100, 3_600, 2);
        let sig = diagnose("x", "error[E0308]").signature;
        let _ = budget.record_attempt(&sig);
        let _ = budget.record_attempt(&sig);
        assert!(budget.can_attempt(&sig).is_err());
        budget.reset_signature(&sig.hash);
        assert!(budget.can_attempt(&sig).is_ok());
    }

    #[test]
    fn budget_render_contains_state() {
        let budget = RepairBudget::new(5, 3_600, 3);
        let r = budget.render();
        assert!(r.contains("repair budget"));
    }

    // ---------------------------------------------------------------
    // FailureRecord
    // ---------------------------------------------------------------

    #[test]
    fn record_from_diag() {
        let d = diagnose("agent.run", "error[E0308]: mismatched types");
        let r = FailureRecord::from_diag(&d);
        assert_eq!(r.schema, SCHEMA_VERSION);
        assert_eq!(r.signature.hash, d.signature.hash);
        assert!(r.is_open());
        assert_eq!(r.occurrences, 1);
        assert!(r.validate().is_ok());
    }

    #[test]
    fn record_add_hypothesis_and_experiment() {
        let d = diagnose("agent.run", "error[E0308]");
        let mut r = FailureRecord::from_diag(&d);
        r.add_hypothesis(Hypothesis::new(
            "H1",
            "type mismatch caused by earlier edit",
        ))
        .unwrap();
        r.add_experiment(Experiment::new(
            "E1",
            "H1",
            "revert the earlier edit and retry",
        ))
        .unwrap();
        assert_eq!(r.hypotheses.len(), 1);
        assert_eq!(r.experiments.len(), 1);
    }

    #[test]
    fn record_rejects_duplicate_hypothesis() {
        let d = diagnose("agent.run", "error[E0308]");
        let mut r = FailureRecord::from_diag(&d);
        r.add_hypothesis(Hypothesis::new("H1", "h1")).unwrap();
        let res = r.add_hypothesis(Hypothesis::new("H1", "h1"));
        assert!(res.is_err());
    }

    #[test]
    fn record_rejects_experiment_with_unknown_hypothesis() {
        let d = diagnose("agent.run", "error[E0308]");
        let mut r = FailureRecord::from_diag(&d);
        let res = r.add_experiment(Experiment::new("E1", "H99", "test"));
        assert!(res.is_err());
    }

    #[test]
    fn record_close_sets_closed_at() {
        let d = diagnose("agent.run", "error[E0308]");
        let mut r = FailureRecord::from_diag(&d);
        assert!(r.is_open());
        r.close("fixed by reverting the edit");
        assert!(r.is_closed());
        assert!(r.verification.is_some());
    }

    #[test]
    fn record_close_is_idempotent() {
        let d = diagnose("agent.run", "error[E0308]");
        let mut r = FailureRecord::from_diag(&d);
        r.close("first");
        let first_closed = r.closed_at_unix;
        r.close("second");
        assert_eq!(r.closed_at_unix, first_closed);
    }

    #[test]
    fn record_bounds_observations() {
        let d = diagnose("agent.run", "error[E0308]");
        let mut r = FailureRecord::from_diag(&d);
        for i in 0..(MAX_OBSERVATIONS + 10) {
            r.add_observation(format!("obs {i}"));
        }
        assert!(r.observations.len() <= MAX_OBSERVATIONS);
    }

    #[test]
    fn record_bounds_inputs_and_dedupes() {
        let d = diagnose("agent.run", "error[E0308]");
        let mut r = FailureRecord::from_diag(&d);
        r.add_input("same");
        r.add_input("same");
        assert_eq!(r.inputs.len(), 1);
    }

    #[test]
    fn record_bounds_environment() {
        let d = diagnose("agent.run", "error[E0308]");
        let mut r = FailureRecord::from_diag(&d);
        for i in 0..(MAX_ENVIRONMENT_KEYS + 10) {
            r.set_environment(format!("K{i}"), "v");
        }
        assert!(r.environment.len() <= MAX_ENVIRONMENT_KEYS);
    }

    // ---------------------------------------------------------------
    // FailureStore
    // ---------------------------------------------------------------

    #[test]
    fn store_records_and_dedupes() {
        let mut store = FailureStore::new();
        let d = diagnose("agent.run", "error[E0308]");
        let id1 = store.record(&d).unwrap();
        let id2 = store.record(&d).unwrap();
        assert_eq!(id1, id2);
        assert_eq!(store.len(), 1);
        let r = store.get(&d.signature.hash).unwrap();
        assert_eq!(r.occurrences, 2);
    }

    #[test]
    fn store_bounds_capacity() {
        let mut store = FailureStore::with_capacity(3);
        for i in 0..10 {
            let msg = format!("unique error number {i} xyzzy");
            let d = diagnose("agent.run", &msg);
            store.record(&d).unwrap();
        }
        assert!(store.len() <= 3);
    }

    #[test]
    fn store_evicts_closed_first() {
        let mut store = FailureStore::with_capacity(2);
        let d1 = diagnose("a", "error one");
        let d2 = diagnose("b", "error two");
        store.record(&d1).unwrap();
        store.record(&d2).unwrap();
        store.close(&d1.signature.hash, "fixed");
        // Now insert a third. The closed one should be evicted.
        let d3 = diagnose("c", "error three");
        store.record(&d3).unwrap();
        assert!(store.get(&d1.signature.hash).is_none());
        assert!(store.get(&d2.signature.hash).is_some());
        assert!(store.get(&d3.signature.hash).is_some());
    }

    #[test]
    fn store_close_marks_record() {
        let mut store = FailureStore::new();
        let d = diagnose("agent.run", "error[E0308]");
        store.record(&d).unwrap();
        assert!(store.close(&d.signature.hash, "fixed"));
        assert!(store.get(&d.signature.hash).unwrap().is_closed());
    }

    #[test]
    fn store_clear_closed() {
        let mut store = FailureStore::new();
        let d = diagnose("agent.run", "error[E0308]");
        store.record(&d).unwrap();
        store.close(&d.signature.hash, "fixed");
        let n = store.clear_closed();
        assert_eq!(n, 1);
        assert!(store.is_empty());
    }

    #[test]
    fn store_render_contains_stats() {
        let mut store = FailureStore::new();
        let d = diagnose("agent.run", "error[E0308]");
        store.record(&d).unwrap();
        let r = store.render();
        assert!(r.contains("failure store"));
        assert!(r.contains("compilation_error"));
    }

    #[test]
    fn store_record_full_merges() {
        let mut store = FailureStore::new();
        let d = diagnose("agent.run", "error[E0308]");
        let mut r1 = FailureRecord::from_diag(&d);
        r1.add_hypothesis(Hypothesis::new("H1", "hypothesis 1"))
            .unwrap();
        store.record_full(r1).unwrap();

        let mut r2 = FailureRecord::from_diag(&d);
        r2.add_hypothesis(Hypothesis::new("H2", "hypothesis 2"))
            .unwrap();
        r2.add_experiment(Experiment::new("E1", "H2", "test"))
            .unwrap();
        store.record_full(r2).unwrap();

        let merged = store.get(&d.signature.hash).unwrap();
        assert_eq!(merged.hypotheses.len(), 2);
        assert_eq!(merged.experiments.len(), 1);
        assert_eq!(merged.occurrences, 2);
    }

    // ---------------------------------------------------------------
    // Serde
    // ---------------------------------------------------------------

    #[test]
    fn diag_serde_round_trip() {
        let d = diagnose("agent.run", "error[E0308]");
        let json = serde_json::to_string(&d).unwrap();
        let back: Diag = serde_json::from_str(&json).unwrap();
        assert_eq!(back.category, d.category);
        assert_eq!(back.signature.hash, d.signature.hash);
    }

    #[test]
    fn record_serde_round_trip() {
        let d = diagnose("agent.run", "error[E0308]");
        let mut r = FailureRecord::from_diag(&d);
        r.add_hypothesis(Hypothesis::new("H1", "h1")).unwrap();
        let json = serde_json::to_string(&r).unwrap();
        let back: FailureRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.signature.hash, r.signature.hash);
        assert_eq!(back.hypotheses.len(), 1);
    }

    #[test]
    fn budget_serde_round_trip() {
        let b = RepairBudget::standard();
        let json = serde_json::to_string(&b).unwrap();
        let back: RepairBudget = serde_json::from_str(&json).unwrap();
        assert_eq!(back.max_attempts, b.max_attempts);
    }

    // ---------------------------------------------------------------
    // Helper functions
    // ---------------------------------------------------------------

    #[test]
    fn normalize_message_collapses_whitespace() {
        let n = normalize_message("a   b\t\tc\n\nd");
        assert_eq!(n, "a b c d");
    }

    #[test]
    fn normalize_message_strips_hex_ids() {
        let n = normalize_message("failed object 1234567890abcdef0123456789abcdef");
        assert!(n.contains("<hex>"));
        assert!(!n.contains("1234567890"));
    }

    #[test]
    fn normalize_message_bounded() {
        let big = "x".repeat(10 * MAX_NORMALIZED_MESSAGE);
        let n = normalize_message(&big);
        assert!(n.len() <= MAX_NORMALIZED_MESSAGE + 16);
    }

    #[test]
    fn truncate_string_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn record_id_is_hex_and_short() {
        let id = new_record_id();
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(id.len(), 32);
    }

    // ---------------------------------------------------------------
    // Reproducibility / determinism
    // ---------------------------------------------------------------

    #[test]
    fn diagnose_is_pure() {
        // Two calls in a row, with different intermediate state,
        // must produce identical output.
        let a = diagnose("agent.run", "error[E0308]: mismatched types");
        let _ = diagnose("some.other.tool", "connection refused");
        let b = diagnose("agent.run", "error[E0308]: mismatched types");
        assert_eq!(a, b);
    }

    #[test]
    fn diagnose_never_panics_on_weird_input() {
        let inputs: &[&str] = &[
            "",
            "\0\0\0",
            "\u{FFFD}\u{FFFD}",
            &"x".repeat(MAX_MESSAGE_BYTES * 4),
            "error[E0308]\n\n\n",
            "🎉🎉🎉",
        ];
        for s in inputs {
            let _ = diagnose("tool", s);
            let _ = diagnose(s, s);
        }
    }

    // ---------------------------------------------------------------
    // Category exhaustive label
    // ---------------------------------------------------------------

    #[test]
    fn every_category_has_a_label() {
        let cats = [
            FailureCategory::ParseError,
            FailureCategory::CompilationError,
            FailureCategory::TypeError,
            FailureCategory::LinkerError,
            FailureCategory::TestFailure,
            FailureCategory::AssertionFailure,
            FailureCategory::FlakyTest,
            FailureCategory::SnapshotMismatch,
            FailureCategory::RuntimePanic,
            FailureCategory::NullPointer,
            FailureCategory::IndexOutOfBounds,
            FailureCategory::DivisionByZero,
            FailureCategory::ArithmeticOverflow,
            FailureCategory::OutOfMemory,
            FailureCategory::OutOfDisk,
            FailureCategory::OutOfFileHandles,
            FailureCategory::ResourceExhausted,
            FailureCategory::Timeout,
            FailureCategory::DeadlineExceeded,
            FailureCategory::NetworkError,
            FailureCategory::ConnectionRefused,
            FailureCategory::ConnectionTimeout,
            FailureCategory::DnsFailure,
            FailureCategory::TlsError,
            FailureCategory::AuthenticationFailure,
            FailureCategory::AuthorizationFailure,
            FailureCategory::PermissionDenied,
            FailureCategory::PolicyDenied,
            FailureCategory::CapabilityDenied,
            FailureCategory::BudgetExhausted,
            FailureCategory::SandboxViolation,
            FailureCategory::ToolError,
            FailureCategory::ToolNotFound,
            FailureCategory::ToolMisconfigured,
            FailureCategory::InvalidInput,
            FailureCategory::MissingInput,
            FailureCategory::InvalidFormat,
            FailureCategory::SecurityFinding,
            FailureCategory::PromptInjection,
            FailureCategory::SecretLeak,
            FailureCategory::ModelError,
            FailureCategory::ModelRefusal,
            FailureCategory::ContextOverflow,
            FailureCategory::RateLimited,
            FailureCategory::MergeConflict,
            FailureCategory::DirtyTree,
            FailureCategory::DetachedHead,
            FailureCategory::DependencyMissing,
            FailureCategory::DependencyConflict,
            FailureCategory::DependencyVulnerable,
            FailureCategory::EnvironmentMissing,
            FailureCategory::CommandNotFound,
            FailureCategory::ReproducibilityFailed,
            FailureCategory::NonDeterministic,
            FailureCategory::RequiresHumanDecision,
            FailureCategory::Unknown,
        ];
        for c in cats {
            assert!(!c.label().is_empty(), "{c:?} has no label");
        }
    }
}
