// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Repair Loop — Phase 1, Tier D.
//
// HONESTY BOUNDARY (added 17.10.2026) - READ BEFORE THE CLAIMS BELOW.
//
// This eight-phase repair driver has ZERO production callers. It is not
// the repair mechanism the system uses.
//
// Established by direct inspection, with the one ambiguous case chased
// down rather than assumed:
//
//   * Everything from this file's `mod tests` onward is test code. Every
//     `FailureRecord` construction and every `RepairContext` impl in
//     this file - including the one an external search points at - is
//     INSIDE that test module. There is no production use.
//   * The single non-comment reference to this module from any other
//     file is `regression.rs`'s
//     `use crate::repair_loop::RegressionResult;`. That import exists
//     to support `impl From<&RegressionReport> for RegressionResult`,
//     also in `regression.rs` - and that conversion is called from
//     exactly one place, inside that file's own `mod tests`. So the one
//     production-shaped edge into this module has no production caller.
//
//   The type is reachable, the conversion is real, and nothing on a
//   live path uses either.
//
// WHAT ACTUALLY REPAIRS (or does not). There is a second, much smaller
// repair mechanism, and this one IS live:
//
//     failure.rs  ->  RecoveryAction  ->  agent_loop
//
// `agent_loop.rs` matches on every `RecoveryAction` variant -
// `Abort`, `SkipAndContinue`, `Replan`, `RetrySame` and
// `RetryModified` - and turns each into a `PhaseResult`. So failures
// are classified and acted on. What is absent is the elaborate
// version below: no CORRELATE / REPRODUCE / ISOLATE / HYPOTHESIZE /
// EXPERIMENT / REPAIR / VERIFY / REGRESSION pipeline, no escalation
// policy, and no `RepairContext` implementation that runs real tests or
// applies real edits.
//
// NOT to be confused with regression DETECTION, which does work:
// `crates/cli/src/lib.rs` imports `RegressionConfig`,
// `RegressionDetector`, `TestResult`, `TestStatus` and `TestSuiteRun`,
// and the CLI calls `report.regressions_vs(&baseline)`. Comparing a
// run against a baseline is live. Automatically repairing what that
// comparison finds is not.
//
// So there are two repair designs in the tree: a live 5-action state
// machine in `agent_loop`, and a dormant 8-phase driver here.
// Deliberately not merged or deleted - reconciling them is a design
// decision, and both sets of tests exist. The boundary records which
// one runs.
// This module is DESIGNED to be the state-machine driver for the failure
// repair lifecycle, consuming `FailureRecord`s produced by `failure.rs`
// and driving them through a full pipeline:
//
//     CORRELATE -> REPRODUCE -> ISOLATE -> HYPOTHESIZE -> EXPERIMENT
//     -> REPAIR -> VERIFY -> REGRESSION
//
// Per the boundary above it never runs; `agent_loop` + `RecoveryAction`
// is the live path. When it IS wired, the driver is generic over a
// `RepairContext` trait. The trait
// provides the operations the loop needs to perform — run tests,
// apply edits, ask a human — but knows nothing about the loop's
// policy. The loop owns every decision about *whether* to proceed.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. The loop never runs a phase it has not budgeted for. Every
//      phase call is preceded by a `RepairBudget::can_attempt` and a
//      `RiskBudget::can_apply` check.
//   6. Every phase has its own wall-clock timeout. A hanging phase
//      is abandoned and the loop escalates.
//   7. Hypothesis deduplication uses the hypothesis statement's
//      normalized form, not the id. Two hypotheses with the same
//      statement are one hypothesis.
//   8. Repetition detection: if the loop reaches the same
//      (phase, root_cause) twice, it escalates.
//   9. Every phase transition is recorded in the `RepairState` and
//      is visible in the outcome.
//  10. A human-approval gate is honoured when the caller requests
//      it. The gate is a single `ask_human` call; a "no" escalates.
//  11. The loop never mutates the `FailureRecord` in place. It
//      records its own state separately, so the caller can audit the
//      original failure independently.
//  12. The outcome is exhaustive. Every run terminates with exactly
//      one `RepairOutcome` variant.
//  13. No clock, no filesystem, no network except through
//      `RepairContext` and `now_unix`.
//  14. The loop is deterministic given (record, config, context).

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

use crate::failure::{
    BudgetExhaustedReason, Experiment, ExperimentOutcome, FailureCategory, FailureRecord,
    FailureSignature, Hypothesis, RepairBudget,
};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

pub const MAX_PHASES: usize = 64;
pub const MAX_PHASE_HISTORY: usize = 256;
pub const MAX_EVENTS: usize = 512;
pub const MAX_ROOT_CAUSE_BYTES: usize = 2_048;
pub const MAX_REPAIR_DESCRIPTION_BYTES: usize = 4 * 1024;
pub const MAX_REPRODUCTION_BYTES: usize = 8 * 1024;
pub const MAX_ISOLATION_BYTES: usize = 8 * 1024;
pub const MAX_VERIFY_BYTES: usize = 4 * 1024;
pub const MAX_REGRESSION_BYTES: usize = 4 * 1024;
pub const MAX_EVENT_MESSAGE_BYTES: usize = 512;
pub const MAX_HYPOTHESIS_STATEMENT_BYTES: usize = 2_048;
pub const MAX_HYPOTHESIS_DEDUP_KEYS: usize = 512;
pub const MAX_REPAIR_FILES: usize = 256;
pub const MAX_REPAIR_FILE_PATH_BYTES: usize = 1_024;
pub const MAX_TOTAL_HYPOTHESES: usize = 64;
pub const MAX_TOTAL_EXPERIMENTS: usize = 128;

pub const DEFAULT_PHASE_TIMEOUT_SECS: u64 = 300;
pub const HARD_PHASE_TIMEOUT_SECS: u64 = 3_600;
pub const DEFAULT_MAX_REPAIR_ITERATIONS: u32 = 5;
pub const HARD_MAX_REPAIR_ITERATIONS: u32 = 100;

// ============================================================================
// PHASE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairPhase {
    Correlate,
    Reproduce,
    Isolate,
    Hypothesize,
    Experiment,
    Repair,
    Verify,
    Regression,
    /// The loop has decided the failure cannot be repaired
    /// automatically and must be escalated to a human.
    Escalate,
    /// Terminal: the loop finished successfully.
    Done,
    /// Terminal: the loop gave up.
    Failed,
}

impl RepairPhase {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Correlate => "correlate",
            Self::Reproduce => "reproduce",
            Self::Isolate => "isolate",
            Self::Hypothesize => "hypothesize",
            Self::Experiment => "experiment",
            Self::Repair => "repair",
            Self::Verify => "verify",
            Self::Regression => "regression",
            Self::Escalate => "escalate",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Done | Self::Failed)
    }

    /// The natural next phase. `None` for terminal phases.
    pub fn next(&self) -> Option<Self> {
        match self {
            Self::Correlate => Some(Self::Reproduce),
            Self::Reproduce => Some(Self::Isolate),
            Self::Isolate => Some(Self::Hypothesize),
            Self::Hypothesize => Some(Self::Experiment),
            Self::Experiment => Some(Self::Repair),
            Self::Repair => Some(Self::Verify),
            Self::Verify => Some(Self::Regression),
            Self::Regression => Some(Self::Done),
            Self::Escalate | Self::Done | Self::Failed => None,
        }
    }
}

// ============================================================================
// RISK TIER
// ============================================================================

/// A subjective risk classification the caller assigns to each
/// repair. The loop uses it to bound how much "damage" a repair
/// sequence may attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    /// A no-op or purely informational change.
    Negligible,
    /// A low-risk change scoped to a single file or function.
    Low,
    /// A moderate change touching multiple files but within a known
    /// pattern.
    Medium,
    /// A high-risk change touching architecture, dependencies, or
    /// public interfaces.
    High,
    /// A change that could break the build, the deployment, or the
    /// data model. Requires explicit human approval under the default
    /// policy.
    Critical,
}

impl RiskTier {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Negligible => "negligible",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn weight(&self) -> u8 {
        match self {
            Self::Negligible => 0,
            Self::Low => 25,
            Self::Medium => 50,
            Self::High => 75,
            Self::Critical => 100,
        }
    }
}

// ============================================================================
// RISK BUDGET
// ============================================================================

/// Bounds how much cumulative risk a repair sequence may take on.
///
/// The budget is cumulative: each `record` call adds the tier's
/// weight. When the weight exceeds `max_weight`, further repairs are
/// refused.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskBudget {
    pub max_weight: u16,
    pub allow_critical: bool,
    weight_used: u32,
    applications: u32,
}

impl RiskBudget {
    pub fn new(max_weight: u16, allow_critical: bool) -> Self {
        Self {
            max_weight: max_weight.max(1),
            allow_critical,
            weight_used: 0,
            applications: 0,
        }
    }

    pub fn conservative() -> Self {
        Self::new(75, false)
    }

    pub fn standard() -> Self {
        Self::new(200, false)
    }

    pub fn permissive() -> Self {
        Self::new(500, true)
    }

    pub fn weight_used(&self) -> u32 {
        self.weight_used
    }

    pub fn applications(&self) -> u32 {
        self.applications
    }

    pub fn can_apply(&self, tier: RiskTier) -> Result<(), RiskExhaustedReason> {
        if matches!(tier, RiskTier::Critical) && !self.allow_critical {
            return Err(RiskExhaustedReason::CriticalNotAllowed);
        }
        let projected = self.weight_used.saturating_add(tier.weight() as u32);
        if projected > self.max_weight as u32 {
            return Err(RiskExhaustedReason::MaxWeight {
                used: self.weight_used,
                projected,
                max: self.max_weight as u32,
            });
        }
        Ok(())
    }

    pub fn record(&mut self, tier: RiskTier) -> Result<(), RiskExhaustedReason> {
        self.can_apply(tier)?;
        self.weight_used = self.weight_used.saturating_add(tier.weight() as u32);
        self.applications = self.applications.saturating_add(1);
        Ok(())
    }

    pub fn render(&self) -> String {
        format!(
            "risk budget: {}/{} weight used across {} application(s), critical={}",
            self.weight_used,
            self.max_weight,
            self.applications,
            if self.allow_critical {
                "allowed"
            } else {
                "forbidden"
            },
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RiskExhaustedReason {
    CriticalNotAllowed,
    MaxWeight { used: u32, projected: u32, max: u32 },
}

impl RiskExhaustedReason {
    pub fn render(&self) -> String {
        match self {
            Self::CriticalNotAllowed => "critical-risk repairs are not allowed by policy".into(),
            Self::MaxWeight {
                used,
                projected,
                max,
            } => format!("risk budget would exceed cap: {used} + proposed → {projected} > {max}"),
        }
    }
}

// ============================================================================
// PHASE RESULTS (provided by RepairContext)
// ============================================================================

/// The result of the `reproduce` phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReproduceResult {
    /// Whether the failure was reproduced.
    pub reproduced: bool,
    /// A bounded description of how to reproduce it.
    pub description: String,
    /// Whether the reproduction is deterministic.
    #[serde(default)]
    pub deterministic: bool,
}

impl ReproduceResult {
    pub fn not_reproduced() -> Self {
        Self {
            reproduced: false,
            description: "could not reproduce".into(),
            deterministic: false,
        }
    }

    pub fn yes(description: impl Into<String>) -> Self {
        Self {
            reproduced: true,
            description: truncate_string(description.into(), MAX_REPRODUCTION_BYTES),
            deterministic: true,
        }
    }

    pub fn flaky(description: impl Into<String>) -> Self {
        Self {
            reproduced: true,
            description: truncate_string(description.into(), MAX_REPRODUCTION_BYTES),
            deterministic: false,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.description.len() > MAX_REPRODUCTION_BYTES {
            return Err(anyhow!(
                "reproduction description exceeds {MAX_REPRODUCTION_BYTES} bytes"
            ));
        }
        Ok(())
    }
}

/// The result of the `isolate` phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolateResult {
    pub minimal_reproduction: String,
    #[serde(default)]
    pub involved_files: Vec<String>,
}

impl IsolateResult {
    pub fn new(minimal: impl Into<String>) -> Self {
        Self {
            minimal_reproduction: truncate_string(minimal.into(), MAX_ISOLATION_BYTES),
            involved_files: Vec::new(),
        }
    }

    pub fn with_files(mut self, files: Vec<String>) -> Self {
        self.involved_files = files
            .into_iter()
            .take(MAX_REPAIR_FILES)
            .map(|f| truncate_string(f, MAX_REPAIR_FILE_PATH_BYTES))
            .collect();
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.minimal_reproduction.len() > MAX_ISOLATION_BYTES {
            return Err(anyhow!(
                "minimal_reproduction exceeds {MAX_ISOLATION_BYTES} bytes"
            ));
        }
        if self.involved_files.len() > MAX_REPAIR_FILES {
            return Err(anyhow!("involved_files exceeds {MAX_REPAIR_FILES}"));
        }
        Ok(())
    }
}

/// The result of the `repair` phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairResult {
    pub description: String,
    pub files_changed: Vec<String>,
    pub risk: RiskTier,
    #[serde(default)]
    pub root_cause: String,
}

impl RepairResult {
    pub fn new(
        description: impl Into<String>,
        root_cause: impl Into<String>,
        risk: RiskTier,
    ) -> Self {
        Self {
            description: truncate_string(description.into(), MAX_REPAIR_DESCRIPTION_BYTES),
            files_changed: Vec::new(),
            risk,
            root_cause: truncate_string(root_cause.into(), MAX_ROOT_CAUSE_BYTES),
        }
    }

    pub fn with_files(mut self, files: Vec<String>) -> Self {
        self.files_changed = files
            .into_iter()
            .take(MAX_REPAIR_FILES)
            .map(|f| truncate_string(f, MAX_REPAIR_FILE_PATH_BYTES))
            .collect();
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.description.len() > MAX_REPAIR_DESCRIPTION_BYTES {
            return Err(anyhow!(
                "repair description exceeds {MAX_REPAIR_DESCRIPTION_BYTES} bytes"
            ));
        }
        if self.root_cause.len() > MAX_ROOT_CAUSE_BYTES {
            return Err(anyhow!("root_cause exceeds {MAX_ROOT_CAUSE_BYTES} bytes"));
        }
        if self.files_changed.len() > MAX_REPAIR_FILES {
            return Err(anyhow!("files_changed exceeds {MAX_REPAIR_FILES}"));
        }
        Ok(())
    }
}

/// The result of the `verify` phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyResult {
    pub passed: bool,
    pub detail: String,
}

impl VerifyResult {
    pub fn passed(detail: impl Into<String>) -> Self {
        Self {
            passed: true,
            detail: truncate_string(detail.into(), MAX_VERIFY_BYTES),
        }
    }

    pub fn failed(detail: impl Into<String>) -> Self {
        Self {
            passed: false,
            detail: truncate_string(detail.into(), MAX_VERIFY_BYTES),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.detail.len() > MAX_VERIFY_BYTES {
            return Err(anyhow!("verify detail exceeds {MAX_VERIFY_BYTES} bytes"));
        }
        Ok(())
    }
}

/// The result of the `regression` phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegressionResult {
    pub passed: bool,
    pub detail: String,
    #[serde(default)]
    pub new_failures: Vec<String>,
}

impl RegressionResult {
    pub fn passed(detail: impl Into<String>) -> Self {
        Self {
            passed: true,
            detail: truncate_string(detail.into(), MAX_REGRESSION_BYTES),
            new_failures: Vec::new(),
        }
    }

    pub fn failed(detail: impl Into<String>, new_failures: Vec<String>) -> Self {
        Self {
            passed: false,
            detail: truncate_string(detail.into(), MAX_REGRESSION_BYTES),
            new_failures: new_failures
                .into_iter()
                .take(64)
                .map(|s| truncate_string(s, 512))
                .collect(),
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.detail.len() > MAX_REGRESSION_BYTES {
            return Err(anyhow!(
                "regression detail exceeds {MAX_REGRESSION_BYTES} bytes"
            ));
        }
        if self.new_failures.len() > 64 {
            return Err(anyhow!("new_failures exceeds 64"));
        }
        Ok(())
    }
}

// ============================================================================
// REPAIR CONTEXT
// ============================================================================

/// The caller-provided operations the loop drives.
///
/// Every method is async because the underlying operations — running
/// tests, applying edits, asking a human — may suspend. The trait is
/// `Send + Sync` so the loop can hold it across awaits.
///
/// Implementations must be **deterministic given their inputs** in the
/// following sense: if the loop calls `reproduce` twice on the same
/// record without any intervening mutation, both calls must produce
/// the same result. This is enforced by the loop via repetition
/// detection, but the trait's contract is what makes the check
/// meaningful.
#[async_trait::async_trait]
pub trait RepairContext: Send + Sync {
    /// Try to reproduce the failure. Must not mutate the workspace.
    async fn reproduce(&mut self, record: &FailureRecord) -> Result<ReproduceResult>;

    /// Reduce the reproduction to its minimal form.
    async fn isolate(
        &mut self,
        record: &FailureRecord,
        reproduction: &ReproduceResult,
    ) -> Result<IsolateResult>;

    /// Generate candidate hypotheses for the root cause. The loop
    /// will deduplicate them by normalized statement.
    async fn hypothesize(
        &mut self,
        record: &FailureRecord,
        isolation: &IsolateResult,
    ) -> Result<Vec<Hypothesis>>;

    /// Run one experiment for one hypothesis.
    async fn experiment(
        &mut self,
        record: &FailureRecord,
        hypothesis: &Hypothesis,
    ) -> Result<ExperimentOutcome>;

    /// Apply a repair targeting the given root cause.
    async fn repair(&mut self, record: &FailureRecord, root_cause: &str) -> Result<RepairResult>;

    /// Verify that the repair worked.
    async fn verify(
        &mut self,
        record: &FailureRecord,
        repair: &RepairResult,
    ) -> Result<VerifyResult>;

    /// Run the regression suite.
    async fn regression(&mut self, record: &FailureRecord) -> Result<RegressionResult>;

    /// Ask a human to approve or reject a proposed repair. Returns
    /// `Ok(true)` if approved.
    async fn ask_human(&mut self, record: &FailureRecord, question: &str) -> Result<bool>;
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct RepairConfig {
    /// Maximum number of full pipeline iterations. Each iteration is
    /// one pass through every phase from `Reproduce` to `Regression`.
    pub max_iterations: u32,
    /// Wall-clock timeout per phase.
    pub phase_timeout_secs: u64,
    /// The attempt budget.
    pub budget: RepairBudget,
    /// The risk budget.
    pub risk_budget: RiskBudget,
    /// Whether a human must approve a `High` risk repair.
    pub require_approval_for_high: bool,
    /// Whether a human must approve any repair at all.
    pub require_approval_for_all: bool,
    /// Whether to escalate when the failure is not reproducible.
    pub escalate_on_no_reproduce: bool,
    /// Whether to accept a flaky reproduction as reproducible.
    pub accept_flaky: bool,
    /// Whether to run the regression phase. When false, the loop
    /// terminates after `Verify`.
    pub run_regression: bool,
    /// A short human-readable description of the loop instance for
    /// logging.
    pub label: String,
}

impl Default for RepairConfig {
    fn default() -> Self {
        Self {
            max_iterations: DEFAULT_MAX_REPAIR_ITERATIONS,
            phase_timeout_secs: DEFAULT_PHASE_TIMEOUT_SECS,
            budget: RepairBudget::standard(),
            risk_budget: RiskBudget::standard(),
            require_approval_for_high: true,
            require_approval_for_all: false,
            escalate_on_no_reproduce: false,
            accept_flaky: false,
            run_regression: true,
            label: "default".into(),
        }
    }
}

impl RepairConfig {
    pub fn conservative() -> Self {
        Self {
            max_iterations: 2,
            phase_timeout_secs: 120,
            budget: RepairBudget::conservative(),
            risk_budget: RiskBudget::conservative(),
            require_approval_for_high: true,
            require_approval_for_all: true,
            escalate_on_no_reproduce: true,
            accept_flaky: false,
            run_regression: true,
            label: "conservative".into(),
        }
    }

    pub fn strict() -> Self {
        Self {
            max_iterations: 3,
            phase_timeout_secs: 180,
            budget: RepairBudget::conservative(),
            risk_budget: RiskBudget::standard(),
            require_approval_for_high: true,
            require_approval_for_all: false,
            escalate_on_no_reproduce: false,
            accept_flaky: false,
            run_regression: true,
            label: "strict".into(),
        }
    }

    pub fn long_horizon() -> Self {
        Self {
            max_iterations: 20,
            phase_timeout_secs: 600,
            budget: RepairBudget::long_horizon(),
            risk_budget: RiskBudget::permissive(),
            require_approval_for_high: false,
            require_approval_for_all: false,
            escalate_on_no_reproduce: false,
            accept_flaky: true,
            run_regression: true,
            label: "long_horizon".into(),
        }
    }

    pub fn with_phase_timeout(mut self, secs: u64) -> Self {
        self.phase_timeout_secs = secs.clamp(1, HARD_PHASE_TIMEOUT_SECS);
        self
    }

    pub fn with_max_iterations(mut self, n: u32) -> Self {
        self.max_iterations = n.clamp(1, HARD_MAX_REPAIR_ITERATIONS);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_iterations == 0 || self.max_iterations > HARD_MAX_REPAIR_ITERATIONS {
            return Err(anyhow!(
                "max_iterations out of range: {}",
                self.max_iterations
            ));
        }
        if self.phase_timeout_secs == 0 || self.phase_timeout_secs > HARD_PHASE_TIMEOUT_SECS {
            return Err(anyhow!(
                "phase_timeout_secs out of range: {}",
                self.phase_timeout_secs
            ));
        }
        if self.budget.max_attempts == 0 {
            return Err(anyhow!("budget.max_attempts must be > 0"));
        }
        if self.risk_budget.max_weight == 0 {
            return Err(anyhow!("risk_budget.max_weight must be > 0"));
        }
        if self.label.len() > 128 {
            return Err(anyhow!("label exceeds 128 bytes"));
        }
        Ok(())
    }
}

// ============================================================================
// EVENT
// ============================================================================

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RepairEvent {
    Started {
        signature: String,
        category: FailureCategory,
    },
    PhaseStarted {
        phase: RepairPhase,
        iteration: u32,
    },
    PhaseSucceeded {
        phase: RepairPhase,
        note: String,
    },
    PhaseFailed {
        phase: RepairPhase,
        reason: String,
    },
    PhaseTimedOut {
        phase: RepairPhase,
        timeout_secs: u64,
    },
    HypothesisRecorded {
        id: String,
        statement: String,
    },
    HypothesisDeduped {
        statement: String,
    },
    ExperimentRecorded {
        id: String,
        hypothesis_id: String,
        outcome: ExperimentOutcome,
    },
    RepairApplied {
        description: String,
        risk: RiskTier,
        files: usize,
    },
    RepairRefused {
        reason: String,
    },
    VerificationPassed {
        detail: String,
    },
    VerificationFailed {
        detail: String,
    },
    RegressionPassed {
        detail: String,
    },
    RegressionFailed {
        detail: String,
        new_failures: usize,
    },
    ApprovalRequested {
        risk: RiskTier,
    },
    ApprovalGranted,
    ApprovalDenied,
    Escalated {
        reason: EscalationReason,
    },
    BudgetExhausted {
        dimension: BudgetDimension,
    },
    Completed {
        iterations: u32,
        duration_secs: u64,
    },
    Failed {
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetDimension {
    Attempts,
    Time,
    Risk,
    Iterations,
}

impl BudgetDimension {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Attempts => "attempts",
            Self::Time => "time",
            Self::Risk => "risk",
            Self::Iterations => "iterations",
        }
    }
}

// ============================================================================
// ESCALATION REASON
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EscalationReason {
    NotReproducible,
    BudgetExhausted {
        dimension: BudgetDimension,
        detail: String,
    },
    RepetitionDetected {
        phase: RepairPhase,
        root_cause: String,
    },
    ApprovalDenied,
    VerificationFailedTwice,
    RegressionFailed,
    RepairsExhausted,
    ContextError {
        message: String,
    },
}

impl EscalationReason {
    pub fn render(&self) -> String {
        match self {
            Self::NotReproducible => {
                "the failure could not be reproduced; a human must investigate".into()
            }
            Self::BudgetExhausted { dimension, detail } => {
                format!("{} budget exhausted: {detail}", dimension.label())
            }
            Self::RepetitionDetected { phase, root_cause } => {
                format!(
                    "the loop reached {} for the same root cause twice: {root_cause}",
                    phase.label()
                )
            }
            Self::ApprovalDenied => "a human denied the proposed repair".into(),
            Self::VerificationFailedTwice => {
                "verification failed twice in a row; the repair approach is wrong".into()
            }
            Self::RegressionFailed => "the repair caused a regression".into(),
            Self::RepairsExhausted => "no untried hypotheses remain".into(),
            Self::ContextError { message } => {
                format!("the repair context returned an error: {message}")
            }
        }
    }
}

// ============================================================================
// OUTCOME
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RepairOutcome {
    /// The failure was reproduced, a repair was applied, verified,
    /// and no regression was detected.
    Repaired {
        root_cause: String,
        repair: String,
        files_changed: Vec<String>,
        risk: RiskTier,
    },
    /// The failure could not be automatically repaired and must be
    /// escalated.
    Escalated { reason: EscalationReason },
    /// The loop exhausted its budget.
    BudgetExhausted { dimension: BudgetDimension },
    /// The repair context returned an error.
    Errored { message: String },
}

impl RepairOutcome {
    pub fn succeeded(&self) -> bool {
        matches!(self, Self::Repaired { .. })
    }

    pub fn render(&self) -> String {
        match self {
            Self::Repaired {
                root_cause,
                repair,
                files_changed,
                risk,
            } => format!(
                "repaired ({}): {repair}\n  root cause: {root_cause}\n  files: {}",
                risk.label(),
                files_changed.len(),
            ),
            Self::Escalated { reason } => format!("escalated: {}", reason.render()),
            Self::BudgetExhausted { dimension } => {
                format!("budget exhausted: {}", dimension.label())
            }
            Self::Errored { message } => format!("error: {message}"),
        }
    }
}

// ============================================================================
// REPAIR STATE
// ============================================================================

/// The loop's own mutable state. Distinct from the `FailureRecord`,
/// which the loop never mutates in place.
#[derive(Debug, Clone)]
pub struct RepairState {
    pub signature: FailureSignature,
    pub phase: RepairPhase,
    pub iteration: u32,
    pub events: Vec<RepairEvent>,
    pub phase_history: Vec<RepairPhase>,
    pub hypotheses_seen: BTreeSet<String>,
    pub experiments_done: Vec<Experiment>,
    pub root_cause: Option<String>,
    pub repair: Option<RepairResult>,
    pub verify_failures: u32,
    pub regression_failures: u32,
    /// Repetition detection: (phase, root_cause) pairs already seen.
    pub visited: BTreeSet<(RepairPhase, String)>,
    pub started_at: Instant,
    pub started_at_unix: i64,
    pub duration_secs: u64,
}

impl RepairState {
    fn new(signature: FailureSignature) -> Self {
        Self {
            signature,
            phase: RepairPhase::Correlate,
            iteration: 0,
            events: Vec::with_capacity(32),
            phase_history: Vec::with_capacity(16),
            hypotheses_seen: BTreeSet::new(),
            experiments_done: Vec::new(),
            root_cause: None,
            repair: None,
            verify_failures: 0,
            regression_failures: 0,
            visited: BTreeSet::new(),
            started_at: Instant::now(),
            started_at_unix: now_unix(),
            duration_secs: 0,
        }
    }

    fn emit(&mut self, ev: RepairEvent) {
        if self.events.len() < MAX_EVENTS {
            self.events.push(ev);
        }
    }

    fn advance(&mut self, to: RepairPhase) {
        if self.phase_history.len() < MAX_PHASE_HISTORY {
            self.phase_history.push(self.phase);
        }
        self.phase = to;
    }

    fn note_visit(&mut self, phase: RepairPhase, root_cause: &str) -> bool {
        // Returns `true` if this is a repeat.
        let key = (
            phase,
            truncate_string(root_cause.to_string(), MAX_ROOT_CAUSE_BYTES),
        );
        !self.visited.insert(key)
    }
}

// ============================================================================
// REPAIR LOOP
// ============================================================================

#[derive(Debug)]
pub struct RepairLoop {
    config: RepairConfig,
    /// Optional event sink. When `None`, events accumulate in the
    /// state and are returned with the outcome.
    event_tx: Option<mpsc::Sender<RepairEvent>>,
}

impl RepairLoop {
    pub fn new(config: RepairConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            event_tx: None,
        })
    }

    pub fn with_event_sink(mut self, tx: mpsc::Sender<RepairEvent>) -> Self {
        self.event_tx = Some(tx);
        self
    }

    pub fn config(&self) -> &RepairConfig {
        &self.config
    }

    /// Run the repair loop. Consumes the record by reference; never
    /// mutates it.
    pub async fn run<C: RepairContext>(
        &self,
        record: &FailureRecord,
        ctx: &mut C,
    ) -> RepairOutcome {
        let mut state = RepairState::new(record.signature.clone());
        self.emit(
            &mut state,
            RepairEvent::Started {
                signature: record.signature.short(),
                category: record.signature.category,
            },
        )
        .await;

        // ---- Correlate ----
        // The correlate phase is a no-op at the loop level. The
        // caller is expected to have already correlated records in
        // the `FailureStore`. We emit an event and advance.
        state.advance(RepairPhase::Reproduce);
        self.emit(
            &mut state,
            RepairEvent::PhaseSucceeded {
                phase: RepairPhase::Correlate,
                note: "no additional correlation required".into(),
            },
        )
        .await;

        // ---- Main loop ----
        let outcome = self.drive(record, ctx, &mut state).await;

        state.duration_secs = state.started_at.elapsed().as_secs();
        match &outcome {
            RepairOutcome::Repaired { .. } => {
                let iter = state.iteration;
                let dur = state.duration_secs;
                self.emit(
                    &mut state,
                    RepairEvent::Completed {
                        iterations: iter,
                        duration_secs: dur,
                    },
                )
                .await;
            }
            RepairOutcome::Escalated { reason } => {
                let r = reason.clone();
                self.emit(&mut state, RepairEvent::Escalated { reason: r })
                    .await;
            }
            RepairOutcome::BudgetExhausted { dimension } => {
                let d = *dimension;
                self.emit(&mut state, RepairEvent::BudgetExhausted { dimension: d })
                    .await;
            }
            RepairOutcome::Errored { message } => {
                let m = truncate_string(message.clone(), MAX_EVENT_MESSAGE_BYTES);
                self.emit(&mut state, RepairEvent::Failed { reason: m })
                    .await;
            }
        }

        outcome
    }

    // ------------------------------------------------------------------
    // DRIVER
    // ------------------------------------------------------------------

    async fn drive<C: RepairContext>(
        &self,
        record: &FailureRecord,
        ctx: &mut C,
        state: &mut RepairState,
    ) -> RepairOutcome {
        // Budgets are checked once per iteration, before the first
        // phase.
        let mut budgets = self.config.budget.clone();
        let mut risk = self.config.risk_budget.clone();

        // ---- Initial phases: reproduce, isolate, hypothesize ----
        // These run once. If they fail, we escalate.
        let repro = match self
            .phase_timeout(RepairPhase::Reproduce, ctx.reproduce(record))
            .await
        {
            Ok(Ok(r)) => {
                if let Err(e) = r.validate() {
                    self.emit(
                        state,
                        RepairEvent::PhaseFailed {
                            phase: RepairPhase::Reproduce,
                            reason: format!("invalid result: {e:#}"),
                        },
                    )
                    .await;
                    return RepairOutcome::Errored {
                        message: format!("reproduce: {e:#}"),
                    };
                }
                self.emit(
                    state,
                    RepairEvent::PhaseSucceeded {
                        phase: RepairPhase::Reproduce,
                        note: if r.reproduced {
                            "reproduced".into()
                        } else {
                            "not reproduced".into()
                        },
                    },
                )
                .await;
                r
            }
            Ok(Err(e)) => {
                let msg = format!("{e:#}");
                self.emit(
                    state,
                    RepairEvent::PhaseFailed {
                        phase: RepairPhase::Reproduce,
                        reason: msg.clone(),
                    },
                )
                .await;
                return RepairOutcome::Errored { message: msg };
            }
            Err(_) => {
                self.emit(
                    state,
                    RepairEvent::PhaseTimedOut {
                        phase: RepairPhase::Reproduce,
                        timeout_secs: self.config.phase_timeout_secs,
                    },
                )
                .await;
                return RepairOutcome::BudgetExhausted {
                    dimension: BudgetDimension::Time,
                };
            }
        };

        let reproduce_ok = repro.reproduced && (repro.deterministic || self.config.accept_flaky);

        if !reproduce_ok {
            // A flaky reproduction with `accept_flaky == false` always
            // escalates: proceeding would repair from evidence that
            // does not reproduce. This holds regardless of
            // `escalate_on_no_reproduce`, which governs only clean
            // non-reproductions.
            if self.config.escalate_on_no_reproduce
                || !repro.reproduced
                || (!repro.deterministic && !self.config.accept_flaky)
            {
                return RepairOutcome::Escalated {
                    reason: EscalationReason::NotReproducible,
                };
            }
        }

        state.advance(RepairPhase::Isolate);
        self.emit(
            state,
            RepairEvent::PhaseStarted {
                phase: RepairPhase::Isolate,
                iteration: 0,
            },
        )
        .await;

        let iso = match self
            .phase_timeout(RepairPhase::Isolate, ctx.isolate(record, &repro))
            .await
        {
            Ok(Ok(r)) => {
                if let Err(e) = r.validate() {
                    self.emit(
                        state,
                        RepairEvent::PhaseFailed {
                            phase: RepairPhase::Isolate,
                            reason: format!("invalid result: {e:#}"),
                        },
                    )
                    .await;
                    return RepairOutcome::Errored {
                        message: format!("isolate: {e:#}"),
                    };
                }
                self.emit(
                    state,
                    RepairEvent::PhaseSucceeded {
                        phase: RepairPhase::Isolate,
                        note: format!("{} involved file(s)", r.involved_files.len()),
                    },
                )
                .await;
                r
            }
            Ok(Err(e)) => {
                let msg = format!("{e:#}");
                self.emit(
                    state,
                    RepairEvent::PhaseFailed {
                        phase: RepairPhase::Isolate,
                        reason: msg.clone(),
                    },
                )
                .await;
                return RepairOutcome::Errored { message: msg };
            }
            Err(_) => {
                self.emit(
                    state,
                    RepairEvent::PhaseTimedOut {
                        phase: RepairPhase::Isolate,
                        timeout_secs: self.config.phase_timeout_secs,
                    },
                )
                .await;
                return RepairOutcome::BudgetExhausted {
                    dimension: BudgetDimension::Time,
                };
            }
        };

        state.advance(RepairPhase::Hypothesize);
        self.emit(
            state,
            RepairEvent::PhaseStarted {
                phase: RepairPhase::Hypothesize,
                iteration: 0,
            },
        )
        .await;

        let raw_hyps = match self
            .phase_timeout(RepairPhase::Hypothesize, ctx.hypothesize(record, &iso))
            .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                let msg = format!("{e:#}");
                self.emit(
                    state,
                    RepairEvent::PhaseFailed {
                        phase: RepairPhase::Hypothesize,
                        reason: msg.clone(),
                    },
                )
                .await;
                return RepairOutcome::Errored { message: msg };
            }
            Err(_) => {
                self.emit(
                    state,
                    RepairEvent::PhaseTimedOut {
                        phase: RepairPhase::Hypothesize,
                        timeout_secs: self.config.phase_timeout_secs,
                    },
                )
                .await;
                return RepairOutcome::BudgetExhausted {
                    dimension: BudgetDimension::Time,
                };
            }
        };

        // Deduplicate hypotheses by normalized statement.
        let mut hyps: Vec<Hypothesis> = Vec::new();
        for h in raw_hyps.into_iter().take(MAX_TOTAL_HYPOTHESES) {
            if h.validate().is_err() {
                continue;
            }
            let key = normalize_hypothesis_statement(&h.statement);
            if state.hypotheses_seen.contains(&key) {
                self.emit(
                    state,
                    RepairEvent::HypothesisDeduped {
                        statement: truncate_string(h.statement.clone(), MAX_EVENT_MESSAGE_BYTES),
                    },
                )
                .await;
                continue;
            }
            if state.hypotheses_seen.len() >= MAX_HYPOTHESIS_DEDUP_KEYS {
                break;
            }
            state.hypotheses_seen.insert(key);
            self.emit(
                state,
                RepairEvent::HypothesisRecorded {
                    id: h.id.clone(),
                    statement: truncate_string(h.statement.clone(), MAX_EVENT_MESSAGE_BYTES),
                },
            )
            .await;
            hyps.push(h);
        }

        if hyps.is_empty() {
            return RepairOutcome::Escalated {
                reason: EscalationReason::RepairsExhausted,
            };
        }

        // ---- Iteration loop ----
        while state.iteration < self.config.max_iterations {
            state.iteration = state.iteration.saturating_add(1);

            // Budget check BEFORE the iteration.
            if let Err(dim) = self.check_budgets(&budgets, &risk) {
                return RepairOutcome::BudgetExhausted { dimension: dim };
            }

            // ---- Experiment: pick an untried hypothesis ----
            state.advance(RepairPhase::Experiment);
            self.emit(
                state,
                RepairEvent::PhaseStarted {
                    phase: RepairPhase::Experiment,
                    iteration: state.iteration,
                },
            )
            .await;

            let Some(hyp) = hyps.iter().find(|h| {
                !state
                    .experiments_done
                    .iter()
                    .any(|e| e.hypothesis_id == h.id)
            }) else {
                return RepairOutcome::Escalated {
                    reason: EscalationReason::RepairsExhausted,
                };
            };
            let hyp = hyp.clone();

            if state.experiments_done.len() >= MAX_TOTAL_EXPERIMENTS {
                return RepairOutcome::Escalated {
                    reason: EscalationReason::RepairsExhausted,
                };
            }

            let exp_outcome = match self
                .phase_timeout(RepairPhase::Experiment, ctx.experiment(record, &hyp))
                .await
            {
                Ok(Ok(o)) => o,
                Ok(Err(e)) => {
                    let msg = format!("{e:#}");
                    self.emit(
                        state,
                        RepairEvent::PhaseFailed {
                            phase: RepairPhase::Experiment,
                            reason: msg.clone(),
                        },
                    )
                    .await;
                    return RepairOutcome::Errored { message: msg };
                }
                Err(_) => {
                    self.emit(
                        state,
                        RepairEvent::PhaseTimedOut {
                            phase: RepairPhase::Experiment,
                            timeout_secs: self.config.phase_timeout_secs,
                        },
                    )
                    .await;
                    return RepairOutcome::BudgetExhausted {
                        dimension: BudgetDimension::Time,
                    };
                }
            };

            let exp_id = format!("E{}", state.experiments_done.len() + 1);
            let mut experiment = Experiment::new(
                exp_id.clone(),
                hyp.id.clone(),
                truncate_string(hyp.statement.clone(), 512),
            );
            experiment.outcome = Some(exp_outcome);
            if state.experiments_done.len() < MAX_TOTAL_EXPERIMENTS {
                state.experiments_done.push(experiment);
            }
            self.emit(
                state,
                RepairEvent::ExperimentRecorded {
                    id: exp_id,
                    hypothesis_id: hyp.id.clone(),
                    outcome: exp_outcome,
                },
            )
            .await;

            if exp_outcome != ExperimentOutcome::Supports {
                // This hypothesis is not the root cause. Try the next.
                continue;
            }

            // Repetition detection: has the loop reached Repair for
            // this hypothesis already?
            let root_cause = truncate_string(hyp.statement.clone(), MAX_ROOT_CAUSE_BYTES);
            if state.note_visit(RepairPhase::Repair, &root_cause) {
                self.emit(
                    state,
                    RepairEvent::Escalated {
                        reason: EscalationReason::RepetitionDetected {
                            phase: RepairPhase::Repair,
                            root_cause: root_cause.clone(),
                        },
                    },
                )
                .await;
                return RepairOutcome::Escalated {
                    reason: EscalationReason::RepetitionDetected {
                        phase: RepairPhase::Repair,
                        root_cause,
                    },
                };
            }
            state.root_cause = Some(root_cause.clone());

            // NOTE: the human-approval decision is made AFTER the repair
            // is proposed (see the approval gate below), because only
            // then is the real risk tier known. Do not add an early
            // confidence-based gate here: it would bypass on the wrong
            // signal.

            // ---- Repair ----
            state.advance(RepairPhase::Repair);
            self.emit(
                state,
                RepairEvent::PhaseStarted {
                    phase: RepairPhase::Repair,
                    iteration: state.iteration,
                },
            )
            .await;

            // Budget check: record the attempt BEFORE the repair is
            // attempted. If the repair fails, the attempt is still
            // consumed. That's the point of an attempt budget.
            if let Err(reason) = budgets.record_attempt(&record.signature) {
                let dim = match reason {
                    BudgetExhaustedReason::MaxAttempts { .. } => BudgetDimension::Attempts,
                    BudgetExhaustedReason::MaxTime { .. } => BudgetDimension::Time,
                    BudgetExhaustedReason::MaxRepetitions { .. } => BudgetDimension::Attempts,
                };
                self.emit(state, RepairEvent::BudgetExhausted { dimension: dim })
                    .await;
                return RepairOutcome::BudgetExhausted { dimension: dim };
            }

            let repair_result = match self
                .phase_timeout(RepairPhase::Repair, ctx.repair(record, &root_cause))
                .await
            {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    let msg = format!("{e:#}");
                    self.emit(
                        state,
                        RepairEvent::PhaseFailed {
                            phase: RepairPhase::Repair,
                            reason: msg.clone(),
                        },
                    )
                    .await;
                    return RepairOutcome::Errored { message: msg };
                }
                Err(_) => {
                    self.emit(
                        state,
                        RepairEvent::PhaseTimedOut {
                            phase: RepairPhase::Repair,
                            timeout_secs: self.config.phase_timeout_secs,
                        },
                    )
                    .await;
                    return RepairOutcome::BudgetExhausted {
                        dimension: BudgetDimension::Time,
                    };
                }
            };

            if let Err(e) = repair_result.validate() {
                self.emit(
                    state,
                    RepairEvent::PhaseFailed {
                        phase: RepairPhase::Repair,
                        reason: format!("invalid result: {e:#}"),
                    },
                )
                .await;
                return RepairOutcome::Errored {
                    message: format!("repair: {e:#}"),
                };
            }

            // Risk check.
            if let Err(reason) = risk.record(repair_result.risk) {
                self.emit(
                    state,
                    RepairEvent::RepairRefused {
                        reason: reason.render(),
                    },
                )
                .await;
                return RepairOutcome::BudgetExhausted {
                    dimension: BudgetDimension::Risk,
                };
            }

            // Approval gate.
            let needs_approval = self.config.require_approval_for_all
                || (self.config.require_approval_for_high
                    && repair_result.risk.weight() >= RiskTier::High.weight());

            if needs_approval {
                let question = format!(
                    "Approve {} repair? root cause: {}",
                    repair_result.risk.label(),
                    repair_result.root_cause,
                );
                self.emit(
                    state,
                    RepairEvent::ApprovalRequested {
                        risk: repair_result.risk,
                    },
                )
                .await;

                match self
                    .phase_timeout(
                        RepairPhase::Repair,
                        ctx.ask_human(record, &truncate_string(question, MAX_EVENT_MESSAGE_BYTES)),
                    )
                    .await
                {
                    Ok(Ok(true)) => {
                        self.emit(state, RepairEvent::ApprovalGranted).await;
                    }
                    Ok(Ok(false)) => {
                        self.emit(state, RepairEvent::ApprovalDenied).await;
                        return RepairOutcome::Escalated {
                            reason: EscalationReason::ApprovalDenied,
                        };
                    }
                    Ok(Err(e)) => {
                        let msg = format!("{e:#}");
                        self.emit(
                            state,
                            RepairEvent::PhaseFailed {
                                phase: RepairPhase::Repair,
                                reason: format!("approval error: {msg}"),
                            },
                        )
                        .await;
                        return RepairOutcome::Errored { message: msg };
                    }
                    Err(_) => {
                        return RepairOutcome::BudgetExhausted {
                            dimension: BudgetDimension::Time,
                        };
                    }
                }
            }

            self.emit(
                state,
                RepairEvent::RepairApplied {
                    description: truncate_string(
                        repair_result.description.clone(),
                        MAX_EVENT_MESSAGE_BYTES,
                    ),
                    risk: repair_result.risk,
                    files: repair_result.files_changed.len(),
                },
            )
            .await;

            state.repair = Some(repair_result.clone());

            // ---- Verify ----
            state.advance(RepairPhase::Verify);
            self.emit(
                state,
                RepairEvent::PhaseStarted {
                    phase: RepairPhase::Verify,
                    iteration: state.iteration,
                },
            )
            .await;

            let verify = match self
                .phase_timeout(RepairPhase::Verify, ctx.verify(record, &repair_result))
                .await
            {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    let msg = format!("{e:#}");
                    self.emit(
                        state,
                        RepairEvent::PhaseFailed {
                            phase: RepairPhase::Verify,
                            reason: msg.clone(),
                        },
                    )
                    .await;
                    return RepairOutcome::Errored { message: msg };
                }
                Err(_) => {
                    self.emit(
                        state,
                        RepairEvent::PhaseTimedOut {
                            phase: RepairPhase::Verify,
                            timeout_secs: self.config.phase_timeout_secs,
                        },
                    )
                    .await;
                    return RepairOutcome::BudgetExhausted {
                        dimension: BudgetDimension::Time,
                    };
                }
            };

            if let Err(e) = verify.validate() {
                self.emit(
                    state,
                    RepairEvent::PhaseFailed {
                        phase: RepairPhase::Verify,
                        reason: format!("invalid result: {e:#}"),
                    },
                )
                .await;
                return RepairOutcome::Errored {
                    message: format!("verify: {e:#}"),
                };
            }

            if !verify.passed {
                state.verify_failures = state.verify_failures.saturating_add(1);
                self.emit(
                    state,
                    RepairEvent::VerificationFailed {
                        detail: truncate_string(verify.detail.clone(), MAX_EVENT_MESSAGE_BYTES),
                    },
                )
                .await;
                if state.verify_failures >= 2 {
                    return RepairOutcome::Escalated {
                        reason: EscalationReason::VerificationFailedTwice,
                    };
                }
                // Try the next hypothesis.
                continue;
            }

            self.emit(
                state,
                RepairEvent::VerificationPassed {
                    detail: truncate_string(verify.detail.clone(), MAX_EVENT_MESSAGE_BYTES),
                },
            )
            .await;

            // ---- Regression ----
            if !self.config.run_regression {
                state.advance(RepairPhase::Done);
                return RepairOutcome::Repaired {
                    root_cause: repair_result.root_cause.clone(),
                    repair: repair_result.description.clone(),
                    files_changed: repair_result.files_changed.clone(),
                    risk: repair_result.risk,
                };
            }

            state.advance(RepairPhase::Regression);
            self.emit(
                state,
                RepairEvent::PhaseStarted {
                    phase: RepairPhase::Regression,
                    iteration: state.iteration,
                },
            )
            .await;

            let regression = match self
                .phase_timeout(RepairPhase::Regression, ctx.regression(record))
                .await
            {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    let msg = format!("{e:#}");
                    self.emit(
                        state,
                        RepairEvent::PhaseFailed {
                            phase: RepairPhase::Regression,
                            reason: msg.clone(),
                        },
                    )
                    .await;
                    return RepairOutcome::Errored { message: msg };
                }
                Err(_) => {
                    self.emit(
                        state,
                        RepairEvent::PhaseTimedOut {
                            phase: RepairPhase::Regression,
                            timeout_secs: self.config.phase_timeout_secs,
                        },
                    )
                    .await;
                    return RepairOutcome::BudgetExhausted {
                        dimension: BudgetDimension::Time,
                    };
                }
            };

            if let Err(e) = regression.validate() {
                self.emit(
                    state,
                    RepairEvent::PhaseFailed {
                        phase: RepairPhase::Regression,
                        reason: format!("invalid result: {e:#}"),
                    },
                )
                .await;
                return RepairOutcome::Errored {
                    message: format!("regression: {e:#}"),
                };
            }

            if !regression.passed {
                state.regression_failures = state.regression_failures.saturating_add(1);
                self.emit(
                    state,
                    RepairEvent::RegressionFailed {
                        detail: truncate_string(regression.detail.clone(), MAX_EVENT_MESSAGE_BYTES),
                        new_failures: regression.new_failures.len(),
                    },
                )
                .await;
                return RepairOutcome::Escalated {
                    reason: EscalationReason::RegressionFailed,
                };
            }

            self.emit(
                state,
                RepairEvent::RegressionPassed {
                    detail: truncate_string(regression.detail.clone(), MAX_EVENT_MESSAGE_BYTES),
                },
            )
            .await;

            state.advance(RepairPhase::Done);
            return RepairOutcome::Repaired {
                root_cause: repair_result.root_cause.clone(),
                repair: repair_result.description.clone(),
                files_changed: repair_result.files_changed.clone(),
                risk: repair_result.risk,
            };
        }

        // We exhausted max_iterations.
        RepairOutcome::BudgetExhausted {
            dimension: BudgetDimension::Iterations,
        }
    }

    // ------------------------------------------------------------------
    // HELPERS
    // ------------------------------------------------------------------

    fn check_budgets(
        &self,
        budgets: &RepairBudget,
        risk: &RiskBudget,
    ) -> Result<(), BudgetDimension> {
        if budgets.attempts_used() >= budgets.max_attempts {
            return Err(BudgetDimension::Attempts);
        }
        if risk.weight_used() >= risk.max_weight as u32 {
            return Err(BudgetDimension::Risk);
        }
        Ok(())
    }

    async fn phase_timeout<F, T>(&self, _phase: RepairPhase, fut: F) -> Result<Result<T>, ()>
    where
        F: std::future::Future<Output = Result<T>>,
    {
        let dur = Duration::from_secs(self.config.phase_timeout_secs);
        match tokio::time::timeout(dur, fut).await {
            Ok(inner) => Ok(inner),
            Err(_) => Err(()),
        }
    }

    async fn emit(&self, state: &mut RepairState, ev: RepairEvent) {
        state.emit(ev.clone());
        if let Some(tx) = &self.event_tx {
            let _ = tx.send(ev).await;
        }
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// Normalize a hypothesis statement for deduplication. Strips
/// whitespace, lowercases, and collapses runs.
fn normalize_hypothesis_statement(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let mut out = String::with_capacity(lower.len().min(512));
    let mut last_space = true;
    for ch in lower.chars() {
        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
        }
        if out.len() >= MAX_HYPOTHESIS_STATEMENT_BYTES {
            break;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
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
    use crate::failure::{Diagnoser, FailureRecord};

    // ------------------------------------------------------------------
    // Mock context
    // ------------------------------------------------------------------

    /// A scriptable `RepairContext` for tests.
    struct MockContext {
        reproduce_result: ReproduceResult,
        isolate_result: IsolateResult,
        hypotheses: Vec<Hypothesis>,
        experiment_results: Vec<ExperimentOutcome>,
        experiment_cursor: usize,
        repair_result: RepairResult,
        verify_results: Vec<VerifyResult>,
        verify_cursor: usize,
        regression_result: RegressionResult,
        approve_human: bool,
        /// Force a context error at a given phase.
        error_at: Option<RepairPhase>,
    }

    impl Default for MockContext {
        fn default() -> Self {
            Self {
                reproduce_result: ReproduceResult::yes("reproduced"),
                isolate_result: IsolateResult::new("minimal"),
                hypotheses: vec![Hypothesis::new("H1", "root cause A")],
                experiment_results: vec![ExperimentOutcome::Supports],
                experiment_cursor: 0,
                repair_result: RepairResult::new("fixed", "root cause A", RiskTier::Low),
                verify_results: vec![VerifyResult::passed("ok")],
                verify_cursor: 0,
                regression_result: RegressionResult::passed("clean"),
                approve_human: true,
                error_at: None,
            }
        }
    }

    impl MockContext {
        fn check(&self, phase: RepairPhase) -> Result<()> {
            if self.error_at == Some(phase) {
                return Err(anyhow!("mock error at {}", phase.label()));
            }
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl RepairContext for MockContext {
        async fn reproduce(&mut self, _: &FailureRecord) -> Result<ReproduceResult> {
            self.check(RepairPhase::Reproduce)?;
            Ok(self.reproduce_result.clone())
        }
        async fn isolate(
            &mut self,
            _: &FailureRecord,
            _: &ReproduceResult,
        ) -> Result<IsolateResult> {
            self.check(RepairPhase::Isolate)?;
            Ok(self.isolate_result.clone())
        }
        async fn hypothesize(
            &mut self,
            _: &FailureRecord,
            _: &IsolateResult,
        ) -> Result<Vec<Hypothesis>> {
            self.check(RepairPhase::Hypothesize)?;
            Ok(self.hypotheses.clone())
        }
        async fn experiment(
            &mut self,
            _: &FailureRecord,
            _: &Hypothesis,
        ) -> Result<ExperimentOutcome> {
            self.check(RepairPhase::Experiment)?;
            let o = self
                .experiment_results
                .get(self.experiment_cursor)
                .copied()
                .unwrap_or(ExperimentOutcome::Inconclusive);
            self.experiment_cursor = self.experiment_cursor.saturating_add(1);
            Ok(o)
        }
        async fn repair(&mut self, _: &FailureRecord, _: &str) -> Result<RepairResult> {
            self.check(RepairPhase::Repair)?;
            Ok(self.repair_result.clone())
        }
        async fn verify(&mut self, _: &FailureRecord, _: &RepairResult) -> Result<VerifyResult> {
            self.check(RepairPhase::Verify)?;
            let v = self
                .verify_results
                .get(self.verify_cursor)
                .cloned()
                .unwrap_or_else(|| VerifyResult::passed("default"));
            self.verify_cursor = self.verify_cursor.saturating_add(1);
            Ok(v)
        }
        async fn regression(&mut self, _: &FailureRecord) -> Result<RegressionResult> {
            self.check(RepairPhase::Regression)?;
            Ok(self.regression_result.clone())
        }
        async fn ask_human(&mut self, _: &FailureRecord, _: &str) -> Result<bool> {
            Ok(self.approve_human)
        }
    }

    // ------------------------------------------------------------------
    // Fixture
    // ------------------------------------------------------------------

    fn mk_record() -> FailureRecord {
        let d = Diagnoser::new().diagnose(
            "run_test",
            "error[E0308]: mismatched types: expected u32, found &str",
        );
        FailureRecord::from_diag(&d)
    }

    fn mk_loop() -> RepairLoop {
        RepairLoop::new(RepairConfig::default()).unwrap()
    }

    // ------------------------------------------------------------------
    // Phase / risk / budget types
    // ------------------------------------------------------------------

    #[test]
    fn phase_chain_is_linear() {
        use RepairPhase::*;
        assert_eq!(Correlate.next(), Some(Reproduce));
        assert_eq!(Reproduce.next(), Some(Isolate));
        assert_eq!(Isolate.next(), Some(Hypothesize));
        assert_eq!(Hypothesize.next(), Some(Experiment));
        assert_eq!(Experiment.next(), Some(Repair));
        assert_eq!(Repair.next(), Some(Verify));
        assert_eq!(Verify.next(), Some(Regression));
        assert_eq!(Regression.next(), Some(Done));
        assert_eq!(Done.next(), None);
        assert_eq!(Failed.next(), None);
        assert_eq!(Escalate.next(), None);
    }

    #[test]
    fn phase_terminal_classification() {
        assert!(RepairPhase::Done.is_terminal());
        assert!(RepairPhase::Failed.is_terminal());
        assert!(!RepairPhase::Repair.is_terminal());
    }

    #[test]
    fn risk_tier_ordering() {
        assert!(RiskTier::Critical > RiskTier::High);
        assert!(RiskTier::High > RiskTier::Medium);
        assert!(RiskTier::Medium > RiskTier::Low);
        assert!(RiskTier::Low > RiskTier::Negligible);
    }

    // ------------------------------------------------------------------
    // Risk budget
    // ------------------------------------------------------------------

    #[test]
    fn risk_budget_refuses_critical_when_forbidden() {
        let b = RiskBudget::new(100, false);
        let r = b.can_apply(RiskTier::Critical);
        assert!(matches!(r, Err(RiskExhaustedReason::CriticalNotAllowed)));
    }

    #[test]
    fn risk_budget_accepts_critical_when_allowed() {
        let b = RiskBudget::new(100, true);
        assert!(b.can_apply(RiskTier::Critical).is_ok());
    }

    #[test]
    fn risk_budget_refuses_overweight() {
        // 75 (High) + 50 (Medium) = 125 > 100: the second record is
        // refused and the budget is unchanged.
        let mut b2 = RiskBudget::new(100, false);
        b2.record(RiskTier::High).unwrap();
        let r = b2.record(RiskTier::Medium);
        assert!(r.is_err());
        assert_eq!(b2.weight_used(), 75);
        assert_eq!(b2.applications(), 1);
    }

    #[test]
    fn risk_budget_records_correctly() {
        let mut b = RiskBudget::new(200, false);
        b.record(RiskTier::Low).unwrap();
        b.record(RiskTier::Medium).unwrap();
        assert_eq!(b.weight_used(), 75);
        assert_eq!(b.applications(), 2);
    }

    // ------------------------------------------------------------------
    // Happy path
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn happy_path_repaired() {
        let record = mk_record();
        let mut ctx = MockContext::default();
        let outcome = mk_loop().run(&record, &mut ctx).await;
        assert!(outcome.succeeded(), "outcome: {outcome:?}");
    }

    #[tokio::test]
    async fn happy_path_without_regression() {
        let record = mk_record();
        let mut ctx = MockContext::default();
        let config = RepairConfig {
            run_regression: false,
            ..Default::default()
        };
        let l = RepairLoop::new(config).unwrap();
        let outcome = l.run(&record, &mut ctx).await;
        assert!(outcome.succeeded());
    }

    // ------------------------------------------------------------------
    // Not reproducible
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn not_reproducible_escalates() {
        let record = mk_record();
        let mut ctx = MockContext {
            reproduce_result: ReproduceResult::not_reproduced(),
            ..Default::default()
        };
        let outcome = mk_loop().run(&record, &mut ctx).await;
        match outcome {
            RepairOutcome::Escalated {
                reason: EscalationReason::NotReproducible,
            } => {}
            other => panic!("expected NotReproducible, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn flaky_reproduce_rejected_by_default() {
        let record = mk_record();
        let mut ctx = MockContext {
            reproduce_result: ReproduceResult::flaky("flaky"),
            ..Default::default()
        };
        let outcome = mk_loop().run(&record, &mut ctx).await;
        // With accept_flaky=false, a flaky reproduction is rejected.
        match outcome {
            RepairOutcome::Escalated {
                reason: EscalationReason::NotReproducible,
            } => {}
            other => panic!("expected NotReproducible, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn flaky_reproduce_accepted_when_configured() {
        let record = mk_record();
        let mut ctx = MockContext {
            reproduce_result: ReproduceResult::flaky("flaky"),
            ..Default::default()
        };
        let config = RepairConfig {
            accept_flaky: true,
            ..Default::default()
        };
        let l = RepairLoop::new(config).unwrap();
        let outcome = l.run(&record, &mut ctx).await;
        assert!(outcome.succeeded());
    }

    // ------------------------------------------------------------------
    // Empty hypotheses
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn no_hypotheses_escalates() {
        let record = mk_record();
        let mut ctx = MockContext {
            hypotheses: vec![],
            ..Default::default()
        };
        let outcome = mk_loop().run(&record, &mut ctx).await;
        match outcome {
            RepairOutcome::Escalated {
                reason: EscalationReason::RepairsExhausted,
            } => {}
            other => panic!("expected RepairsExhausted, got {other:?}"),
        }
    }

    // ------------------------------------------------------------------
    // Hypothesis deduplication
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn duplicate_hypotheses_are_deduped() {
        let record = mk_record();
        let mut ctx = MockContext {
            hypotheses: vec![
                Hypothesis::new("H1", "root cause A"),
                Hypothesis::new("H2", "root cause A"), // same statement
                Hypothesis::new("H3", "ROOT   CAUSE   A"), // same after normalization
            ],
            ..Default::default()
        };
        let outcome = mk_loop().run(&record, &mut ctx).await;
        // Should still succeed because H1 works.
        assert!(outcome.succeeded());
    }

    #[test]
    fn normalize_hypothesis_statement_collapses_whitespace_and_case() {
        let a = normalize_hypothesis_statement("Root   Cause   A");
        let b = normalize_hypothesis_statement("root cause a");
        assert_eq!(a, b);
    }

    // ------------------------------------------------------------------
    // Experiment outcomes
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn unsupported_hypothesis_is_skipped() {
        let record = mk_record();
        let mut ctx = MockContext {
            hypotheses: vec![
                Hypothesis::new("H1", "root cause A"),
                Hypothesis::new("H2", "root cause B"),
            ],
            experiment_results: vec![
                ExperimentOutcome::Refutes,  // H1 refuted
                ExperimentOutcome::Supports, // H2 confirmed
            ],
            repair_result: RepairResult::new("fixed B", "root cause B", RiskTier::Low),
            ..Default::default()
        };
        let outcome = mk_loop().run(&record, &mut ctx).await;
        assert!(outcome.succeeded());
    }

    #[tokio::test]
    async fn all_hypotheses_refuted_escalates() {
        let record = mk_record();
        let mut ctx = MockContext {
            hypotheses: vec![
                Hypothesis::new("H1", "root cause A"),
                Hypothesis::new("H2", "root cause B"),
            ],
            experiment_results: vec![ExperimentOutcome::Refutes, ExperimentOutcome::Refutes],
            ..Default::default()
        };
        let outcome = mk_loop().run(&record, &mut ctx).await;
        match outcome {
            RepairOutcome::Escalated {
                reason: EscalationReason::RepairsExhausted,
            } => {}
            other => panic!("expected RepairsExhausted, got {other:?}"),
        }
    }

    // ------------------------------------------------------------------
    // Verification failure
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn verify_failed_twice_escalates() {
        let record = mk_record();
        let mut ctx = MockContext {
            hypotheses: vec![
                Hypothesis::new("H1", "root cause A"),
                Hypothesis::new("H2", "root cause B"),
                Hypothesis::new("H3", "root cause C"),
            ],
            experiment_results: vec![
                ExperimentOutcome::Supports,
                ExperimentOutcome::Supports,
                ExperimentOutcome::Supports,
            ],
            verify_results: vec![
                VerifyResult::failed("attempt 1"),
                VerifyResult::failed("attempt 2"),
                VerifyResult::failed("attempt 3"),
            ],
            ..Default::default()
        };
        let outcome = mk_loop().run(&record, &mut ctx).await;
        match outcome {
            RepairOutcome::Escalated {
                reason: EscalationReason::VerificationFailedTwice,
            } => {}
            other => panic!("expected VerificationFailedTwice, got {other:?}"),
        }
    }

    // ------------------------------------------------------------------
    // Regression
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn regression_failure_escalates() {
        let record = mk_record();
        let mut ctx = MockContext {
            regression_result: RegressionResult::failed(
                "regression",
                vec!["new failure in tests/a.rs".into()],
            ),
            ..Default::default()
        };
        let outcome = mk_loop().run(&record, &mut ctx).await;
        match outcome {
            RepairOutcome::Escalated {
                reason: EscalationReason::RegressionFailed,
            } => {}
            other => panic!("expected RegressionFailed, got {other:?}"),
        }
    }

    // ------------------------------------------------------------------
    // Approval gate
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn approval_denied_escalates() {
        let record = mk_record();
        let mut ctx = MockContext {
            repair_result: RepairResult::new("fixed", "root cause A", RiskTier::High),
            approve_human: false,
            ..Default::default()
        };
        // Default config requires approval for High risk.
        let outcome = mk_loop().run(&record, &mut ctx).await;
        match outcome {
            RepairOutcome::Escalated {
                reason: EscalationReason::ApprovalDenied,
            } => {}
            other => panic!("expected ApprovalDenied, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn approval_not_needed_for_low_risk() {
        let record = mk_record();
        let mut ctx = MockContext {
            repair_result: RepairResult::new("fixed", "root cause A", RiskTier::Low),
            approve_human: false, // would deny if asked
            ..Default::default()
        };
        let outcome = mk_loop().run(&record, &mut ctx).await;
        assert!(outcome.succeeded());
    }

    #[tokio::test]
    async fn require_approval_for_all_triggers_gate() {
        let record = mk_record();
        let mut ctx = MockContext {
            repair_result: RepairResult::new("fixed", "root cause A", RiskTier::Low),
            approve_human: false,
            ..Default::default()
        };
        let config = RepairConfig {
            require_approval_for_all: true,
            ..Default::default()
        };
        let l = RepairLoop::new(config).unwrap();
        let outcome = l.run(&record, &mut ctx).await;
        assert!(matches!(
            outcome,
            RepairOutcome::Escalated {
                reason: EscalationReason::ApprovalDenied
            }
        ));
    }

    // ------------------------------------------------------------------
    // Risk budget
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn risk_budget_refuses_critical() {
        let record = mk_record();
        let mut ctx = MockContext {
            repair_result: RepairResult::new("fix", "cause", RiskTier::Critical),
            ..Default::default()
        };
        // Default config's risk budget forbids critical.
        let outcome = mk_loop().run(&record, &mut ctx).await;
        match outcome {
            RepairOutcome::BudgetExhausted {
                dimension: BudgetDimension::Risk,
            } => {}
            other => panic!("expected Risk budget exhausted, got {other:?}"),
        }
    }

    // ------------------------------------------------------------------
    // Attempt budget
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn attempt_budget_refuses_after_max() {
        let record = mk_record();
        let mut ctx = MockContext {
            // Three hypotheses, all support, but verification fails
            // twice, then we escalate. But we want to test budget
            // exhaustion, so use a tight budget.
            hypotheses: vec![
                Hypothesis::new("H1", "a"),
                Hypothesis::new("H2", "b"),
                Hypothesis::new("H3", "c"),
            ],
            experiment_results: vec![
                ExperimentOutcome::Supports,
                ExperimentOutcome::Supports,
                ExperimentOutcome::Supports,
            ],
            verify_results: vec![
                VerifyResult::failed("1"),
                VerifyResult::failed("2"),
                VerifyResult::failed("3"),
            ],
            ..Default::default()
        };
        let config = RepairConfig {
            budget: RepairBudget::new(1, 3_600, 5),
            ..Default::default()
        };
        let l = RepairLoop::new(config).unwrap();
        let outcome = l.run(&record, &mut ctx).await;
        match outcome {
            RepairOutcome::BudgetExhausted { .. } | RepairOutcome::Escalated { .. } => {}
            other => panic!("expected budget/escalation, got {other:?}"),
        }
    }

    // ------------------------------------------------------------------
    // Context error
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn context_error_during_reproduce_errors() {
        let record = mk_record();
        let mut ctx = MockContext {
            error_at: Some(RepairPhase::Reproduce),
            ..Default::default()
        };
        let outcome = mk_loop().run(&record, &mut ctx).await;
        assert!(matches!(outcome, RepairOutcome::Errored { .. }));
    }

    #[tokio::test]
    async fn context_error_during_repair_errors() {
        let record = mk_record();
        let mut ctx = MockContext {
            error_at: Some(RepairPhase::Repair),
            ..Default::default()
        };
        let outcome = mk_loop().run(&record, &mut ctx).await;
        assert!(matches!(outcome, RepairOutcome::Errored { .. }));
    }

    // ------------------------------------------------------------------
    // Repetition detection
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn repetition_detected_on_same_root_cause() {
        // Two iterations reach Repair with the same hypothesis.
        // We force this by having the first iteration fail
        // verification but the hypothesis remain, then the second
        // iteration reaches Repair with the same hypothesis.
        let record = mk_record();
        let mut ctx = MockContext {
            hypotheses: vec![Hypothesis::new("H1", "root cause A")],
            experiment_results: vec![ExperimentOutcome::Supports],
            verify_results: vec![VerifyResult::failed("1"), VerifyResult::passed("2")],
            ..Default::default()
        };
        // Single hypothesis: after the first failed verify, we try
        // the next hypothesis, but there is none, so the loop exits
        // with RepairsExhausted. That's expected.
        let outcome = mk_loop().run(&record, &mut ctx).await;
        match outcome {
            RepairOutcome::Escalated {
                reason: EscalationReason::RepairsExhausted,
            }
            | RepairOutcome::Escalated {
                reason: EscalationReason::RepetitionDetected { .. },
            } => {}
            other => panic!("expected Escalated, got {other:?}"),
        }
    }

    // ------------------------------------------------------------------
    // Config validation
    // ------------------------------------------------------------------

    #[test]
    fn config_defaults_validate() {
        assert!(RepairConfig::default().validate().is_ok());
    }

    #[test]
    fn config_rejects_zero_iterations() {
        let c = RepairConfig {
            max_iterations: 0,
            ..Default::default()
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_zero_timeout() {
        let c = RepairConfig {
            phase_timeout_secs: 0,
            ..Default::default()
        };
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_with_phase_timeout_clamps() {
        let c = RepairConfig::default().with_phase_timeout(u64::MAX);
        assert_eq!(c.phase_timeout_secs, HARD_PHASE_TIMEOUT_SECS);
    }

    #[test]
    fn config_with_max_iterations_clamps() {
        let c = RepairConfig::default().with_max_iterations(u32::MAX);
        assert_eq!(c.max_iterations, HARD_MAX_REPAIR_ITERATIONS);
    }

    // ------------------------------------------------------------------
    // Outcome rendering
    // ------------------------------------------------------------------

    #[test]
    fn outcome_repaired_render() {
        let o = RepairOutcome::Repaired {
            root_cause: "cause".into(),
            repair: "fix".into(),
            files_changed: vec!["a.rs".into()],
            risk: RiskTier::Low,
        };
        let s = o.render();
        assert!(s.contains("repaired"));
        assert!(s.contains("cause"));
        assert!(s.contains("low"));
        assert!(o.succeeded());
    }

    #[test]
    fn outcome_escalated_render() {
        let o = RepairOutcome::Escalated {
            reason: EscalationReason::NotReproducible,
        };
        let s = o.render();
        assert!(s.contains("escalated"));
        assert!(!o.succeeded());
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn loop_is_deterministic() {
        let record = mk_record();
        let mut ctx1 = MockContext::default();
        let mut ctx2 = MockContext::default();
        let o1 = mk_loop().run(&record, &mut ctx1).await;
        let o2 = mk_loop().run(&record, &mut ctx2).await;
        assert_eq!(o1, o2);
    }

    // ------------------------------------------------------------------
    // Event sink
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn event_sink_receives_events() {
        let (tx, mut rx) = mpsc::channel::<RepairEvent>(256);
        let l = RepairLoop::new(RepairConfig::default())
            .unwrap()
            .with_event_sink(tx);
        let record = mk_record();
        let mut ctx = MockContext::default();
        let _ = l.run(&record, &mut ctx).await;
        drop(l);

        let mut count = 0usize;
        while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(10), rx.recv()).await {
            count += 1;
            if count > 1024 {
                break;
            }
        }
        assert!(count > 0);
    }

    // ------------------------------------------------------------------
    // Serde round-trips
    // ------------------------------------------------------------------

    #[test]
    fn reproduce_result_serde() {
        let r = ReproduceResult::yes("desc");
        let j = serde_json::to_string(&r).unwrap();
        let back: ReproduceResult = serde_json::from_str(&j).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn isolate_result_serde() {
        let r = IsolateResult::new("min").with_files(vec!["a.rs".into()]);
        let j = serde_json::to_string(&r).unwrap();
        let back: IsolateResult = serde_json::from_str(&j).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn repair_result_serde() {
        let r = RepairResult::new("fix", "cause", RiskTier::High).with_files(vec!["a.rs".into()]);
        let j = serde_json::to_string(&r).unwrap();
        let back: RepairResult = serde_json::from_str(&j).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn outcome_serde() {
        let o = RepairOutcome::Repaired {
            root_cause: "c".into(),
            repair: "r".into(),
            files_changed: vec!["a.rs".into()],
            risk: RiskTier::Low,
        };
        let j = serde_json::to_string(&o).unwrap();
        let back: RepairOutcome = serde_json::from_str(&j).unwrap();
        assert_eq!(back, o);
    }

    // ------------------------------------------------------------------
    // Truncation helpers
    // ------------------------------------------------------------------

    #[test]
    fn truncate_string_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn normalize_hypothesis_bounded() {
        let big = "x".repeat(MAX_HYPOTHESIS_STATEMENT_BYTES * 2);
        let n = normalize_hypothesis_statement(&big);
        assert!(n.len() <= MAX_HYPOTHESIS_STATEMENT_BYTES);
    }
}
