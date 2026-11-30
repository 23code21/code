// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Verification Engine — Phase 1, Tier E.
//
// The verification engine drives the six core correctness and
// security checks — build, test, lint, type-check, security scan,
// dependency audit — and records the outcome of each into the
// `EvidenceStore`. It is the bridge between "we ran some commands"
// and "here is the evidence that this workspace is a given level of
// good".
//
// The engine is generic over a `VerificationRunner` trait. The trait
// provides the operations the engine needs to perform — run a build,
// run tests, run a linter, etc. — and knows nothing about the
// engine's policy. The engine owns every decision about *which*
// checks to run, *in what order*, *with what timeout*, and *how the
// result is recorded*.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. The engine never trusts a runner's self-report. Every outcome
//      is normalized, bounded, and re-validated before it reaches the
//      evidence store.
//   6. Every check is wall-clock bounded. A hung runner cannot pin
//      the engine.
//   7. The engine records exactly one piece of evidence per check,
//      per subject. If a check is skipped, an `Info`-severity
//      evidence is recorded so the caller can see the omission.
//   8. A failing check does not stop the engine unless
//      `fail_fast` is set. All checks run to completion so the
//      caller sees the full picture.
//   9. The engine never mutates the workspace.
//  10. The engine is monotone in the evidence store: running more
//      checks can only add evidence, never remove it.
//  11. The report is deterministic given (config, runner, subject).
//  12. The engine never writes to the store with `Refutes` direction
//      unless the check actually failed.
//  13. Every bound is a named constant. There are no magic numbers.
//  14. **`NotRun` is a distinct status from `Skipped`.** A check
//      that did not run because the total deadline expired is
//      `NotRun`. A check that the runner explicitly skipped is
//      `Skipped`. The report counts them separately, and a
//      `required` `NotRun` blocks `passed` just as a `required`
//      failure does.
//  15. **A `required` `Skipped` blocks `passed`.** The design
//      contract says a required check must actually run and pass;
//      a `required` check the runner silently declined to run is a
//      defect in the runner, not a licence to pass. The previous
//      revision counted a required `Skipped` only in
//      `skipped_count` and computed `passed` from
//      `required_failures == 0 && !has_required_not_run()`, so a
//      runner that answered every required check with
//      `CheckOutcome::skipped(..)` produced a green report. The
//      fix computes `passed` directly from
//      `CheckResult::is_blocking()`, the single source of truth
//      for the "does this block?" decision.
//  16. **The report's aggregation is a closed sum and each counter
//      is recomputable from `results`.** `validate` checks both:
//      the five summable counters must total `results.len()`, and
//      each counter must equal the number of results that match
//      its predicate. A drift between the vector and the counters
//      is a defect in the engine, not in the runner.
//  17. **A malformed `content_hash` is dropped with a warning, not
//      silently.**
//  18. **A runner's self-report is normalized, not trusted.**
//
// PRODUCTION HARDENING (this revision — Pass 4):
//
//   * **FIXED (fail-open, critical): `passed` is now computed from
//     `CheckResult::is_blocking()`.** The previous revision used
//     `report.required_failures == 0 && !report.has_required_not_run()`.
//     That expression omitted the `required` + `Skipped` case: a
//     runner that answered a required check with
//     `CheckOutcome::skipped("runner does not support this check")`
//     produced a report with `passed == true`. The doc contract on
//     `CheckResult::is_blocking()` says a required `Skipped` blocks,
//     so the two disagreed. The fix routes the decision through
//     `is_blocking()`.
//
//   * **ADDED (observability): `required_skips` and
//     `optional_skips` counters.** The report now distinguishes
//     "N checks were skipped, of which M were required" from "N
//     checks were skipped, none required". Both are subsets of
//     `skipped_count`; the total is unchanged. The field is
//     `#[serde(default)]` for backward compatibility.
//
//   * **FIXED (aggregation drift, moderate): `validate()` now
//     recomputes every counter from `results`.** The previous
//     revision checked only the closed-sum invariant. A report
//     whose `required_failures` was 3 but whose `results` vector
//     contained only 1 required `Failed` entry would pass the sum
//     check while being internally inconsistent. The new checks
//     recompute each counter independently.
//
//   * **ADDED (regression tests):**
//     `required_skip_blocks_report`,
//     `optional_skip_does_not_block_report`,
//     `report_validate_recomputes_each_counter`,
//     `report_validate_rejects_drifted_required_failures`,
//     `report_validate_rejects_drifted_passed_count`,
//     `report_serde_backward_compat_without_required_skips`.
//
// All previous hardening preserved:
//
//   * `evidence_id` is populated on every path where an evidence
//     row is recorded.
//   * `CheckOutcome::validate` checks status / `failure_count`
//     consistency.
//   * `build_result` normalizes an inconsistent outcome before it
//     reaches the report.
//   * `not_run_result` uses `CheckStatus::NotRun`, not `Skipped`.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tracing::{debug, warn};

use crate::evidence::{
    ClaimKind, Evidence, EvidenceDirection, EvidenceKind, EvidenceStore, EvidenceStrength,
};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

pub const MAX_SUMMARY_BYTES: usize = 4 * 1024;
pub const MAX_EXCERPT_BYTES: usize = 8 * 1024;
pub const MAX_REFERENCE_BYTES: usize = 2_048;
pub const MAX_PRODUCER_BYTES: usize = 128;
pub const MAX_WARNING_BYTES: usize = 1_024;
pub const MAX_WARNINGS: usize = 64;
pub const MAX_CHECKS: usize = 32;
pub const MAX_RESULTS: usize = 64;
pub const DEFAULT_CHECK_TIMEOUT_SECS: u64 = 900;
pub const HARD_CHECK_TIMEOUT_SECS: u64 = 3_600;
pub const MIN_CHECK_TIMEOUT_SECS: u64 = 1;
pub const DEFAULT_TOTAL_TIMEOUT_SECS: u64 = 3_600;
pub const HARD_TOTAL_TIMEOUT_SECS: u64 = 86_400;
pub const MAX_RENDER_BYTES: usize = 128 * 1024;
pub const MAX_SUBJECT_BYTES: usize = 1_024;
pub const MAX_LABEL_BYTES: usize = 256;

// ============================================================================
// CHECK KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    Build,
    Test,
    Lint,
    TypeCheck,
    SecurityScan,
    DependencyAudit,
    LicenseScan,
    SecretScan,
    Invariants,
    Reproduction,
    Migration,
    Differential,
    Custom,
}

impl CheckKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Test => "test",
            Self::Lint => "lint",
            Self::TypeCheck => "type_check",
            Self::SecurityScan => "security_scan",
            Self::DependencyAudit => "dependency_audit",
            Self::LicenseScan => "license_scan",
            Self::SecretScan => "secret_scan",
            Self::Invariants => "invariants",
            Self::Reproduction => "reproduction",
            Self::Migration => "migration",
            Self::Differential => "differential",
            Self::Custom => "custom",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "build" | "compile" => Self::Build,
            "test" | "tests" => Self::Test,
            "lint" | "lints" => Self::Lint,
            "type_check" | "typecheck" | "types" => Self::TypeCheck,
            "security_scan" | "security" | "sec" => Self::SecurityScan,
            "dependency_audit" | "deps" => Self::DependencyAudit,
            "license_scan" | "license" | "licenses" => Self::LicenseScan,
            "secret_scan" | "secret" | "secrets" => Self::SecretScan,
            "invariants" => Self::Invariants,
            "reproduction" | "repro" => Self::Reproduction,
            "migration" | "migrate" | "migrations" => Self::Migration,
            "differential" | "diff" | "behaviour" | "behavior" => Self::Differential,
            _ => Self::Custom,
        }
    }

    pub fn claims(&self) -> &'static [ClaimKind] {
        match self {
            Self::Build => &[ClaimKind::Compiles],
            Self::Test => &[ClaimKind::TestsPass],
            Self::Lint => &[ClaimKind::LintsPass],
            Self::TypeCheck => &[ClaimKind::TypesCheck],
            Self::SecurityScan => &[ClaimKind::SecurityScanClean],
            Self::DependencyAudit => &[ClaimKind::DependenciesClean],
            Self::LicenseScan => &[ClaimKind::LicensesClean],
            Self::SecretScan => &[ClaimKind::NoSecretLeak],
            Self::Invariants => &[ClaimKind::InvariantsHold],
            Self::Reproduction => &[ClaimKind::Reproducible],
            Self::Migration => &[ClaimKind::TestsPass, ClaimKind::InvariantsHold],
            Self::Differential => &[ClaimKind::TestsPass, ClaimKind::InvariantsHold],
            Self::Custom => &[],
        }
    }

    pub fn evidence_strength(&self) -> EvidenceStrength {
        match self {
            Self::Build
            | Self::Test
            | Self::TypeCheck
            | Self::Invariants
            | Self::Reproduction
            | Self::Differential
            | Self::Migration => EvidenceStrength::Authoritative,
            Self::Lint
            | Self::SecurityScan
            | Self::DependencyAudit
            | Self::LicenseScan
            | Self::SecretScan => EvidenceStrength::Direct,
            Self::Custom => EvidenceStrength::Indirect,
        }
    }

    pub fn is_security_critical(&self) -> bool {
        matches!(
            self,
            Self::SecurityScan | Self::SecretScan | Self::DependencyAudit
        )
    }
}

// ============================================================================
// CHECK STATUS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// The check was not scheduled, or the phase deadline expired
    /// before it ran. Distinct from `Skipped`: a `NotRun` check
    /// produced no verdict, whereas a `Skipped` check produced a
    /// deliberate "not applicable".
    NotRun,
    /// The check ran and passed.
    Passed,
    /// The check ran and failed.
    Failed,
    /// The check errored before completing (the runner could not
    /// start the check, or it timed out).
    Errored,
    /// The check was skipped by policy.
    Skipped,
}

impl CheckStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::NotRun => "not_run",
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Errored => "errored",
            Self::Skipped => "skipped",
        }
    }

    pub fn is_success(&self) -> bool {
        matches!(self, Self::Passed)
    }

    pub fn is_terminal(&self) -> bool {
        !matches!(self, Self::NotRun)
    }

    /// Whether the status indicates the check did not produce a
    /// verdict.
    pub fn is_non_verdict(&self) -> bool {
        matches!(self, Self::NotRun | Self::Skipped)
    }

    /// Whether the check contributes *supporting* evidence.
    pub fn supports(&self) -> bool {
        matches!(self, Self::Passed)
    }

    /// Whether the check contributes *refuting* evidence.
    pub fn refutes(&self) -> bool {
        matches!(self, Self::Failed | Self::Errored)
    }
}

// ============================================================================
// CHECK OUTCOME (returned by the runner)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckOutcome {
    pub status: CheckStatus,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub excerpt: String,
    #[serde(default)]
    pub reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    #[serde(default)]
    pub failure_count: u32,
}

impl CheckOutcome {
    pub fn passed() -> Self {
        Self {
            status: CheckStatus::Passed,
            summary: "check passed".into(),
            excerpt: String::new(),
            reference: String::new(),
            content_hash: None,
            failure_count: 0,
        }
    }

    pub fn failed(summary: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Failed,
            summary: summary.into(),
            excerpt: String::new(),
            reference: String::new(),
            content_hash: None,
            failure_count: 1,
        }
    }

    pub fn errored(summary: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Errored,
            summary: summary.into(),
            excerpt: String::new(),
            reference: String::new(),
            content_hash: None,
            failure_count: 0,
        }
    }

    pub fn skipped(reason: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Skipped,
            summary: reason.into(),
            excerpt: String::new(),
            reference: String::new(),
            content_hash: None,
            failure_count: 0,
        }
    }

    pub fn not_run(reason: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::NotRun,
            summary: reason.into(),
            excerpt: String::new(),
            reference: String::new(),
            content_hash: None,
            failure_count: 0,
        }
    }

    pub fn with_reference(mut self, r: impl Into<String>) -> Self {
        self.reference = r.into();
        self
    }

    pub fn with_excerpt(mut self, e: impl Into<String>) -> Self {
        self.excerpt = e.into();
        self
    }

    pub fn with_content_hash(mut self, h: impl Into<String>) -> Self {
        self.content_hash = Some(h.into());
        self
    }

    pub fn with_failure_count(mut self, n: u32) -> Self {
        self.failure_count = n;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.summary.len() > MAX_SUMMARY_BYTES {
            return Err(anyhow!("check summary exceeds {MAX_SUMMARY_BYTES} bytes"));
        }
        if self.excerpt.len() > MAX_EXCERPT_BYTES {
            return Err(anyhow!("check excerpt exceeds {MAX_EXCERPT_BYTES} bytes"));
        }
        if self.reference.len() > MAX_REFERENCE_BYTES {
            return Err(anyhow!(
                "check reference exceeds {MAX_REFERENCE_BYTES} bytes"
            ));
        }
        if let Some(h) = &self.content_hash {
            if h.len() > 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(anyhow!("check content_hash must be <= 64 hex chars"));
            }
        }
        match self.status {
            CheckStatus::Passed if self.failure_count > 0 => {
                return Err(anyhow!(
                    "a Passed outcome must not carry a non-zero \
                     failure_count (got {})",
                    self.failure_count
                ));
            }
            CheckStatus::Failed if self.failure_count == 0 => {
                return Err(anyhow!(
                    "a Failed outcome must carry a non-zero failure_count"
                ));
            }
            CheckStatus::NotRun
            | CheckStatus::Passed
            | CheckStatus::Failed
            | CheckStatus::Errored
            | CheckStatus::Skipped => {}
        }
        Ok(())
    }
}

// ============================================================================
// VERIFICATION CHECK
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationCheck {
    pub kind: CheckKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default = "default_required")]
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

fn default_required() -> bool {
    true
}

impl VerificationCheck {
    pub fn new(kind: CheckKind) -> Self {
        Self {
            kind,
            scope: None,
            required: true,
            timeout_secs: None,
            label: None,
        }
    }

    pub fn optional(mut self) -> Self {
        self.required = false;
        self
    }

    pub fn with_scope(mut self, s: impl Into<String>) -> Self {
        self.scope = Some(truncate_string(s.into(), MAX_REFERENCE_BYTES));
        self
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = Some(secs.clamp(MIN_CHECK_TIMEOUT_SECS, HARD_CHECK_TIMEOUT_SECS));
        self
    }

    pub fn with_label(mut self, l: impl Into<String>) -> Self {
        self.label = Some(truncate_string(l.into(), MAX_LABEL_BYTES));
        self
    }

    pub fn display_label(&self) -> &str {
        self.label.as_deref().unwrap_or_else(|| self.kind.label())
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(s) = &self.scope {
            if s.len() > MAX_REFERENCE_BYTES {
                return Err(anyhow!("check scope exceeds {MAX_REFERENCE_BYTES} bytes"));
            }
            if s.chars().any(char::is_control) {
                return Err(anyhow!("check scope contains control characters"));
            }
        }
        if let Some(t) = self.timeout_secs {
            if !(MIN_CHECK_TIMEOUT_SECS..=HARD_CHECK_TIMEOUT_SECS).contains(&t) {
                return Err(anyhow!("check timeout_secs out of range: {t}"));
            }
        }
        if let Some(l) = &self.label {
            if l.len() > MAX_LABEL_BYTES {
                return Err(anyhow!("check label exceeds {MAX_LABEL_BYTES} bytes"));
            }
        }
        Ok(())
    }
}

// ============================================================================
// CHECK RESULT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckResult {
    pub kind: CheckKind,
    pub label: String,
    pub required: bool,
    pub status: CheckStatus,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_hash: Option<String>,
    pub failure_count: u32,
    pub duration_ms: u64,
    /// The evidence id assigned by the store, if any was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<u64>,
    #[serde(default)]
    pub reason: String,
}

impl CheckResult {
    pub fn is_success(&self) -> bool {
        self.status.is_success()
    }

    /// Whether this result blocks `report.passed`.
    ///
    /// **This is the single source of truth for the block
    /// decision.** `VerificationReport::run` and
    /// `VerificationReport::validate` both derive `passed` from
    /// this method, so the documentation here and the runtime
    /// behaviour cannot diverge.
    ///
    /// A required result blocks when it is not a success. This
    /// includes:
    ///   * `NotRun` — a check the engine did not run cannot
    ///     attest to anything;
    ///   * `Skipped` — a required check the runner declined to
    ///     run is a defect in the runner's contract, not a
    ///     licence to pass;
    ///   * `Failed` and `Errored` — trivially.
    ///
    /// An optional result never blocks, regardless of status.
    pub fn is_blocking(&self) -> bool {
        self.required && !self.status.is_success()
    }

    /// Whether the engine recorded at least one evidence row for
    /// this result. `true` on every pass and on every required
    /// failure; `false` on a `Custom` check (which maps to no
    /// claims), on a `Skipped` check when `record_skipped` is
    /// `false`, and on a `NotRun` check (which is never recorded).
    pub fn has_evidence(&self) -> bool {
        self.evidence_id.is_some()
    }

    pub fn render(&self) -> String {
        let marker = match self.status {
            CheckStatus::Passed => "✓",
            CheckStatus::Failed => "✗",
            CheckStatus::Errored => "!",
            CheckStatus::Skipped => "·",
            CheckStatus::NotRun => "-",
        };
        let ev = match self.evidence_id {
            Some(id) => format!(" ev={id}"),
            None => String::new(),
        };
        format!(
            "  {} {} [{}] {}{} ({}ms)",
            marker,
            self.label,
            if self.required {
                "required"
            } else {
                "optional"
            },
            self.status.label(),
            ev,
            self.duration_ms,
        )
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct VerificationConfig {
    pub subject: String,
    pub default_check_timeout_secs: u64,
    pub total_timeout_secs: u64,
    pub fail_fast: bool,
    pub record_skipped: bool,
    pub record_optional_failures: bool,
    pub producer: String,
    pub producer_trusted: bool,
    pub plan: Vec<VerificationCheck>,
}

impl Default for VerificationConfig {
    fn default() -> Self {
        Self {
            subject: "workspace".into(),
            default_check_timeout_secs: DEFAULT_CHECK_TIMEOUT_SECS,
            total_timeout_secs: DEFAULT_TOTAL_TIMEOUT_SECS,
            fail_fast: false,
            record_skipped: true,
            record_optional_failures: true,
            producer: "verification-engine".into(),
            producer_trusted: true,
            plan: Vec::new(),
        }
    }
}

impl VerificationConfig {
    pub fn default_plan() -> Vec<VerificationCheck> {
        vec![
            VerificationCheck::new(CheckKind::Build),
            VerificationCheck::new(CheckKind::Test),
            VerificationCheck::new(CheckKind::TypeCheck).optional(),
            VerificationCheck::new(CheckKind::Lint).optional(),
            VerificationCheck::new(CheckKind::SecurityScan),
            VerificationCheck::new(CheckKind::DependencyAudit),
            VerificationCheck::new(CheckKind::LicenseScan).optional(),
            VerificationCheck::new(CheckKind::SecretScan),
        ]
    }

    pub fn fast_plan() -> Vec<VerificationCheck> {
        vec![
            VerificationCheck::new(CheckKind::Build),
            VerificationCheck::new(CheckKind::Test),
        ]
    }

    pub fn paranoid_plan() -> Vec<VerificationCheck> {
        vec![
            VerificationCheck::new(CheckKind::Build),
            VerificationCheck::new(CheckKind::Test),
            VerificationCheck::new(CheckKind::TypeCheck),
            VerificationCheck::new(CheckKind::Lint),
            VerificationCheck::new(CheckKind::SecurityScan),
            VerificationCheck::new(CheckKind::DependencyAudit),
            VerificationCheck::new(CheckKind::LicenseScan),
            VerificationCheck::new(CheckKind::SecretScan),
            VerificationCheck::new(CheckKind::Invariants),
        ]
    }

    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        let s = subject.into();
        if !s.is_empty() && s.len() <= MAX_SUBJECT_BYTES {
            self.subject = s;
        }
        self
    }

    pub fn with_plan(mut self, plan: Vec<VerificationCheck>) -> Self {
        self.plan = plan.into_iter().take(MAX_CHECKS).collect();
        self
    }

    pub fn with_fail_fast(mut self, on: bool) -> Self {
        self.fail_fast = on;
        self
    }

    pub fn with_check_timeout(mut self, secs: u64) -> Self {
        self.default_check_timeout_secs =
            secs.clamp(MIN_CHECK_TIMEOUT_SECS, HARD_CHECK_TIMEOUT_SECS);
        self
    }

    pub fn with_total_timeout(mut self, secs: u64) -> Self {
        self.total_timeout_secs = secs.clamp(MIN_CHECK_TIMEOUT_SECS, HARD_TOTAL_TIMEOUT_SECS);
        self
    }

    pub fn with_producer(mut self, producer: impl Into<String>, trusted: bool) -> Self {
        self.producer = truncate_string(producer.into(), MAX_PRODUCER_BYTES);
        self.producer_trusted = trusted;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.subject.trim().is_empty() {
            return Err(anyhow!("verification subject is empty"));
        }
        if self.subject.len() > MAX_SUBJECT_BYTES {
            return Err(anyhow!(
                "verification subject exceeds {MAX_SUBJECT_BYTES} bytes"
            ));
        }
        if self.default_check_timeout_secs < MIN_CHECK_TIMEOUT_SECS
            || self.default_check_timeout_secs > HARD_CHECK_TIMEOUT_SECS
        {
            return Err(anyhow!(
                "default_check_timeout_secs out of range [{}, {}]: {}",
                MIN_CHECK_TIMEOUT_SECS,
                HARD_CHECK_TIMEOUT_SECS,
                self.default_check_timeout_secs,
            ));
        }
        if self.total_timeout_secs < MIN_CHECK_TIMEOUT_SECS
            || self.total_timeout_secs > HARD_TOTAL_TIMEOUT_SECS
        {
            return Err(anyhow!(
                "total_timeout_secs out of range [{}, {}]: {}",
                MIN_CHECK_TIMEOUT_SECS,
                HARD_TOTAL_TIMEOUT_SECS,
                self.total_timeout_secs,
            ));
        }
        if self.producer.len() > MAX_PRODUCER_BYTES {
            return Err(anyhow!("producer exceeds {MAX_PRODUCER_BYTES} bytes"));
        }
        if self.plan.len() > MAX_CHECKS {
            return Err(anyhow!(
                "plan has {} checks, cap is {MAX_CHECKS}",
                self.plan.len()
            ));
        }
        for c in &self.plan {
            c.validate()?;
        }
        Ok(())
    }
}

// ============================================================================
// VERIFICATION RUNNER TRAIT
// ============================================================================

#[async_trait::async_trait]
pub trait VerificationRunner: Send + Sync {
    async fn run_build(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let _ = scope;
        Ok(CheckOutcome::skipped("runner does not support build"))
    }

    async fn run_test(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let _ = scope;
        Ok(CheckOutcome::skipped("runner does not support tests"))
    }

    async fn run_lint(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let _ = scope;
        Ok(CheckOutcome::skipped("runner does not support lint"))
    }

    async fn run_type_check(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let _ = scope;
        Ok(CheckOutcome::skipped("runner does not support type check"))
    }

    async fn run_security_scan(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let _ = scope;
        Ok(CheckOutcome::skipped(
            "runner does not support security scan",
        ))
    }

    async fn run_dependency_audit(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let _ = scope;
        Ok(CheckOutcome::skipped(
            "runner does not support dependency audit",
        ))
    }

    async fn run_license_scan(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let _ = scope;
        Ok(CheckOutcome::skipped(
            "runner does not support license scan",
        ))
    }

    async fn run_secret_scan(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let _ = scope;
        Ok(CheckOutcome::skipped("runner does not support secret scan"))
    }

    async fn run_invariants(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let _ = scope;
        Ok(CheckOutcome::skipped("runner does not support invariants"))
    }

    async fn run_reproduction(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let _ = scope;
        Ok(CheckOutcome::skipped(
            "runner does not support reproduction",
        ))
    }

    async fn run_migration(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let _ = scope;
        Ok(CheckOutcome::skipped("runner does not support migration"))
    }

    async fn run_differential(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let _ = scope;
        Ok(CheckOutcome::skipped(
            "runner does not support differential",
        ))
    }

    async fn run_custom(&mut self, label: &str, scope: Option<&str>) -> Result<CheckOutcome> {
        let _ = (label, scope);
        Ok(CheckOutcome::skipped(
            "runner does not support custom checks",
        ))
    }
}

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationReport {
    pub schema: u32,
    pub subject: String,
    pub results: Vec<CheckResult>,
    pub warnings: Vec<String>,
    /// True when no result is `is_blocking()`.
    ///
    /// **This is derived, not stored-ad-hoc.** `run` computes it
    /// from `results.iter().any(|r| r.is_blocking())`, and
    /// `validate` re-derives it the same way. A caller that reads
    /// only this field is therefore guaranteed to see a value that
    /// matches the documented contract of `CheckResult::is_blocking`.
    pub passed: bool,
    pub required_failures: usize,
    pub optional_failures: usize,
    pub passed_count: usize,
    /// Total number of checks that were skipped (required or
    /// optional).
    pub skipped_count: usize,
    /// Number of *required* checks that were skipped. A subset of
    /// `skipped_count`. A required skipped check blocks `passed`.
    ///
    /// `#[serde(default)]` keeps backward compatibility with
    /// reports serialized before this field existed.
    #[serde(default)]
    pub required_skips: usize,
    /// Number of *optional* checks that were skipped. A subset of
    /// `skipped_count`.
    #[serde(default)]
    pub optional_skips: usize,
    /// Number of checks that were not run (because the phase
    /// deadline expired before they could start).
    ///
    /// Distinct from `skipped_count`: a `NotRun` check produced no
    /// verdict; a `Skipped` check produced a deliberate "not
    /// applicable". A `required` `NotRun` blocks `passed`.
    #[serde(default)]
    pub not_run_count: usize,
    pub duration_ms: u64,
    pub total_checks: usize,
    pub evaluated_at_unix: i64,
    pub timed_out: bool,
}

impl VerificationReport {
    pub fn new(subject: impl Into<String>) -> Self {
        Self {
            schema: SCHEMA_VERSION,
            subject: truncate_string(subject.into(), MAX_SUBJECT_BYTES),
            results: Vec::new(),
            warnings: Vec::new(),
            passed: false,
            required_failures: 0,
            optional_failures: 0,
            passed_count: 0,
            skipped_count: 0,
            required_skips: 0,
            optional_skips: 0,
            not_run_count: 0,
            duration_ms: 0,
            total_checks: 0,
            evaluated_at_unix: now_unix(),
            timed_out: false,
        }
    }

    pub fn passed(&self) -> bool {
        self.passed
    }

    pub fn kind_passed(&self, kind: CheckKind) -> bool {
        self.results
            .iter()
            .any(|r| r.kind == kind && r.is_success())
    }

    pub fn result(&self, kind: CheckKind) -> Option<&CheckResult> {
        self.results.iter().find(|r| r.kind == kind)
    }

    pub fn evidence_id(&self, kind: CheckKind) -> Option<u64> {
        self.result(kind).and_then(|r| r.evidence_id)
    }

    pub fn has_required_not_run(&self) -> bool {
        self.results
            .iter()
            .any(|r| r.required && r.status == CheckStatus::NotRun)
    }

    /// Whether any result is `is_blocking()`.
    pub fn has_blocking_result(&self) -> bool {
        self.results.iter().any(CheckResult::is_blocking)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "verification report schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.subject.len() > MAX_SUBJECT_BYTES {
            return Err(anyhow!(
                "verification subject exceeds {MAX_SUBJECT_BYTES} bytes"
            ));
        }
        if self.results.len() > MAX_RESULTS {
            return Err(anyhow!(
                "report has {} results, cap is {MAX_RESULTS}",
                self.results.len()
            ));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!(
                "report has {} warnings, cap is {MAX_WARNINGS}",
                self.warnings.len()
            ));
        }
        // **Recompute every counter from `results`.** A mismatch
        // between the vector and any aggregate is a defect in the
        // engine's aggregation, not in the runner. This catches
        // drift that the closed-sum check alone would miss (e.g.
        // a `required_failures` of 3 when only 1 result is a
        // required `Failed`).
        let expected_passed_count = self
            .results
            .iter()
            .filter(|r| r.status == CheckStatus::Passed)
            .count();
        let expected_required_failures = self
            .results
            .iter()
            .filter(|r| r.required && r.status.refutes())
            .count();
        let expected_optional_failures = self
            .results
            .iter()
            .filter(|r| !r.required && r.status.refutes())
            .count();
        let expected_skipped_count = self
            .results
            .iter()
            .filter(|r| r.status == CheckStatus::Skipped)
            .count();
        let expected_required_skips = self
            .results
            .iter()
            .filter(|r| r.required && r.status == CheckStatus::Skipped)
            .count();
        let expected_optional_skips = self
            .results
            .iter()
            .filter(|r| !r.required && r.status == CheckStatus::Skipped)
            .count();
        let expected_not_run_count = self
            .results
            .iter()
            .filter(|r| r.status == CheckStatus::NotRun)
            .count();

        if self.passed_count != expected_passed_count {
            return Err(anyhow!(
                "report passed_count={} but results contain {} passed",
                self.passed_count,
                expected_passed_count,
            ));
        }
        if self.required_failures != expected_required_failures {
            return Err(anyhow!(
                "report required_failures={} but results contain {} required failures",
                self.required_failures,
                expected_required_failures,
            ));
        }
        if self.optional_failures != expected_optional_failures {
            return Err(anyhow!(
                "report optional_failures={} but results contain {} optional failures",
                self.optional_failures,
                expected_optional_failures,
            ));
        }
        if self.skipped_count != expected_skipped_count {
            return Err(anyhow!(
                "report skipped_count={} but results contain {} skipped",
                self.skipped_count,
                expected_skipped_count,
            ));
        }
        if self.required_skips != expected_required_skips {
            return Err(anyhow!(
                "report required_skips={} but results contain {} required skips",
                self.required_skips,
                expected_required_skips,
            ));
        }
        if self.optional_skips != expected_optional_skips {
            return Err(anyhow!(
                "report optional_skips={} but results contain {} optional skips",
                self.optional_skips,
                expected_optional_skips,
            ));
        }
        if self.not_run_count != expected_not_run_count {
            return Err(anyhow!(
                "report not_run_count={} but results contain {} not_run",
                self.not_run_count,
                expected_not_run_count,
            ));
        }

        // **Closed-sum invariant.** Every result must be
        // accounted for by exactly one of the summable counters.
        let accounted = self
            .passed_count
            .saturating_add(self.skipped_count)
            .saturating_add(self.not_run_count)
            .saturating_add(self.required_failures)
            .saturating_add(self.optional_failures);
        if accounted != self.results.len() {
            return Err(anyhow!(
                "report aggregation mismatch: {} accounted \
                 (passed={} skipped={} not_run={} required_failures={} \
                 optional_failures={}) vs {} results",
                accounted,
                self.passed_count,
                self.skipped_count,
                self.not_run_count,
                self.required_failures,
                self.optional_failures,
                self.results.len(),
            ));
        }

        // **`passed` is exactly `!has_blocking_result()`.** This
        // re-derives the value from `results` and refuses a report
        // whose stored flag disagrees with its own evidence.
        let expected_passed = !self.has_blocking_result();
        if self.passed != expected_passed {
            return Err(anyhow!(
                "report passed={} but results imply passed={} \
                 (blocking result present: {})",
                self.passed,
                expected_passed,
                self.has_blocking_result(),
            ));
        }

        for w in &self.warnings {
            if w.len() > MAX_WARNING_BYTES {
                return Err(anyhow!("warning exceeds {MAX_WARNING_BYTES} bytes"));
            }
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        let mut push = |s: String| -> bool {
            if out.len() + s.len() > MAX_RENDER_BYTES {
                return false;
            }
            out.push_str(&s);
            true
        };

        if !push(format!(
            "verification: {} ({} check(s), {} passed, {} skipped ({} required), {} not_run, {} required failure(s))\n",
            if self.passed { "PASSED" } else { "FAILED" },
            self.total_checks,
            self.passed_count,
            self.skipped_count,
            self.required_skips,
            self.not_run_count,
            self.required_failures,
        )) {
            return out;
        }
        let _ = push(format!("  subject: {}\n", self.subject));
        let _ = push(format!("  duration: {}ms\n", self.duration_ms));
        if self.timed_out {
            let _ = push("  (phase timed out)\n".to_string());
        }
        for r in &self.results {
            if !push(format!("{}\n", r.render())) {
                return out;
            }
            if !r.reason.is_empty() {
                let _ = push(format!(
                    "      reason: {}\n",
                    truncate_string(r.reason.clone(), 200)
                ));
            }
        }
        for w in &self.warnings {
            let _ = push(format!("  warning: {w}\n"));
        }
        out
    }
}

impl Default for VerificationReport {
    fn default() -> Self {
        Self::new("workspace")
    }
}

// ============================================================================
// ENGINE
// ============================================================================

#[derive(Debug)]
pub struct VerificationEngine {
    config: VerificationConfig,
    store: Arc<Mutex<EvidenceStore>>,
}

impl VerificationEngine {
    pub fn new(config: VerificationConfig, store: Arc<Mutex<EvidenceStore>>) -> Result<Self> {
        config.validate()?;
        Ok(Self { config, store })
    }

    pub fn with_fresh_store(config: VerificationConfig) -> Result<Self> {
        Self::new(config, Arc::new(Mutex::new(EvidenceStore::new())))
    }

    pub fn config(&self) -> &VerificationConfig {
        &self.config
    }

    pub fn store(&self) -> &Arc<Mutex<EvidenceStore>> {
        &self.store
    }

    // ------------------------------------------------------------------
    // MAIN ENTRY
    // ------------------------------------------------------------------

    pub async fn run<R: VerificationRunner>(&self, runner: &mut R) -> VerificationReport {
        let started = Instant::now();
        let mut report = VerificationReport::new(self.config.subject.clone());

        let plan: Vec<VerificationCheck> = if self.config.plan.is_empty() {
            VerificationConfig::default_plan()
        } else {
            self.config.plan.clone()
        };
        let plan: Vec<VerificationCheck> = plan.into_iter().take(MAX_CHECKS).collect();
        report.total_checks = plan.len();

        let total_deadline = started + Duration::from_secs(self.config.total_timeout_secs);

        for check in plan {
            if report.results.len() >= MAX_RESULTS {
                report.warnings.push(truncate_string(
                    format!("results truncated at {MAX_RESULTS}"),
                    MAX_WARNING_BYTES,
                ));
                break;
            }

            if Instant::now() >= total_deadline {
                report.timed_out = true;
                report.warnings.push(truncate_string(
                    "total verification timeout reached".to_string(),
                    MAX_WARNING_BYTES,
                ));
                let mut result = self.not_run_result(&check, "phase timed out");
                result.evidence_id = self.record_result(&result).await;
                report.results.push(result);
                continue;
            }

            let per_check_timeout = check
                .timeout_secs
                .unwrap_or(self.config.default_check_timeout_secs)
                .clamp(MIN_CHECK_TIMEOUT_SECS, HARD_CHECK_TIMEOUT_SECS);
            let timeout = Duration::from_secs(per_check_timeout);

            let check_started = Instant::now();
            let outcome = self.dispatch(runner, &check, timeout).await;
            let elapsed = check_started.elapsed();

            let mut result = self.build_result(&check, outcome, elapsed);
            result.evidence_id = self.record_result(&result).await;
            report.results.push(result);

            if self.config.fail_fast {
                if let Some(last) = report.results.last() {
                    if last.is_blocking() {
                        break;
                    }
                }
            }
        }

        // Aggregate. The counters are recomputable from `results`;
        // `validate` re-derives each one and refuses drift.
        for r in &report.results {
            match r.status {
                CheckStatus::Passed => {
                    report.passed_count = report.passed_count.saturating_add(1);
                }
                CheckStatus::Skipped => {
                    report.skipped_count = report.skipped_count.saturating_add(1);
                    if r.required {
                        report.required_skips = report.required_skips.saturating_add(1);
                    } else {
                        report.optional_skips = report.optional_skips.saturating_add(1);
                    }
                }
                CheckStatus::NotRun => {
                    report.not_run_count = report.not_run_count.saturating_add(1);
                }
                CheckStatus::Failed | CheckStatus::Errored => {
                    if r.required {
                        report.required_failures = report.required_failures.saturating_add(1);
                    } else {
                        report.optional_failures = report.optional_failures.saturating_add(1);
                    }
                }
            }
        }

        // **`passed` is exactly `!has_blocking_result()`.** No
        // hand-rolled conjunction; the `is_blocking()` predicate
        // is the single source of truth.
        report.passed = !report.has_blocking_result();

        report.duration_ms =
            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);

        if let Err(e) = report.validate() {
            warn!("verification report failed validation: {e:#}");
            report.passed = false;
            report.results.truncate(MAX_RESULTS);
            report.warnings.truncate(MAX_WARNINGS);
            report.warnings.push(truncate_string(
                format!("validation: {e:#}"),
                MAX_WARNING_BYTES,
            ));
        }

        debug!(
            "verification: {} — {} passed, {} failed, {} skipped ({} required), {} not_run",
            if report.passed { "PASSED" } else { "FAILED" },
            report.passed_count,
            report.required_failures + report.optional_failures,
            report.skipped_count,
            report.required_skips,
            report.not_run_count,
        );

        report
    }

    // ------------------------------------------------------------------
    // DISPATCH
    // ------------------------------------------------------------------

    async fn dispatch<R: VerificationRunner>(
        &self,
        runner: &mut R,
        check: &VerificationCheck,
        timeout: Duration,
    ) -> CheckOutcome {
        let scope = check.scope.as_deref();
        let result = tokio::time::timeout(timeout, async {
            match check.kind {
                CheckKind::Build => runner.run_build(scope).await,
                CheckKind::Test => runner.run_test(scope).await,
                CheckKind::Lint => runner.run_lint(scope).await,
                CheckKind::TypeCheck => runner.run_type_check(scope).await,
                CheckKind::SecurityScan => runner.run_security_scan(scope).await,
                CheckKind::DependencyAudit => runner.run_dependency_audit(scope).await,
                CheckKind::LicenseScan => runner.run_license_scan(scope).await,
                CheckKind::SecretScan => runner.run_secret_scan(scope).await,
                CheckKind::Invariants => runner.run_invariants(scope).await,
                CheckKind::Reproduction => runner.run_reproduction(scope).await,
                CheckKind::Migration => runner.run_migration(scope).await,
                CheckKind::Differential => runner.run_differential(scope).await,
                CheckKind::Custom => runner.run_custom(check.display_label(), scope).await,
            }
        })
        .await;

        match result {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(e)) => {
                let msg = truncate_string(format!("{e:#}"), MAX_SUMMARY_BYTES);
                warn!(
                    "verification check '{}' errored: {msg}",
                    check.display_label()
                );
                CheckOutcome::errored(msg)
            }
            Err(_) => {
                let msg = format!("check timed out after {}s", timeout.as_secs());
                warn!(
                    "verification check '{}' timed out after {}s",
                    check.display_label(),
                    timeout.as_secs()
                );
                CheckOutcome::errored(msg)
            }
        }
    }

    // ------------------------------------------------------------------
    // RESULT CONSTRUCTION
    // ------------------------------------------------------------------

    fn build_result(
        &self,
        check: &VerificationCheck,
        outcome: CheckOutcome,
        elapsed: Duration,
    ) -> CheckResult {
        let label = check.display_label().to_string();
        let status = outcome.status;

        let summary = truncate_string(outcome.summary.clone(), MAX_SUMMARY_BYTES);
        let reference = if outcome.reference.is_empty() {
            None
        } else {
            Some(truncate_string(
                outcome.reference.clone(),
                MAX_REFERENCE_BYTES,
            ))
        };
        let content_hash = match outcome.content_hash.clone() {
            None => None,
            Some(h) if h.is_empty() => None,
            Some(h) if h.len() <= 64 && h.chars().all(|c| c.is_ascii_hexdigit()) => Some(h),
            Some(h) => {
                warn!(
                    "verification check '{}' produced a malformed \
                     content_hash (len={}, non-hex={}); dropping",
                    check.display_label(),
                    h.len(),
                    !h.chars().all(|c| c.is_ascii_hexdigit()),
                );
                None
            }
        };

        let failure_count = match status {
            CheckStatus::Passed if outcome.failure_count > 0 => {
                warn!(
                    "verification check '{}' reported Passed with \
                     failure_count={}; normalizing to 0",
                    check.display_label(),
                    outcome.failure_count,
                );
                0
            }
            CheckStatus::Failed if outcome.failure_count == 0 => {
                warn!(
                    "verification check '{}' reported Failed with \
                     failure_count=0; normalizing to 1",
                    check.display_label(),
                );
                1
            }
            CheckStatus::NotRun
            | CheckStatus::Passed
            | CheckStatus::Failed
            | CheckStatus::Errored
            | CheckStatus::Skipped => outcome.failure_count,
        };

        let reason = match status {
            CheckStatus::Failed => {
                if summary.is_empty() {
                    "check failed".into()
                } else {
                    summary.clone()
                }
            }
            CheckStatus::Errored => {
                if summary.is_empty() {
                    "check errored".into()
                } else {
                    summary.clone()
                }
            }
            CheckStatus::Skipped => {
                if summary.is_empty() {
                    "check skipped".into()
                } else {
                    summary.clone()
                }
            }
            CheckStatus::NotRun => {
                if summary.is_empty() {
                    "check not run".into()
                } else {
                    summary.clone()
                }
            }
            _ => String::new(),
        };

        CheckResult {
            kind: check.kind,
            label,
            required: check.required,
            status,
            summary,
            reference,
            content_hash,
            failure_count,
            duration_ms: u64::try_from(elapsed.as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
            evidence_id: None,
            reason,
        }
    }

    /// Build a `NotRun` result. The status is `NotRun`, **not**
    /// `Skipped`: a check the engine did not run is a distinct
    /// concept from a check the runner explicitly skipped.
    fn not_run_result(&self, check: &VerificationCheck, reason: &str) -> CheckResult {
        CheckResult {
            kind: check.kind,
            label: check.display_label().to_string(),
            required: check.required,
            status: CheckStatus::NotRun,
            summary: truncate_string(reason.to_string(), MAX_SUMMARY_BYTES),
            reference: None,
            content_hash: None,
            failure_count: 0,
            duration_ms: 0,
            evidence_id: None,
            reason: truncate_string(reason.to_string(), MAX_SUMMARY_BYTES),
        }
    }

    // ------------------------------------------------------------------
    // EVIDENCE RECORDING
    // ------------------------------------------------------------------

    async fn record_result(&self, result: &CheckResult) -> Option<u64> {
        let claims = result.kind.claims();
        if claims.is_empty() {
            return None;
        }

        let (strength, direction, evidence_kind) = match result.status {
            CheckStatus::Passed => (
                result.kind.evidence_strength(),
                EvidenceDirection::Supports,
                evidence_kind_for(result.kind),
            ),
            CheckStatus::Failed | CheckStatus::Errored => {
                if !result.required && !self.config.record_optional_failures {
                    return None;
                }
                (
                    EvidenceStrength::Direct,
                    EvidenceDirection::Refutes,
                    evidence_kind_for(result.kind),
                )
            }
            CheckStatus::Skipped => {
                if !self.config.record_skipped {
                    return None;
                }
                (
                    EvidenceStrength::Hint,
                    EvidenceDirection::Neutral,
                    EvidenceKind::Observation,
                )
            }
            CheckStatus::NotRun => return None,
        };

        let reference = result
            .reference
            .clone()
            .unwrap_or_else(|| format!("check:{}", result.label));

        let mut store = self.store.lock().await;
        let mut first_evidence_id: Option<u64> = None;

        for claim_kind in claims {
            let mut ev = Evidence::new(
                0,
                *claim_kind,
                &self.config.subject,
                evidence_kind,
                strength,
                direction,
                truncate_string(reference.clone(), MAX_REFERENCE_BYTES),
            )
            .with_producer(&self.config.producer, self.config.producer_trusted);

            if !result.summary.is_empty() {
                ev = ev.with_note(truncate_string(result.summary.clone(), 4 * 1024));
            }
            if let Some(h) = &result.content_hash {
                ev = ev.with_content_hash(h.clone());
            }

            match store.record_evidence_struct(ev) {
                Ok(id) => {
                    if first_evidence_id.is_none() {
                        first_evidence_id = Some(id);
                    }
                }
                Err(e) => {
                    warn!(
                        "failed to record verification evidence for {}: {e:#}",
                        claim_kind.label()
                    );
                }
            }
        }

        first_evidence_id
    }
}

// ============================================================================
// MIGRATION CHECK (up + seed + invariants + verified rollback)
// ============================================================================
//
// A migration is proven, not asserted: the `up` statements run against
// a fresh temporary SQLite database, seed data is applied, every
// data invariant (a query that must return exactly one integer equal
// to `expected`) is evaluated, then the `down` statements run and the
// schema fingerprint must be identical to the pre-migration one. A
// migration without `down` cannot prove rollback and fails
// fail-closed.
//
// Statement convention follows `db.rs`: each vector entry may hold
// several `;`-separated statements; entries are split, trimmed, and
// empty fragments are skipped.

/// Maximum statements across up + down + seed after splitting.
pub const MAX_MIGRATION_STATEMENTS: usize = 256;
/// Maximum bytes of a single statement.
pub const MAX_MIGRATION_STATEMENT_BYTES: usize = 64 * 1024;
/// Maximum data invariants per spec.
pub const MAX_MIGRATION_INVARIANTS: usize = 64;

/// One data invariant: `query` must return exactly one row whose
/// first column is an integer equal to `expected`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationInvariant {
    pub query: String,
    pub expected: i64,
}

/// A complete, self-contained migration test.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationSpec {
    pub up: Vec<String>,
    pub down: Vec<String>,
    #[serde(default)]
    pub seed: Vec<String>,
    #[serde(default)]
    pub invariants: Vec<MigrationInvariant>,
}

impl MigrationSpec {
    /// P4 — reversibility signal (one-pass V5, UNVERIFIED). Pure:
    /// `true` when down statements exist. An irreversible migration
    /// MUST be called out explicitly in evidence (data-loss risk,
    /// backup/recovery plan, explicit approval) — never silently
    /// passed as verified. `validate()` stays strict: no down means
    /// no rollback proof.
    pub fn is_reversible(&self) -> bool {
        !split_migration_statements(&self.down).is_empty()
    }

    pub fn validate(&self) -> Result<()> {
        let up = split_migration_statements(&self.up);
        if up.is_empty() {
            return Err(anyhow!("migration has no up statements"));
        }
        let down = split_migration_statements(&self.down);
        if down.is_empty() {
            return Err(anyhow!(
                "migration has no down statements: rollback is unverifiable"
            ));
        }
        let total = up.len() + down.len() + split_migration_statements(&self.seed).len();
        if total > MAX_MIGRATION_STATEMENTS {
            return Err(anyhow!(
                "migration has {total} statements, cap is {MAX_MIGRATION_STATEMENTS}"
            ));
        }
        for s in up.iter().chain(down.iter()) {
            if s.len() > MAX_MIGRATION_STATEMENT_BYTES {
                return Err(anyhow!(
                    "migration statement exceeds {MAX_MIGRATION_STATEMENT_BYTES} bytes"
                ));
            }
        }
        if self.invariants.len() > MAX_MIGRATION_INVARIANTS {
            return Err(anyhow!(
                "migration has {} invariants, cap is {MAX_MIGRATION_INVARIANTS}",
                self.invariants.len()
            ));
        }
        for inv in &self.invariants {
            if inv.query.trim().is_empty() {
                return Err(anyhow!("migration invariant query is empty"));
            }
            if inv.query.len() > MAX_MIGRATION_STATEMENT_BYTES {
                return Err(anyhow!("migration invariant query is too long"));
            }
        }
        Ok(())
    }
}

fn split_migration_statements(entries: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for e in entries {
        for part in e.split(';') {
            let s = part.trim();
            if !s.is_empty() {
                out.push(truncate_string(
                    s.to_string(),
                    MAX_MIGRATION_STATEMENT_BYTES,
                ));
            }
        }
    }
    out
}

/// A `VerificationRunner` that executes one `MigrationSpec`.
#[derive(Debug)]
pub struct MigrationRunner {
    spec: MigrationSpec,
}

impl MigrationRunner {
    pub fn new(spec: MigrationSpec) -> Result<Self> {
        spec.validate()?;
        Ok(Self { spec })
    }

    pub fn spec(&self) -> &MigrationSpec {
        &self.spec
    }
}

#[async_trait::async_trait]
impl VerificationRunner for MigrationRunner {
    async fn run_migration(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let mut outcome = run_migration_spec(&self.spec).await?;
        if let Some(s) = scope {
            if !s.trim().is_empty() {
                let tag = truncate_string(s.to_string(), MAX_LABEL_BYTES);
                outcome.summary =
                    truncate_string(format!("{} [{}]", outcome.summary, tag), MAX_SUMMARY_BYTES);
            }
        }
        Ok(outcome)
    }
}

/// Execute a migration spec against a fresh temporary SQLite
/// database: up → seed → invariants → down → schema-equality proof.
/// The temporary database is removed afterwards; the pool is closed
/// first so removal works on Windows file locking.
pub async fn run_migration_spec(spec: &MigrationSpec) -> Result<CheckOutcome> {
    spec.validate()?;
    let up = split_migration_statements(&spec.up);
    let down = split_migration_statements(&spec.down);
    let seed = split_migration_statements(&spec.seed);

    let dir = tempfile::tempdir().context("create migration tempdir")?;
    let db_path = dir.path().join("migration.db");
    let url = format!("sqlite://{}", db_path.display());
    let opts = sqlx::sqlite::SqliteConnectOptions::from_str(&url)
        .with_context(|| format!("parse sqlite url '{url}'"))?
        .create_if_missing(true)
        .foreign_keys(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
        .context("open migration database")?;

    let result = run_migration_phases(&pool, &up, &seed, &spec.invariants, &down).await;

    pool.close().await;
    drop(pool);
    // Best effort: TempDir removes the directory on drop; close first
    // so no live handle blocks Windows removal.
    drop(dir);

    result
}

async fn run_migration_phases(
    pool: &sqlx::SqlitePool,
    up: &[String],
    seed: &[String],
    invariants: &[MigrationInvariant],
    down: &[String],
) -> Result<CheckOutcome> {
    use sqlx::Row;

    let before = schema_fingerprint(pool)
        .await
        .context("fingerprint empty schema")?;

    let mut applied_up = 0u32;
    for (i, stmt) in up.iter().enumerate() {
        sqlx::query(sqlx::AssertSqlSafe(stmt.as_str()))
            .execute(pool)
            .await
            .with_context(|| format!("up statement #{i} failed"))?;
        applied_up += 1;
    }

    let mut applied_seed = 0u32;
    for (i, stmt) in seed.iter().enumerate() {
        sqlx::query(sqlx::AssertSqlSafe(stmt.as_str()))
            .execute(pool)
            .await
            .with_context(|| format!("seed statement #{i} failed"))?;
        applied_seed += 1;
    }

    let mut checked = 0u32;
    for (i, inv) in invariants.iter().enumerate() {
        let row = sqlx::query(sqlx::AssertSqlSafe(inv.query.as_str()))
            .fetch_one(pool)
            .await
            .with_context(|| format!("invariant #{i} did not return exactly one row"))?;
        let got: i64 = row
            .try_get(0)
            .with_context(|| format!("invariant #{i} first column is not an integer"))?;
        if got != inv.expected {
            return Ok(CheckOutcome::failed(format!(
                "invariant #{i} mismatch: got {got}, expected {}",
                inv.expected
            )));
        }
        checked += 1;
    }

    for (i, stmt) in down.iter().enumerate() {
        sqlx::query(sqlx::AssertSqlSafe(stmt.as_str()))
            .execute(pool)
            .await
            .with_context(|| format!("down statement #{i} failed"))?;
    }

    let after = schema_fingerprint(pool)
        .await
        .context("fingerprint rolled-back schema")?;
    if after != before {
        return Ok(CheckOutcome::failed(
            "rollback changed the schema: pre/post fingerprints differ",
        ));
    }

    let mut h = Sha256::new();
    h.update(b"milo-migration-v1\x00");
    for s in up.iter().chain(seed.iter()).chain(down.iter()) {
        h.update(s.as_bytes());
        h.update(b"\x00");
    }
    h.update(before.as_bytes());
    let content_hash = hex::encode(h.finalize());

    let mut outcome = CheckOutcome::passed();
    outcome.summary = format!(
        "migration ok: {applied_up} up, {applied_seed} seed, {checked} invariants, rollback verified"
    );
    outcome.excerpt = format!("schema fingerprint {after}");
    outcome.content_hash = Some(content_hash);
    Ok(outcome)
}

// ============================================================================
// DIFFERENTIAL CHECK
// ============================================================================
//
// A patch is correct not only when its new behaviour is right, but when
// every behaviour it did NOT intend to touch is unchanged. This check
// compares a BEFORE snapshot against an AFTER snapshot over identical
// inputs and fails on any change the patch did not declare.
//
// The verifier executes NOTHING. Both snapshots are hashes the caller
// collected by actually running the behaviour (baseline binary, then
// patched binary, same inputs, same environment). The verifier only
// compares. A verifier that runs code could be tricked by the code it
// runs; a verifier that compares hashes cannot.
//
// Consequences:
//
//   * A behaviour the patch intended to change MUST be listed in
//     `intended_changed`. An unlisted change fails, even if the new
//     output "looks right" — the patch description is wrong, and a
//     wrong description is a review hazard.
//   * A case present before but missing after (or vice versa) fails.
//     Silent coverage changes are behaviour changes.
//   * An empty case list is rejected: a differential check over zero
//     inputs proves nothing and must not report green.

/// Maximum behaviour cases per differential spec.
pub const MAX_DIFFERENTIAL_CASES: usize = 4_096;

/// Maximum bytes of a case id or an output hash.
pub const MAX_DIFFERENTIAL_ID_BYTES: usize = 256;

/// One observed behaviour: input `id` produced output hash
/// `output_hash` in the BEFORE run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DifferentialCase {
    pub id: String,
    pub output_hash: String,
}

impl DifferentialCase {
    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("differential case id is empty"));
        }
        if self.id.len() > MAX_DIFFERENTIAL_ID_BYTES {
            return Err(anyhow!("differential case id is too long"));
        }
        if self.id.chars().any(char::is_control) {
            return Err(anyhow!("differential case id contains control chars"));
        }
        if self.output_hash.trim().is_empty() {
            return Err(anyhow!(
                "differential case '{}' has an empty output hash",
                truncate_string(self.id.clone(), MAX_DIFFERENTIAL_ID_BYTES)
            ));
        }
        if self.output_hash.len() > MAX_DIFFERENTIAL_ID_BYTES {
            return Err(anyhow!("differential output hash is too long"));
        }
        Ok(())
    }
}

/// A complete differential test: the BEFORE observations plus the set of
/// case ids whose behaviour the patch INTENDS to change.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DifferentialSpec {
    pub before: Vec<DifferentialCase>,
    #[serde(default)]
    pub intended_changed: Vec<String>,
}

impl DifferentialSpec {
    pub fn validate(&self) -> Result<()> {
        if self.before.is_empty() {
            return Err(anyhow!(
                "differential spec has no cases: zero inputs prove nothing"
            ));
        }
        if self.before.len() > MAX_DIFFERENTIAL_CASES {
            return Err(anyhow!(
                "differential spec has {} cases, cap is {MAX_DIFFERENTIAL_CASES}",
                self.before.len()
            ));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for c in &self.before {
            c.validate()?;
            if !seen.insert(c.id.as_str()) {
                return Err(anyhow!(
                    "differential spec has a duplicate case id '{}'",
                    truncate_string(c.id.clone(), MAX_DIFFERENTIAL_ID_BYTES)
                ));
            }
        }
        if self.intended_changed.len() > MAX_DIFFERENTIAL_CASES {
            return Err(anyhow!("differential intended-changed list is too long"));
        }
        for id in &self.intended_changed {
            if id.trim().is_empty() {
                return Err(anyhow!("differential intended-changed id is empty"));
            }
            if id.len() > MAX_DIFFERENTIAL_ID_BYTES {
                return Err(anyhow!("differential intended-changed id is too long"));
            }
            if !seen.contains(id.as_str()) {
                return Err(anyhow!(
                    "intended-changed id '{}' names no observed case",
                    truncate_string(id.clone(), MAX_DIFFERENTIAL_ID_BYTES)
                ));
            }
        }
        Ok(())
    }
}

/// The verdict of one comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DifferentialReport {
    pub total: usize,
    pub unchanged: usize,
    pub intended: usize,
    /// Case ids that changed without being declared. Empty on pass.
    pub unintended: Vec<String>,
    /// Case ids missing from the AFTER snapshot. Empty on pass.
    pub missing: Vec<String>,
    /// Case ids in AFTER that were never observed BEFORE. Empty on pass.
    pub added: Vec<String>,
    pub content_hash: String,
}

impl DifferentialReport {
    pub fn passed(&self) -> bool {
        self.unintended.is_empty() && self.missing.is_empty() && self.added.is_empty()
    }
}

/// Compare BEFORE against AFTER. `after` maps case id to output hash.
/// Deterministic: result vectors are sorted, so the same inputs give
/// byte-identical reports.
pub fn compare_differential(
    spec: &DifferentialSpec,
    after: &BTreeMap<String, String>,
) -> Result<DifferentialReport> {
    spec.validate()?;
    if after.len() > MAX_DIFFERENTIAL_CASES {
        return Err(anyhow!("differential AFTER snapshot is too large"));
    }
    let intended: BTreeSet<&str> = spec.intended_changed.iter().map(String::as_str).collect();

    let mut unchanged = 0usize;
    let mut intended_count = 0usize;
    let mut unintended: Vec<String> = Vec::new();
    let mut missing: Vec<String> = Vec::new();
    let mut seen_after: BTreeSet<&str> = BTreeSet::new();

    for c in &spec.before {
        match after.get(&c.id) {
            None => missing.push(c.id.clone()),
            Some(hash) => {
                seen_after.insert(c.id.as_str());
                if hash == &c.output_hash {
                    unchanged = unchanged.saturating_add(1);
                } else if intended.contains(c.id.as_str()) {
                    intended_count = intended_count.saturating_add(1);
                } else {
                    unintended.push(c.id.clone());
                }
            }
        }
    }
    let mut added: Vec<String> = Vec::new();
    for id in after.keys() {
        if !seen_after.contains(id.as_str()) {
            added.push(truncate_string(id.clone(), MAX_DIFFERENTIAL_ID_BYTES));
        }
    }
    unintended.sort();
    missing.sort();
    added.sort();

    let mut h = Sha256::new();
    h.update(b"milo-differential-v1\x00");
    for c in &spec.before {
        h.update(c.id.as_bytes());
        h.update(b"\x00");
        h.update(c.output_hash.as_bytes());
        h.update(b"\x00");
    }
    h.update(b"after\x00");
    let mut after_sorted: Vec<(&String, &String)> = after.iter().collect();
    after_sorted.sort_by(|a, b| a.0.cmp(b.0));
    for (id, hash) in after_sorted {
        h.update(id.as_bytes());
        h.update(b"\x00");
        h.update(hash.as_bytes());
        h.update(b"\x00");
    }
    let content_hash = hex::encode(h.finalize());

    Ok(DifferentialReport {
        total: spec.before.len(),
        unchanged,
        intended: intended_count,
        unintended,
        missing,
        added,
        content_hash,
    })
}

/// A `VerificationRunner` that compares a BEFORE spec against an AFTER
/// snapshot supplied at construction. The snapshot must come from an
/// actual patched-binary run over the same inputs; this runner cannot
/// verify that provenance, so the caller records it in the evidence
/// trail (the content hash binds exactly which comparison ran).
#[derive(Debug)]
pub struct DifferentialRunner {
    spec: DifferentialSpec,
    after: BTreeMap<String, String>,
}

impl DifferentialRunner {
    pub fn new(spec: DifferentialSpec, after: BTreeMap<String, String>) -> Result<Self> {
        spec.validate()?;
        if after.len() > MAX_DIFFERENTIAL_CASES {
            return Err(anyhow!("differential AFTER snapshot is too large"));
        }
        Ok(Self { spec, after })
    }

    pub fn spec(&self) -> &DifferentialSpec {
        &self.spec
    }
}

#[async_trait::async_trait]
impl VerificationRunner for DifferentialRunner {
    async fn run_differential(&mut self, scope: Option<&str>) -> Result<CheckOutcome> {
        let report = compare_differential(&self.spec, &self.after)?;
        let mut outcome = if report.passed() {
            let mut o = CheckOutcome::passed();
            o.summary = format!(
                "differential ok: {} unchanged, {} intended changed of {} cases",
                report.unchanged, report.intended, report.total
            );
            o
        } else {
            let mut parts: Vec<String> = Vec::new();
            if !report.unintended.is_empty() {
                parts.push(format!("unintended: {}", report.unintended.join(", ")));
            }
            if !report.missing.is_empty() {
                parts.push(format!("missing: {}", report.missing.join(", ")));
            }
            if !report.added.is_empty() {
                parts.push(format!("added: {}", report.added.join(", ")));
            }
            let mut o = CheckOutcome::failed(format!(
                "differential found {} problem case(s): {}",
                report.unintended.len() + report.missing.len() + report.added.len(),
                truncate_string(parts.join("; "), MAX_SUMMARY_BYTES.saturating_sub(64))
            ));
            o.failure_count = u32::try_from(
                (report.unintended.len() + report.missing.len() + report.added.len())
                    .min(u32::MAX as usize),
            )
            .unwrap_or(u32::MAX);
            o
        };
        outcome.content_hash = Some(report.content_hash.clone());
        if let Some(s) = scope {
            if !s.trim().is_empty() {
                let tag = truncate_string(s.to_string(), MAX_LABEL_BYTES);
                outcome.summary =
                    truncate_string(format!("{} [{}]", outcome.summary, tag), MAX_SUMMARY_BYTES);
            }
        }
        Ok(outcome)
    }
}

/// Canonical fingerprint of the database schema: the ordered
/// concatenation of every object's SQL text, hashed.
async fn schema_fingerprint(pool: &sqlx::SqlitePool) -> Result<String> {
    use sqlx::Row;
    let rows = sqlx::query(
        "SELECT COALESCE(sql,'') AS s FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name",
    )
    .fetch_all(pool)
    .await
    .context("read sqlite_master")?;
    let mut h = Sha256::new();
    h.update(b"milo-schema-v1\x00");
    for r in rows {
        let s: String = r.try_get("s").context("read schema text")?;
        h.update(s.as_bytes());
        h.update(b"\x00");
    }
    Ok(hex::encode(h.finalize()))
}

// ============================================================================
// HELPERS
// ============================================================================

fn evidence_kind_for(kind: CheckKind) -> EvidenceKind {
    match kind {
        CheckKind::Build => EvidenceKind::BuildResult,
        CheckKind::Test => EvidenceKind::TestResult,
        CheckKind::Lint => EvidenceKind::LintResult,
        CheckKind::TypeCheck => EvidenceKind::TypeCheckResult,
        CheckKind::SecurityScan => EvidenceKind::SecurityScan,
        CheckKind::DependencyAudit => EvidenceKind::PolicyCheck,
        CheckKind::LicenseScan => EvidenceKind::PolicyCheck,
        CheckKind::SecretScan => EvidenceKind::SecurityScan,
        CheckKind::Invariants => EvidenceKind::PolicyCheck,
        CheckKind::Reproduction => EvidenceKind::Hash,
        CheckKind::Migration => EvidenceKind::TestResult,
        CheckKind::Differential => EvidenceKind::TestResult,
        CheckKind::Custom => EvidenceKind::Observation,
    }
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

    struct MockRunner {
        build: CheckOutcome,
        test: CheckOutcome,
        lint: CheckOutcome,
        type_check: CheckOutcome,
        security: CheckOutcome,
        deps: CheckOutcome,
        licenses: CheckOutcome,
        secrets: CheckOutcome,
        invariants: CheckOutcome,
        reproduction: CheckOutcome,
        custom: CheckOutcome,
    }

    impl Default for MockRunner {
        fn default() -> Self {
            Self {
                build: CheckOutcome::passed(),
                test: CheckOutcome::passed(),
                lint: CheckOutcome::passed(),
                type_check: CheckOutcome::passed(),
                security: CheckOutcome::passed(),
                deps: CheckOutcome::passed(),
                licenses: CheckOutcome::passed(),
                secrets: CheckOutcome::passed(),
                invariants: CheckOutcome::passed(),
                reproduction: CheckOutcome::passed(),
                custom: CheckOutcome::passed(),
            }
        }
    }

    #[async_trait::async_trait]
    impl VerificationRunner for MockRunner {
        async fn run_build(&mut self, _scope: Option<&str>) -> Result<CheckOutcome> {
            Ok(self.build.clone())
        }
        async fn run_test(&mut self, _scope: Option<&str>) -> Result<CheckOutcome> {
            Ok(self.test.clone())
        }
        async fn run_lint(&mut self, _scope: Option<&str>) -> Result<CheckOutcome> {
            Ok(self.lint.clone())
        }
        async fn run_type_check(&mut self, _scope: Option<&str>) -> Result<CheckOutcome> {
            Ok(self.type_check.clone())
        }
        async fn run_security_scan(&mut self, _scope: Option<&str>) -> Result<CheckOutcome> {
            Ok(self.security.clone())
        }
        async fn run_dependency_audit(&mut self, _scope: Option<&str>) -> Result<CheckOutcome> {
            Ok(self.deps.clone())
        }
        async fn run_license_scan(&mut self, _scope: Option<&str>) -> Result<CheckOutcome> {
            Ok(self.licenses.clone())
        }
        async fn run_secret_scan(&mut self, _scope: Option<&str>) -> Result<CheckOutcome> {
            Ok(self.secrets.clone())
        }
        async fn run_invariants(&mut self, _scope: Option<&str>) -> Result<CheckOutcome> {
            Ok(self.invariants.clone())
        }
        async fn run_reproduction(&mut self, _scope: Option<&str>) -> Result<CheckOutcome> {
            Ok(self.reproduction.clone())
        }
        async fn run_custom(&mut self, _label: &str, _scope: Option<&str>) -> Result<CheckOutcome> {
            Ok(self.custom.clone())
        }
    }

    // ------------------------------------------------------------------
    // CheckKind
    // ------------------------------------------------------------------

    #[test]
    fn kind_labels() {
        assert_eq!(CheckKind::Build.label(), "build");
        assert_eq!(CheckKind::Test.label(), "test");
        assert_eq!(CheckKind::SecurityScan.label(), "security_scan");
    }

    #[test]
    fn kind_parse_roundtrip() {
        for k in [
            CheckKind::Build,
            CheckKind::Test,
            CheckKind::Lint,
            CheckKind::TypeCheck,
            CheckKind::SecurityScan,
            CheckKind::DependencyAudit,
            CheckKind::LicenseScan,
            CheckKind::SecretScan,
            CheckKind::Invariants,
            CheckKind::Reproduction,
            CheckKind::Migration,
        ] {
            assert_eq!(CheckKind::parse(k.label()), k);
        }
        assert_eq!(CheckKind::parse("migrate"), CheckKind::Migration);
    }

    #[test]
    fn kind_claims() {
        assert_eq!(CheckKind::Build.claims(), &[ClaimKind::Compiles]);
        assert_eq!(CheckKind::Test.claims(), &[ClaimKind::TestsPass]);
        assert!(CheckKind::Custom.claims().is_empty());
    }

    #[test]
    fn kind_evidence_strength() {
        assert_eq!(
            CheckKind::Build.evidence_strength(),
            EvidenceStrength::Authoritative
        );
        assert_eq!(
            CheckKind::Lint.evidence_strength(),
            EvidenceStrength::Direct
        );
        assert_eq!(
            CheckKind::Custom.evidence_strength(),
            EvidenceStrength::Indirect
        );
    }

    #[test]
    fn kind_security_critical() {
        assert!(CheckKind::SecurityScan.is_security_critical());
        assert!(CheckKind::SecretScan.is_security_critical());
        assert!(CheckKind::DependencyAudit.is_security_critical());
        assert!(!CheckKind::Build.is_security_critical());
        assert!(!CheckKind::Migration.is_security_critical());
        assert_eq!(CheckKind::Migration.label(), "migration");
        assert_eq!(
            CheckKind::Migration.claims(),
            &[ClaimKind::TestsPass, ClaimKind::InvariantsHold]
        );
        assert_eq!(
            CheckKind::Migration.evidence_strength(),
            EvidenceStrength::Authoritative
        );
    }

    // ------------------------------------------------------------------
    // Migration
    // ------------------------------------------------------------------

    fn happy_spec() -> MigrationSpec {
        MigrationSpec {
            up: vec!["CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL)".into()],
            down: vec!["DROP TABLE users".into()],
            seed: vec![
                "INSERT INTO users (name) VALUES ('ada')".into(),
                "INSERT INTO users (name) VALUES ('grace')".into(),
            ],
            invariants: vec![MigrationInvariant {
                query: "SELECT COUNT(*) FROM users".into(),
                expected: 2,
            }],
        }
    }

    #[test]
    fn migration_spec_validates() {
        assert!(happy_spec().validate().is_ok());
        let no_down = MigrationSpec {
            down: Vec::new(),
            ..happy_spec()
        };
        assert!(no_down.validate().is_err());
        let no_up = MigrationSpec {
            up: Vec::new(),
            ..happy_spec()
        };
        assert!(no_up.validate().is_err());
        assert!(MigrationRunner::new(no_down).is_err());
        assert!(MigrationRunner::new(happy_spec()).is_ok());
    }

    #[tokio::test]
    async fn migration_happy_path_passes_with_rollback_proof() {
        let outcome = run_migration_spec(&happy_spec()).await.unwrap();
        assert_eq!(outcome.status, CheckStatus::Passed);
        assert!(
            outcome.summary.contains("2 up") || outcome.summary.contains("1 up"),
            "summary: {}",
            outcome.summary
        );
        assert!(
            outcome.summary.contains("rollback verified"),
            "summary: {}",
            outcome.summary
        );
        let hash = outcome.content_hash.expect("content hash");
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn migration_invariant_mismatch_fails() {
        let spec = MigrationSpec {
            invariants: vec![MigrationInvariant {
                query: "SELECT COUNT(*) FROM users".into(),
                expected: 99,
            }],
            ..happy_spec()
        };
        let outcome = run_migration_spec(&spec).await.unwrap();
        assert_eq!(outcome.status, CheckStatus::Failed);
        assert!(
            outcome.summary.contains("mismatch"),
            "summary: {}",
            outcome.summary
        );
    }

    #[tokio::test]
    async fn migration_bad_up_sql_errors() {
        let spec = MigrationSpec {
            up: vec!["CREATE TABLE".into()],
            ..happy_spec()
        };
        let err = run_migration_spec(&spec).await.unwrap_err();
        assert!(format!("{err:#}").contains("up statement #0 failed"));
    }

    #[tokio::test]
    async fn migration_unrestored_schema_fails_rollback() {
        // `down` runs cleanly but does not restore the schema: the
        // rollback proof must catch it.
        let spec = MigrationSpec {
            down: vec!["CREATE TABLE leftover (id INTEGER)".into()],
            ..happy_spec()
        };
        let outcome = run_migration_spec(&spec).await.unwrap();
        assert_eq!(outcome.status, CheckStatus::Failed);
        assert!(
            outcome.summary.contains("rollback changed the schema"),
            "summary: {}",
            outcome.summary
        );
    }

    #[tokio::test]
    async fn migration_runner_dispatches_through_trait() {
        let mut runner = MigrationRunner::new(happy_spec()).unwrap();
        let outcome = runner.run_migration(None).await.unwrap();
        assert_eq!(outcome.status, CheckStatus::Passed);
    }

    // ------------------------------------------------------------------
    // CheckStatus
    // ------------------------------------------------------------------

    #[test]
    fn status_labels() {
        assert_eq!(CheckStatus::NotRun.label(), "not_run");
        assert_eq!(CheckStatus::Passed.label(), "passed");
        assert_eq!(CheckStatus::Failed.label(), "failed");
        assert_eq!(CheckStatus::Errored.label(), "errored");
        assert_eq!(CheckStatus::Skipped.label(), "skipped");
    }

    #[test]
    fn status_supports_refutes() {
        assert!(CheckStatus::Passed.supports());
        assert!(!CheckStatus::Passed.refutes());
        assert!(CheckStatus::Failed.refutes());
        assert!(CheckStatus::Errored.refutes());
        assert!(!CheckStatus::Skipped.supports());
        assert!(!CheckStatus::Skipped.refutes());
        assert!(!CheckStatus::NotRun.supports());
        assert!(!CheckStatus::NotRun.refutes());
    }

    #[test]
    fn status_terminal() {
        assert!(CheckStatus::Passed.is_terminal());
        assert!(CheckStatus::Failed.is_terminal());
        assert!(CheckStatus::Errored.is_terminal());
        assert!(CheckStatus::Skipped.is_terminal());
        assert!(!CheckStatus::NotRun.is_terminal());
    }

    #[test]
    fn status_non_verdict() {
        assert!(CheckStatus::NotRun.is_non_verdict());
        assert!(CheckStatus::Skipped.is_non_verdict());
        assert!(!CheckStatus::Passed.is_non_verdict());
        assert!(!CheckStatus::Failed.is_non_verdict());
        assert!(!CheckStatus::Errored.is_non_verdict());
    }

    // ------------------------------------------------------------------
    // CheckOutcome
    // ------------------------------------------------------------------

    #[test]
    fn outcome_builders() {
        assert_eq!(CheckOutcome::passed().status, CheckStatus::Passed);
        assert_eq!(CheckOutcome::failed("x").status, CheckStatus::Failed);
        assert_eq!(CheckOutcome::errored("x").status, CheckStatus::Errored);
        assert_eq!(CheckOutcome::skipped("x").status, CheckStatus::Skipped);
        assert_eq!(CheckOutcome::not_run("x").status, CheckStatus::NotRun);
    }

    #[test]
    fn outcome_validate_rejects_oversized() {
        let mut o = CheckOutcome::passed();
        o.summary = "x".repeat(MAX_SUMMARY_BYTES + 10);
        assert!(o.validate().is_err());
    }

    #[test]
    fn check_outcome_validate_rejects_passed_with_failures() {
        let o = CheckOutcome::passed().with_failure_count(3);
        let r = o.validate();
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(msg.contains("Passed") && msg.contains("failure_count"));
    }

    #[test]
    fn check_outcome_validate_rejects_failed_without_failures() {
        let mut o = CheckOutcome::failed("boom");
        o.failure_count = 0;
        let r = o.validate();
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(msg.contains("Failed") && msg.contains("failure_count"));
    }

    #[test]
    fn check_outcome_validate_accepts_consistent() {
        assert!(CheckOutcome::passed().validate().is_ok());
        assert!(CheckOutcome::failed("x").validate().is_ok());
        assert!(CheckOutcome::errored("x").validate().is_ok());
        assert!(CheckOutcome::skipped("x").validate().is_ok());
        assert!(CheckOutcome::not_run("x").validate().is_ok());
        let e = CheckOutcome::errored("partial").with_failure_count(5);
        assert!(e.validate().is_ok());
    }

    // ------------------------------------------------------------------
    // VerificationCheck
    // ------------------------------------------------------------------

    #[test]
    fn check_defaults_required() {
        let c = VerificationCheck::new(CheckKind::Build);
        assert!(c.required);
        assert!(c.validate().is_ok());
    }

    #[test]
    fn check_optional() {
        let c = VerificationCheck::new(CheckKind::Lint).optional();
        assert!(!c.required);
    }

    #[test]
    fn check_with_timeout_clamps() {
        let c = VerificationCheck::new(CheckKind::Test).with_timeout(u64::MAX);
        assert_eq!(c.timeout_secs, Some(HARD_CHECK_TIMEOUT_SECS));
    }

    // ------------------------------------------------------------------
    // Config
    // ------------------------------------------------------------------

    #[test]
    fn config_default_valid() {
        assert!(VerificationConfig::default().validate().is_ok());
    }

    #[test]
    fn config_default_plan_has_eight_checks() {
        let p = VerificationConfig::default_plan();
        assert_eq!(p.len(), 8);
    }

    #[test]
    fn config_fast_plan_has_two() {
        assert_eq!(VerificationConfig::fast_plan().len(), 2);
    }

    #[test]
    fn config_paranoid_plan_has_nine() {
        assert_eq!(VerificationConfig::paranoid_plan().len(), 9);
    }

    #[test]
    fn config_rejects_empty_subject() {
        let mut c = VerificationConfig::default();
        c.subject = "".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_bad_timeout() {
        let mut c = VerificationConfig::default();
        c.default_check_timeout_secs = 0;
        assert!(c.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Engine — happy path
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn empty_store_starts_clean() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        assert!(store.lock().await.is_empty());
    }

    #[tokio::test]
    async fn engine_all_pass() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let engine = VerificationEngine::new(
            VerificationConfig::default().with_subject("ws"),
            store.clone(),
        )
        .unwrap();
        let mut runner = MockRunner::default();
        let report = engine.run(&mut runner).await;
        assert!(report.passed());
        assert_eq!(report.required_failures, 0);
        assert_eq!(report.not_run_count, 0);
        assert_eq!(report.required_skips, 0);
        assert!(report.passed_count > 0);
    }

    #[tokio::test]
    async fn engine_required_failure_blocks() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let engine = VerificationEngine::new(
            VerificationConfig::default().with_subject("ws"),
            store.clone(),
        )
        .unwrap();
        let mut runner = MockRunner {
            build: CheckOutcome::failed("compiler error"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;
        assert!(!report.passed());
        assert!(report.required_failures > 0);
    }

    #[tokio::test]
    async fn engine_optional_failure_does_not_block() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![
            VerificationCheck::new(CheckKind::Build),
            VerificationCheck::new(CheckKind::Lint).optional(),
        ];
        let engine = VerificationEngine::new(config, store).unwrap();
        let mut runner = MockRunner {
            build: CheckOutcome::passed(),
            lint: CheckOutcome::failed("style"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;
        assert!(report.passed());
        assert_eq!(report.optional_failures, 1);
    }

    #[tokio::test]
    async fn engine_errored_required_blocks() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let engine = VerificationEngine::new(
            VerificationConfig::default().with_subject("ws"),
            store.clone(),
        )
        .unwrap();
        let mut runner = MockRunner {
            test: CheckOutcome::errored("could not start runner"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;
        assert!(!report.passed());
    }

    // ------------------------------------------------------------------
    // Evidence recording
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn evidence_recorded_on_pass() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store.clone()).unwrap();

        let mut runner = MockRunner::default();
        let report = engine.run(&mut runner).await;
        assert!(report.passed());

        let s = store.lock().await;
        let claim = s.get(ClaimKind::Compiles, "ws").unwrap();
        assert!(!claim.evidence.is_empty());
        assert_eq!(claim.evidence[0].direction, EvidenceDirection::Supports);
    }

    #[tokio::test]
    async fn evidence_recorded_on_fail() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store.clone()).unwrap();

        let mut runner = MockRunner {
            build: CheckOutcome::failed("boom"),
            ..Default::default()
        };
        let _ = engine.run(&mut runner).await;

        let s = store.lock().await;
        let claim = s.get(ClaimKind::Compiles, "ws").unwrap();
        assert!(!claim.evidence.is_empty());
        assert_eq!(claim.evidence[0].direction, EvidenceDirection::Refutes);
        assert_eq!(
            s.status(ClaimKind::Compiles, "ws"),
            crate::evidence::ClaimStatus::Refuted
        );
    }

    #[tokio::test]
    async fn skipped_check_records_neutral_evidence() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store.clone()).unwrap();

        let mut runner = MockRunner {
            build: CheckOutcome::skipped("no build tool"),
            ..Default::default()
        };
        let _ = engine.run(&mut runner).await;

        let s = store.lock().await;
        let claim = s.get(ClaimKind::Compiles, "ws").unwrap();
        assert_eq!(claim.evidence[0].direction, EvidenceDirection::Neutral);
    }

    #[tokio::test]
    async fn record_skipped_false_omits_evidence() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.record_skipped = false;
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store.clone()).unwrap();

        let mut runner = MockRunner {
            build: CheckOutcome::skipped("no build tool"),
            ..Default::default()
        };
        let _ = engine.run(&mut runner).await;

        let s = store.lock().await;
        assert!(s.get(ClaimKind::Compiles, "ws").is_none());
    }

    #[tokio::test]
    async fn custom_check_records_no_evidence() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Custom).with_label("my-check")];
        let engine = VerificationEngine::new(config, store.clone()).unwrap();

        let mut runner = MockRunner::default();
        let _ = engine.run(&mut runner).await;

        let s = store.lock().await;
        assert!(s.is_empty());
    }

    #[tokio::test]
    async fn not_run_check_records_no_evidence() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store.clone()).unwrap();

        let mut runner = MockRunner {
            build: CheckOutcome::not_run("engine did not start it"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;
        assert!(!report.passed());
        assert_eq!(report.not_run_count, 1);

        let s = store.lock().await;
        assert!(s.get(ClaimKind::Compiles, "ws").is_none());
    }

    // ------------------------------------------------------------------
    // evidence_id population — the regression suite
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn evidence_id_is_populated_on_pass() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();

        let mut runner = MockRunner::default();
        let report = engine.run(&mut runner).await;
        assert!(report.passed());

        let build = report.result(CheckKind::Build).unwrap();
        assert_eq!(build.status, CheckStatus::Passed);
        assert!(build.has_evidence());
        assert!(build.evidence_id.is_some());
        assert_eq!(report.evidence_id(CheckKind::Build), build.evidence_id);
    }

    #[tokio::test]
    async fn evidence_id_is_populated_on_fail() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();

        let mut runner = MockRunner {
            build: CheckOutcome::failed("boom"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;
        assert!(!report.passed());

        let build = report.result(CheckKind::Build).unwrap();
        assert_eq!(build.status, CheckStatus::Failed);
        assert!(build.has_evidence());
    }

    #[tokio::test]
    async fn evidence_id_is_populated_on_skip_when_recorded() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();

        let mut runner = MockRunner {
            build: CheckOutcome::skipped("no tool"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;
        let build = report.result(CheckKind::Build).unwrap();
        assert_eq!(build.status, CheckStatus::Skipped);
        assert!(build.has_evidence());
    }

    #[tokio::test]
    async fn evidence_id_is_none_when_skipped_and_not_recorded() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.record_skipped = false;
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();

        let mut runner = MockRunner {
            build: CheckOutcome::skipped("no tool"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;
        let build = report.result(CheckKind::Build).unwrap();
        assert_eq!(build.status, CheckStatus::Skipped);
        assert!(build.evidence_id.is_none());
    }

    #[tokio::test]
    async fn evidence_id_is_none_for_custom_checks() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Custom).with_label("my-check")];
        let engine = VerificationEngine::new(config, store).unwrap();

        let mut runner = MockRunner::default();
        let report = engine.run(&mut runner).await;
        let custom = report.result(CheckKind::Custom).unwrap();
        assert_eq!(custom.status, CheckStatus::Passed);
        assert!(custom.evidence_id.is_none());
    }

    #[tokio::test]
    async fn evidence_id_is_none_on_optional_failure_when_not_recorded() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.record_optional_failures = false;
        config.plan = vec![VerificationCheck::new(CheckKind::Lint).optional()];
        let engine = VerificationEngine::new(config, store).unwrap();

        let mut runner = MockRunner {
            lint: CheckOutcome::failed("style"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;
        let lint = report.result(CheckKind::Lint).unwrap();
        assert_eq!(lint.status, CheckStatus::Failed);
        assert!(!lint.required);
        assert!(lint.evidence_id.is_none());
    }

    #[tokio::test]
    async fn evidence_id_is_monotone_across_runs() {
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![
            VerificationCheck::new(CheckKind::Build),
            VerificationCheck::new(CheckKind::Test),
        ];

        let store1 = Arc::new(Mutex::new(EvidenceStore::new()));
        let e1 = VerificationEngine::new(config.clone(), store1).unwrap();
        let mut r1 = MockRunner::default();
        let rep1 = e1.run(&mut r1).await;

        let store2 = Arc::new(Mutex::new(EvidenceStore::new()));
        let e2 = VerificationEngine::new(config, store2).unwrap();
        let mut r2 = MockRunner::default();
        let rep2 = e2.run(&mut r2).await;

        assert_eq!(
            rep1.evidence_id(CheckKind::Build),
            rep2.evidence_id(CheckKind::Build)
        );
        assert_eq!(
            rep1.evidence_id(CheckKind::Test),
            rep2.evidence_id(CheckKind::Test)
        );
        assert_ne!(
            rep1.evidence_id(CheckKind::Build),
            rep1.evidence_id(CheckKind::Test)
        );
    }

    #[tokio::test]
    async fn evidence_id_serde_round_trip() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();
        let mut runner = MockRunner::default();
        let report = engine.run(&mut runner).await;

        let json = serde_json::to_string(&report).unwrap();
        let back: VerificationReport = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.evidence_id(CheckKind::Build),
            report.evidence_id(CheckKind::Build)
        );
        assert!(back.evidence_id(CheckKind::Build).is_some());
    }

    #[tokio::test]
    async fn evidence_id_render_shows_when_present() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();
        let mut runner = MockRunner::default();
        let report = engine.run(&mut runner).await;
        let build = report.result(CheckKind::Build).unwrap();
        let rendered = build.render();
        assert!(rendered.contains("ev="));
    }

    // ------------------------------------------------------------------
    // Failure-count normalization regression suite
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn build_result_normalizes_passed_with_failures() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();

        let mut build = CheckOutcome::passed();
        build.failure_count = 5;
        let mut runner = MockRunner {
            build,
            ..Default::default()
        };

        let report = engine.run(&mut runner).await;
        let build = report.result(CheckKind::Build).unwrap();
        assert_eq!(build.status, CheckStatus::Passed);
        assert_eq!(build.failure_count, 0);
    }

    #[tokio::test]
    async fn build_result_normalizes_failed_without_failures() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();

        let mut build = CheckOutcome::failed("boom");
        build.failure_count = 0;
        let mut runner = MockRunner {
            build,
            ..Default::default()
        };

        let report = engine.run(&mut runner).await;
        let build = report.result(CheckKind::Build).unwrap();
        assert_eq!(build.status, CheckStatus::Failed);
        assert!(build.failure_count >= 1);
    }

    // ------------------------------------------------------------------
    // NotRun aggregation regression suite
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn not_run_result_uses_not_run_status() {
        let engine =
            VerificationEngine::with_fresh_store(VerificationConfig::default().with_subject("ws"))
                .unwrap();
        let check = VerificationCheck::new(CheckKind::Build);
        let result = engine.not_run_result(&check, "phase timed out");
        assert_eq!(result.status, CheckStatus::NotRun);
        assert!(result.status.is_non_verdict());
        assert!(!result.status.is_terminal());
    }

    #[tokio::test]
    async fn aggregation_counts_not_run_separately() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![
            VerificationCheck::new(CheckKind::Build),
            VerificationCheck::new(CheckKind::Test),
        ];
        let engine = VerificationEngine::new(config, store).unwrap();

        let mut runner = MockRunner {
            build: CheckOutcome::passed(),
            test: CheckOutcome::not_run("deadline expired"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;

        assert_eq!(report.passed_count, 1);
        assert_eq!(report.not_run_count, 1);
        assert_eq!(report.skipped_count, 0);
        assert_eq!(report.required_skips, 0);
        assert_eq!(report.required_failures, 0);
        assert!(!report.passed());
        assert!(report.has_required_not_run());
        report.validate().expect("the report must validate");
    }

    #[tokio::test]
    async fn required_not_run_blocks_passed() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![
            VerificationCheck::new(CheckKind::Build),
            VerificationCheck::new(CheckKind::Lint).optional(),
        ];
        let engine = VerificationEngine::new(config, store).unwrap();

        let mut runner = MockRunner {
            build: CheckOutcome::not_run("deadline expired"),
            lint: CheckOutcome::not_run("deadline expired"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;

        assert_eq!(report.not_run_count, 2);
        assert!(!report.passed());
        assert!(report.has_required_not_run());

        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![
            VerificationCheck::new(CheckKind::Build),
            VerificationCheck::new(CheckKind::Lint).optional(),
        ];
        let engine = VerificationEngine::new(config, store).unwrap();
        let mut runner = MockRunner {
            build: CheckOutcome::passed(),
            lint: CheckOutcome::not_run("deadline expired"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;
        assert_eq!(report.not_run_count, 1);
        assert!(report.passed());
        assert!(!report.has_required_not_run());
    }

    // ------------------------------------------------------------------
    // Required-skip regression suite — the Pass 4 fix
    // ------------------------------------------------------------------

    /// **The required-skip regression test.**
    ///
    /// A `required` check that the runner silently skips MUST block
    /// the report. The previous revision computed `passed` from
    /// `required_failures == 0 && !has_required_not_run()`, which
    /// omitted this case.
    #[tokio::test]
    async fn required_skip_blocks_report() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![
            VerificationCheck::new(CheckKind::Build),
            VerificationCheck::new(CheckKind::Test),
        ];
        let engine = VerificationEngine::new(config, store).unwrap();

        let mut runner = MockRunner {
            build: CheckOutcome::passed(),
            test: CheckOutcome::skipped("runner does not support tests"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;

        // The reported counters reflect the two results.
        assert_eq!(report.passed_count, 1);
        assert_eq!(report.skipped_count, 1);
        assert_eq!(report.required_skips, 1);
        assert_eq!(report.optional_skips, 0);
        assert_eq!(report.required_failures, 0);
        assert_eq!(report.optional_failures, 0);
        assert_eq!(report.not_run_count, 0);
        // And the report is correctly marked as failing.
        assert!(
            !report.passed(),
            "a required skipped check must block the report"
        );
        assert!(report.has_blocking_result());
        report.validate().expect("the report must validate");
    }

    /// **The optional-skip regression test.**
    ///
    /// An `optional` check that is skipped does NOT block the
    /// report.
    #[tokio::test]
    async fn optional_skip_does_not_block_report() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![
            VerificationCheck::new(CheckKind::Build),
            VerificationCheck::new(CheckKind::Lint).optional(),
        ];
        let engine = VerificationEngine::new(config, store).unwrap();

        let mut runner = MockRunner {
            build: CheckOutcome::passed(),
            lint: CheckOutcome::skipped("no linter configured"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;

        assert_eq!(report.passed_count, 1);
        assert_eq!(report.skipped_count, 1);
        assert_eq!(report.required_skips, 0);
        assert_eq!(report.optional_skips, 1);
        assert!(
            report.passed(),
            "an optional skipped check must not block the report"
        );
        assert!(!report.has_blocking_result());
        report.validate().expect("the report must validate");
    }

    /// **The recompute-counters regression test.**
    ///
    /// A hand-crafted `required_skips` value that does not match
    /// `results` must be refused.
    #[tokio::test]
    async fn report_validate_recomputes_each_counter() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();
        let mut runner = MockRunner::default();
        let report = engine.run(&mut runner).await;
        // The freshly-built report validates.
        report.validate().expect("the fresh report must validate");
        // Tamper with each counter in turn and confirm the
        // recompute check catches the drift.
        let cases: Vec<(&str, Box<dyn Fn(&mut VerificationReport)>)> = vec![
            (
                "passed_count",
                Box::new(|r| r.passed_count = r.passed_count.saturating_add(1)),
            ),
            (
                "required_failures",
                Box::new(|r| r.required_failures = r.required_failures.saturating_add(1)),
            ),
            (
                "optional_failures",
                Box::new(|r| r.optional_failures = r.optional_failures.saturating_add(1)),
            ),
            (
                "skipped_count",
                Box::new(|r| r.skipped_count = r.skipped_count.saturating_add(1)),
            ),
            (
                "required_skips",
                Box::new(|r| r.required_skips = r.required_skips.saturating_add(1)),
            ),
            (
                "optional_skips",
                Box::new(|r| r.optional_skips = r.optional_skips.saturating_add(1)),
            ),
            (
                "not_run_count",
                Box::new(|r| r.not_run_count = r.not_run_count.saturating_add(1)),
            ),
        ];
        for (name, mutate) in cases {
            let mut tampered = report.clone();
            mutate(&mut tampered);
            let r = tampered.validate();
            assert!(r.is_err(), "tampering with {} must be refused", name);
        }
    }

    #[tokio::test]
    async fn report_validate_rejects_drifted_required_failures() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();
        let mut runner = MockRunner::default();
        let mut report = engine.run(&mut runner).await;
        // Tamper with `required_failures` only.
        report.required_failures = report.required_failures.saturating_add(2);
        let r = report.validate();
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("required_failures"),
            "the error must name the drifted counter: {msg}"
        );
    }

    #[tokio::test]
    async fn report_validate_rejects_drifted_passed_count() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();
        let mut runner = MockRunner::default();
        let mut report = engine.run(&mut runner).await;
        // Tamper with `passed_count` only.
        report.passed_count = report.passed_count.saturating_add(1);
        let r = report.validate();
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("passed_count"),
            "the error must name the drifted counter: {msg}"
        );
    }

    /// **The `passed`-recompute regression test.**
    ///
    /// A hand-crafted report whose `passed` flag disagrees with
    /// `results` must be refused.
    #[tokio::test]
    async fn report_validate_rejects_drifted_passed_flag() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();
        let mut runner = MockRunner {
            build: CheckOutcome::failed("boom"),
            ..Default::default()
        };
        let mut report = engine.run(&mut runner).await;
        assert!(!report.passed);
        // Flip the flag without changing the results.
        report.passed = true;
        let r = report.validate();
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("passed"),
            "the error must name the passed flag: {msg}"
        );
    }

    // ------------------------------------------------------------------
    // Closed-sum regression suite
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn report_validate_rejects_count_mismatch() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();
        let mut runner = MockRunner::default();
        let mut report = engine.run(&mut runner).await;
        report.validate().expect("the fresh report must validate");
        // Tamper: add a phantom result that no counter accounts for.
        report.results.push(CheckResult {
            kind: CheckKind::Custom,
            label: "phantom".into(),
            required: false,
            status: CheckStatus::Passed,
            summary: String::new(),
            reference: None,
            content_hash: None,
            failure_count: 0,
            duration_ms: 0,
            evidence_id: None,
            reason: String::new(),
        });
        let r = report.validate();
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn report_validate_accepts_clean() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let engine =
            VerificationEngine::new(VerificationConfig::default().with_subject("ws"), store)
                .unwrap();
        let mut runner = MockRunner::default();
        let report = engine.run(&mut runner).await;
        assert!(report.validate().is_ok());
    }

    #[test]
    fn report_validate_rejects_inconsistent_passed() {
        let mut r = VerificationReport::new("ws");
        r.passed = true;
        r.required_failures = 1;
        let err = r.validate().unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("aggregation") || msg.contains("required") || msg.contains("passed_count")
        );
    }

    #[test]
    fn report_validate_rejects_passed_with_required_not_run() {
        let mut r = VerificationReport::new("ws");
        r.passed = true;
        r.results.push(CheckResult {
            kind: CheckKind::Build,
            label: "build".into(),
            required: true,
            status: CheckStatus::NotRun,
            summary: String::new(),
            reference: None,
            content_hash: None,
            failure_count: 0,
            duration_ms: 0,
            evidence_id: None,
            reason: String::new(),
        });
        r.not_run_count = 1;
        let err = r.validate().unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("passed") || msg.contains("not_run"),
            "error should name the mismatch: {msg}"
        );
    }

    // ------------------------------------------------------------------
    // Fail-fast
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn fail_fast_stops_after_first_blocker() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.fail_fast = true;
        config.plan = vec![
            VerificationCheck::new(CheckKind::Build),
            VerificationCheck::new(CheckKind::Test),
            VerificationCheck::new(CheckKind::Lint),
        ];
        let engine = VerificationEngine::new(config, store).unwrap();
        let mut runner = MockRunner {
            build: CheckOutcome::failed("x"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;
        assert_eq!(report.results.len(), 1);
    }

    #[tokio::test]
    async fn fail_fast_stops_on_required_skip() {
        // With the Pass-4 fix, a required Skipped is a blocker, so
        // fail_fast correctly stops.
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.fail_fast = true;
        config.plan = vec![
            VerificationCheck::new(CheckKind::Build),
            VerificationCheck::new(CheckKind::Test),
        ];
        let engine = VerificationEngine::new(config, store).unwrap();
        let mut runner = MockRunner {
            build: CheckOutcome::skipped("no build tool"),
            ..Default::default()
        };
        let report = engine.run(&mut runner).await;
        assert_eq!(report.results.len(), 1);
        assert!(!report.passed());
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn engine_is_deterministic() {
        let store1 = Arc::new(Mutex::new(EvidenceStore::new()));
        let store2 = Arc::new(Mutex::new(EvidenceStore::new()));
        let cfg = VerificationConfig::default().with_subject("ws");
        let e1 = VerificationEngine::new(cfg.clone(), store1).unwrap();
        let e2 = VerificationEngine::new(cfg, store2).unwrap();

        let mut r1 = MockRunner::default();
        let mut r2 = MockRunner::default();
        let rep1 = e1.run(&mut r1).await;
        let rep2 = e2.run(&mut r2).await;

        assert_eq!(rep1.passed, rep2.passed);
        assert_eq!(rep1.passed_count, rep2.passed_count);
        assert_eq!(rep1.required_failures, rep2.required_failures);
        assert_eq!(rep1.required_skips, rep2.required_skips);
        assert_eq!(rep1.optional_skips, rep2.optional_skips);
        assert_eq!(rep1.not_run_count, rep2.not_run_count);
        assert_eq!(rep1.results.len(), rep2.results.len());
        for (a, b) in rep1.results.iter().zip(rep2.results.iter()) {
            assert_eq!(a.kind, b.kind);
            assert_eq!(a.status, b.status);
            assert_eq!(a.evidence_id, b.evidence_id);
        }
    }

    // ------------------------------------------------------------------
    // Report
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn report_render_contains_results() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();
        let mut runner = MockRunner::default();
        let report = engine.run(&mut runner).await;
        let s = report.render();
        assert!(s.contains("verification"));
        assert!(s.contains("build"));
    }

    #[tokio::test]
    async fn report_kind_passed() {
        let store = Arc::new(Mutex::new(EvidenceStore::new()));
        let mut config = VerificationConfig::default().with_subject("ws");
        config.plan = vec![VerificationCheck::new(CheckKind::Build)];
        let engine = VerificationEngine::new(config, store).unwrap();
        let mut runner = MockRunner::default();
        let report = engine.run(&mut runner).await;
        assert!(report.kind_passed(CheckKind::Build));
        assert!(!report.kind_passed(CheckKind::Test));
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn report_serde_round_trip() {
        let mut r = VerificationReport::new("ws");
        r.passed = true;
        r.passed_count = 1;
        r.results.push(CheckResult {
            kind: CheckKind::Build,
            label: "build".into(),
            required: true,
            status: CheckStatus::Passed,
            summary: "ok".into(),
            reference: None,
            content_hash: None,
            failure_count: 0,
            duration_ms: 100,
            evidence_id: Some(1),
            reason: String::new(),
        });
        let j = serde_json::to_string(&r).unwrap();
        let back: VerificationReport = serde_json::from_str(&j).unwrap();
        assert_eq!(back.passed, r.passed);
        assert_eq!(back.results.len(), 1);
        assert_eq!(back.results[0].evidence_id, Some(1));
        assert_eq!(back.required_skips, 0);
        assert_eq!(back.optional_skips, 0);
    }

    #[test]
    fn report_denies_unknown_fields() {
        let j = r#"{"schema":1,"subject":"ws","results":[],"warnings":[],"passed":false,"required_failures":0,"optional_failures":0,"passed_count":0,"skipped_count":0,"required_skips":0,"optional_skips":0,"not_run_count":0,"duration_ms":0,"total_checks":0,"evaluated_at_unix":0,"timed_out":false,"surprise":true}"#;
        assert!(serde_json::from_str::<VerificationReport>(j).is_err());
    }

    /// **The backward-compatibility regression test.**
    ///
    /// A report serialized before `required_skips`, `optional_skips`,
    /// and `not_run_count` existed must deserialize with those
    /// fields at 0.
    #[test]
    fn report_serde_backward_compat_without_required_skips() {
        let j = r#"{"schema":1,"subject":"ws","results":[],"warnings":[],"passed":false,"required_failures":0,"optional_failures":0,"passed_count":0,"skipped_count":0,"duration_ms":0,"total_checks":0,"evaluated_at_unix":0,"timed_out":false}"#;
        let r: VerificationReport = serde_json::from_str(j).unwrap();
        assert_eq!(r.not_run_count, 0);
        assert_eq!(r.required_skips, 0);
        assert_eq!(r.optional_skips, 0);
    }

    // ------------------------------------------------------------------
    // Bounds
    // ------------------------------------------------------------------

    #[test]
    fn truncate_string_is_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn plan_is_capped() {
        let mut config = VerificationConfig::default();
        config.plan = (0..100)
            .map(|_| VerificationCheck::new(CheckKind::Build))
            .collect();
        let r = config.validate();
        assert!(r.is_err());
    }

    // Differential check
    // ---------------------------------------------------------------

    fn diff_case(id: &str, hash: &str) -> DifferentialCase {
        DifferentialCase {
            id: id.to_string(),
            output_hash: hash.to_string(),
        }
    }

    fn diff_spec() -> DifferentialSpec {
        DifferentialSpec {
            before: vec![
                diff_case("login", "aaa"),
                diff_case("logout", "bbb"),
                diff_case("refresh", "ccc"),
            ],
            intended_changed: vec!["refresh".to_string()],
        }
    }

    fn diff_after_full() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("login".to_string(), "aaa".to_string()),
            ("logout".to_string(), "bbb".to_string()),
            ("refresh".to_string(), "ddd".to_string()),
        ])
    }

    #[test]
    fn differential_kind_labels_and_parses() {
        assert_eq!(CheckKind::Differential.label(), "differential");
        assert_eq!(CheckKind::parse("differential"), CheckKind::Differential);
        assert_eq!(CheckKind::parse("diff"), CheckKind::Differential);
        assert_eq!(
            CheckKind::Differential.evidence_strength(),
            EvidenceStrength::Authoritative
        );
    }

    #[test]
    fn differential_rejects_empty_and_duplicate_cases() {
        let empty = DifferentialSpec::default();
        assert!(empty.validate().is_err());
        let mut dup = diff_spec();
        dup.before.push(diff_case("login", "zzz"));
        assert!(dup.validate().is_err());
    }

    #[test]
    fn differential_rejects_intended_without_observation() {
        let mut spec = diff_spec();
        spec.intended_changed.push("ghost".to_string());
        assert!(spec.validate().is_err());
    }

    #[test]
    fn differential_passes_on_declared_change_only() {
        let spec = diff_spec();
        let report = compare_differential(&spec, &diff_after_full()).unwrap();
        assert!(report.passed());
        assert_eq!(report.unchanged, 2);
        assert_eq!(report.intended, 1);
        assert_eq!(report.total, 3);
        assert!(!report.content_hash.is_empty());
    }

    #[test]
    fn differential_fails_on_undeclared_change() {
        let spec = diff_spec();
        let mut after = diff_after_full();
        after.insert("login".to_string(), "zzz".to_string());
        let report = compare_differential(&spec, &after).unwrap();
        assert!(!report.passed());
        assert_eq!(report.unintended, vec!["login".to_string()]);
    }

    #[test]
    fn differential_fails_on_missing_and_added_cases() {
        let spec = diff_spec();
        let mut after = diff_after_full();
        after.remove("logout");
        after.insert("phantom".to_string(), "qqq".to_string());
        let report = compare_differential(&spec, &after).unwrap();
        assert!(!report.passed());
        assert_eq!(report.missing, vec!["logout".to_string()]);
        assert_eq!(report.added, vec!["phantom".to_string()]);
    }

    #[test]
    fn differential_report_is_deterministic() {
        let spec = diff_spec();
        let a = compare_differential(&spec, &diff_after_full()).unwrap();
        let b = compare_differential(&spec, &diff_after_full()).unwrap();
        assert_eq!(a, b);
    }

    #[tokio::test]
    async fn differential_runner_reports_through_trait() {
        let mut runner = DifferentialRunner::new(diff_spec(), diff_after_full()).unwrap();
        let ok = runner.run_differential(None).await.unwrap();
        assert_eq!(ok.status, CheckStatus::Passed);

        let mut after = diff_after_full();
        after.insert("login".to_string(), "zzz".to_string());
        let mut bad = DifferentialRunner::new(diff_spec(), after).unwrap();
        let failed = bad.run_differential(None).await.unwrap();
        assert_eq!(failed.status, CheckStatus::Failed);
        assert!(failed.content_hash.is_some());
    }
}
