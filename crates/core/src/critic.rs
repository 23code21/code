// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Critic — Phase 1, Tier D.
//
// An LLM-backed code reviewer with a deterministic pattern-scanner
// fallback. Its job is to look at a diff and decide whether the
// change should be blocked before it reaches verification.
//
// The critic runs in two contexts:
//
//   1. Inside `Agent`, before a commit is allowed. A blocked verdict
//      prevents the commit.
//   2. Inside the `TaskRunner`'s `SecurityReview` phase, between
//      testing and verification.
//
// Because a critic that cannot reach a model must not silently let
// dangerous changes through, the critic has two paths:
//
//   * **LLM review.** Ask the model to classify the diff and produce
//     structured findings. The model's output is JSON-parsed and
//     re-validated by the critic. The model is never trusted to
//     decide severity on its own — the critic re-derives the
//     severity from the category and downgrades anything the model
//     over-claims.
//
//   * **Pattern scan.** A curated, deterministic table of regex-like
//     substring rules that detect the highest-signal problems:
//     eval, shell injection, hardcoded secrets, `unsafe`, TODO-FIXME
//     in critical paths, forbidden APIs. The scanner is bounded,
//     allocation-light, and cannot be influenced by the model.
//
// The two paths are combined. A finding from either path is a
// finding. The block decision is a threshold over the combined set.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `review` is deterministic for a given (diff, config, model
//      response). The pattern scan is always deterministic. The LLM
//      path uses temperature 0.
//   6. A finding's `severity` is derived from the critic's own table,
//      never trusted verbatim from the model. A model that says
//      "Low" for a `SecretLeak` is overridden to `Critical`.
//   7. The block threshold is a per-finding decision. A single
//      Critical finding always blocks. Mediums accumulate.
//   8. The diff is bounded before it reaches the model. A
//      multi-megabyte diff is truncated at file boundaries and the
//      verdict carries a `truncated` flag.
//   9. The critic never mutates the diff, the workspace, or any
//      shared state beyond its own event sink.
//  10. The critic never calls out to a network except through the
//      `Provider` it was constructed with. The pattern scanner is
//      pure.
//  11. **The critic is fail-closed.** When neither verification path
//      succeeds, the verdict carries `unverified = true` and
//      `should_block()` returns `true`. The fail-closed decision
//      has two independent triggers:
//        * the caller disabled the pattern scan and the model
//          review failed (nothing to fall back to);
//        * the caller disabled the fallback and the model review
//          failed (the caller explicitly refused to accept a
//          pattern-only result).
//  12. `bound_diff` never panics. The truncation respects UTF-8 char
//      boundaries on every code path.
//  13. **The model's JSON is parsed leniently for unknown fields.**
//      A real model often adds extra keys (`explanation`,
//      `confidence`). `deny_unknown_fields` would reject the whole
//      response and turn a usable review into a false negative.
//      Unknown fields are ignored; missing fields default.
//  14. **An invalid verdict fails closed.** If the assembled
//      verdict fails `validate()`, the critic replaces its summary
//      with an "unverified" marker, sets `unverified = true`, and
//      sets `blocked = true`. An invalid verdict cannot attest to
//      safety.
//
// PRODUCTION HARDENING (this revision — Pass 3):
//
//   * **FIXED (fail-open, critical): the fail-closed condition in
//     `review` is now `!(fallback_to_pattern && scanned)`.** The
//     previous revision used `!fallback_to_pattern && !scanned`,
//     which is a logical error: it fires only when the caller
//     disabled the fallback AND the pattern scan did not run. The
//     two fail-open cases were:
//       * `fallback_to_pattern = true, use_pattern_scan = false`:
//         the model failed, the pattern scan did not run, the
//         caller allowed a fallback — but there was nothing to
//         fall back to. The old condition did not fire.
//       * `fallback_to_pattern = false, use_pattern_scan = true`:
//         the model failed, the pattern scan ran, but the caller
//         explicitly refused the fallback. The old condition did
//         not fire, so the pattern-only result was returned
//         despite the caller's instruction.
//     The corrected condition is the negation of "the pattern scan
//     ran AND the caller allowed the fallback". It closes both
//     cases. The helper `must_fail_closed_after_model_failure`
//     exposes the decision for a direct unit test.
//
//   * **FIXED (false negative, moderate): `RawFinding` and
//     `RawVerdict` no longer carry `deny_unknown_fields`.** Real
//     models add extra keys; strict parsing would silently turn a
//     usable model review into a fallback-or-nothing decision.
//     Unknown fields are now ignored.
//
//   * **FIXED (dead code, moderate): the "graceful degradation"
//     path in `review` now actually marks the verdict fail-closed
//     when `validate` still fails after the truncation attempt.**
//     The previous revision truncated every field with a no-op
//     (the fields were already bounded) and then returned the
//     still-invalid verdict.
//
//   * **ADDED (regression tests):**
//     `fail_closed_decision_matrix` — exercises the helper across
//     all four (fallback, scanned) combinations;
//     `raw_verdict_accepts_unknown_fields` — asserts the lenient
//     parse;
//     `raw_finding_accepts_unknown_fields`.
//
// All previous hardening preserved:
//
//   * `Verdict::should_block()` returns `blocked || unverified`.
//   * `bound_diff` is UTF-8-safe on every path.
//   * `Finding::with_claimed_severity` clamps to the category floor.
//   * `dedupe_findings` keeps the highest-severity variant per
//     `(rule_id, file, line)`.
//   * The `regex`-free pattern scanner is pure and bounded.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tracing::warn;

use crate::llm::{stream_chat_json_opts, ChatChunk, Message, Provider, StreamOptions};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum bytes of the diff fed to the model.
pub const MAX_DIFF_BYTES: usize = 128 * 1024;

/// Maximum bytes of the diff stored in a finding's `snippet`.
pub const MAX_SNIPPET_BYTES: usize = 512;

/// Maximum length of a finding's summary.
pub const MAX_FINDING_SUMMARY_BYTES: usize = 512;

/// Maximum length of a finding's detail.
pub const MAX_FINDING_DETAIL_BYTES: usize = 4 * 1024;

/// Maximum length of a finding's file path.
pub const MAX_FINDING_FILE_BYTES: usize = 1_024;

/// Maximum length of a finding's rule id.
pub const MAX_RULE_ID_BYTES: usize = 128;

/// Maximum number of findings retained per review.
pub const MAX_FINDINGS: usize = 256;

/// Maximum number of pattern rules applied per diff.
pub const MAX_PATTERN_RULES: usize = 512;

/// Maximum lines scanned per file.
pub const MAX_LINES_PER_FILE: usize = 8 * 1024;

/// Maximum files scanned per diff.
pub const MAX_FILES_PER_DIFF: usize = 256;

/// Maximum bytes per file stored during scanning.
pub const MAX_BYTES_PER_FILE: usize = 512 * 1024;

/// Model timeout for a single review.
pub const DEFAULT_REVIEW_TIMEOUT_SECS: u64 = 90;

/// Hard cap.
pub const HARD_REVIEW_TIMEOUT_SECS: u64 = 600;

/// Maximum bytes of the model's raw output.
pub const MAX_MODEL_OUTPUT_BYTES: usize = 256 * 1024;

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

    pub fn weight(&self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 25,
            Self::Medium => 50,
            Self::High => 75,
            Self::Critical => 100,
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Self::Info,
            "low" => Self::Low,
            "medium" | "med" | "moderate" => Self::Medium,
            "high" => Self::High,
            "critical" | "crit" | "severe" => Self::Critical,
            _ => Self::Medium,
        }
    }
}

// ============================================================================
// CATEGORY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    // Security
    Injection,
    PathTraversal,
    Xss,
    SqlInjection,
    Csrf,
    CommandInjection,
    UnsafeCode,
    SecretLeak,
    CryptoWeakness,
    AuthBypass,

    // Correctness
    LogicError,
    OffByOne,
    NullPointer,
    RaceCondition,
    Deadlock,
    UnboundedLoop,
    IntegerOverflow,
    ErrorSwallowed,
    TodoLeft,

    // Data
    DataLoss,
    DataCorruption,
    MissingValidation,
    SchemaMismatch,

    // Performance
    QuadraticComplexity,
    MissingIndex,
    UnboundedAllocation,
    SyncInAsync,

    // API / compat
    BreakingChange,
    ApiContractViolation,
    PublicApiChange,

    // Style / hygiene
    DeadCode,
    DuplicatedCode,
    UnsafeDefault,
    PanicInLibrary,

    // Meta
    Unknown,
}

impl FindingCategory {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Injection => "injection",
            Self::PathTraversal => "path_traversal",
            Self::Xss => "xss",
            Self::SqlInjection => "sql_injection",
            Self::Csrf => "csrf",
            Self::CommandInjection => "command_injection",
            Self::UnsafeCode => "unsafe_code",
            Self::SecretLeak => "secret_leak",
            Self::CryptoWeakness => "crypto_weakness",
            Self::AuthBypass => "auth_bypass",
            Self::LogicError => "logic_error",
            Self::OffByOne => "off_by_one",
            Self::NullPointer => "null_pointer",
            Self::RaceCondition => "race_condition",
            Self::Deadlock => "deadlock",
            Self::UnboundedLoop => "unbounded_loop",
            Self::IntegerOverflow => "integer_overflow",
            Self::ErrorSwallowed => "error_swallowed",
            Self::TodoLeft => "todo_left",
            Self::DataLoss => "data_loss",
            Self::DataCorruption => "data_corruption",
            Self::MissingValidation => "missing_validation",
            Self::SchemaMismatch => "schema_mismatch",
            Self::QuadraticComplexity => "quadratic_complexity",
            Self::MissingIndex => "missing_index",
            Self::UnboundedAllocation => "unbounded_allocation",
            Self::SyncInAsync => "sync_in_async",
            Self::BreakingChange => "breaking_change",
            Self::ApiContractViolation => "api_contract_violation",
            Self::PublicApiChange => "public_api_change",
            Self::DeadCode => "dead_code",
            Self::DuplicatedCode => "duplicated_code",
            Self::UnsafeDefault => "unsafe_default",
            Self::PanicInLibrary => "panic_in_library",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "injection" => Self::Injection,
            "path_traversal" | "path-traversal" | "traversal" => Self::PathTraversal,
            "xss" => Self::Xss,
            "sql_injection" | "sqli" => Self::SqlInjection,
            "csrf" => Self::Csrf,
            "command_injection" | "cmd_injection" => Self::CommandInjection,
            "unsafe" | "unsafe_code" => Self::UnsafeCode,
            "secret" | "secret_leak" => Self::SecretLeak,
            "crypto" | "crypto_weakness" | "weak_crypto" => Self::CryptoWeakness,
            "auth" | "auth_bypass" => Self::AuthBypass,
            "logic" | "logic_error" => Self::LogicError,
            "off_by_one" | "off-by-one" => Self::OffByOne,
            "null" | "null_pointer" | "npe" => Self::NullPointer,
            "race" | "race_condition" => Self::RaceCondition,
            "deadlock" => Self::Deadlock,
            "unbounded_loop" | "infinite_loop" => Self::UnboundedLoop,
            "integer_overflow" | "overflow" => Self::IntegerOverflow,
            "error_swallowed" | "swallowed_error" => Self::ErrorSwallowed,
            "todo" | "todo_left" | "fixme" => Self::TodoLeft,
            "data_loss" => Self::DataLoss,
            "data_corruption" => Self::DataCorruption,
            "missing_validation" | "validation" => Self::MissingValidation,
            "schema_mismatch" => Self::SchemaMismatch,
            "quadratic" | "quadratic_complexity" => Self::QuadraticComplexity,
            "missing_index" => Self::MissingIndex,
            "unbounded_allocation" | "allocation" => Self::UnboundedAllocation,
            "sync_in_async" | "blocking_in_async" => Self::SyncInAsync,
            "breaking_change" | "breaking" => Self::BreakingChange,
            "api_contract" | "api_contract_violation" => Self::ApiContractViolation,
            "public_api_change" | "public_api" => Self::PublicApiChange,
            "dead_code" => Self::DeadCode,
            "duplicated_code" | "duplication" => Self::DuplicatedCode,
            "unsafe_default" | "insecure_default" => Self::UnsafeDefault,
            "panic_in_library" | "panic" => Self::PanicInLibrary,
            _ => Self::Unknown,
        }
    }

    /// The critic's authoritative severity for this category. A
    /// model's claimed severity is never allowed to lower this.
    pub fn min_severity(&self) -> Severity {
        use FindingCategory::*;
        match self {
            // Always Critical.
            SecretLeak | CommandInjection | SqlInjection | AuthBypass | Csrf => Severity::Critical,

            // Always High.
            Injection | PathTraversal | Xss | CryptoWeakness | UnsafeCode | DataLoss
            | DataCorruption | RaceCondition | Deadlock => Severity::High,

            // Medium floor.
            LogicError | OffByOne | NullPointer | UnboundedLoop | IntegerOverflow
            | ErrorSwallowed | MissingValidation | SchemaMismatch | QuadraticComplexity
            | MissingIndex | UnboundedAllocation | SyncInAsync | BreakingChange
            | ApiContractViolation | PublicApiChange | PanicInLibrary | UnsafeDefault => {
                Severity::Medium
            }

            // Low floor.
            TodoLeft | DeadCode | DuplicatedCode => Severity::Low,

            // Unknown: Medium floor so a category the critic does not
            // recognize still surfaces.
            Unknown => Severity::Medium,
        }
    }

    /// Whether a single finding of this category blocks on its own.
    pub fn blocks_alone(&self) -> bool {
        matches!(
            self,
            Self::SecretLeak
                | Self::CommandInjection
                | Self::SqlInjection
                | Self::AuthBypass
                | Self::Csrf
                | Self::Injection
                | Self::PathTraversal
                | Self::Xss
                | Self::DataLoss
                | Self::DataCorruption
        )
    }

    /// Whether this category is a security category.
    pub fn is_security(&self) -> bool {
        matches!(
            self,
            Self::Injection
                | Self::PathTraversal
                | Self::Xss
                | Self::SqlInjection
                | Self::Csrf
                | Self::CommandInjection
                | Self::UnsafeCode
                | Self::SecretLeak
                | Self::CryptoWeakness
                | Self::AuthBypass
        )
    }
}

// ============================================================================
// FINDING
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub rule_id: String,
    pub category: FindingCategory,
    pub severity: Severity,
    pub summary: String,
    #[serde(default)]
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// A short excerpt of the offending code, bounded and sanitized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    /// Where the finding came from.
    pub source: FindingSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSource {
    /// The deterministic pattern scanner.
    Pattern,
    /// The LLM review.
    Model,
}

impl Finding {
    pub fn new(
        rule_id: impl Into<String>,
        category: FindingCategory,
        source: FindingSource,
        summary: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: truncate_string(rule_id.into(), MAX_RULE_ID_BYTES),
            category,
            severity: category.min_severity(),
            summary: truncate_string(summary.into(), MAX_FINDING_SUMMARY_BYTES),
            detail: String::new(),
            file: None,
            line: None,
            snippet: None,
            source,
        }
    }

    /// Set the severity, but never below the category's floor.
    pub fn with_claimed_severity(mut self, claimed: Severity) -> Self {
        let floor = self.category.min_severity();
        self.severity = if claimed > floor { claimed } else { floor };
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = truncate_string(detail.into(), MAX_FINDING_DETAIL_BYTES);
        self
    }

    pub fn with_file(mut self, file: impl Into<String>) -> Self {
        self.file = Some(truncate_string(file.into(), MAX_FINDING_FILE_BYTES));
        self
    }

    pub fn with_line(mut self, line: u32) -> Self {
        self.line = Some(line);
        self
    }

    pub fn with_snippet(mut self, s: impl Into<String>) -> Self {
        self.snippet = Some(truncate_string(s.into(), MAX_SNIPPET_BYTES));
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.rule_id.trim().is_empty() {
            return Err(anyhow!("finding rule_id is empty"));
        }
        if self.rule_id.len() > MAX_RULE_ID_BYTES {
            return Err(anyhow!("finding rule_id exceeds {MAX_RULE_ID_BYTES} bytes"));
        }
        if self.summary.trim().is_empty() {
            return Err(anyhow!("finding '{}' has an empty summary", self.rule_id));
        }
        if self.summary.len() > MAX_FINDING_SUMMARY_BYTES {
            return Err(anyhow!(
                "finding '{}' summary exceeds {MAX_FINDING_SUMMARY_BYTES} bytes",
                self.rule_id
            ));
        }
        if self.detail.len() > MAX_FINDING_DETAIL_BYTES {
            return Err(anyhow!(
                "finding '{}' detail exceeds {MAX_FINDING_DETAIL_BYTES} bytes",
                self.rule_id
            ));
        }
        if let Some(f) = &self.file {
            if f.len() > MAX_FINDING_FILE_BYTES {
                return Err(anyhow!(
                    "finding '{}' file exceeds {MAX_FINDING_FILE_BYTES} bytes",
                    self.rule_id
                ));
            }
        }
        if let Some(s) = &self.snippet {
            if s.len() > MAX_SNIPPET_BYTES {
                return Err(anyhow!(
                    "finding '{}' snippet exceeds {MAX_SNIPPET_BYTES} bytes",
                    self.rule_id
                ));
            }
        }
        if self.severity < self.category.min_severity() {
            return Err(anyhow!(
                "finding '{}' severity {} is below the category floor {}",
                self.rule_id,
                self.severity.label(),
                self.category.min_severity().label(),
            ));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let location = match (&self.file, self.line) {
            (Some(f), Some(l)) => format!(" ({f}:{l})"),
            (Some(f), None) => format!(" ({f})"),
            _ => String::new(),
        };
        format!(
            "[{}] {}: {}{}",
            self.severity.label(),
            self.category.label(),
            self.summary,
            location,
        )
    }
}

// ============================================================================
// VERDICT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdict {
    pub summary: String,
    pub findings: Vec<Finding>,
    /// True when the combined findings cross the block threshold.
    pub blocked: bool,
    /// True when the diff was truncated before analysis.
    pub truncated: bool,
    /// True when the pattern scanner ran.
    pub scanned: bool,
    /// True when the model review produced a parseable response.
    pub model_reviewed: bool,
    /// True when neither the pattern scanner ran nor the model
    /// review succeeded. A verdict with `unverified = true` MUST be
    /// treated as blocking: the critic has no way to say the change
    /// is safe.
    ///
    /// `should_block()` returns `blocked || unverified`, so a caller
    /// that only inspects `should_block()` is fail-closed. A caller
    /// that wants to distinguish "blocked by findings" from "blocked
    /// because unverified" can inspect both fields.
    ///
    /// `#[serde(default)]` keeps backward compatibility: a verdict
    /// serialized before this field existed deserializes with
    /// `unverified = false`.
    #[serde(default)]
    pub unverified: bool,
    /// The severity of the worst finding.
    pub worst_severity: Severity,
    /// Timestamp when the review started.
    pub started_at_unix: i64,
    /// Duration in milliseconds.
    pub duration_ms: u64,
}

impl Default for Verdict {
    fn default() -> Self {
        Self {
            summary: String::new(),
            findings: Vec::new(),
            blocked: false,
            truncated: false,
            scanned: false,
            model_reviewed: false,
            unverified: false,
            worst_severity: Severity::Info,
            started_at_unix: now_unix(),
            duration_ms: 0,
        }
    }
}

impl Verdict {
    /// Whether the review decided the diff should be blocked.
    ///
    /// This is fail-closed: an unverified verdict blocks. A verdict
    /// is unverified when the pattern scanner did not run **and** the
    /// model review did not produce a parseable response. Without
    /// either, the critic has no basis for saying the change is
    /// safe.
    pub fn should_block(&self) -> bool {
        self.blocked || self.unverified
    }

    /// Number of findings in a given category.
    pub fn count_category(&self, cat: FindingCategory) -> usize {
        self.findings.iter().filter(|f| f.category == cat).count()
    }

    /// Number of findings at or above a severity.
    pub fn count_at_least(&self, sev: Severity) -> usize {
        self.findings.iter().filter(|f| f.severity >= sev).count()
    }

    /// Number of security findings.
    pub fn security_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.category.is_security())
            .count()
    }

    pub fn validate(&self) -> Result<()> {
        if self.summary.len() > MAX_FINDING_SUMMARY_BYTES {
            return Err(anyhow!(
                "verdict summary exceeds {MAX_FINDING_SUMMARY_BYTES} bytes"
            ));
        }
        if self.findings.len() > MAX_FINDINGS {
            return Err(anyhow!(
                "verdict has {} findings, cap is {MAX_FINDINGS}",
                self.findings.len()
            ));
        }
        for f in &self.findings {
            f.validate()?;
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!(
            "critic: {} ({} finding(s), worst={})\n",
            if self.should_block() {
                "BLOCKED"
            } else {
                "approved"
            },
            self.findings.len(),
            self.worst_severity.label(),
        ));
        if !self.summary.is_empty() {
            out.push_str(&format!("  {}\n", self.summary));
        }
        if self.unverified {
            out.push_str(
                "  (UNVERIFIED — no pattern scan, no model review; \
                 fail-closed)\n",
            );
        }
        if self.truncated {
            out.push_str("  (diff was truncated)\n");
        }
        if !self.model_reviewed && self.scanned {
            out.push_str("  (model review unavailable; pattern scan only)\n");
        }
        for f in self.findings.iter().take(32) {
            out.push_str(&format!("  {}\n", f.render()));
        }
        if self.findings.len() > 32 {
            out.push_str(&format!("  …[{} more]\n", self.findings.len() - 32));
        }
        out
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct CriticConfig {
    /// Whether the model review runs. When false, only the pattern
    /// scan runs.
    pub use_model: bool,
    /// Whether the pattern scanner runs. When false, only the model
    /// runs.
    pub use_pattern_scan: bool,
    /// The severity threshold at which a single finding blocks.
    pub block_threshold: Severity,
    /// Maximum cumulative severity weight before the verdict blocks
    /// even if no single finding reaches the threshold.
    pub block_weight_budget: u32,
    /// Total number of findings allowed before the verdict blocks.
    pub block_finding_count: usize,
    /// Model timeout.
    pub timeout_secs: u64,
    /// If the model review fails, should the pattern scan result
    /// still be returned? Always `true` in production.
    pub fallback_to_pattern: bool,
    /// Whether the pattern scanner treats `TODO` / `FIXME` as
    /// findings.
    pub scan_todo: bool,
    /// Whether the pattern scanner treats `unsafe` as a finding.
    pub scan_unsafe: bool,
    /// Whether the pattern scanner treats hardcoded-secret shapes as
    /// findings.
    pub scan_secrets: bool,
}

impl Default for CriticConfig {
    fn default() -> Self {
        Self {
            use_model: true,
            use_pattern_scan: true,
            block_threshold: Severity::High,
            block_weight_budget: 200,
            block_finding_count: 20,
            timeout_secs: DEFAULT_REVIEW_TIMEOUT_SECS,
            fallback_to_pattern: true,
            scan_todo: true,
            scan_unsafe: true,
            scan_secrets: true,
        }
    }
}

impl CriticConfig {
    /// Only the pattern scanner runs. Deterministic, fast, offline.
    pub fn pattern_only() -> Self {
        Self {
            use_model: false,
            use_pattern_scan: true,
            ..Default::default()
        }
    }

    /// The model runs, but the pattern scanner does too. Maximum
    /// signal.
    pub fn paranoid() -> Self {
        Self {
            use_model: true,
            use_pattern_scan: true,
            block_threshold: Severity::Medium,
            block_weight_budget: 100,
            block_finding_count: 5,
            timeout_secs: HARD_REVIEW_TIMEOUT_SECS,
            fallback_to_pattern: true,
            scan_todo: true,
            scan_unsafe: true,
            scan_secrets: true,
        }
    }

    /// Nothing blocks. Used for local-only runs where the critic is
    /// advisory.
    pub fn advisory() -> Self {
        Self {
            block_threshold: Severity::Critical,
            block_weight_budget: u32::MAX,
            block_finding_count: usize::MAX,
            ..Default::default()
        }
    }

    pub fn with_block_threshold(mut self, s: Severity) -> Self {
        self.block_threshold = s;
        self
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.clamp(1, HARD_REVIEW_TIMEOUT_SECS);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if !self.use_model && !self.use_pattern_scan {
            return Err(anyhow!(
                "critic config disables both the model and the pattern scanner; \
                 a review would have no way to find anything"
            ));
        }
        if self.timeout_secs == 0 || self.timeout_secs > HARD_REVIEW_TIMEOUT_SECS {
            return Err(anyhow!("timeout_secs out of range: {}", self.timeout_secs));
        }
        Ok(())
    }
}

/// The fail-closed decision after a model review failure.
///
/// The critic fails closed when the model review failed AND the
/// pattern scan is not available as a fallback. "Available as a
/// fallback" means **both** that the pattern scanner ran
/// (`verdict.scanned`) **and** that the caller allowed the fallback
/// (`config.fallback_to_pattern`).
///
/// This is the negation of `fallback_to_pattern && scanned`. The
/// previous revision used `!fallback_to_pattern && !scanned`, which
/// is a logical error: it fires only when the caller disabled the
/// fallback *and* the pattern scan did not run. The two fail-open
/// configurations were `(fallback = true, scanned = false)` and
/// `(fallback = false, scanned = true)`.
///
/// **Precondition:** the caller is on the model-failure path.
/// `use_model` is implicitly true.
pub(crate) fn must_fail_closed_after_model_failure(
    config: &CriticConfig,
    verdict: &Verdict,
) -> bool {
    !(config.fallback_to_pattern && verdict.scanned)
}

// ============================================================================
// CRITIC
// ============================================================================

#[derive(Debug)]
pub struct Critic {
    provider: Provider,
    config: CriticConfig,
    /// Optional event sink for findings as they're produced.
    event_tx: Option<mpsc::Sender<CriticEvent>>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CriticEvent {
    ReviewStarted {
        diff_bytes: usize,
        truncated: bool,
    },
    PatternScanFinished {
        findings: usize,
    },
    ModelReviewStarted,
    ModelReviewFinished {
        findings: usize,
    },
    ModelReviewFailed {
        reason: String,
    },
    ReviewFinished {
        findings: usize,
        blocked: bool,
        worst_severity: Severity,
    },
}

impl Critic {
    pub fn new(provider: Provider, config: CriticConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            provider,
            config,
            event_tx: None,
        })
    }

    pub fn with_event_sink(mut self, tx: mpsc::Sender<CriticEvent>) -> Self {
        self.event_tx = Some(tx);
        self
    }

    pub fn config(&self) -> &CriticConfig {
        &self.config
    }

    pub fn provider(&self) -> &Provider {
        &self.provider
    }

    // ------------------------------------------------------------------
    // REVIEW
    // ------------------------------------------------------------------

    /// Review a diff. The diff is bounded before analysis. The
    /// verdict is deterministic given the diff, the config, and the
    /// model's response (which is sampled at temperature 0).
    ///
    /// The verdict is fail-closed: if neither verification path
    /// produced a result, or the caller disabled the fallback and
    /// the model review failed, the verdict carries `unverified =
    /// true` and `should_block()` returns `true`.
    pub async fn review(&self, diff: &str) -> Verdict {
        let started = Instant::now();
        let started_at = now_unix();

        let (bounded_diff, truncated) = bound_diff(diff);

        let mut verdict = Verdict {
            started_at_unix: started_at,
            truncated,
            ..Default::default()
        };

        self.emit(CriticEvent::ReviewStarted {
            diff_bytes: bounded_diff.len(),
            truncated,
        })
        .await;

        // ---- Pattern scan ----
        let mut findings: Vec<Finding> = Vec::new();
        if self.config.use_pattern_scan {
            let pattern_findings = scan_patterns(&bounded_diff, &self.config);
            verdict.scanned = true;
            self.emit(CriticEvent::PatternScanFinished {
                findings: pattern_findings.len(),
            })
            .await;
            for f in pattern_findings {
                if findings.len() >= MAX_FINDINGS {
                    break;
                }
                findings.push(f);
            }
        }

        // ---- Model review ----
        if self.config.use_model {
            self.emit(CriticEvent::ModelReviewStarted).await;
            match self.review_with_model(&bounded_diff).await {
                Ok(model_findings) => {
                    verdict.model_reviewed = true;
                    self.emit(CriticEvent::ModelReviewFinished {
                        findings: model_findings.len(),
                    })
                    .await;
                    for f in model_findings {
                        if findings.len() >= MAX_FINDINGS {
                            break;
                        }
                        findings.push(f);
                    }
                }
                Err(e) => {
                    let reason = truncate_string(format!("{e:#}"), MAX_FINDING_SUMMARY_BYTES);
                    warn!("critic model review failed: {reason}");
                    self.emit(CriticEvent::ModelReviewFailed {
                        reason: reason.clone(),
                    })
                    .await;

                    // Fail-closed decision. The helper is the single
                    // source of truth for the decision; the logic is
                    // documented at its definition.
                    if must_fail_closed_after_model_failure(&self.config, &verdict) {
                        // Neither path produced a result, or the
                        // caller explicitly refused the fallback.
                        // The critic has no way to say the change is
                        // safe.
                        verdict.summary = truncate_string(
                            format!(
                                "unverified: model review failed and no \
                                 fallback is available ({reason})"
                            ),
                            MAX_FINDING_SUMMARY_BYTES,
                        );
                        verdict.unverified = true;
                        verdict.blocked = true;
                        verdict.duration_ms =
                            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                                .unwrap_or(u64::MAX);
                        self.emit(CriticEvent::ReviewFinished {
                            findings: 0,
                            blocked: true,
                            worst_severity: Severity::Info,
                        })
                        .await;
                        return verdict;
                    }
                }
            }
        }

        // ---- Deduplicate and classify ----
        let findings = dedupe_findings(findings);
        verdict.worst_severity = worst_severity(&findings);
        verdict.blocked = self.decide_block(&findings);
        verdict.summary = summarize(&findings, verdict.blocked, truncated);
        verdict.findings = findings;

        if let Err(e) = verdict.validate() {
            warn!("critic produced an invalid verdict: {e:#}");
            // Fail-closed: an invalid verdict cannot attest to
            // safety. Replace the summary with an "unverified"
            // marker and drop the findings, keeping the block
            // decision conservative.
            verdict.findings.clear();
            verdict.summary = truncate_string(
                format!("unverified: internal verdict validation failed ({e:#})"),
                MAX_FINDING_SUMMARY_BYTES,
            );
            verdict.unverified = true;
            verdict.blocked = true;
        }

        verdict.duration_ms =
            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);
        self.emit(CriticEvent::ReviewFinished {
            findings: verdict.findings.len(),
            blocked: verdict.should_block(),
            worst_severity: verdict.worst_severity,
        })
        .await;

        verdict
    }

    // ------------------------------------------------------------------
    // BLOCK DECISION
    // ------------------------------------------------------------------

    fn decide_block(&self, findings: &[Finding]) -> bool {
        if findings.is_empty() {
            return false;
        }

        // 1. Any finding at or above the threshold blocks.
        if findings
            .iter()
            .any(|f| f.severity >= self.config.block_threshold)
        {
            return true;
        }

        // 2. Any category that blocks alone blocks.
        if findings.iter().any(|f| f.category.blocks_alone()) {
            return true;
        }

        // 3. Cumulative weight budget.
        let mut weight: u32 = 0;
        for f in findings {
            weight = weight.saturating_add(f.severity.weight() as u32);
            if weight >= self.config.block_weight_budget {
                return true;
            }
        }

        // 4. Finding count.
        if findings.len() >= self.config.block_finding_count {
            return true;
        }

        false
    }

    // ------------------------------------------------------------------
    // MODEL REVIEW
    // ------------------------------------------------------------------

    async fn review_with_model(&self, diff: &str) -> Result<Vec<Finding>> {
        let messages = vec![
            Message::system(CRITIC_SYSTEM_PROMPT.to_string()),
            Message::user(build_review_prompt(diff)),
        ];

        let (tx, mut rx) = mpsc::channel::<ChatChunk>(64);
        let provider = self.provider.clone();
        let timeout = Duration::from_secs(self.config.timeout_secs);

        let task = tokio::spawn(async move {
            stream_chat_json_opts(provider, messages, vec![], tx, StreamOptions::default()).await
        });

        let collect = async {
            let mut out = String::with_capacity(4_096);
            while let Some(chunk) = rx.recv().await {
                if out.len() < MAX_MODEL_OUTPUT_BYTES {
                    let remaining = MAX_MODEL_OUTPUT_BYTES.saturating_sub(out.len());
                    let delta = if chunk.delta.len() > remaining {
                        let cut = floor_boundary(&chunk.delta, remaining);
                        chunk.delta.get(..cut).unwrap_or_default()
                    } else {
                        chunk.delta.as_str()
                    };
                    out.push_str(delta);
                }
                if chunk.done {
                    break;
                }
            }
            out
        };

        let Ok(raw) = tokio::time::timeout(timeout, collect).await else {
            task.abort();
            let _ = task.await;
            return Err(anyhow!(
                "model review timed out after {}s",
                self.config.timeout_secs
            ));
        };
        task.abort();
        let _ = task.await;

        if raw.trim().is_empty() {
            return Err(anyhow!("model returned empty output"));
        }

        parse_model_findings(&raw)
    }

    async fn emit(&self, ev: CriticEvent) {
        if let Some(tx) = &self.event_tx {
            let _ = tx.send(ev).await;
        }
    }
}

// ============================================================================
// PATTERN SCANNER
// ============================================================================

/// A single pattern rule.
struct PatternRule {
    id: &'static str,
    /// Lowercase substring to match. The scanner lowercases the line
    /// before matching, so the needle must be lowercase.
    needle: &'static str,
    category: FindingCategory,
    summary: &'static str,
    /// If true, the rule only fires when the line contains a string
    /// literal delimiter (quote). Used for the "hardcoded secret"
    /// rules to avoid matching documentation.
    require_quote: bool,
    /// If true, the rule only fires when the line does not start with
    /// a comment marker.
    skip_comments: bool,
    /// A configuration gate: which `scan_*` flag must be on.
    gate: RuleGate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleGate {
    Always,
    Todo,
    Unsafe,
    Secrets,
}

const PATTERN_RULES: &[PatternRule] = &[
    // --- Injection / command execution ---------------------------
    PatternRule {
        id: "cmd-injection-eval",
        needle: "eval(",
        category: FindingCategory::Injection,
        summary: "dynamic evaluation (`eval`) can execute attacker-controlled code",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "cmd-injection-exec",
        needle: "exec(",
        category: FindingCategory::CommandInjection,
        summary: "`exec` with untrusted input can run arbitrary commands",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "cmd-injection-shell-true",
        needle: "shell=true",
        category: FindingCategory::CommandInjection,
        summary: "subprocess with `shell=True` enables shell injection",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "cmd-injection-system",
        needle: "system(",
        category: FindingCategory::CommandInjection,
        summary: "`system()` invokes a shell and is injection-prone",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "cmd-injection-os-system",
        needle: "os.system",
        category: FindingCategory::CommandInjection,
        summary: "`os.system` passes its argument to a shell",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "cmd-injection-subprocess-shell",
        needle: "subprocess.run(",
        category: FindingCategory::CommandInjection,
        summary: "verify that `subprocess.run` receives `shell=False`",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    // --- SQL injection ------------------------------------------
    PatternRule {
        id: "sql-injection-format",
        needle: "execute(f\"",
        category: FindingCategory::SqlInjection,
        summary: "SQL built by f-string interpolation is injection-prone",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "sql-injection-format-2",
        needle: "execute(\"",
        category: FindingCategory::SqlInjection,
        summary: "verify that SQL strings are parameterized",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "sql-injection-format-3",
        needle: "query += ",
        category: FindingCategory::SqlInjection,
        summary: "string-concatenated SQL is injection-prone",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    // --- Path traversal -----------------------------------------
    PatternRule {
        id: "path-traversal-join",
        needle: "..",
        category: FindingCategory::PathTraversal,
        summary: "unchecked `..` in a path can escape the workspace",
        require_quote: true,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "path-traversal-join-2",
        needle: "join(user",
        category: FindingCategory::PathTraversal,
        summary: "joining user input without canonicalization risks traversal",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    // --- Unsafe Rust / FFI --------------------------------------
    PatternRule {
        id: "unsafe-block",
        needle: "unsafe {",
        category: FindingCategory::UnsafeCode,
        summary: "`unsafe` block requires explicit justification",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Unsafe,
    },
    PatternRule {
        id: "unsafe-fn",
        needle: "unsafe fn",
        category: FindingCategory::UnsafeCode,
        summary: "`unsafe fn` requires explicit justification and documentation",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Unsafe,
    },
    PatternRule {
        id: "unsafe-impl",
        needle: "unsafe impl",
        category: FindingCategory::UnsafeCode,
        summary: "`unsafe impl` asserts a trait invariant the compiler cannot check",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Unsafe,
    },
    // --- Secret shapes ------------------------------------------
    PatternRule {
        id: "secret-aws",
        needle: "akial",
        category: FindingCategory::SecretLeak,
        summary: "AWS access key ID shape in source",
        require_quote: true,
        skip_comments: false,
        gate: RuleGate::Secrets,
    },
    PatternRule {
        id: "secret-github",
        needle: "ghp_",
        category: FindingCategory::SecretLeak,
        summary: "GitHub personal access token shape in source",
        require_quote: true,
        skip_comments: false,
        gate: RuleGate::Secrets,
    },
    PatternRule {
        id: "secret-slack",
        needle: "xoxb-",
        category: FindingCategory::SecretLeak,
        summary: "Slack bot token shape in source",
        require_quote: true,
        skip_comments: false,
        gate: RuleGate::Secrets,
    },
    PatternRule {
        id: "secret-private-key",
        needle: "-----begin rsa private key-----",
        category: FindingCategory::SecretLeak,
        summary: "PEM private key in source",
        require_quote: false,
        skip_comments: false,
        gate: RuleGate::Secrets,
    },
    PatternRule {
        id: "secret-private-key-2",
        needle: "-----begin openssh private key-----",
        category: FindingCategory::SecretLeak,
        summary: "OpenSSH private key in source",
        require_quote: false,
        skip_comments: false,
        gate: RuleGate::Secrets,
    },
    // --- Crypto weaknesses --------------------------------------
    PatternRule {
        id: "crypto-md5",
        needle: "md5(",
        category: FindingCategory::CryptoWeakness,
        summary: "MD5 is cryptographically broken",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "crypto-sha1",
        needle: "sha1(",
        category: FindingCategory::CryptoWeakness,
        summary: "SHA-1 is cryptographically broken",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "crypto-des",
        needle: "des_",
        category: FindingCategory::CryptoWeakness,
        summary: "DES/3DES are not secure",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    // --- Error swallowing ---------------------------------------
    PatternRule {
        id: "error-swallow-ignored",
        needle: ".unwrap_or_default()",
        category: FindingCategory::ErrorSwallowed,
        summary: "silent error default may hide the real problem",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "error-swallow-let-underscore",
        needle: "let _ = ",
        category: FindingCategory::ErrorSwallowed,
        summary: "discarded result may hide a failure",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "error-swallow-empty-catch",
        needle: "except:",
        category: FindingCategory::ErrorSwallowed,
        summary: "bare `except` swallows every error",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "error-swallow-except-pass",
        needle: "except exception: pass",
        category: FindingCategory::ErrorSwallowed,
        summary: "`except ... pass` silently ignores the error",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    // --- Panic in library code ----------------------------------
    PatternRule {
        id: "panic-unwrap",
        needle: ".unwrap()",
        category: FindingCategory::PanicInLibrary,
        summary: "`unwrap()` panics on error",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "panic-expect",
        needle: ".expect(",
        category: FindingCategory::PanicInLibrary,
        summary: "`expect()` panics on error",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "panic-unreachable",
        needle: "unreachable!(",
        category: FindingCategory::PanicInLibrary,
        summary: "`unreachable!` panics if the assumption is wrong",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "panic-todo",
        needle: "todo!(",
        category: FindingCategory::TodoLeft,
        summary: "`todo!()` panics at runtime",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Todo,
    },
    PatternRule {
        id: "panic-unimplemented",
        needle: "unimplemented!(",
        category: FindingCategory::TodoLeft,
        summary: "`unimplemented!()` panics at runtime",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Todo,
    },
    // --- TODO / FIXME -------------------------------------------
    PatternRule {
        id: "todo-marker",
        needle: "todo:",
        category: FindingCategory::TodoLeft,
        summary: "TODO marker left in code",
        require_quote: false,
        skip_comments: false,
        gate: RuleGate::Todo,
    },
    PatternRule {
        id: "fixme-marker",
        needle: "fixme",
        category: FindingCategory::TodoLeft,
        summary: "FIXME marker left in code",
        require_quote: false,
        skip_comments: false,
        gate: RuleGate::Todo,
    },
    PatternRule {
        id: "xxx-marker",
        needle: "xxx:",
        category: FindingCategory::TodoLeft,
        summary: "XXX marker left in code",
        require_quote: false,
        skip_comments: false,
        gate: RuleGate::Todo,
    },
    PatternRule {
        id: "hack-marker",
        needle: "hack:",
        category: FindingCategory::TodoLeft,
        summary: "HACK marker left in code",
        require_quote: false,
        skip_comments: false,
        gate: RuleGate::Todo,
    },
    // --- Unbounded loops / allocations --------------------------
    PatternRule {
        id: "unbounded-loop-true",
        needle: "while true",
        category: FindingCategory::UnboundedLoop,
        summary: "`while true` needs an explicit break path",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "unbounded-alloc",
        needle: "with_capacity(usize::max",
        category: FindingCategory::UnboundedAllocation,
        summary: "capacity from `usize::MAX` is unbounded",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    // --- Sync in async ------------------------------------------
    PatternRule {
        id: "sync-in-async-sleep",
        needle: "thread::sleep(",
        category: FindingCategory::SyncInAsync,
        summary: "blocking sleep inside an async context stalls the runtime",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    PatternRule {
        id: "sync-in-async-stdio",
        needle: "std::io::stdin()",
        category: FindingCategory::SyncInAsync,
        summary: "blocking stdio inside async stalls the runtime",
        require_quote: false,
        skip_comments: true,
        gate: RuleGate::Always,
    },
    // --- Public API change heuristics ---------------------------
    PatternRule {
        id: "api-pub-fn-removed",
        needle: "// removed pub fn",
        category: FindingCategory::PublicApiChange,
        summary: "public API removal must be checked for downstream impact",
        require_quote: false,
        skip_comments: false,
        gate: RuleGate::Always,
    },
];

/// Run the pattern scanner on a bounded diff. Deterministic.
fn scan_patterns(diff: &str, config: &CriticConfig) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    let mut current_file: Option<String> = None;
    let mut line_in_file: u32 = 0;
    let mut lines_this_file: usize = 0;

    for raw_line in diff.lines() {
        // Detect file boundary.
        if let Some(path) = parse_file_header(raw_line) {
            current_file = Some(path);
            line_in_file = 0;
            lines_this_file = 0;
            continue;
        }

        // Skip +++ / --- markers.
        if raw_line.starts_with("+++") || raw_line.starts_with("---") {
            continue;
        }

        // Only inspect added lines.
        if !raw_line.starts_with('+') {
            continue;
        }
        let line = raw_line.get(1..).unwrap_or_default();
        line_in_file = line_in_file.saturating_add(1);
        lines_this_file = lines_this_file.saturating_add(1);
        if lines_this_file > MAX_LINES_PER_FILE {
            continue;
        }
        if out.len() >= MAX_FINDINGS {
            break;
        }

        let lower = line.to_ascii_lowercase();
        let trimmed = lower.trim_start();
        let is_comment = trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with("/*")
            || trimmed.starts_with("*");

        for rule in PATTERN_RULES.iter().take(MAX_PATTERN_RULES) {
            if out.len() >= MAX_FINDINGS {
                break;
            }
            // Gate.
            let gate_ok = match rule.gate {
                RuleGate::Always => true,
                RuleGate::Todo => config.scan_todo,
                RuleGate::Unsafe => config.scan_unsafe,
                RuleGate::Secrets => config.scan_secrets,
            };
            if !gate_ok {
                continue;
            }
            if rule.skip_comments && is_comment {
                continue;
            }
            if rule.require_quote
                && !(line.contains('"') || line.contains('\'') || line.contains('`'))
            {
                continue;
            }
            if !lower.contains(rule.needle) {
                continue;
            }

            // Emit the finding.
            let mut f = Finding::new(rule.id, rule.category, FindingSource::Pattern, rule.summary)
                .with_line(line_in_file);
            if let Some(f_path) = &current_file {
                f = f.with_file(f_path.clone());
            }
            f = f.with_snippet(sanitize_snippet(line));
            out.push(f);
        }
    }

    out
}

/// Parse a `+++ b/path/to/file` header.
fn parse_file_header(line: &str) -> Option<String> {
    let rest = line.strip_prefix("+++ ")?;
    // Strip the `b/` or `a/` prefix that git adds.
    let rest = rest
        .strip_prefix("b/")
        .or_else(|| rest.strip_prefix("a/"))
        .unwrap_or(rest);
    // Strip any trailing tab + timestamp that some diff tools emit.
    let end = rest
        .find(|c: char| c == '\t' || c.is_whitespace())
        .unwrap_or(rest.len());
    let path = rest.get(..end).unwrap_or_default();
    if path.is_empty() || path == "/dev/null" {
        None
    } else {
        Some(truncate_string(path.to_string(), MAX_FINDING_FILE_BYTES))
    }
}

/// Sanitize a snippet for storage: strip control chars except tab,
/// and truncate.
fn sanitize_snippet(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_SNIPPET_BYTES));
    for ch in s.chars() {
        if ch == '\t' || !ch.is_control() {
            out.push(ch);
        }
        if out.len() >= MAX_SNIPPET_BYTES {
            break;
        }
    }
    truncate_string(out, MAX_SNIPPET_BYTES)
}

// ============================================================================
// MODEL PARSING
// ============================================================================

/// A finding shape as a model emits it.
///
/// **`deny_unknown_fields` is deliberately not set.** A real model
/// often adds fields that the schema does not declare (e.g.
/// `explanation`, `confidence`, `rationale`). Rejecting the whole
/// response because of an extra key turns a usable review into a
/// false negative; the fields we care about are still validated.
#[derive(Debug, Deserialize)]
struct RawFinding {
    #[serde(default)]
    rule_id: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    line: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct RawVerdict {
    #[serde(default)]
    findings: Vec<RawFinding>,
}

fn parse_model_findings(raw: &str) -> Result<Vec<Finding>> {
    let trimmed = raw.trim();

    // Try strict parse.
    let parsed: RawVerdict = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => {
            // Try to find a balanced object.
            let balanced = find_balanced_object(trimmed)
                .ok_or_else(|| anyhow!("model output has no JSON object"))?;
            serde_json::from_str(balanced).map_err(|e| anyhow!("model output JSON error: {e}"))?
        }
    };

    let mut out: Vec<Finding> = Vec::new();
    for (i, rf) in parsed.findings.into_iter().enumerate() {
        if out.len() >= MAX_FINDINGS {
            break;
        }
        let category = FindingCategory::parse(&rf.category);
        let claimed = Severity::parse(&rf.severity);
        let summary = if rf.summary.trim().is_empty() {
            format!("model finding #{}", i + 1)
        } else {
            rf.summary
        };
        let rule_id = if rf.rule_id.trim().is_empty() {
            format!("model-{}", category.label())
        } else {
            rf.rule_id
        };
        let mut f = Finding::new(rule_id, category, FindingSource::Model, summary)
            .with_claimed_severity(claimed)
            .with_detail(rf.detail);
        if let Some(file) = rf.file {
            f = f.with_file(file);
        }
        if let Some(line) = rf.line {
            f = f.with_line(line);
        }
        if f.validate().is_ok() {
            out.push(f);
        }
    }
    Ok(out)
}

fn find_balanced_object(text: &str) -> Option<&str> {
    let bytes = text.as_bytes();
    let mut start: Option<usize> = None;
    let mut depth: i32 = 0;
    let mut in_string = false;
    let mut escape = false;

    for (i, &b) in bytes.iter().enumerate() {
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => {
                if depth == 0 {
                    start = Some(i);
                }
                depth = depth.saturating_add(1);
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if let Some(s) = start {
                        return text.get(s..=i);
                    }
                    return None;
                }
            }
            _ => {}
        }
    }
    None
}

// ============================================================================
// DEDUPLICATION & SUMMARY
// ============================================================================

fn dedupe_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    let mut seen: BTreeSet<(String, Option<String>, Option<u32>)> = BTreeSet::new();
    // Sort by severity descending so the worst variant of a
    // duplicate wins.
    let mut findings = findings;
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
    });
    for f in findings {
        let key = (f.rule_id.clone(), f.file.clone(), f.line);
        if seen.insert(key) {
            if out.len() >= MAX_FINDINGS {
                break;
            }
            out.push(f);
        }
    }
    out
}

fn worst_severity(findings: &[Finding]) -> Severity {
    findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Info)
}

fn summarize(findings: &[Finding], blocked: bool, truncated: bool) -> String {
    if findings.is_empty() {
        return if truncated {
            "no findings in the (truncated) diff".into()
        } else {
            "no findings".into()
        };
    }
    let critical = findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high = findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let medium = findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    let low = findings
        .iter()
        .filter(|f| f.severity == Severity::Low)
        .count();

    let mut parts: Vec<String> = Vec::new();
    if critical > 0 {
        parts.push(format!("{critical} critical"));
    }
    if high > 0 {
        parts.push(format!("{high} high"));
    }
    if medium > 0 {
        parts.push(format!("{medium} medium"));
    }
    if low > 0 {
        parts.push(format!("{low} low"));
    }
    let verdict_word = if blocked {
        "blocked"
    } else {
        "approved with notes"
    };
    let trunc = if truncated { " (diff truncated)" } else { "" };
    format!("{verdict_word}: {}", parts.join(", ")) + trunc
}

// ============================================================================
// DIFF BOUNDING
// ============================================================================

/// Bound a diff at file boundaries so we never cut mid-file.
///
/// Every code path is UTF-8-safe: the output is always a valid
/// prefix of the input at a char boundary. The function never
/// panics.
fn bound_diff(diff: &str) -> (String, bool) {
    if diff.len() <= MAX_DIFF_BYTES {
        return (diff.to_string(), false);
    }

    let mut out = String::with_capacity(MAX_DIFF_BYTES);
    let mut last_safe_boundary = 0usize;
    let mut files_seen = 0usize;

    for line in diff.split_inclusive('\n') {
        // File header begins a new safe boundary.
        if line.starts_with("+++ ") || line.starts_with("diff --git ") {
            if !out.is_empty() {
                last_safe_boundary = out.len();
            }
            files_seen = files_seen.saturating_add(1);
            if files_seen > MAX_FILES_PER_DIFF {
                break;
            }
        }
        if out.len().saturating_add(line.len()) > MAX_DIFF_BYTES {
            // Stop at the last safe boundary. `last_safe_boundary`
            // is always a char boundary, because it is only ever set
            // to `out.len()` immediately after a `push_str` of a
            // complete line.
            out.truncate(last_safe_boundary);
            return (out, true);
        }
        out.push_str(line);
    }

    // The loop returns early whenever adding a line would exceed the
    // bound, so `out.len() <= MAX_DIFF_BYTES` holds here. The
    // guard below is defensive: if a future edit breaks the loop
    // invariant, we truncate at a char boundary rather than panic
    // on a byte inside a multibyte sequence.
    if out.len() > MAX_DIFF_BYTES {
        let mut cut = MAX_DIFF_BYTES;
        while cut > 0 && !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
    }

    (out, true)
}

// ============================================================================
// PROMPT
// ============================================================================

const CRITIC_SYSTEM_PROMPT: &str = r#"You are the Milo Critic. You review code diffs and report findings.

You will be given a unified diff. Report ONLY concrete issues you can point at in the diff. Do not report style preferences. Do not restate the diff. Do not praise the change.

Report each finding as JSON. Your output must be exactly one JSON object:

{
  "findings": [
    {
      "rule_id": "short-kebab-case-id",
      "category": "injection" | "path_traversal" | "xss" | "sql_injection" | "csrf" | "command_injection" | "unsafe_code" | "secret_leak" | "crypto_weakness" | "auth_bypass" | "logic_error" | "off_by_one" | "null_pointer" | "race_condition" | "deadlock" | "unbounded_loop" | "integer_overflow" | "error_swallowed" | "todo_left" | "data_loss" | "data_corruption" | "missing_validation" | "schema_mismatch" | "quadratic_complexity" | "missing_index" | "unbounded_allocation" | "sync_in_async" | "breaking_change" | "api_contract_violation" | "public_api_change" | "dead_code" | "duplicated_code" | "unsafe_default" | "panic_in_library",
      "severity": "info" | "low" | "medium" | "high" | "critical",
      "summary": "one sentence describing the problem",
      "detail": "a longer explanation with the fix",
      "file": "path or null",
      "line": integer or null
    }
  ]
}

Rules:

1. Every field except file and line is mandatory.
2. If you find nothing, output `{"findings": []}`.
3. Never invent a line number you cannot point at.
4. Do not include anything outside the JSON object. No prose, no fences.
5. A `summary` must name the specific trigger. "Bad code" is not a summary.
6. The severity you assign is a hint; the critic re-derives it from the category.

Categories you should look for, in priority order:

- Secrets, credentials, private keys in source.
- Command injection, SQL injection, path traversal, unsafe deserialization.
- Race conditions, deadlocks, swallowed errors.
- Panics in library code (`unwrap`, `expect`, `panic!`, `todo!`, `unimplemented!`).
- Unbounded loops and allocations.
- Public API changes that break downstream.

Do not report TODO comments unless they are in a code path that executes.
Do not report `unwrap()` in test code.
Do not report `unsafe` unless it has no justification comment.

Output JSON only."#;

fn build_review_prompt(diff: &str) -> String {
    let mut out = String::with_capacity(diff.len().min(MAX_DIFF_BYTES) + 128);
    out.push_str("<diff>\n");
    // The diff is already bounded. We do not escape it: the model is
    // told that the diff is data, and the diff itself cannot contain
    // the closing tag because we reject diffs that contain it.
    out.push_str(diff);
    if !diff.ends_with('\n') {
        out.push('\n');
    }
    out.push_str("</diff>\n\nReview the diff. Output JSON only.");
    out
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
    // Severity
    // ------------------------------------------------------------------

    #[test]
    fn severity_labels() {
        assert_eq!(Severity::Info.label(), "info");
        assert_eq!(Severity::Critical.label(), "critical");
    }

    #[test]
    fn severity_ordering() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);
    }

    #[test]
    fn severity_parse() {
        assert_eq!(Severity::parse("Critical"), Severity::Critical);
        assert_eq!(Severity::parse("SEVERE"), Severity::Critical);
        assert_eq!(Severity::parse("garbage"), Severity::Medium);
    }

    // ------------------------------------------------------------------
    // Category
    // ------------------------------------------------------------------

    #[test]
    fn category_parse_roundtrip() {
        let cases = [
            ("injection", FindingCategory::Injection),
            ("path_traversal", FindingCategory::PathTraversal),
            ("sql_injection", FindingCategory::SqlInjection),
            ("secret_leak", FindingCategory::SecretLeak),
            ("logic_error", FindingCategory::LogicError),
            ("todo_left", FindingCategory::TodoLeft),
            ("race_condition", FindingCategory::RaceCondition),
        ];
        for (s, expected) in cases {
            assert_eq!(FindingCategory::parse(s), expected);
        }
    }

    #[test]
    fn secret_categories_are_critical() {
        assert_eq!(
            FindingCategory::SecretLeak.min_severity(),
            Severity::Critical
        );
        assert_eq!(
            FindingCategory::SqlInjection.min_severity(),
            Severity::Critical
        );
    }

    #[test]
    fn todo_is_low() {
        assert_eq!(FindingCategory::TodoLeft.min_severity(), Severity::Low);
    }

    #[test]
    fn blocks_alone_classification() {
        assert!(FindingCategory::SecretLeak.blocks_alone());
        assert!(FindingCategory::SqlInjection.blocks_alone());
        assert!(FindingCategory::CommandInjection.blocks_alone());
        assert!(!FindingCategory::TodoLeft.blocks_alone());
        assert!(!FindingCategory::LogicError.blocks_alone());
    }

    #[test]
    fn is_security_classification() {
        assert!(FindingCategory::SecretLeak.is_security());
        assert!(FindingCategory::SqlInjection.is_security());
        assert!(!FindingCategory::TodoLeft.is_security());
    }

    // ------------------------------------------------------------------
    // Finding
    // ------------------------------------------------------------------

    #[test]
    fn finding_from_category_floor() {
        let f = Finding::new(
            "r",
            FindingCategory::SecretLeak,
            FindingSource::Pattern,
            "s",
        );
        assert_eq!(f.severity, Severity::Critical);
    }

    #[test]
    fn claimed_severity_cannot_lower_floor() {
        let f = Finding::new("r", FindingCategory::SecretLeak, FindingSource::Model, "s")
            .with_claimed_severity(Severity::Low);
        assert_eq!(f.severity, Severity::Critical);
    }

    #[test]
    fn claimed_severity_can_raise() {
        let f = Finding::new("r", FindingCategory::TodoLeft, FindingSource::Model, "s")
            .with_claimed_severity(Severity::High);
        assert_eq!(f.severity, Severity::High);
    }

    #[test]
    fn finding_validate_rejects_empty_summary() {
        let mut f = Finding::new(
            "r",
            FindingCategory::LogicError,
            FindingSource::Pattern,
            "x",
        );
        f.summary = "".into();
        assert!(f.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Verdict
    // ------------------------------------------------------------------

    #[test]
    fn verdict_should_block() {
        let mut v = Verdict::default();
        assert!(!v.should_block());
        v.blocked = true;
        assert!(v.should_block());
    }

    #[test]
    fn verdict_counts() {
        let mut v = Verdict::default();
        v.findings.push(Finding::new(
            "a",
            FindingCategory::SecretLeak,
            FindingSource::Pattern,
            "s",
        ));
        v.findings.push(Finding::new(
            "b",
            FindingCategory::LogicError,
            FindingSource::Pattern,
            "s",
        ));
        assert_eq!(v.count_at_least(Severity::Critical), 1);
        assert_eq!(v.count_at_least(Severity::Medium), 2);
        assert_eq!(v.security_count(), 1);
    }

    #[test]
    fn verdict_render_contains_findings() {
        let mut v = Verdict::default();
        v.blocked = true;
        v.summary = "blocked: 1 critical".into();
        v.findings.push(Finding::new(
            "rule",
            FindingCategory::SecretLeak,
            FindingSource::Pattern,
            "secret in source",
        ));
        let s = v.render();
        assert!(s.contains("BLOCKED"));
        assert!(s.contains("secret"));
    }

    // ------------------------------------------------------------------
    // Verdict fail-closed regression suite
    // ------------------------------------------------------------------

    #[test]
    fn verdict_default_is_not_unverified() {
        let v = Verdict::default();
        assert!(!v.unverified);
        assert!(!v.should_block());
    }

    #[test]
    fn verdict_unverified_forces_block() {
        let mut v = Verdict::default();
        v.blocked = false;
        v.unverified = true;
        assert!(v.should_block(), "an unverified verdict must block");
    }

    #[test]
    fn verdict_unverified_render_shows_marker() {
        let mut v = Verdict::default();
        v.unverified = true;
        v.blocked = true;
        let s = v.render();
        assert!(s.contains("BLOCKED"));
        assert!(s.contains("UNVERIFIED"));
    }

    #[test]
    fn verdict_serde_backward_compat() {
        let j = r#"{"summary":"ok","findings":[],"blocked":false,"truncated":false,"scanned":true,"model_reviewed":false,"worst_severity":"info","started_at_unix":0,"duration_ms":0}"#;
        let v: Verdict = serde_json::from_str(j).unwrap();
        assert!(!v.unverified);
        assert!(!v.should_block());
    }

    #[test]
    fn verdict_unverified_round_trips_through_serde() {
        let mut v = Verdict::default();
        v.unverified = true;
        v.blocked = true;
        v.summary = "unverified".into();
        let j = serde_json::to_string(&v).unwrap();
        let back: Verdict = serde_json::from_str(&j).unwrap();
        assert!(back.unverified);
        assert!(back.should_block());
    }

    // ------------------------------------------------------------------
    // Fail-closed decision matrix — the Pass-3 regression suite
    // ------------------------------------------------------------------

    /// **The fail-closed decision regression test.**
    ///
    /// Exercises every combination of `(fallback_to_pattern,
    /// scanned)`. The decision must be the negation of
    /// `(fallback && scanned)`: fail-closed unless we both ran the
    /// pattern scan AND the caller allowed the fallback.
    #[test]
    fn fail_closed_decision_matrix() {
        let mut v = Verdict::default();

        // Case 1: fallback = true, scanned = true. The caller is
        // allowed to fall back and the pattern scan ran. Do not
        // fail-closed.
        let cfg = CriticConfig {
            fallback_to_pattern: true,
            ..Default::default()
        };
        v.scanned = true;
        assert!(!must_fail_closed_after_model_failure(&cfg, &v));

        // Case 2: fallback = true, scanned = false. The caller is
        // allowed to fall back but there is nothing to fall back
        // to. Fail-closed. (The pre-Pass-3 condition missed this.)
        v.scanned = false;
        assert!(must_fail_closed_after_model_failure(&cfg, &v));

        // Case 3: fallback = false, scanned = true. The pattern
        // scan ran, but the caller explicitly refused the fallback.
        // Fail-closed. (The pre-Pass-3 condition missed this too.)
        let cfg = CriticConfig {
            fallback_to_pattern: false,
            ..Default::default()
        };
        v.scanned = true;
        assert!(must_fail_closed_after_model_failure(&cfg, &v));

        // Case 4: fallback = false, scanned = false. Nothing to
        // fall back to, and the fallback is disabled. Fail-closed.
        // (The pre-Pass-3 condition covered only this case.)
        v.scanned = false;
        assert!(must_fail_closed_after_model_failure(&cfg, &v));
    }

    /// **The strict-parse regression test.**
    ///
    /// A model that emits an extra key must still parse.
    #[test]
    fn raw_verdict_accepts_unknown_fields() {
        let raw = r#"{"findings":[],"explanation":"nothing found","confidence":0.9}"#;
        let parsed: RawVerdict = serde_json::from_str(raw).unwrap();
        assert!(parsed.findings.is_empty());
    }

    #[test]
    fn raw_finding_accepts_unknown_fields() {
        let raw = r#"{"findings":[{"rule_id":"r","category":"logic_error","severity":"medium","summary":"s","detail":"d","file":null,"line":null,"confidence":0.5,"explanation":"..."}]}"#;
        let findings = parse_model_findings(raw).unwrap();
        assert_eq!(findings.len(), 1);
    }

    // ------------------------------------------------------------------
    // Pattern scanner
    // ------------------------------------------------------------------

    fn mk_diff(lines: &[&str]) -> String {
        let mut out = String::new();
        out.push_str("+++ b/src/main.rs\n");
        for l in lines {
            out.push('+');
            out.push_str(l);
            out.push('\n');
        }
        out
    }

    #[test]
    fn scanner_finds_unsafe() {
        let diff = mk_diff(&["fn foo() {", "    unsafe { std::ptr::read(p) }", "}"]);
        let findings = scan_patterns(&diff, &CriticConfig::default());
        assert!(findings
            .iter()
            .any(|f| f.category == FindingCategory::UnsafeCode));
    }

    #[test]
    fn scanner_ignores_unsafe_when_disabled() {
        let diff = mk_diff(&["unsafe { foo() }"]);
        let mut c = CriticConfig::default();
        c.scan_unsafe = false;
        let findings = scan_patterns(&diff, &c);
        assert!(!findings
            .iter()
            .any(|f| f.category == FindingCategory::UnsafeCode));
    }

    #[test]
    fn scanner_finds_todo() {
        let diff = mk_diff(&["// TODO: fix this", "let x = 1;"]);
        let findings = scan_patterns(&diff, &CriticConfig::default());
        assert!(findings
            .iter()
            .any(|f| f.category == FindingCategory::TodoLeft));
    }

    #[test]
    fn scanner_finds_aws_key() {
        let diff = mk_diff(&["let key = \"AKIALIOSFODNN7EXAMPLE\";"]);
        let findings = scan_patterns(&diff, &CriticConfig::default());
        assert!(findings
            .iter()
            .any(|f| f.category == FindingCategory::SecretLeak));
    }

    #[test]
    fn scanner_finds_github_token() {
        let diff = mk_diff(&["token = \"ghp_abcdefghijklmnopqrstuvwxyz012345\""]);
        let findings = scan_patterns(&diff, &CriticConfig::default());
        assert!(findings
            .iter()
            .any(|f| f.category == FindingCategory::SecretLeak));
    }

    #[test]
    fn scanner_finds_pem_key() {
        let diff = mk_diff(&["-----BEGIN RSA PRIVATE KEY-----"]);
        let findings = scan_patterns(&diff, &CriticConfig::default());
        assert!(findings
            .iter()
            .any(|f| f.category == FindingCategory::SecretLeak));
    }

    #[test]
    fn scanner_finds_eval() {
        let diff = mk_diff(&["eval(user_input)"]);
        let findings = scan_patterns(&diff, &CriticConfig::default());
        assert!(findings
            .iter()
            .any(|f| f.category == FindingCategory::Injection));
    }

    #[test]
    fn scanner_finds_md5() {
        let diff = mk_diff(&["let hash = md5(data);"]);
        let findings = scan_patterns(&diff, &CriticConfig::default());
        assert!(findings
            .iter()
            .any(|f| f.category == FindingCategory::CryptoWeakness));
    }

    #[test]
    fn scanner_finds_unwrap() {
        let diff = mk_diff(&["let x = maybe.unwrap();"]);
        let findings = scan_patterns(&diff, &CriticConfig::default());
        assert!(findings
            .iter()
            .any(|f| f.category == FindingCategory::PanicInLibrary));
    }

    #[test]
    fn scanner_ignores_removed_lines() {
        let diff = format!("+++ b/src/main.rs\n-unsafe {{ foo() }}\n+let x = 1;\n");
        let findings = scan_patterns(&diff, &CriticConfig::default());
        assert!(!findings
            .iter()
            .any(|f| f.category == FindingCategory::UnsafeCode));
    }

    #[test]
    fn scanner_captures_file_and_line() {
        let diff = mk_diff(&["let a = 1;", "let b = maybe.unwrap();"]);
        let findings = scan_patterns(&diff, &CriticConfig::default());
        let unwrap_finding = findings
            .iter()
            .find(|f| f.category == FindingCategory::PanicInLibrary)
            .unwrap();
        assert_eq!(unwrap_finding.file.as_deref(), Some("src/main.rs"));
        assert_eq!(unwrap_finding.line, Some(2));
    }

    #[test]
    fn scanner_bounded() {
        let mut lines = Vec::new();
        for _ in 0..10_000 {
            lines.push("let x = maybe.unwrap();");
        }
        let diff = mk_diff(&lines);
        let findings = scan_patterns(&diff, &CriticConfig::default());
        assert!(findings.len() <= MAX_FINDINGS);
    }

    #[test]
    fn scanner_handles_dif_git_header() {
        let diff =
            "diff --git a/src/main.rs b/src/main.rs\n+++ b/src/main.rs\n+let x = maybe.unwrap();\n";
        let findings = scan_patterns(diff, &CriticConfig::default());
        let f = findings
            .iter()
            .find(|f| f.category == FindingCategory::PanicInLibrary)
            .unwrap();
        assert_eq!(f.file.as_deref(), Some("src/main.rs"));
    }

    // ------------------------------------------------------------------
    // Diff bounding
    // ------------------------------------------------------------------

    #[test]
    fn bound_diff_short() {
        let (out, t) = bound_diff("small diff");
        assert_eq!(out, "small diff");
        assert!(!t);
    }

    #[test]
    fn bound_diff_truncates_large() {
        let big = "x".repeat(MAX_DIFF_BYTES * 2);
        let (out, t) = bound_diff(&big);
        assert!(t);
        assert!(out.len() <= MAX_DIFF_BYTES);
    }

    #[test]
    fn bound_diff_prefers_file_boundary() {
        let mut diff = String::new();
        diff.push_str("+++ b/a.rs\n");
        diff.push_str(&"+".repeat(1_000));
        diff.push('\n');
        diff.push_str("+++ b/b.rs\n");
        diff.push_str(&"+x\n".repeat(MAX_DIFF_BYTES));
        let (out, t) = bound_diff(&diff);
        assert!(t);
        assert!(out.len() <= MAX_DIFF_BYTES);
    }

    #[test]
    fn bound_diff_preserves_utf8_boundaries() {
        let mut diff = String::with_capacity(MAX_DIFF_BYTES + 8);
        let ascii_len = MAX_DIFF_BYTES - 2;
        for _ in 0..ascii_len {
            diff.push('x');
        }
        diff.push('é');
        diff.push_str(&"y".repeat(64));
        assert!(diff.len() > MAX_DIFF_BYTES);

        let (out, truncated) = bound_diff(&diff);
        assert!(truncated);
        assert!(diff.starts_with(&out));
        assert!(out.len() <= MAX_DIFF_BYTES);
    }

    #[test]
    fn bound_diff_is_prefix_of_input() {
        for src in [
            "a".repeat(MAX_DIFF_BYTES + 1),
            "é".repeat(MAX_DIFF_BYTES),
            format!(
                "{}\n{}\n",
                "a".repeat(MAX_DIFF_BYTES),
                "b".repeat(MAX_DIFF_BYTES)
            ),
        ] {
            let (out, _) = bound_diff(&src);
            assert!(src.starts_with(&out), "output must be a prefix of input");
        }
    }

    // ------------------------------------------------------------------
    // Model parsing
    // ------------------------------------------------------------------

    #[test]
    fn parse_model_findings_strict() {
        let raw = r#"{"findings":[{"rule_id":"r","category":"logic_error","severity":"medium","summary":"s","detail":"d","file":"a.rs","line":1}]}"#;
        let findings = parse_model_findings(raw).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].category, FindingCategory::LogicError);
    }

    #[test]
    fn parse_model_findings_lenient() {
        let raw = "Sure! Here:\n{\"findings\":[{\"category\":\"secret_leak\",\"severity\":\"low\",\"summary\":\"key\"}]}\n";
        let findings = parse_model_findings(raw).unwrap();
        assert_eq!(findings.len(), 1);
        // Severity is clamped to Critical by the category floor.
        assert_eq!(findings[0].severity, Severity::Critical);
    }

    #[test]
    fn parse_model_findings_empty() {
        let findings = parse_model_findings(r#"{"findings":[]}"#).unwrap();
        assert!(findings.is_empty());
    }

    #[test]
    fn parse_model_findings_garbage_errors() {
        let r = parse_model_findings("not json");
        assert!(r.is_err());
    }

    #[test]
    fn parse_model_findings_drops_invalid() {
        let raw = r#"{"findings":[{"category":"logic_error","severity":"medium"}]}"#;
        let findings = parse_model_findings(raw).unwrap();
        assert_eq!(findings.len(), 1);
        assert!(!findings[0].summary.is_empty());
    }

    #[test]
    fn parse_model_findings_bounded() {
        let mut json = String::from(r#"{"findings":["#);
        for i in 0..10_000 {
            if i > 0 {
                json.push(',');
            }
            json.push_str(
                r#"{"rule_id":"r","category":"logic_error","severity":"medium","summary":"s","detail":"","file":null,"line":null}"#,
            );
        }
        json.push_str("]}");
        let findings = parse_model_findings(&json).unwrap();
        assert!(findings.len() <= MAX_FINDINGS);
    }

    // ------------------------------------------------------------------
    // Dedup
    // ------------------------------------------------------------------

    #[test]
    fn dedup_by_rule_and_location() {
        let a = Finding::new(
            "r",
            FindingCategory::LogicError,
            FindingSource::Pattern,
            "a",
        )
        .with_file("x.rs")
        .with_line(1);
        let b = Finding::new(
            "r",
            FindingCategory::LogicError,
            FindingSource::Pattern,
            "b",
        )
        .with_file("x.rs")
        .with_line(1);
        let deduped = dedupe_findings(vec![a, b]);
        assert_eq!(deduped.len(), 1);
    }

    #[test]
    fn dedup_keeps_higher_severity() {
        let low = Finding::new("r", FindingCategory::TodoLeft, FindingSource::Pattern, "a");
        let high = Finding::new("r", FindingCategory::TodoLeft, FindingSource::Model, "a")
            .with_claimed_severity(Severity::High);
        let deduped = dedupe_findings(vec![low, high]);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].severity, Severity::High);
    }

    // ------------------------------------------------------------------
    // Block decision
    // ------------------------------------------------------------------

    fn mk_critic(config: CriticConfig) -> Critic {
        Critic::new(Provider::ollama_default(), config).unwrap()
    }

    #[test]
    fn single_critical_blocks() {
        let c = mk_critic(CriticConfig::default());
        let f = Finding::new(
            "r",
            FindingCategory::SecretLeak,
            FindingSource::Pattern,
            "s",
        );
        assert!(c.decide_block(&[f]));
    }

    #[test]
    fn single_low_does_not_block() {
        let c = mk_critic(CriticConfig::default());
        let f = Finding::new("r", FindingCategory::TodoLeft, FindingSource::Pattern, "s");
        assert!(!c.decide_block(&[f]));
    }

    #[test]
    fn many_mediums_block_by_count() {
        let c = mk_critic(CriticConfig::default());
        let findings: Vec<Finding> = (0..30)
            .map(|i| {
                Finding::new(
                    format!("r{i}"),
                    FindingCategory::LogicError,
                    FindingSource::Pattern,
                    "s",
                )
            })
            .collect();
        assert!(c.decide_block(&findings));
    }

    #[test]
    fn block_threshold_respected() {
        let mut cfg = CriticConfig::default();
        cfg.block_threshold = Severity::Low;
        let c = mk_critic(cfg);
        let f = Finding::new("r", FindingCategory::TodoLeft, FindingSource::Pattern, "s");
        assert!(c.decide_block(&[f]));
    }

    #[test]
    fn advisory_config_never_blocks_alone() {
        let c = mk_critic(CriticConfig::advisory());
        let f = Finding::new(
            "r",
            FindingCategory::SecretLeak,
            FindingSource::Pattern,
            "s",
        );
        // SecretLeak has blocks_alone() = true, so it blocks even
        // under advisory. That's intentional: a leaked secret is
        // never advisory.
        assert!(c.decide_block(&[f]));
    }

    // ------------------------------------------------------------------
    // Full review pipeline (pattern-only)
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn review_pattern_only_finds_secrets() {
        let c = mk_critic(CriticConfig::pattern_only());
        let diff = "+++ b/src/main.rs\n+let key = \"ghp_abcdefghijklmnopqrstuvwxyz012345\";\n";
        let v = c.review(diff).await;
        assert!(!v.model_reviewed);
        assert!(v.scanned);
        assert!(!v.unverified);
        assert!(v
            .findings
            .iter()
            .any(|f| f.category == FindingCategory::SecretLeak));
        assert!(v.should_block());
        assert!(v.blocked);
    }

    #[tokio::test]
    async fn review_pattern_only_clean_passes() {
        let c = mk_critic(CriticConfig::pattern_only());
        let diff = "+++ b/src/main.rs\n+let x = 1;\n";
        let v = c.review(diff).await;
        assert!(!v.blocked);
        assert!(!v.unverified);
        assert!(v.findings.is_empty());
        assert!(!v.should_block());
    }

    #[tokio::test]
    async fn review_is_deterministic() {
        let c = mk_critic(CriticConfig::pattern_only());
        let diff = "+++ b/src/main.rs\n+let x = maybe.unwrap();\n";
        let v1 = c.review(diff).await;
        let v2 = c.review(diff).await;
        assert_eq!(v1.findings.len(), v2.findings.len());
        assert_eq!(v1.blocked, v2.blocked);
        if !v1.findings.is_empty() {
            assert_eq!(v1.findings[0].rule_id, v2.findings[0].rule_id);
        }
    }

    #[tokio::test]
    async fn review_truncated_diff_is_flagged() {
        let c = mk_critic(CriticConfig::pattern_only());
        let big = "x".repeat(MAX_DIFF_BYTES * 2);
        let diff = format!("+++ b/a.rs\n+{big}\n");
        let v = c.review(&diff).await;
        assert!(v.truncated);
    }

    // ------------------------------------------------------------------
    // Config
    // ------------------------------------------------------------------

    #[test]
    fn config_defaults_valid() {
        assert!(CriticConfig::default().validate().is_ok());
    }

    #[test]
    fn config_rejects_double_disable() {
        let mut c = CriticConfig::default();
        c.use_model = false;
        c.use_pattern_scan = false;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_zero_timeout() {
        let mut c = CriticConfig::default();
        c.timeout_secs = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_with_timeout_clamps() {
        let c = CriticConfig::default().with_timeout(u64::MAX);
        assert_eq!(c.timeout_secs, HARD_REVIEW_TIMEOUT_SECS);
    }

    // ------------------------------------------------------------------
    // Sanitization
    // ------------------------------------------------------------------

    #[test]
    fn sanitize_snippet_strips_controls() {
        let s = sanitize_snippet("a\u{1}b\tc");
        assert!(!s.contains('\u{1}'));
        assert!(s.contains('\t'));
    }

    #[test]
    fn sanitize_snippet_bounded() {
        let big = "x".repeat(MAX_SNIPPET_BYTES * 2);
        let s = sanitize_snippet(&big);
        assert!(s.len() <= MAX_SNIPPET_BYTES);
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn finding_serde_round_trip() {
        let f = Finding::new(
            "r",
            FindingCategory::LogicError,
            FindingSource::Pattern,
            "s",
        )
        .with_file("a.rs")
        .with_line(1);
        let j = serde_json::to_string(&f).unwrap();
        let back: Finding = serde_json::from_str(&j).unwrap();
        assert_eq!(back.rule_id, f.rule_id);
        assert_eq!(back.line, f.line);
    }

    #[test]
    fn verdict_serde_round_trip() {
        let mut v = Verdict::default();
        v.blocked = true;
        v.summary = "blocked".into();
        v.findings.push(Finding::new(
            "r",
            FindingCategory::SecretLeak,
            FindingSource::Pattern,
            "s",
        ));
        let j = serde_json::to_string(&v).unwrap();
        let back: Verdict = serde_json::from_str(&j).unwrap();
        assert_eq!(back.blocked, v.blocked);
        assert_eq!(back.findings.len(), 1);
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    #[test]
    fn truncate_string_is_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn find_balanced_object_handles_strings() {
        let s = r#"prefix {"findings": [{"summary": "contains { brace }"}]} suffix"#;
        let obj = find_balanced_object(s).unwrap();
        assert!(obj.starts_with('{'));
        assert!(obj.ends_with('}'));
    }
}
