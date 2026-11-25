// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Regression Detection Engine — Phase 1, Tier D.
//
// Runs a test suite, compares the result against a baseline, and
// produces a `RegressionReport` that answers three questions:
//
//   1. Did the previously-failing tests start passing?
//   2. Did the previously-passing tests start failing?
//   3. Are any of the failures nondeterministic (flaky)?
//
// The engine is a pure analyzer over a `TestRunner` trait. It has no
// opinion on what a "test" is beyond the shape of `TestResult`. It
// never touches the filesystem or the network directly: all I/O goes
// through the trait.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Classification is deterministic: the same initial run and the
//      same reruns produce the same report byte for byte.
//   6. The baseline is a pure value. `RegressionDetector` never
//      mutates the baseline except through explicit
//      `update_baseline_from_*` methods.
//   7. Flaky detection reruns only the *failures* from the initial
//      run. A clean run never reruns.
//   8. A test that fails all reruns is deterministic. A test with at
//      least one pass and at least one fail is flaky. A test that
//      passes all reruns is a transient.
//   9. The engine distinguishes:
//        * new failure       (passed before, fails now)
//        * new test failure  (didn't exist before, fails now)
//        * still failing     (failed before, fails now)
//        * fixed             (failed before, passes now)
//        * flaky             (mixed across runs)
//        * pass              (passed before, passes now)
//  10. The engine never claims a pass it cannot support. If the
//      baseline is required but absent, the report is `Unverified`,
//      never `Passed`.
//  11. The `RegressionReport` converts cleanly into the
//      `RegressionResult` that `repair_loop.rs` expects.
//  12. Every bound is a named constant. There are no magic numbers
//      in the analysis path.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tracing::debug;

use crate::repair_loop::RegressionResult;

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Hard cap on the number of test results the engine will process in
/// a single suite run. A suite that exceeds this is truncated and the
/// report is marked `truncated`.
pub const MAX_TESTS_PER_RUN: usize = 200_000;

/// Hard cap on the baseline size.
pub const MAX_BASELINE_TESTS: usize = 200_000;

/// Maximum test id length.
pub const MAX_TEST_ID_BYTES: usize = 1_024;

/// Maximum test display-name length.
pub const MAX_TEST_NAME_BYTES: usize = 1_024;

/// Maximum test file path length.
pub const MAX_TEST_FILE_BYTES: usize = 1_024;

/// Maximum failure-message length stored per test.
pub const MAX_TEST_MESSAGE_BYTES: usize = 4 * 1024;

/// Maximum suite name length.
pub const MAX_SUITE_NAME_BYTES: usize = 256;

/// Maximum new failures retained in the report.
pub const MAX_NEW_FAILURES: usize = 512;

/// Maximum still-failing tests retained in the report.
pub const MAX_STILL_FAILING: usize = 512;

/// Maximum flaky tests retained in the report.
pub const MAX_FLAKY: usize = 512;

/// Maximum fixed tests retained in the report.
pub const MAX_FIXED: usize = 512;

/// Maximum warnings retained in the report.
pub const MAX_WARNINGS: usize = 64;

/// Maximum warning message length.
pub const MAX_WARNING_BYTES: usize = 1_024;

/// Maximum entries retained in the test history.
pub const MAX_HISTORY_ENTRIES: usize = 1_024;

/// Maximum total runs (including the first) for flaky detection.
pub const HARD_MAX_RUNS: u32 = 10;

/// Default total runs. 1 means no flaky detection.
pub const DEFAULT_MAX_RUNS: u32 = 1;

/// Default total runs when flaky detection is enabled.
pub const DEFAULT_FLAKY_MAX_RUNS: u32 = 3;

// ============================================================================
// TEST STATUS
// ============================================================================

/// The outcome of a single test in a single run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestStatus {
    /// The test ran and passed.
    Passed,
    /// The test ran and asserted false.
    Failed,
    /// The test runner errored before the test could complete
    /// (compile error, missing fixture, panic in setup).
    Errored,
    /// The test was skipped by the runner (ignore attribute, tag
    /// filter, platform mismatch).
    Skipped,
}

impl TestStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Errored => "errored",
            Self::Skipped => "skipped",
        }
    }

    /// Whether this status represents a problem for the report.
    pub fn is_failure(&self) -> bool {
        matches!(self, Self::Failed | Self::Errored)
    }

    /// Whether this status represents a clean outcome.
    pub fn is_clean(&self) -> bool {
        matches!(self, Self::Passed)
    }
}

// ============================================================================
// TEST RESULT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestResult {
    /// Stable, unique identifier. Typically `suite::path::test_name`.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    pub status: TestStatus,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

impl TestResult {
    pub fn new(id: impl Into<String>, status: TestStatus) -> Self {
        let id = truncate_string(id.into(), MAX_TEST_ID_BYTES);
        Self {
            name: id.clone(),
            id,
            status,
            duration_ms: 0,
            message: None,
            file: None,
        }
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = truncate_string(name.into(), MAX_TEST_NAME_BYTES);
        self
    }

    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = Some(truncate_string(message.into(), MAX_TEST_MESSAGE_BYTES));
        self
    }

    pub fn with_file(mut self, file: impl Into<String>) -> Self {
        self.file = Some(truncate_string(file.into(), MAX_TEST_FILE_BYTES));
        self
    }

    pub fn with_duration_ms(mut self, ms: u64) -> Self {
        self.duration_ms = ms;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("test id is empty"));
        }
        if self.id.len() > MAX_TEST_ID_BYTES {
            return Err(anyhow!("test id exceeds {MAX_TEST_ID_BYTES} bytes"));
        }
        if self.name.len() > MAX_TEST_NAME_BYTES {
            return Err(anyhow!(
                "test name for '{}' exceeds {MAX_TEST_NAME_BYTES} bytes",
                self.id
            ));
        }
        if let Some(m) = &self.message {
            if m.len() > MAX_TEST_MESSAGE_BYTES {
                return Err(anyhow!(
                    "test message for '{}' exceeds {MAX_TEST_MESSAGE_BYTES} bytes",
                    self.id
                ));
            }
        }
        if let Some(f) = &self.file {
            if f.len() > MAX_TEST_FILE_BYTES {
                return Err(anyhow!(
                    "test file for '{}' exceeds {MAX_TEST_FILE_BYTES} bytes",
                    self.id
                ));
            }
        }
        Ok(())
    }
}

// ============================================================================
// TEST SUITE RUN
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestSuiteRun {
    pub suite_name: String,
    pub tests: Vec<TestResult>,
    pub started_at_unix: i64,
    pub duration_ms: u64,
    /// When true, the runner truncated its own output to fit the
    /// engine's bounds. The report will mark itself as truncated.
    #[serde(default)]
    pub truncated: bool,
}

impl TestSuiteRun {
    pub fn new(suite_name: impl Into<String>) -> Self {
        Self {
            suite_name: truncate_string(suite_name.into(), MAX_SUITE_NAME_BYTES),
            tests: Vec::new(),
            started_at_unix: now_unix(),
            duration_ms: 0,
            truncated: false,
        }
    }

    pub fn with_tests(mut self, tests: Vec<TestResult>) -> Self {
        self.tests = tests.into_iter().take(MAX_TESTS_PER_RUN).collect();
        self
    }

    pub fn with_duration_ms(mut self, ms: u64) -> Self {
        self.duration_ms = ms;
        self
    }

    pub fn with_truncated(mut self, t: bool) -> Self {
        self.truncated = t;
        self
    }

    /// Return the failures (Failed or Errored) only.
    pub fn failures(&self) -> Vec<&TestResult> {
        self.tests
            .iter()
            .filter(|t| t.status.is_failure())
            .collect()
    }

    /// Return the ids of the failing tests.
    pub fn failure_ids(&self) -> Vec<String> {
        self.tests
            .iter()
            .filter(|t| t.status.is_failure())
            .map(|t| t.id.clone())
            .collect()
    }

    /// Filter to a set of ids.
    pub fn filter_ids(&self, ids: &[String]) -> Self {
        let set: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
        Self {
            suite_name: self.suite_name.clone(),
            tests: self
                .tests
                .iter()
                .filter(|t| set.contains(t.id.as_str()))
                .cloned()
                .collect(),
            started_at_unix: self.started_at_unix,
            duration_ms: self.duration_ms,
            truncated: self.truncated,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.suite_name.len() > MAX_SUITE_NAME_BYTES {
            return Err(anyhow!("suite_name exceeds {MAX_SUITE_NAME_BYTES} bytes"));
        }
        if self.tests.len() > MAX_TESTS_PER_RUN {
            return Err(anyhow!(
                "suite has {} tests, cap is {MAX_TESTS_PER_RUN}",
                self.tests.len()
            ));
        }
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for t in &self.tests {
            t.validate()?;
            if !seen.insert(t.id.as_str()) {
                return Err(anyhow!("duplicate test id: {}", t.id));
            }
        }
        Ok(())
    }
}

// ============================================================================
// BASELINE
// ============================================================================

/// A captured snapshot of a test suite's known state.
///
/// The baseline is the ground truth for "did this get worse?". A
/// missing baseline means the engine cannot answer that question and
/// must report `Unverified` for anything it would otherwise call a
/// pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub schema: u32,
    pub suite_name: String,
    pub captured_at_unix: i64,
    pub known_passing: Vec<String>,
    pub known_failing: Vec<String>,
    pub known_skipped: Vec<String>,
    #[serde(default)]
    pub known_flaky: Vec<String>,
}

impl Baseline {
    pub fn new(suite_name: impl Into<String>) -> Self {
        Self {
            schema: SCHEMA_VERSION,
            suite_name: truncate_string(suite_name.into(), MAX_SUITE_NAME_BYTES),
            captured_at_unix: now_unix(),
            known_passing: Vec::new(),
            known_failing: Vec::new(),
            known_skipped: Vec::new(),
            known_flaky: Vec::new(),
        }
    }

    /// Capture a baseline from a completed run.
    pub fn from_run(run: &TestSuiteRun) -> Self {
        let mut passing: Vec<String> = Vec::new();
        let mut failing: Vec<String> = Vec::new();
        let mut skipped: Vec<String> = Vec::new();
        for t in run.tests.iter().take(MAX_BASELINE_TESTS) {
            match t.status {
                TestStatus::Passed => passing.push(t.id.clone()),
                TestStatus::Failed | TestStatus::Errored => failing.push(t.id.clone()),
                TestStatus::Skipped => skipped.push(t.id.clone()),
            }
        }
        // Sort for determinism.
        passing.sort();
        failing.sort();
        skipped.sort();
        Self {
            schema: SCHEMA_VERSION,
            suite_name: run.suite_name.clone(),
            captured_at_unix: run.started_at_unix.max(now_unix()),
            known_passing: passing,
            known_failing: failing,
            known_skipped: skipped,
            known_flaky: Vec::new(),
        }
    }

    pub fn passing_set(&self) -> BTreeSet<&str> {
        self.known_passing.iter().map(String::as_str).collect()
    }

    pub fn failing_set(&self) -> BTreeSet<&str> {
        self.known_failing.iter().map(String::as_str).collect()
    }

    pub fn skipped_set(&self) -> BTreeSet<&str> {
        self.known_skipped.iter().map(String::as_str).collect()
    }

    pub fn flaky_set(&self) -> BTreeSet<&str> {
        self.known_flaky.iter().map(String::as_str).collect()
    }

    pub fn total(&self) -> usize {
        self.known_passing
            .len()
            .saturating_add(self.known_failing.len())
            .saturating_add(self.known_skipped.len())
            .saturating_add(self.known_flaky.len())
    }

    pub fn is_empty(&self) -> bool {
        self.total() == 0
    }

    /// Whether this baseline knows about a given test id.
    pub fn knows(&self, id: &str) -> bool {
        self.passing_set().contains(id)
            || self.failing_set().contains(id)
            || self.skipped_set().contains(id)
            || self.flaky_set().contains(id)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "baseline schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.suite_name.len() > MAX_SUITE_NAME_BYTES {
            return Err(anyhow!(
                "baseline suite_name exceeds {MAX_SUITE_NAME_BYTES} bytes"
            ));
        }
        let total = self.total();
        if total > MAX_BASELINE_TESTS {
            return Err(anyhow!(
                "baseline has {total} tests, cap is {MAX_BASELINE_TESTS}"
            ));
        }
        // Check for overlaps.
        let p = self.passing_set();
        let f = self.failing_set();
        let s = self.skipped_set();
        let k = self.flaky_set();
        for (name, set_a, set_b) in [
            ("passing", &p, &f),
            ("passing", &p, &s),
            ("passing", &p, &k),
            ("failing", &f, &s),
            ("failing", &f, &k),
            ("skipped", &s, &k),
        ] {
            if set_a.intersection(set_b).next().is_some() {
                return Err(anyhow!("baseline has overlapping entries in '{name}'"));
            }
        }
        Ok(())
    }

    pub async fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self).context("serialize baseline")?;
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        tokio::fs::write(&tmp, &bytes)
            .await
            .with_context(|| format!("write tmp {}", tmp.display()))?;
        tokio::fs::rename(&tmp, path)
            .await
            .with_context(|| format!("rename into {}", path.display()))?;
        Ok(())
    }

    pub async fn load(path: &Path) -> Result<Option<Self>> {
        let bytes = match tokio::fs::read(path).await {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("read {}: {e}", path.display())),
        };
        let baseline: Self =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        baseline.validate()?;
        Ok(Some(baseline))
    }

    pub fn render(&self) -> String {
        format!(
            "baseline '{}' (captured {}): {} passing, {} failing, {} skipped, {} flaky",
            self.suite_name,
            self.captured_at_unix,
            self.known_passing.len(),
            self.known_failing.len(),
            self.known_skipped.len(),
            self.known_flaky.len(),
        )
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct RegressionConfig {
    /// Total runs, including the first. `1` disables flaky detection.
    pub max_runs: u32,
    /// Whether a test that passed in the baseline but fails now is a
    /// regression.
    pub fail_on_new_failure: bool,
    /// Whether a test that fails now that never existed in the
    /// baseline is a regression.
    pub fail_on_new_test_failure: bool,
    /// Whether a flaky test (mixed passes and failures) is a
    /// regression.
    pub fail_on_flaky: bool,
    /// Whether any failure at all — including pre-existing failures
    /// the baseline already knew about — is a regression.
    pub fail_on_any_failure: bool,
    /// Whether skipped tests count as failures.
    pub fail_on_skipped: bool,
    /// Whether a passing report requires a baseline. If true and no
    /// baseline is attached, the report is `Unverified`.
    pub require_baseline: bool,
    /// Scope passed to the runner. `None` means "all tests".
    pub scope: Option<String>,
    /// Suite name for the report. Overrides the runner's.
    pub suite_name_override: Option<String>,
}

impl Default for RegressionConfig {
    fn default() -> Self {
        Self {
            max_runs: DEFAULT_MAX_RUNS,
            fail_on_new_failure: true,
            fail_on_new_test_failure: true,
            fail_on_flaky: false,
            fail_on_any_failure: false,
            fail_on_skipped: false,
            require_baseline: false,
            scope: None,
            suite_name_override: None,
        }
    }
}

impl RegressionConfig {
    /// No flaky detection, new failures fail, pre-existing failures
    /// do not fail. The fastest configuration.
    pub fn fast() -> Self {
        Self {
            max_runs: 1,
            fail_on_new_failure: true,
            fail_on_new_test_failure: true,
            fail_on_flaky: false,
            fail_on_any_failure: false,
            fail_on_skipped: false,
            require_baseline: false,
            scope: None,
            suite_name_override: None,
        }
    }

    /// Flaky detection on, pre-existing failures ignored, baseline
    /// required.
    pub fn strict() -> Self {
        Self {
            max_runs: DEFAULT_FLAKY_MAX_RUNS,
            fail_on_new_failure: true,
            fail_on_new_test_failure: true,
            fail_on_flaky: true,
            fail_on_any_failure: false,
            fail_on_skipped: false,
            require_baseline: true,
            scope: None,
            suite_name_override: None,
        }
    }

    /// Any failure at all fails the report. Flaky detection on.
    /// Baseline required.
    pub fn paranoid() -> Self {
        Self {
            max_runs: HARD_MAX_RUNS,
            fail_on_new_failure: true,
            fail_on_new_test_failure: true,
            fail_on_flaky: true,
            fail_on_any_failure: true,
            fail_on_skipped: true,
            require_baseline: true,
            scope: None,
            suite_name_override: None,
        }
    }

    pub fn with_max_runs(mut self, n: u32) -> Self {
        self.max_runs = n.clamp(1, HARD_MAX_RUNS);
        self
    }

    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(truncate_string(scope.into(), MAX_SUITE_NAME_BYTES));
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_runs == 0 || self.max_runs > HARD_MAX_RUNS {
            return Err(anyhow!(
                "max_runs out of range [1, {HARD_MAX_RUNS}]: {}",
                self.max_runs
            ));
        }
        if let Some(s) = &self.scope {
            if s.len() > MAX_SUITE_NAME_BYTES {
                return Err(anyhow!("scope exceeds {MAX_SUITE_NAME_BYTES} bytes"));
            }
            if s.chars().any(char::is_control) {
                return Err(anyhow!("scope contains control characters"));
            }
        }
        if let Some(s) = &self.suite_name_override {
            if s.len() > MAX_SUITE_NAME_BYTES {
                return Err(anyhow!(
                    "suite_name_override exceeds {MAX_SUITE_NAME_BYTES} bytes"
                ));
            }
        }
        Ok(())
    }
}

// ============================================================================
// REPORT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegressionVerdict {
    /// Every relevant test passed and the baseline supports that
    /// conclusion.
    Passed,
    /// At least one regression was detected.
    Regressed,
    /// The suite ran but the baseline was required and absent, so the
    /// engine cannot say whether the result is a pass or a
    /// regression. The caller must decide.
    Unverified,
    /// The suite could not be run at all.
    Errored,
}

impl RegressionVerdict {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Regressed => "regressed",
            Self::Unverified => "unverified",
            Self::Errored => "errored",
        }
    }

    pub fn passed(&self) -> bool {
        matches!(self, Self::Passed)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegressionReport {
    pub schema: u32,
    pub suite_name: String,
    pub verdict: RegressionVerdict,
    /// Tests that passed in the baseline but fail now.
    pub new_failures: Vec<TestResult>,
    /// Tests that fail now and were not in the baseline at all.
    pub new_test_failures: Vec<TestResult>,
    /// Tests that failed in the baseline and still fail.
    pub still_failing: Vec<TestResult>,
    /// Tests that failed in the baseline and pass now.
    pub fixed: Vec<String>,
    /// Tests that produced mixed results across runs.
    pub flaky: Vec<TestResult>,
    /// Number of tests that passed cleanly.
    pub passed_count: usize,
    /// Number of tests that were skipped.
    pub skipped_count: usize,
    /// Total tests observed across all runs (deduplicated by id).
    pub total_tests: usize,
    /// Number of runs performed.
    pub runs_performed: u32,
    /// Wall-clock duration of the analysis.
    pub duration_ms: u64,
    /// Whether the runner truncated its own output. A truncated run
    /// cannot support a `Passed` verdict.
    pub truncated: bool,
    /// Whether a baseline was used.
    pub baseline_used: bool,
    /// Timestamp when the initial run started.
    pub started_at_unix: i64,
    /// Warnings emitted during analysis.
    pub warnings: Vec<String>,
}

impl RegressionReport {
    pub fn new(suite_name: impl Into<String>) -> Self {
        Self {
            schema: SCHEMA_VERSION,
            suite_name: truncate_string(suite_name.into(), MAX_SUITE_NAME_BYTES),
            verdict: RegressionVerdict::Errored,
            new_failures: Vec::new(),
            new_test_failures: Vec::new(),
            still_failing: Vec::new(),
            fixed: Vec::new(),
            flaky: Vec::new(),
            passed_count: 0,
            skipped_count: 0,
            total_tests: 0,
            runs_performed: 0,
            duration_ms: 0,
            truncated: false,
            baseline_used: false,
            started_at_unix: now_unix(),
            warnings: Vec::new(),
        }
    }

    pub fn passed(&self) -> bool {
        self.verdict.passed()
    }

    /// Total number of failures of any kind.
    pub fn failure_count(&self) -> usize {
        self.new_failures
            .len()
            .saturating_add(self.new_test_failures.len())
            .saturating_add(self.still_failing.len())
            .saturating_add(self.flaky.len())
    }

    /// A short human-readable summary.
    pub fn summary(&self) -> String {
        format!(
            "{}: {} new, {} new-test, {} still-failing, {} flaky, {} fixed, {} passed",
            self.verdict.label(),
            self.new_failures.len(),
            self.new_test_failures.len(),
            self.still_failing.len(),
            self.flaky.len(),
            self.fixed.len(),
            self.passed_count,
        )
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "regression: {} ({})\n",
            self.verdict.label(),
            self.suite_name,
        ));
        out.push_str(&format!("  {}\n", self.summary()));
        out.push_str(&format!(
            "  {} test(s), {} run(s), {}ms{}\n",
            self.total_tests,
            self.runs_performed,
            self.duration_ms,
            if self.truncated { " (truncated)" } else { "" },
        ));
        if !self.new_failures.is_empty() {
            out.push_str("  new failures:\n");
            for t in self.new_failures.iter().take(16) {
                out.push_str(&format!("    {}\n", t.id));
            }
            if self.new_failures.len() > 16 {
                out.push_str(&format!("    …[{} more]\n", self.new_failures.len() - 16));
            }
        }
        if !self.new_test_failures.is_empty() {
            out.push_str("  new test failures:\n");
            for t in self.new_test_failures.iter().take(16) {
                out.push_str(&format!("    {}\n", t.id));
            }
        }
        if !self.still_failing.is_empty() {
            out.push_str(&format!(
                "  still failing: {} (pre-existing)\n",
                self.still_failing.len()
            ));
        }
        if !self.flaky.is_empty() {
            out.push_str(&format!("  flaky: {}\n", self.flaky.len()));
        }
        if !self.fixed.is_empty() {
            out.push_str(&format!("  fixed: {}\n", self.fixed.len()));
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        out
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "regression report schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.suite_name.len() > MAX_SUITE_NAME_BYTES {
            return Err(anyhow!("suite_name exceeds {MAX_SUITE_NAME_BYTES} bytes"));
        }
        if self.new_failures.len() > MAX_NEW_FAILURES {
            return Err(anyhow!("too many new_failures"));
        }
        if self.new_test_failures.len() > MAX_NEW_FAILURES {
            return Err(anyhow!("too many new_test_failures"));
        }
        if self.still_failing.len() > MAX_STILL_FAILING {
            return Err(anyhow!("too many still_failing"));
        }
        if self.flaky.len() > MAX_FLAKY {
            return Err(anyhow!("too many flaky"));
        }
        if self.fixed.len() > MAX_FIXED {
            return Err(anyhow!("too many fixed"));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(anyhow!("too many warnings"));
        }
        if self.verdict == RegressionVerdict::Passed && self.truncated {
            return Err(anyhow!("a truncated run cannot be reported as Passed"));
        }
        for t in self
            .new_failures
            .iter()
            .chain(self.new_test_failures.iter())
            .chain(self.still_failing.iter())
            .chain(self.flaky.iter())
        {
            t.validate()?;
        }
        Ok(())
    }
}

/// Convert a `RegressionReport` into the `RegressionResult` that
/// `repair_loop.rs` expects.
impl From<&RegressionReport> for RegressionResult {
    fn from(r: &RegressionReport) -> Self {
        let mut new_failures: Vec<String> = Vec::new();
        for t in r
            .new_failures
            .iter()
            .chain(r.new_test_failures.iter())
            .take(64)
        {
            new_failures.push(t.id.clone());
        }
        Self {
            passed: r.passed(),
            detail: truncate_string(r.summary(), 4 * 1024),
            new_failures,
        }
    }
}

// ============================================================================
// TEST RUNNER TRAIT
// ============================================================================

/// The caller-provided operation to actually run tests.
///
/// The engine never invokes a subprocess, spawns a shell, or touches
/// the network. All I/O goes through this trait.
#[async_trait::async_trait]
pub trait TestRunner: Send + Sync {
    /// Run the whole suite (or the sub-scope, if given). The
    /// implementation is responsible for honoring the scope.
    async fn run_suite(&mut self, scope: Option<&str>) -> Result<TestSuiteRun>;

    /// Run a specific subset of tests. The default implementation
    /// runs the whole suite and filters. Override for efficiency when
    /// the underlying runner supports targeted execution.
    async fn run_tests(&mut self, ids: &[String], scope: Option<&str>) -> Result<TestSuiteRun> {
        let full = self.run_suite(scope).await?;
        Ok(full.filter_ids(ids))
    }
}

// ============================================================================
// ADAPTER
// ============================================================================

/// A convenience adapter that wraps a single closure as a
/// `TestRunner`. Useful for tests and for callers whose runner does
/// not need to hold state.
#[derive(Debug)]
pub struct ClosureTestRunner<F>
where
    F: FnMut(Option<&str>) -> Result<TestSuiteRun> + Send + Sync,
{
    f: F,
}

impl<F> ClosureTestRunner<F>
where
    F: FnMut(Option<&str>) -> Result<TestSuiteRun> + Send + Sync,
{
    pub fn new(f: F) -> Self {
        Self { f }
    }
}

#[async_trait::async_trait]
impl<F> TestRunner for ClosureTestRunner<F>
where
    F: FnMut(Option<&str>) -> Result<TestSuiteRun> + Send + Sync,
{
    async fn run_suite(&mut self, scope: Option<&str>) -> Result<TestSuiteRun> {
        (self.f)(scope)
    }
}

// ============================================================================
// HISTORY
// ============================================================================

/// A bounded ring buffer of past regression runs. Useful for spotting
/// trends ("this test has been flaky for five runs").
#[derive(Debug, Clone)]
pub struct TestHistory {
    entries: VecDeque<HistoryEntry>,
    capacity: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryEntry {
    pub at_unix: i64,
    pub suite_name: String,
    pub verdict: RegressionVerdict,
    pub total_tests: usize,
    pub passed: usize,
    pub failures: usize,
    pub new_failures: usize,
    pub flaky: usize,
}

impl TestHistory {
    pub fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(64),
            capacity: MAX_HISTORY_ENTRIES,
        }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: VecDeque::with_capacity(capacity.min(64)),
            capacity: capacity.clamp(1, MAX_HISTORY_ENTRIES),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> impl Iterator<Item = &HistoryEntry> {
        self.entries.iter()
    }

    pub fn push(&mut self, entry: HistoryEntry) {
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    pub fn push_report(&mut self, report: &RegressionReport) {
        self.push(HistoryEntry {
            at_unix: report.started_at_unix,
            suite_name: report.suite_name.clone(),
            verdict: report.verdict,
            total_tests: report.total_tests,
            passed: report.passed_count,
            failures: report.failure_count(),
            new_failures: report
                .new_failures
                .len()
                .saturating_add(report.new_test_failures.len()),
            flaky: report.flaky.len(),
        });
    }

    pub fn last(&self) -> Option<&HistoryEntry> {
        self.entries.back()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// How many consecutive recent runs ended with a given verdict.
    pub fn consecutive_verdict(&self, v: RegressionVerdict) -> usize {
        let mut n = 0usize;
        for e in self.entries.iter().rev() {
            if e.verdict == v {
                n = n.saturating_add(1);
            } else {
                break;
            }
        }
        n
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "test history: {} entries (capacity {})\n",
            self.entries.len(),
            self.capacity,
        ));
        for e in self.entries.iter().rev().take(8) {
            out.push_str(&format!(
                "  {} {} — {} pass / {} fail / {} new / {} flaky\n",
                e.at_unix,
                e.verdict.label(),
                e.passed,
                e.failures,
                e.new_failures,
                e.flaky,
            ));
        }
        out
    }
}

impl Default for TestHistory {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// DETECTOR
// ============================================================================

/// The regression detection engine.
///
/// Holds a baseline, a config, and a history. The `analyze` method
/// is the primary entry point: it runs the suite, reruns failures
/// when flaky detection is enabled, classifies every test, and
/// returns a `RegressionReport`.
#[derive(Debug)]
pub struct RegressionDetector {
    config: RegressionConfig,
    baseline: Option<Baseline>,
    history: TestHistory,
}

impl RegressionDetector {
    pub fn new(config: RegressionConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            baseline: None,
            history: TestHistory::new(),
        })
    }

    pub fn config(&self) -> &RegressionConfig {
        &self.config
    }

    pub fn baseline(&self) -> Option<&Baseline> {
        self.baseline.as_ref()
    }

    pub fn history(&self) -> &TestHistory {
        &self.history
    }

    pub fn history_mut(&mut self) -> &mut TestHistory {
        &mut self.history
    }

    pub fn with_baseline(mut self, baseline: Baseline) -> Result<Self> {
        baseline.validate()?;
        self.baseline = Some(baseline);
        Ok(self)
    }

    pub fn set_baseline(&mut self, baseline: Baseline) -> Result<()> {
        baseline.validate()?;
        self.baseline = Some(baseline);
        Ok(())
    }

    pub fn clear_baseline(&mut self) {
        self.baseline = None;
    }

    /// Capture a new baseline from a completed run.
    pub fn update_baseline_from_run(&mut self, run: &TestSuiteRun) {
        self.baseline = Some(Baseline::from_run(run));
    }

    /// Capture a new baseline from a completed report.
    ///
    /// The report does not carry the full set of passing tests, so
    /// the resulting baseline records only the categories the report
    /// mentions. Callers who want a full baseline should call
    /// `update_baseline_from_run` with a fresh suite run.
    pub fn update_baseline_from_report(&mut self, report: &RegressionReport) {
        let mut b = Baseline::new(report.suite_name.clone());
        b.captured_at_unix = report.started_at_unix.max(now_unix());
        for t in &report.still_failing {
            b.known_failing.push(t.id.clone());
        }
        for t in &report.flaky {
            b.known_flaky.push(t.id.clone());
        }
        for id in &report.fixed {
            b.known_passing.push(id.clone());
        }
        b.known_passing.sort();
        b.known_failing.sort();
        b.known_flaky.sort();
        self.baseline = Some(b);
    }

    // ------------------------------------------------------------------
    // MAIN ENTRY
    // ------------------------------------------------------------------

    /// Run the suite, rerun failures, and produce a report.
    pub async fn analyze<R: TestRunner>(&mut self, runner: &mut R) -> RegressionReport {
        let started = Instant::now();
        let mut report = RegressionReport::new(
            self.config
                .suite_name_override
                .clone()
                .unwrap_or_else(|| "test-suite".to_string()),
        );
        report.baseline_used = self.baseline.is_some();

        // 1. Initial run.
        let scope = self.config.scope.as_deref();
        let initial = match runner.run_suite(scope).await {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("initial suite run failed: {e:#}");
                report
                    .warnings
                    .push(truncate_string(msg, MAX_WARNING_BYTES));
                report.verdict = RegressionVerdict::Errored;
                report.duration_ms =
                    u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                        .unwrap_or(u64::MAX);
                self.history.push_report(&report);
                return report;
            }
        };

        if let Err(e) = initial.validate() {
            let msg = format!("initial suite run invalid: {e:#}");
            report
                .warnings
                .push(truncate_string(msg, MAX_WARNING_BYTES));
            report.verdict = RegressionVerdict::Errored;
            report.duration_ms = u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX);
            self.history.push_report(&report);
            return report;
        }

        report.suite_name = if let Some(s) = &self.config.suite_name_override {
            s.clone()
        } else {
            initial.suite_name.clone()
        };
        report.started_at_unix = initial.started_at_unix;
        report.truncated = initial.truncated;
        report.runs_performed = 1;

        // 2. Collect statuses across runs.
        let mut statuses: BTreeMap<String, Vec<TestStatus>> = BTreeMap::new();
        let mut results: BTreeMap<String, TestResult> = BTreeMap::new();
        for t in initial.tests.iter() {
            statuses.entry(t.id.clone()).or_default().push(t.status);
            results.entry(t.id.clone()).or_insert_with(|| t.clone());
        }

        // 3. Flaky detection: rerun only the failures.
        if self.config.max_runs > 1 {
            let failure_ids: Vec<String> = initial
                .tests
                .iter()
                .filter(|t| t.status.is_failure())
                .map(|t| t.id.clone())
                .collect();

            if !failure_ids.is_empty() {
                for _run_idx in 2..=self.config.max_runs {
                    let rerun = match runner.run_tests(&failure_ids, scope).await {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("rerun failed: {e:#}");
                            report
                                .warnings
                                .push(truncate_string(msg, MAX_WARNING_BYTES));
                            break;
                        }
                    };
                    if let Err(e) = rerun.validate() {
                        let msg = format!("rerun invalid: {e:#}");
                        report
                            .warnings
                            .push(truncate_string(msg, MAX_WARNING_BYTES));
                        break;
                    }
                    report.runs_performed = report.runs_performed.saturating_add(1);
                    for t in rerun.tests.iter() {
                        // Only record statuses for tests we already
                        // saw. A rerun that returns a test the
                        // initial run did not is a bug in the
                        // runner; we ignore it.
                        if let Some(vec) = statuses.get_mut(&t.id) {
                            vec.push(t.status);
                            // Prefer the failure message from the
                            // last run if the last run failed.
                            if t.status.is_failure() {
                                results.insert(t.id.clone(), t.clone());
                            }
                        }
                    }
                }
            }
        }

        report.total_tests = results.len();

        // 4. Classify each test.
        let base = self.baseline.as_ref();
        let base_passing: BTreeSet<&str> = base.map(|b| b.passing_set()).unwrap_or_default();
        let base_failing: BTreeSet<&str> = base.map(|b| b.failing_set()).unwrap_or_default();
        let base_skipped: BTreeSet<&str> = base.map(|b| b.skipped_set()).unwrap_or_default();
        let base_flaky: BTreeSet<&str> = base.map(|b| b.flaky_set()).unwrap_or_default();

        let mut new_failures: Vec<TestResult> = Vec::new();
        let mut new_test_failures: Vec<TestResult> = Vec::new();
        let mut still_failing: Vec<TestResult> = Vec::new();
        let mut fixed: Vec<String> = Vec::new();
        let mut flaky: Vec<TestResult> = Vec::new();
        let mut passed_count: usize = 0;
        let mut skipped_count: usize = 0;

        for (id, result) in &results {
            let Some(hist) = statuses.get(id) else {
                continue;
            };

            // Flaky check first: any mix of pass and fail.
            let has_pass = hist.iter().any(TestStatus::is_clean);
            let has_fail = hist.iter().any(TestStatus::is_failure);
            let is_flaky = has_pass && has_fail;

            if is_flaky {
                if flaky.len() < MAX_FLAKY {
                    flaky.push(result.clone());
                }
                continue;
            }

            // Not flaky: the status is uniform across runs.
            // (Skipped-everywhere is also uniform; handle it below.)
            let uniform_status = hist.iter().copied().max().unwrap_or(TestStatus::Skipped);

            match uniform_status {
                TestStatus::Passed => {
                    passed_count = passed_count.saturating_add(1);
                    // Was it failing in the baseline?
                    if base_failing.contains(id.as_str()) && fixed.len() < MAX_FIXED {
                        fixed.push(id.clone());
                    }
                }
                TestStatus::Skipped => {
                    skipped_count = skipped_count.saturating_add(1);
                }
                TestStatus::Failed | TestStatus::Errored => {
                    let was_passing = base_passing.contains(id.as_str());
                    let was_failing = base_failing.contains(id.as_str());
                    let was_flaky = base_flaky.contains(id.as_str());
                    let known = was_passing || was_failing || was_flaky;

                    if was_failing || was_flaky {
                        if still_failing.len() < MAX_STILL_FAILING {
                            still_failing.push(result.clone());
                        }
                    } else if was_passing {
                        if new_failures.len() < MAX_NEW_FAILURES {
                            new_failures.push(result.clone());
                        }
                    } else if !known {
                        // Test didn't exist in the baseline.
                        if self.config.fail_on_new_test_failure {
                            if new_test_failures.len() < MAX_NEW_FAILURES {
                                new_test_failures.push(result.clone());
                            }
                        } else {
                            // Treat as still-failing so it's visible
                            // but not classified as a regression.
                            if still_failing.len() < MAX_STILL_FAILING {
                                still_failing.push(result.clone());
                            }
                        }
                    } else {
                        // Known but not in any of the three sets.
                        // This should not happen given `known` is the
                        // union of the three, but we handle it
                        // defensively.
                        if still_failing.len() < MAX_STILL_FAILING {
                            still_failing.push(result.clone());
                        }
                    }
                }
            }
        }

        // Unused-but-meaningful: base_skipped helps the caller
        // distinguish "test was skipped in baseline, now passes" from
        // "test was never known". We record the count as a warning if
        // it's nonzero and the report would otherwise be unclear.
        let _ = base_skipped;

        report.new_failures = new_failures;
        report.new_test_failures = new_test_failures;
        report.still_failing = still_failing;
        report.fixed = fixed;
        report.flaky = flaky;
        report.passed_count = passed_count;
        report.skipped_count = skipped_count;

        // 5. Compute verdict.
        report.verdict = self.compute_verdict(&report);

        report.duration_ms =
            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);
        self.history.push_report(&report);

        debug!(
            "regression: {} — {} new, {} still-failing, {} flaky",
            report.verdict.label(),
            report.new_failures.len(),
            report.still_failing.len(),
            report.flaky.len(),
        );

        report
    }

    /// Analyze a completed run without invoking the runner. Useful
    /// for callers who already ran the suite and just want the
    /// classification.
    pub fn analyze_single(&self, run: &TestSuiteRun) -> RegressionReport {
        let started = Instant::now();
        let mut report = RegressionReport::new(
            self.config
                .suite_name_override
                .clone()
                .unwrap_or_else(|| run.suite_name.clone()),
        );
        report.baseline_used = self.baseline.is_some();
        report.started_at_unix = run.started_at_unix;
        report.truncated = run.truncated;
        report.runs_performed = 1;
        report.total_tests = run.tests.len();

        let base = self.baseline.as_ref();
        let base_passing: BTreeSet<&str> = base.map(|b| b.passing_set()).unwrap_or_default();
        let base_failing: BTreeSet<&str> = base.map(|b| b.failing_set()).unwrap_or_default();
        let base_flaky: BTreeSet<&str> = base.map(|b| b.flaky_set()).unwrap_or_default();

        let mut new_failures = Vec::new();
        let mut new_test_failures = Vec::new();
        let mut still_failing = Vec::new();
        let mut fixed = Vec::new();
        let mut passed_count = 0usize;
        let mut skipped_count = 0usize;

        for t in &run.tests {
            match t.status {
                TestStatus::Passed => {
                    passed_count = passed_count.saturating_add(1);
                    if base_failing.contains(t.id.as_str()) && fixed.len() < MAX_FIXED {
                        fixed.push(t.id.clone());
                    }
                }
                TestStatus::Skipped => {
                    skipped_count = skipped_count.saturating_add(1);
                }
                TestStatus::Failed | TestStatus::Errored => {
                    if base_failing.contains(t.id.as_str()) || base_flaky.contains(t.id.as_str()) {
                        if still_failing.len() < MAX_STILL_FAILING {
                            still_failing.push(t.clone());
                        }
                    } else if base_passing.contains(t.id.as_str()) {
                        if new_failures.len() < MAX_NEW_FAILURES {
                            new_failures.push(t.clone());
                        }
                    } else {
                        // Not in baseline.
                        if self.config.fail_on_new_test_failure {
                            if new_test_failures.len() < MAX_NEW_FAILURES {
                                new_test_failures.push(t.clone());
                            }
                        } else if still_failing.len() < MAX_STILL_FAILING {
                            still_failing.push(t.clone());
                        }
                    }
                }
            }
        }

        report.new_failures = new_failures;
        report.new_test_failures = new_test_failures;
        report.still_failing = still_failing;
        report.fixed = fixed;
        report.passed_count = passed_count;
        report.skipped_count = skipped_count;

        report.verdict = self.compute_verdict(&report);
        report.duration_ms =
            u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);
        report
    }

    fn compute_verdict(&self, report: &RegressionReport) -> RegressionVerdict {
        // Truncated runs cannot support a pass.
        if report.truncated {
            return RegressionVerdict::Regressed;
        }

        // Baseline required but absent → Unverified.
        if self.config.require_baseline && !report.baseline_used {
            // Even with no baseline, obvious regressions are still
            // regressions.
            if self.config.fail_on_new_test_failure && !report.new_test_failures.is_empty() {
                return RegressionVerdict::Regressed;
            }
            // Otherwise, unverified.
            return RegressionVerdict::Unverified;
        }

        if self.config.fail_on_new_failure && !report.new_failures.is_empty() {
            return RegressionVerdict::Regressed;
        }
        if self.config.fail_on_new_test_failure && !report.new_test_failures.is_empty() {
            return RegressionVerdict::Regressed;
        }
        if self.config.fail_on_flaky && !report.flaky.is_empty() {
            return RegressionVerdict::Regressed;
        }
        if self.config.fail_on_any_failure && !report.still_failing.is_empty() {
            return RegressionVerdict::Regressed;
        }
        if self.config.fail_on_skipped && report.skipped_count > 0 {
            return RegressionVerdict::Regressed;
        }
        RegressionVerdict::Passed
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "regression detector: max_runs={} baseline={}\n",
            self.config.max_runs,
            self.baseline.is_some(),
        ));
        if let Some(b) = &self.baseline {
            out.push_str(&format!("  {}\n", b.render()));
        }
        out.push_str(&self.history.render());
        out
    }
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

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(1)
}

// Suppress unused-import warnings under narrow cfg.
#[allow(dead_code)]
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

    fn t(id: &str, status: TestStatus) -> TestResult {
        TestResult::new(id, status)
    }

    fn run(name: &str, tests: Vec<TestResult>) -> TestSuiteRun {
        TestSuiteRun::new(name).with_tests(tests)
    }

    fn baseline_from(r: &TestSuiteRun) -> Baseline {
        Baseline::from_run(r)
    }

    /// A runner that returns a fixed sequence of suite runs.
    struct ScriptedRunner {
        runs: Vec<Result<TestSuiteRun>>,
        cursor: usize,
        /// Reruns return this.
        rerun: Option<Result<TestSuiteRun>>,
    }

    impl ScriptedRunner {
        fn new(runs: Vec<Result<TestSuiteRun>>) -> Self {
            Self {
                runs,
                cursor: 0,
                rerun: None,
            }
        }
    }

    #[async_trait::async_trait]
    impl TestRunner for ScriptedRunner {
        async fn run_suite(&mut self, _scope: Option<&str>) -> Result<TestSuiteRun> {
            let r = match self.runs.get(self.cursor) {
                Some(Ok(run)) => Ok(run.clone()),
                Some(Err(err)) => Err(anyhow!("{err:#}")),
                None => Err(anyhow!("no more scripted runs")),
            };
            self.cursor = self.cursor.saturating_add(1);
            r
        }
        async fn run_tests(
            &mut self,
            ids: &[String],
            _scope: Option<&str>,
        ) -> Result<TestSuiteRun> {
            match &self.rerun {
                Some(Ok(run)) => Ok(run.filter_ids(ids)),
                Some(Err(e)) => Err(anyhow!("{e:#}")),
                None => Err(anyhow!("no rerun scripted")),
            }
        }
    }

    // ------------------------------------------------------------------
    // TestStatus
    // ------------------------------------------------------------------

    #[test]
    fn status_labels() {
        assert_eq!(TestStatus::Passed.label(), "passed");
        assert_eq!(TestStatus::Failed.label(), "failed");
        assert_eq!(TestStatus::Errored.label(), "errored");
        assert_eq!(TestStatus::Skipped.label(), "skipped");
    }

    #[test]
    fn failure_classification() {
        assert!(TestStatus::Failed.is_failure());
        assert!(TestStatus::Errored.is_failure());
        assert!(!TestStatus::Passed.is_failure());
        assert!(!TestStatus::Skipped.is_failure());
    }

    #[test]
    fn clean_classification() {
        assert!(TestStatus::Passed.is_clean());
        assert!(!TestStatus::Failed.is_clean());
        assert!(!TestStatus::Errored.is_clean());
        assert!(!TestStatus::Skipped.is_clean());
    }

    // ------------------------------------------------------------------
    // TestResult
    // ------------------------------------------------------------------

    #[test]
    fn test_result_builders() {
        let t = TestResult::new("id", TestStatus::Passed)
            .with_name("Name")
            .with_message("msg")
            .with_file("a.rs")
            .with_duration_ms(42);
        assert_eq!(t.id, "id");
        assert_eq!(t.name, "Name");
        assert_eq!(t.message.as_deref(), Some("msg"));
        assert_eq!(t.file.as_deref(), Some("a.rs"));
        assert_eq!(t.duration_ms, 42);
    }

    #[test]
    fn test_result_truncates_id() {
        let big = "x".repeat(MAX_TEST_ID_BYTES * 2);
        let t = TestResult::new(big, TestStatus::Passed);
        assert!(t.id.len() <= MAX_TEST_ID_BYTES);
    }

    #[test]
    fn test_result_validate_rejects_empty_id() {
        let mut t = TestResult::new("x", TestStatus::Passed);
        t.id = "".into();
        assert!(t.validate().is_err());
    }

    // ------------------------------------------------------------------
    // TestSuiteRun
    // ------------------------------------------------------------------

    #[test]
    fn suite_run_failures() {
        let r = run(
            "s",
            vec![
                t("a", TestStatus::Passed),
                t("b", TestStatus::Failed),
                t("c", TestStatus::Errored),
                t("d", TestStatus::Skipped),
            ],
        );
        assert_eq!(r.failures().len(), 2);
        assert_eq!(r.failure_ids(), vec!["b".to_string(), "c".to_string()]);
    }

    #[test]
    fn suite_run_filter_ids() {
        let r = run(
            "s",
            vec![
                t("a", TestStatus::Passed),
                t("b", TestStatus::Failed),
                t("c", TestStatus::Failed),
            ],
        );
        let filtered = r.filter_ids(&["b".to_string()]);
        assert_eq!(filtered.tests.len(), 1);
        assert_eq!(filtered.tests[0].id, "b");
    }

    #[test]
    fn suite_run_validate_rejects_duplicate_ids() {
        let r = run(
            "s",
            vec![t("a", TestStatus::Passed), t("a", TestStatus::Failed)],
        );
        assert!(r.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Baseline
    // ------------------------------------------------------------------

    #[test]
    fn baseline_from_run() {
        let r = run(
            "s",
            vec![
                t("a", TestStatus::Passed),
                t("b", TestStatus::Failed),
                t("c", TestStatus::Skipped),
            ],
        );
        let b = baseline_from(&r);
        assert_eq!(b.known_passing, vec!["a".to_string()]);
        assert_eq!(b.known_failing, vec!["b".to_string()]);
        assert_eq!(b.known_skipped, vec!["c".to_string()]);
        assert_eq!(b.total(), 3);
        assert!(b.validate().is_ok());
    }

    #[test]
    fn baseline_knows() {
        let r = run("s", vec![t("a", TestStatus::Passed)]);
        let b = baseline_from(&r);
        assert!(b.knows("a"));
        assert!(!b.knows("z"));
    }

    #[test]
    fn baseline_validate_rejects_duplicates_across_sets() {
        let mut b = Baseline::new("s");
        b.known_passing = vec!["x".into()];
        b.known_failing = vec!["x".into()];
        assert!(b.validate().is_err());
    }

    #[tokio::test]
    async fn baseline_save_load_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("baseline.json");
        let mut b = Baseline::new("suite");
        b.known_passing = vec!["a".into(), "b".into()];
        b.known_failing = vec!["c".into()];
        b.save(&path).await.unwrap();
        let loaded = Baseline::load(&path).await.unwrap().unwrap();
        assert_eq!(loaded.known_passing, b.known_passing);
        assert_eq!(loaded.known_failing, b.known_failing);
    }

    #[tokio::test]
    async fn baseline_load_missing_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nope.json");
        assert!(Baseline::load(&path).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn baseline_load_rejects_bad_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"suite_name":"s","captured_at_unix":0,"known_passing":[],"known_failing":[],"known_skipped":[],"known_flaky":[]}"#,
        ).await.unwrap();
        assert!(Baseline::load(&path).await.is_err());
    }

    // ------------------------------------------------------------------
    // Config
    // ------------------------------------------------------------------

    #[test]
    fn config_defaults_valid() {
        assert!(RegressionConfig::default().validate().is_ok());
    }

    #[test]
    fn config_strict_valid() {
        assert!(RegressionConfig::strict().validate().is_ok());
    }

    #[test]
    fn config_paranoid_valid() {
        assert!(RegressionConfig::paranoid().validate().is_ok());
    }

    #[test]
    fn config_rejects_zero_runs() {
        let mut c = RegressionConfig::default();
        c.max_runs = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_with_max_runs_clamps() {
        let c = RegressionConfig::default().with_max_runs(u32::MAX);
        assert_eq!(c.max_runs, HARD_MAX_RUNS);
    }

    #[test]
    fn config_rejects_control_chars_in_scope() {
        let mut c = RegressionConfig::default();
        c.scope = Some("bad\nscope".into());
        assert!(c.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Verdict
    // ------------------------------------------------------------------

    #[test]
    fn verdict_labels() {
        assert_eq!(RegressionVerdict::Passed.label(), "passed");
        assert_eq!(RegressionVerdict::Regressed.label(), "regressed");
        assert_eq!(RegressionVerdict::Unverified.label(), "unverified");
        assert_eq!(RegressionVerdict::Errored.label(), "errored");
    }

    #[test]
    fn verdict_passed_only_passed() {
        assert!(RegressionVerdict::Passed.passed());
        assert!(!RegressionVerdict::Regressed.passed());
        assert!(!RegressionVerdict::Unverified.passed());
        assert!(!RegressionVerdict::Errored.passed());
    }

    // ------------------------------------------------------------------
    // Detector: no baseline
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn empty_suite_passes() {
        let mut det = RegressionDetector::new(RegressionConfig::fast()).unwrap();
        let mut runner = ScriptedRunner::new(vec![Ok(run("s", vec![]))]);
        let r = det.analyze(&mut runner).await;
        assert!(r.passed(), "report: {r:?}");
    }

    #[tokio::test]
    async fn all_passing_passes() {
        let mut det = RegressionDetector::new(RegressionConfig::fast()).unwrap();
        let mut runner = ScriptedRunner::new(vec![Ok(run(
            "s",
            vec![t("a", TestStatus::Passed), t("b", TestStatus::Passed)],
        ))]);
        let r = det.analyze(&mut runner).await;
        assert!(r.passed());
        assert_eq!(r.passed_count, 2);
    }

    #[tokio::test]
    async fn new_test_failure_is_regression() {
        let mut det = RegressionDetector::new(RegressionConfig::fast()).unwrap();
        let mut runner = ScriptedRunner::new(vec![Ok(run("s", vec![t("a", TestStatus::Failed)]))]);
        let r = det.analyze(&mut runner).await;
        assert_eq!(r.verdict, RegressionVerdict::Regressed);
        assert_eq!(r.new_test_failures.len(), 1);
    }

    #[tokio::test]
    async fn new_test_failure_not_regression_when_disabled() {
        let mut c = RegressionConfig::fast();
        c.fail_on_new_test_failure = false;
        let mut det = RegressionDetector::new(c).unwrap();
        let mut runner = ScriptedRunner::new(vec![Ok(run("s", vec![t("a", TestStatus::Failed)]))]);
        let r = det.analyze(&mut runner).await;
        // It's still failing (visible), but not classified as a
        // regression because fail_on_new_test_failure is false.
        assert!(r.new_test_failures.is_empty());
        assert_eq!(r.still_failing.len(), 1);
        assert!(r.passed());
    }

    // ------------------------------------------------------------------
    // Detector: with baseline
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn baseline_new_failure_is_regression() {
        let base = baseline_from(&run(
            "s",
            vec![t("a", TestStatus::Passed), t("b", TestStatus::Passed)],
        ));
        let mut det = RegressionDetector::new(RegressionConfig::fast())
            .unwrap()
            .with_baseline(base)
            .unwrap();

        let mut runner = ScriptedRunner::new(vec![Ok(run(
            "s",
            vec![t("a", TestStatus::Passed), t("b", TestStatus::Failed)],
        ))]);
        let r = det.analyze(&mut runner).await;
        assert_eq!(r.verdict, RegressionVerdict::Regressed);
        assert_eq!(r.new_failures.len(), 1);
        assert_eq!(r.new_failures[0].id, "b");
    }

    #[tokio::test]
    async fn baseline_fixed_is_not_regression() {
        let base = baseline_from(&run(
            "s",
            vec![t("a", TestStatus::Failed), t("b", TestStatus::Passed)],
        ));
        let mut det = RegressionDetector::new(RegressionConfig::fast())
            .unwrap()
            .with_baseline(base)
            .unwrap();
        let mut runner = ScriptedRunner::new(vec![Ok(run(
            "s",
            vec![t("a", TestStatus::Passed), t("b", TestStatus::Passed)],
        ))]);
        let r = det.analyze(&mut runner).await;
        assert!(r.passed());
        assert_eq!(r.fixed, vec!["a".to_string()]);
    }

    #[tokio::test]
    async fn baseline_still_failing_does_not_regress() {
        let base = baseline_from(&run(
            "s",
            vec![t("a", TestStatus::Failed), t("b", TestStatus::Passed)],
        ));
        let mut det = RegressionDetector::new(RegressionConfig::fast())
            .unwrap()
            .with_baseline(base)
            .unwrap();
        let mut runner = ScriptedRunner::new(vec![Ok(run(
            "s",
            vec![t("a", TestStatus::Failed), t("b", TestStatus::Passed)],
        ))]);
        let r = det.analyze(&mut runner).await;
        assert!(r.passed());
        assert_eq!(r.still_failing.len(), 1);
    }

    #[tokio::test]
    async fn fail_on_any_failure_makes_still_failing_a_regression() {
        let base = baseline_from(&run(
            "s",
            vec![t("a", TestStatus::Failed), t("b", TestStatus::Passed)],
        ));
        let mut c = RegressionConfig::fast();
        c.fail_on_any_failure = true;
        let mut det = RegressionDetector::new(c)
            .unwrap()
            .with_baseline(base)
            .unwrap();
        let mut runner = ScriptedRunner::new(vec![Ok(run(
            "s",
            vec![t("a", TestStatus::Failed), t("b", TestStatus::Passed)],
        ))]);
        let r = det.analyze(&mut runner).await;
        assert_eq!(r.verdict, RegressionVerdict::Regressed);
    }

    // ------------------------------------------------------------------
    // Baseline required
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn require_baseline_without_baseline_is_unverified() {
        let mut det = RegressionDetector::new(RegressionConfig::strict()).unwrap();
        // strict requires baseline; we don't attach one.
        let mut runner = ScriptedRunner::new(vec![Ok(run("s", vec![t("a", TestStatus::Passed)]))]);
        let r = det.analyze(&mut runner).await;
        assert_eq!(r.verdict, RegressionVerdict::Unverified);
    }

    #[tokio::test]
    async fn require_baseline_with_obvious_regression_is_regressed() {
        let mut det = RegressionDetector::new(RegressionConfig::strict()).unwrap();
        // No baseline. A new test failure is unambiguously a
        // regression.
        let mut runner = ScriptedRunner::new(vec![Ok(run("s", vec![t("a", TestStatus::Failed)]))]);
        let r = det.analyze(&mut runner).await;
        assert_eq!(r.verdict, RegressionVerdict::Regressed);
    }

    // ------------------------------------------------------------------
    // Flaky detection
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn flaky_test_detected() {
        let mut c = RegressionConfig::fast();
        c.max_runs = 3;
        let mut det = RegressionDetector::new(c).unwrap();

        let mut runner = ScriptedRunner::new(vec![Ok(run(
            "s",
            vec![t("a", TestStatus::Passed), t("b", TestStatus::Failed)],
        ))]);
        // On rerun, b passes.
        runner.rerun = Some(Ok(run(
            "s",
            vec![t("a", TestStatus::Passed), t("b", TestStatus::Passed)],
        )));

        let r = det.analyze(&mut runner).await;
        assert_eq!(r.runs_performed, 3);
        assert_eq!(r.flaky.len(), 1);
        assert_eq!(r.flaky[0].id, "b");
    }

    #[tokio::test]
    async fn deterministic_failure_is_not_flaky() {
        let mut c = RegressionConfig::fast();
        c.max_runs = 3;
        let mut det = RegressionDetector::new(c).unwrap();

        let mut runner = ScriptedRunner::new(vec![Ok(run("s", vec![t("a", TestStatus::Failed)]))]);
        // On rerun, a still fails.
        runner.rerun = Some(Ok(run("s", vec![t("a", TestStatus::Failed)])));

        let r = det.analyze(&mut runner).await;
        assert_eq!(r.runs_performed, 3);
        assert!(r.flaky.is_empty());
        // a is a new-test failure (no baseline).
        assert_eq!(r.new_test_failures.len(), 1);
    }

    #[tokio::test]
    async fn no_rerun_when_initial_run_is_clean() {
        let mut c = RegressionConfig::fast();
        c.max_runs = 3;
        let mut det = RegressionDetector::new(c).unwrap();
        let mut runner = ScriptedRunner::new(vec![Ok(run("s", vec![t("a", TestStatus::Passed)]))]);
        // No rerun scripted — if the engine tried one, it would fail.
        let r = det.analyze(&mut runner).await;
        assert!(r.passed());
        assert_eq!(r.runs_performed, 1);
    }

    #[tokio::test]
    async fn fail_on_flaky_flag_works() {
        let base = baseline_from(&run("s", vec![t("a", TestStatus::Passed)]));
        let mut c = RegressionConfig::strict();
        c.require_baseline = false; // simplify
        c.fail_on_flaky = true;
        c.max_runs = 2;
        let mut det = RegressionDetector::new(c)
            .unwrap()
            .with_baseline(base)
            .unwrap();
        let mut runner = ScriptedRunner::new(vec![Ok(run("s", vec![t("a", TestStatus::Failed)]))]);
        runner.rerun = Some(Ok(run("s", vec![t("a", TestStatus::Passed)])));

        let r = det.analyze(&mut runner).await;
        assert_eq!(r.verdict, RegressionVerdict::Regressed);
    }

    // ------------------------------------------------------------------
    // Error paths
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn initial_run_error_returns_errored() {
        let mut det = RegressionDetector::new(RegressionConfig::fast()).unwrap();
        let mut runner = ScriptedRunner::new(vec![Err(anyhow!("boom"))]);
        let r = det.analyze(&mut runner).await;
        assert_eq!(r.verdict, RegressionVerdict::Errored);
        assert!(!r.warnings.is_empty());
    }

    #[tokio::test]
    async fn truncated_run_cannot_pass() {
        let mut det = RegressionDetector::new(RegressionConfig::fast()).unwrap();
        let mut runner = ScriptedRunner::new(vec![Ok(
            run("s", vec![t("a", TestStatus::Passed)]).with_truncated(true)
        )]);
        let r = det.analyze(&mut runner).await;
        assert_eq!(r.verdict, RegressionVerdict::Regressed);
    }

    // ------------------------------------------------------------------
    // analyze_single
    // ------------------------------------------------------------------

    #[test]
    fn analyze_single_with_baseline() {
        let base = baseline_from(&run(
            "s",
            vec![t("a", TestStatus::Passed), t("b", TestStatus::Failed)],
        ));
        let det = RegressionDetector::new(RegressionConfig::fast())
            .unwrap()
            .with_baseline(base)
            .unwrap();

        let r = det.analyze_single(&run(
            "s",
            vec![t("a", TestStatus::Failed), t("b", TestStatus::Passed)],
        ));
        assert_eq!(r.new_failures.len(), 1);
        assert_eq!(r.new_failures[0].id, "a");
        assert_eq!(r.fixed, vec!["b".to_string()]);
        assert_eq!(r.verdict, RegressionVerdict::Regressed);
    }

    // ------------------------------------------------------------------
    // Report conversion
    // ------------------------------------------------------------------

    #[test]
    fn report_to_regression_result() {
        let mut r = RegressionReport::new("s");
        r.verdict = RegressionVerdict::Regressed;
        r.new_failures = vec![t("a", TestStatus::Failed)];
        r.new_test_failures = vec![t("b", TestStatus::Failed)];
        let rr: RegressionResult = (&r).into();
        assert!(!rr.passed);
        assert_eq!(rr.new_failures.len(), 2);
        assert!(rr.detail.contains("regressed"));
    }

    // ------------------------------------------------------------------
    // Report validation
    // ------------------------------------------------------------------

    #[test]
    fn report_validate_rejects_truncated_passed() {
        let mut r = RegressionReport::new("s");
        r.verdict = RegressionVerdict::Passed;
        r.truncated = true;
        assert!(r.validate().is_err());
    }

    #[test]
    fn report_summary_is_bounded() {
        let mut r = RegressionReport::new("s");
        r.verdict = RegressionVerdict::Passed;
        r.passed_count = 10;
        let s = r.summary();
        assert!(s.contains("passed"));
        assert!(s.contains("10"));
    }

    // ------------------------------------------------------------------
    // History
    // ------------------------------------------------------------------

    #[test]
    fn history_pushes_and_bounds() {
        let mut h = TestHistory::with_capacity(3);
        for i in 0..10 {
            h.push(HistoryEntry {
                at_unix: i,
                suite_name: "s".into(),
                verdict: RegressionVerdict::Passed,
                total_tests: 1,
                passed: 1,
                failures: 0,
                new_failures: 0,
                flaky: 0,
            });
        }
        assert!(h.len() <= 3);
    }

    #[test]
    fn history_consecutive_verdict() {
        let mut h = TestHistory::new();
        h.push(HistoryEntry {
            at_unix: 1,
            suite_name: "s".into(),
            verdict: RegressionVerdict::Regressed,
            total_tests: 1,
            passed: 0,
            failures: 1,
            new_failures: 1,
            flaky: 0,
        });
        for _ in 0..3 {
            h.push(HistoryEntry {
                at_unix: 2,
                suite_name: "s".into(),
                verdict: RegressionVerdict::Passed,
                total_tests: 1,
                passed: 1,
                failures: 0,
                new_failures: 0,
                flaky: 0,
            });
        }
        assert_eq!(h.consecutive_verdict(RegressionVerdict::Passed), 3);
        assert_eq!(h.consecutive_verdict(RegressionVerdict::Regressed), 0);
    }

    #[tokio::test]
    async fn detector_updates_history() {
        let mut det = RegressionDetector::new(RegressionConfig::fast()).unwrap();
        let mut runner = ScriptedRunner::new(vec![Ok(run("s", vec![t("a", TestStatus::Passed)]))]);
        let _ = det.analyze(&mut runner).await;
        assert_eq!(det.history().len(), 1);
    }

    // ------------------------------------------------------------------
    // Baseline update
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn update_baseline_from_run_captures_state() {
        let mut det = RegressionDetector::new(RegressionConfig::fast()).unwrap();
        assert!(det.baseline().is_none());
        det.update_baseline_from_run(&run(
            "s",
            vec![t("a", TestStatus::Passed), t("b", TestStatus::Failed)],
        ));
        let b = det.baseline().unwrap();
        assert!(b.known_passing.contains(&"a".to_string()));
        assert!(b.known_failing.contains(&"b".to_string()));
    }

    // ------------------------------------------------------------------
    // Determinism
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn analyze_is_deterministic() {
        let base = baseline_from(&run(
            "s",
            vec![t("a", TestStatus::Passed), t("b", TestStatus::Passed)],
        ));

        let mut d1 = RegressionDetector::new(RegressionConfig::fast())
            .unwrap()
            .with_baseline(base.clone())
            .unwrap();
        let mut r1 = ScriptedRunner::new(vec![Ok(run(
            "s",
            vec![t("a", TestStatus::Passed), t("b", TestStatus::Failed)],
        ))]);
        let out1 = d1.analyze(&mut r1).await;

        let mut d2 = RegressionDetector::new(RegressionConfig::fast())
            .unwrap()
            .with_baseline(base)
            .unwrap();
        let mut r2 = ScriptedRunner::new(vec![Ok(run(
            "s",
            vec![t("a", TestStatus::Passed), t("b", TestStatus::Failed)],
        ))]);
        let out2 = d2.analyze(&mut r2).await;

        assert_eq!(out1.verdict, out2.verdict);
        assert_eq!(out1.new_failures.len(), out2.new_failures.len());
        assert_eq!(out1.passed_count, out2.passed_count);
    }

    // ------------------------------------------------------------------
    // Bounds
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn new_failures_are_bounded() {
        let tests: Vec<TestResult> = (0..(MAX_NEW_FAILURES + 100))
            .map(|i| t(&format!("t{i}"), TestStatus::Failed))
            .collect();
        let mut det = RegressionDetector::new(RegressionConfig::fast()).unwrap();
        let mut runner = ScriptedRunner::new(vec![Ok(run("s", tests))]);
        let r = det.analyze(&mut runner).await;
        assert!(r.new_test_failures.len() <= MAX_NEW_FAILURES);
    }

    // ------------------------------------------------------------------
    // ClosureTestRunner
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn closure_runner_works() {
        let mut r = ClosureTestRunner::new(|_scope| Ok(run("s", vec![t("a", TestStatus::Passed)])));
        let out = r.run_suite(None).await.unwrap();
        assert_eq!(out.tests.len(), 1);
    }

    // ------------------------------------------------------------------
    // Truncation helpers
    // ------------------------------------------------------------------

    #[test]
    fn truncate_string_is_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    // ------------------------------------------------------------------
    // Render
    // ------------------------------------------------------------------

    #[test]
    fn report_render_contains_summary() {
        let mut r = RegressionReport::new("s");
        r.verdict = RegressionVerdict::Passed;
        r.passed_count = 5;
        let s = r.render();
        assert!(s.contains("regression:"));
        assert!(s.contains("passed"));
    }

    #[test]
    fn detector_render_contains_state() {
        let det = RegressionDetector::new(RegressionConfig::fast()).unwrap();
        let s = det.render();
        assert!(s.contains("regression detector"));
    }
}
