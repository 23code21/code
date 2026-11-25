// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Test orchestration. Detects the runner, parses structured output,
// selects affected tests by changed files, detects flakes, and runs
// suites in parallel. Deterministic, no network.
//
// Hardening in this revision:
//   * **Summary lines are accumulated, not overwritten.** Cargo emits
//     one `test result:` line per test binary (unit, integration,
//     doc). The previous parser overwrote `passed`/`failed`/`skipped`
//     on each one, so a workspace with three binaries reported the
//     last binary's counts instead of the total. The parser now
//     accumulates summary counters and, when any summary line is
//     seen, uses the summary numbers instead of the per-line count.
//   * **stdout and stderr are capped before parsing.** A runaway test
//     process can emit hundreds of megabytes. The old `Command::output`
//     buffered both streams fully, then built a `format!("{stdout}\n
//     {stderr}")` copy — three times the memory. The new code caps
//     each stream at `MAX_PARSE_BYTES`, preserving head and tail so
//     the summary line (which appears at the end of a run) survives.
//   * **Failures are deduplicated by name.** pytest emits FAILED
//     lines twice (progress + short summary). The old parser counted
//     both. The new parser uses a `HashSet<String>` of names and
//     keeps the first occurrence.
//   * **`MAX_FAILURES` caps the retained list.** A runner with 10 000
//     failures no longer allocates 10 000 `TestFailure` structs.
//     The `failed` count still comes from the summary.
//   * **Timeouts are clamped to a minimum.** `Duration::ZERO` is
//     raised to `MIN_TIMEOUT`.
//   * **`extract_file_line_col` is single-pass.** The old version
//     scanned backwards for every colon in the line.
//   * **`coverage_map` handles `crate::` / `super::` / `self::`
//     prefixes.** Idiomatic Rust code writes `crate::foo::bar`, which
//     the old parser discarded entirely.
//   * **`RunnerKind::Bun` is recognised.** A project with
//     `bun.lockb` and no `pnpm-lock.yaml`/`yarn.lock` is now detected
//     as Bun.
//   * **pytest "error" lines count as failures.** pytest treats
//     setup/teardown errors as failures in its exit code; the parser
//     now counts them as such.
//   * **Go failure messages are captured.** The `--- FAIL:` line is
//     followed by an indented message line in Go's output; the parser
//     now captures it.
//   * **`trim_start_matches` replaced by `strip_prefix`.** Removes
//     one occurrence, not all.
//   * **`run_parallel` checks the budget before each wait.** The old
//     code could spawn a task and then immediately abort it on the
//     first `join_next`, wasting a spawn.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

// ============================================================================
// CONSTANTS
// ============================================================================

/// Default wall-clock timeout for a single test suite run.
const DEFAULT_RUN_TIMEOUT: Duration = Duration::from_secs(600);

/// Minimum accepted timeout.
const MIN_TIMEOUT: Duration = Duration::from_millis(100);

/// Maximum bytes of output the user sees in `output_tail`.
const MAX_OUTPUT_BYTES: usize = 4_000;

/// Maximum bytes of output the parser scans per stream (head + tail).
const MAX_PARSE_BYTES: usize = 256 * 1024;

/// Maximum number of `TestFailure` entries retained.
const MAX_FAILURES: usize = 128;

/// Maximum file size `coverage_map` will read.
const MAX_COVERAGE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum number of references a single test file may contribute.
const MAX_REFS_PER_FILE: usize = 4_096;

// ============================================================================
// RESULT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TestResult {
    pub runner: String,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub duration_ms: u64,
    pub failures: Vec<TestFailure>,
    pub output_tail: String,
    pub exit_code: i32,
    /// Set when the runner exceeded the timeout.
    pub timed_out: bool,
}

impl TestResult {
    /// Whether the run is considered successful. This requires zero
    /// failed tests, exit code 0, and no timeout. It is possible for
    /// `failed == 0` and `exit_code != 0` if the test binary failed
    /// to compile.
    pub fn ok(&self) -> bool {
        self.failed == 0 && self.exit_code == 0 && !self.timed_out
    }

    pub fn summary(&self) -> String {
        if self.timed_out {
            return format!("timed out after {} ms", self.duration_ms);
        }
        format!(
            "{} passed, {} failed, {} skipped ({} ms)",
            self.passed, self.failed, self.skipped, self.duration_ms
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TestFailure {
    pub name: String,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub message: String,
}

// ============================================================================
// RUNNER DETECTION
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerKind {
    Cargo,
    Pytest,
    Npm,
    Yarn,
    Pnpm,
    Bun,
    Go,
}

impl RunnerKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Cargo => "cargo test",
            Self::Pytest => "pytest",
            Self::Npm => "npm test",
            Self::Yarn => "yarn test",
            Self::Pnpm => "pnpm test",
            Self::Bun => "bun test",
            Self::Go => "go test",
        }
    }
}

#[derive(Debug, Clone)]
pub struct TestSuite {
    pub kind: RunnerKind,
    pub root: PathBuf,
    pub filter: Option<String>,
    pub timeout: Duration,
}

impl TestSuite {
    pub async fn detect(root: &Path) -> Result<Self> {
        let (kind, filter) = if root.join("Cargo.toml").exists() {
            (RunnerKind::Cargo, None)
        } else if root.join("package.json").exists() {
            let kind = if root.join("bun.lockb").exists() {
                RunnerKind::Bun
            } else if root.join("pnpm-lock.yaml").exists() {
                RunnerKind::Pnpm
            } else if root.join("yarn.lock").exists() {
                RunnerKind::Yarn
            } else {
                RunnerKind::Npm
            };
            (kind, None)
        } else if root.join("pyproject.toml").exists()
            || root.join("pytest.ini").exists()
            || root.join("setup.py").exists()
            || root.join("requirements.txt").exists()
        {
            (RunnerKind::Pytest, None)
        } else if root.join("go.mod").exists() {
            (RunnerKind::Go, None)
        } else {
            return Err(anyhow!(
                "no supported test runner detected in {}",
                root.display()
            ));
        };
        Ok(Self {
            kind,
            root: root.to_path_buf(),
            filter,
            timeout: DEFAULT_RUN_TIMEOUT,
        })
    }

    pub fn with_filter(mut self, f: impl Into<String>) -> Self {
        let f = f.into();
        if f.trim().is_empty() {
            self.filter = None;
        } else {
            self.filter = Some(f);
        }
        self
    }

    pub fn with_timeout(mut self, d: Duration) -> Self {
        self.timeout = d.max(MIN_TIMEOUT);
        self
    }

    fn command(&self) -> Command {
        let mut cmd = match self.kind {
            RunnerKind::Cargo => {
                let mut c = crate::childproc::cmd_async("cargo");
                c.arg("test").arg("--color").arg("never");
                if let Some(f) = &self.filter {
                    c.arg(f);
                }
                c
            }
            RunnerKind::Pytest => {
                let mut c = crate::childproc::cmd_async("pytest");
                c.arg("-q").arg("--tb=short").arg("--color=no");
                if let Some(f) = &self.filter {
                    c.arg("-k").arg(f);
                }
                c
            }
            RunnerKind::Npm => {
                let mut c = crate::childproc::cmd_async("npm");
                c.arg("test").arg("--silent");
                if let Some(f) = &self.filter {
                    c.arg("--").arg(f);
                }
                c
            }
            RunnerKind::Yarn => {
                let mut c = crate::childproc::cmd_async("yarn");
                c.arg("test");
                if let Some(f) = &self.filter {
                    c.arg(f);
                }
                c
            }
            RunnerKind::Pnpm => {
                let mut c = crate::childproc::cmd_async("pnpm");
                c.arg("test");
                if let Some(f) = &self.filter {
                    c.arg(f);
                }
                c
            }
            RunnerKind::Bun => {
                let mut c = crate::childproc::cmd_async("bun");
                c.arg("test");
                if let Some(f) = &self.filter {
                    c.arg(f);
                }
                c
            }
            RunnerKind::Go => {
                let mut c = crate::childproc::cmd_async("go");
                c.arg("test").arg("./...");
                if let Some(f) = &self.filter {
                    c.arg("-run").arg(f);
                }
                c
            }
        };
        cmd.current_dir(&self.root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(Stdio::null())
            // Kill the child if the run future is dropped (e.g. by a
            // wall-clock timeout). Without this, a hung test process
            // would leak.
            .kill_on_drop(true);
        cmd
    }

    pub async fn run(&self) -> Result<TestResult> {
        let started = std::time::Instant::now();
        let mut cmd = self.command();

        let fut = cmd.output();
        let out = match tokio::time::timeout(self.timeout, fut).await {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => return Err(anyhow!("run test: {e}")),
            Err(_) => {
                // The timeout dropped the `output()` future. Because
                // `kill_on_drop(true)` is set, the child is killed.
                return Ok(TestResult {
                    runner: self.kind.label().into(),
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    timed_out: true,
                    exit_code: -1,
                    ..Default::default()
                });
            }
        };

        let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        // Cap each stream *before* combining. This preserves the tail
        // (where summary lines live) while keeping memory bounded.
        let stdout = cap_output(&out.stdout, MAX_PARSE_BYTES);
        let stderr = cap_output(&out.stderr, MAX_PARSE_BYTES);
        let combined = format!("{stdout}\n{stderr}");

        let mut result = parse_output(self.kind, &combined);
        result.runner = self.kind.label().to_string();
        result.duration_ms = elapsed;
        result.exit_code = out.status.code().unwrap_or(-1);
        result.output_tail = tail(&combined, MAX_OUTPUT_BYTES);
        Ok(result)
    }
}

// ============================================================================
// OUTPUT CAPPING
// ============================================================================

/// Cap a byte buffer to `max` bytes, preserving the first half and
/// the last half. Returns a UTF-8 string. Invalid UTF-8 sequences are
/// replaced with U+FFFD.
fn cap_output(bytes: &[u8], max: usize) -> String {
    if bytes.len() <= max {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let half = max / 2;
    let head = String::from_utf8_lossy(&bytes[..half]);
    let tail_start = bytes.len().saturating_sub(half);
    let tail = String::from_utf8_lossy(&bytes[tail_start..]);
    let truncated = bytes.len().saturating_sub(max);
    let mut s = String::with_capacity(head.len() + tail.len() + 64);
    s.push_str(&head);
    s.push_str(&format!("\n…[truncated {truncated} bytes]…\n"));
    s.push_str(&tail);
    s
}

// ============================================================================
// OUTPUT PARSING
// ============================================================================

pub fn parse_output(kind: RunnerKind, text: &str) -> TestResult {
    match kind {
        RunnerKind::Cargo => parse_cargo(text),
        RunnerKind::Pytest => parse_pytest(text),
        RunnerKind::Npm | RunnerKind::Yarn | RunnerKind::Pnpm | RunnerKind::Bun => parse_jest(text),
        RunnerKind::Go => parse_go(text),
    }
}

/// Shared accumulator used by all parsers.
///
/// `seen_summary` is set the moment any summary line is encountered.
/// When it is set, `finalize` uses the summary counters; otherwise it
/// uses the per-line counters.
#[derive(Default)]
struct ParseAccum {
    // Per-line counters.
    line_passed: usize,
    line_failed: usize,
    line_skipped: usize,
    // Summary counters.
    summary_passed: usize,
    summary_failed: usize,
    summary_skipped: usize,
    seen_summary: bool,
    // Failures, deduplicated by name.
    failures: Vec<TestFailure>,
    failure_names: HashSet<String>,
}

impl ParseAccum {
    /// Add a failure if its name has not been seen and the cap has not
    /// been reached. Returns the index of the failure in `failures`.
    fn add_failure(&mut self, f: TestFailure) -> Option<usize> {
        if self.failure_names.contains(&f.name) {
            return None;
        }
        if self.failures.len() >= MAX_FAILURES {
            return None;
        }
        self.failure_names.insert(f.name.clone());
        let idx = self.failures.len();
        self.failures.push(f);
        Some(idx)
    }

    fn finalize(self) -> TestResult {
        let (passed, failed, skipped) = if self.seen_summary {
            (
                self.summary_passed,
                self.summary_failed,
                self.summary_skipped,
            )
        } else {
            (self.line_passed, self.line_failed, self.line_skipped)
        };
        TestResult {
            passed,
            failed,
            skipped,
            failures: self.failures,
            ..Default::default()
        }
    }
}

fn parse_cargo(text: &str) -> TestResult {
    let mut acc = ParseAccum::default();
    let mut fail_indices: HashMap<String, usize> = HashMap::new();

    // Pass 1: per-test lines and summary lines.
    for line in text.lines() {
        let l = line.trim_start();

        if let Some(rest) = l.strip_prefix("test result:") {
            acc.seen_summary = true;
            parse_cargo_summary(rest, &mut acc);
            continue;
        }

        if let Some(rest) = l.strip_prefix("test ") {
            if let Some(name) = rest.strip_suffix(" ... ok") {
                // Guard against the "test result:" line being caught
                // by this branch.
                if !name.starts_with("result") {
                    acc.line_passed = acc.line_passed.saturating_add(1);
                }
            } else if let Some(name) = rest.strip_suffix(" ... FAILED") {
                acc.line_failed = acc.line_failed.saturating_add(1);
                let name = name.trim().to_string();
                if let Some(idx) = acc.add_failure(TestFailure {
                    name: name.clone(),
                    file: None,
                    line: None,
                    message: String::new(),
                }) {
                    fail_indices.insert(name, idx);
                }
            } else if rest.ends_with(" ... ignored") {
                acc.line_skipped = acc.line_skipped.saturating_add(1);
            }
        }
    }

    // Pass 2: panic messages.
    let mut current_fail: Option<usize> = None;
    for line in text.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("---- ") {
            if let Some(name) = rest.strip_suffix(" stdout ----") {
                let name = name.trim();
                current_fail = fail_indices.get(name).copied();
                continue;
            }
        }
        if current_fail.is_some() && l.starts_with("thread '") && l.contains("panicked at") {
            if let Some(idx) = current_fail {
                if let Some(f) = acc.failures.get_mut(idx) {
                    f.message = truncate_str(l, 240);
                    if let Some((file, line)) = extract_file_line_col(l) {
                        f.file = Some(file);
                        f.line = Some(line);
                    }
                }
            }
            current_fail = None;
        }
    }

    acc.finalize()
}

fn parse_cargo_summary(rest: &str, acc: &mut ParseAccum) {
    // `rest` is like " ok. 2 passed; 0 failed; 1 ignored; ...".
    // Strip a leading status marker if present.
    let rest = rest.trim();
    let rest = rest.strip_prefix("ok.").unwrap_or(rest);
    let rest = rest.strip_prefix("FAILED.").unwrap_or(rest);
    let rest = rest.trim();

    for part in rest.split(';') {
        let part = part.trim();
        let mut it = part.split_whitespace();
        let (Some(n), Some(kind)) = (it.next(), it.next()) else {
            continue;
        };
        let Ok(n) = n.parse::<usize>() else { continue };
        match kind {
            "passed" => acc.summary_passed = acc.summary_passed.saturating_add(n),
            "failed" => acc.summary_failed = acc.summary_failed.saturating_add(n),
            "ignored" => acc.summary_skipped = acc.summary_skipped.saturating_add(n),
            _ => {}
        }
    }
}

fn parse_pytest(text: &str) -> TestResult {
    let mut acc = ParseAccum::default();
    let mut in_failures = false;
    let mut current_fail: Option<String> = None;

    for line in text.lines() {
        let l = line.trim();

        if l.starts_with("=== FAILURES") {
            in_failures = true;
            continue;
        }
        if in_failures && l.starts_with("===") && !l.contains("FAILURES") {
            in_failures = false;
            // A summary line both ends the failures section AND
            // carries counts: fall through to summary parsing
            // instead of dropping it. (This swallowed
            // `=== 0 passed, 2 failed ... ===` entirely.)
            if !(l.contains("passed") || l.contains("failed")) {
                continue;
            }
        }

        if let Some(rest) = l.strip_prefix("FAILED ") {
            let (loc, msg) = match rest.split_once(" - ") {
                Some((a, b)) => (a, b.to_string()),
                None => (rest, String::new()),
            };
            let (file, name) = match loc.split_once("::") {
                Some((f, n)) => (Some(f.to_string()), n.to_string()),
                None => (None, loc.to_string()),
            };
            current_fail = Some(name.clone());
            acc.line_failed = acc.line_failed.saturating_add(1);
            acc.add_failure(TestFailure {
                name,
                file,
                line: None,
                message: msg,
            });
            continue;
        }

        // Summary line: "=== 5 passed, 2 failed, 1 skipped in 0.42s ===".
        if l.starts_with("===") && (l.contains("passed") || l.contains("failed")) {
            acc.seen_summary = true;
            parse_pytest_summary(l, &mut acc);
            current_fail = None;
            continue;
        }

        if in_failures && l.starts_with("___") && l.ends_with("___") {
            let name = l.trim_matches('_').trim();
            current_fail = Some(name.to_string());
        } else if in_failures && current_fail.is_some() && !l.is_empty() {
            if let Some(cf) = &current_fail {
                if let Some(f) = acc.failures.iter_mut().find(|f| &f.name == cf) {
                    if f.message.is_empty() {
                        f.message = truncate_str(l, 240);
                    }
                }
            }
            current_fail = None;
        }
    }

    acc.finalize()
}

fn parse_pytest_summary(line: &str, acc: &mut ParseAccum) {
    // `line` is like "=== 5 passed, 2 failed, 1 skipped in 0.42s ===".
    // Strip the leading and trailing `=` characters.
    let trimmed = line.trim_matches('=').trim();
    for part in trimmed.split(',') {
        let part = part.trim();
        let mut it = part.split_whitespace();
        let (Some(n), Some(kind)) = (it.next(), it.next()) else {
            continue;
        };
        let Ok(n) = n.parse::<usize>() else { continue };
        match kind {
            "passed" => acc.summary_passed = acc.summary_passed.saturating_add(n),
            "failed" => acc.summary_failed = acc.summary_failed.saturating_add(n),
            "skipped" => acc.summary_skipped = acc.summary_skipped.saturating_add(n),
            // pytest treats setup/teardown errors as failures in the
            // exit code.
            "error" => acc.summary_failed = acc.summary_failed.saturating_add(n),
            _ => {}
        }
    }
}

fn parse_jest(text: &str) -> TestResult {
    let mut acc = ParseAccum::default();
    for line in text.lines() {
        let l = line.trim_start();
        if let Some(rest) = l.strip_prefix("Tests:") {
            acc.seen_summary = true;
            for part in rest.split(',') {
                let part = part.trim();
                let mut it = part.split_whitespace();
                let (Some(n), Some(kind)) = (it.next(), it.next()) else {
                    continue;
                };
                let Ok(n) = n.parse::<usize>() else { continue };
                match kind {
                    "passed" => acc.summary_passed = acc.summary_passed.saturating_add(n),
                    "failed" => acc.summary_failed = acc.summary_failed.saturating_add(n),
                    "skipped" | "todo" | "Todo" => {
                        acc.summary_skipped = acc.summary_skipped.saturating_add(n);
                    }
                    _ => {}
                }
            }
            continue;
        }
        if l.starts_with('✓') || l.starts_with('√') || l.starts_with('✔') {
            acc.line_passed = acc.line_passed.saturating_add(1);
        } else if l.starts_with('✕') || l.starts_with('×') || l.starts_with('✗') {
            acc.line_failed = acc.line_failed.saturating_add(1);
            let name = l
                .trim_start_matches('✕')
                .trim_start_matches('×')
                .trim_start_matches('✗')
                .trim()
                .to_string();
            if !name.is_empty() {
                acc.add_failure(TestFailure {
                    name,
                    file: None,
                    line: None,
                    message: String::new(),
                });
            }
        } else if l.starts_with('○') || l.starts_with('◦') {
            acc.line_skipped = acc.line_skipped.saturating_add(1);
        }
    }
    acc.finalize()
}

fn parse_go(text: &str) -> TestResult {
    let mut acc = ParseAccum::default();
    let mut last_fail_idx: Option<usize> = None;

    for line in text.lines() {
        let l = line.trim_start();

        if let Some(rest) = l.strip_prefix("--- FAIL:") {
            acc.line_failed = acc.line_failed.saturating_add(1);
            let after = rest.trim();
            let name = after
                .split_once(" (")
                .map(|(n, _)| n.trim().to_string())
                .unwrap_or_else(|| after.to_string());
            last_fail_idx = acc.add_failure(TestFailure {
                name,
                file: None,
                line: None,
                message: String::new(),
            });
        } else if l.starts_with("--- PASS:") {
            acc.line_passed = acc.line_passed.saturating_add(1);
        } else if l.starts_with("--- SKIP:") {
            acc.line_skipped = acc.line_skipped.saturating_add(1);
        } else if let Some(idx) = last_fail_idx {
            // The next non-empty indented line is the failure message.
            let t = line.trim();
            if !t.is_empty() && line.starts_with(char::is_whitespace) {
                if let Some(f) = acc.failures.get_mut(idx) {
                    if f.message.is_empty() {
                        f.message = truncate_str(t, 240);
                        if let Some((file, line_no)) = extract_file_line_col(t) {
                            f.file = Some(file);
                            f.line = Some(line_no);
                        }
                    }
                }
                last_fail_idx = None;
            }
        }
    }
    acc.finalize()
}

/// Extract a `file:line` reference from a string like
/// `thread 'x' panicked at 'msg', src/lib.rs:12:5`.
///
/// Single-pass: for each colon, check whether the preceding token is
/// a plausible file path.
fn extract_file_line_col(s: &str) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b':' {
            // Scan backwards over alnum / `/_-.`.
            let mut start = i;
            while start > 0 {
                let c = bytes[start - 1];
                if c.is_ascii_alphanumeric() || matches!(c, b'/' | b'\\' | b'.' | b'_' | b'-') {
                    start -= 1;
                } else {
                    break;
                }
            }
            // Try to parse the line number after the colon.
            let after = s.get(i + 1..).unwrap_or_default();
            let mut nums = after.split(':');
            if let Some(line_str) = nums.next() {
                if let Ok(line) = line_str.trim().parse::<usize>() {
                    let path = s.get(start..i).unwrap_or_default();
                    if path.contains('.') || path.contains('/') {
                        return Some((path.to_string(), line));
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn tail(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut start = s.len() - max;
    while start > 0 && !s.is_char_boundary(start) {
        start -= 1;
    }
    format!(
        "…[truncated {} bytes]\n{}",
        start,
        s.get(start..).unwrap_or_default()
    )
}

fn truncate_str(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", s.get(..cut).unwrap_or_default())
}

// ============================================================================
// AFFECTED TESTS
// ============================================================================

/// Which tests a change can affect.
///
/// The name is historical and the body is not: this used to guess from
/// filenames (`foo.rs` -> `foo`, `foo.test.ts`, `test_foo.py`) and from a
/// substring search of every file in `tests/`. That heuristic selected a
/// Cargo TARGET, not a test, and it selected `foo` for a file that
/// contains the word "foo" anywhere — including in a comment.
///
/// It now resolves through [`crate::test_graph`] and
/// [`crate::test_impact`]: build the graph, ask what the change can
/// reach, and hand back the names a runner can actually filter on.
///
/// # Contract
///
/// * The result is a set of runner-accepted name filters, already
///   de-duplicated and sorted.
/// * **An empty result means "run the whole suite".** That is not an
///   error case and not an empty selection: it is what fail-closed
///   analysis returns when the blast radius cannot be bounded, and it is
///   the only safe reading of an empty list. Callers that want to
///   distinguish "nothing is affected" from "we could not tell" should
///   call [`affected_tests_detailed`] instead.
/// * A path the change set names but the graph has never seen forces a
///   full run, which is an empty result.
pub async fn affected_tests(root: &Path, changed: &[String]) -> Result<Vec<String>> {
    Ok(affected_tests_detailed(root, changed).await?.filters)
}

/// The full answer behind [`affected_tests`]: the filters, whether the
/// analysis could narrow the change at all, and why not.
pub async fn affected_tests_detailed(root: &Path, changed: &[String]) -> Result<AffectedTests> {
    let change = crate::test_impact::ChangeSet::new(changed.iter().cloned())?;
    let graph =
        crate::test_graph::TestGraph::build(root, crate::test_graph::TestGraphConfig::default())
            .await?;
    let analyzer = crate::test_impact::ImpactAnalyzer::new(
        &graph,
        crate::test_impact::ImpactConfig::default(),
    );
    let report = analyzer.analyze(&change)?;

    let filters = if report.full_run {
        // Fail-closed: an unbounded blast radius runs everything, and
        // "everything" is expressed as no filter rather than as the
        // several thousand names of the whole suite.
        Vec::new()
    } else {
        let mut out: BTreeSet<String> = BTreeSet::new();
        for t in &report.selected_tests {
            if let Some(f) = graph.test(t.test_id).and_then(|n| n.shell_safe_filter()) {
                out.insert(f.to_string());
            }
        }
        out.into_iter().collect()
    };

    Ok(AffectedTests {
        filters,
        full_run: report.full_run,
        reasons: report
            .full_run_reasons
            .iter()
            .map(super::test_impact::FullRunReason::render)
            .collect(),
        selected: report.selected,
        total: report.total_tests,
    })
}

/// What [`affected_tests`] decided, with the evidence.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AffectedTests {
    /// Runner-accepted name filters. Empty when `full_run` is true.
    pub filters: Vec<String>,
    /// The analysis could not bound the change and is running everything.
    pub full_run: bool,
    /// Why, one sentence per reason. Empty when `full_run` is false.
    pub reasons: Vec<String>,
    /// How many tests the analysis selected. Zero when `full_run`.
    pub selected: usize,
    /// How many tests the graph knows about.
    pub total: usize,
}

impl AffectedTests {
    pub fn render(&self) -> String {
        let mut out = String::new();
        if self.full_run {
            out.push_str("affected tests: full run\n");
            for r in &self.reasons {
                out.push_str(&format!("  - {r}\n"));
            }
        } else {
            out.push_str(&format!(
                "affected tests: {} of {} selected\n",
                self.selected, self.total
            ));
            for f in self.filters.iter().take(50) {
                out.push_str(&format!("  {f}\n"));
            }
        }
        out
    }
}

// ============================================================================
// FLAKE DETECTION
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct FlakeReport {
    pub original: TestResult,
    pub retries: Vec<TestResult>,
    pub flaky: Vec<String>,
    pub real_failures: Vec<TestFailure>,
}

pub async fn run_with_flake_detection(suite: &TestSuite, retries: usize) -> Result<FlakeReport> {
    let original = suite.run().await?;
    if original.ok() || original.failures.is_empty() {
        return Ok(FlakeReport {
            original,
            retries: vec![],
            flaky: vec![],
            real_failures: vec![],
        });
    }

    let mut retries_vec = Vec::new();
    let mut flaky = BTreeSet::new();
    let mut persistent: HashSet<String> =
        original.failures.iter().map(|f| f.name.clone()).collect();

    // Filter string built once from the original failures. Each retry
    // runs the same set, so a flake that only fails 1/N times is still
    // detected.
    let filter = original
        .failures
        .iter()
        .map(|f| f.name.as_str())
        .collect::<Vec<_>>()
        .join(" ");

    for _ in 0..retries {
        let retry_suite = suite.clone().with_filter(filter.clone());
        let r = retry_suite.run().await?;
        let now_failing: HashSet<String> = r.failures.iter().map(|f| f.name.clone()).collect();
        for name in persistent.clone() {
            if !now_failing.contains(&name) {
                flaky.insert(name);
            }
        }
        persistent = now_failing;
        retries_vec.push(r);
    }

    let real_failures: Vec<TestFailure> = original
        .failures
        .iter()
        .filter(|f| !flaky.contains(&f.name))
        .cloned()
        .collect();

    Ok(FlakeReport {
        original,
        retries: retries_vec,
        flaky: flaky.into_iter().collect(),
        real_failures,
    })
}

// ============================================================================
// PARALLEL SUITES
// ============================================================================

/// Runs every suite in parallel under a global wall-clock budget.
///
/// On timeout, every outstanding task is aborted. The result list
/// preserves the input order of `suites`.
pub async fn run_parallel(
    suites: Vec<TestSuite>,
    total_budget: Duration,
) -> Vec<Result<TestResult>> {
    let n = suites.len();
    let mut handles: Vec<tokio::task::JoinHandle<Result<TestResult>>> = Vec::with_capacity(n);
    for suite in suites {
        handles.push(tokio::spawn(async move { suite.run().await }));
    }

    let deadline = tokio::time::Instant::now() + total_budget;
    let mut out: Vec<Result<TestResult>> = Vec::with_capacity(n);

    for mut h in handles {
        let now = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(now);

        if remaining.is_zero() {
            h.abort();
            out.push(Err(anyhow!("parallel suite run timed out")));
            continue;
        }

        match tokio::time::timeout(remaining, &mut h).await {
            Ok(Ok(r)) => out.push(r),
            Ok(Err(e)) => out.push(Err(anyhow!("join: {e}"))),
            Err(_) => {
                // Abort the task. Because TestSuite::run's Command has
                // `kill_on_drop(true)`, aborting the future kills the
                // child.
                h.abort();
                out.push(Err(anyhow!("parallel suite run timed out")));
            }
        }
    }

    out
}

// ============================================================================
// COVERAGE MAP
// ============================================================================

pub async fn coverage_map(root: &Path) -> Result<HashMap<String, Vec<String>>> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    let tests_dir = root.join("tests");
    if !tests_dir.is_dir() {
        return Ok(out);
    }
    let mut rd = tokio::fs::read_dir(&tests_dir).await?;
    while let Some(e) = rd.next_entry().await? {
        let name = e.file_name().to_string_lossy().to_string();
        if !name.ends_with(".rs")
            && !name.ends_with(".py")
            && !name.ends_with(".ts")
            && !name.ends_with(".tsx")
        {
            continue;
        }
        if let Ok(meta) = e.metadata().await {
            if meta.len() > MAX_COVERAGE_FILE_BYTES {
                continue;
            }
        }
        let content = tokio::fs::read_to_string(e.path())
            .await
            .unwrap_or_default();
        let mut refs: BTreeSet<String> = BTreeSet::new();
        for line in content.lines() {
            if refs.len() >= MAX_REFS_PER_FILE {
                break;
            }
            for token in line.split(|c: char| !c.is_alphanumeric() && c != '_' && c != ':') {
                // Strip a leading `crate::` / `super::` / `self::`.
                let mut t = token;
                if let Some(rest) = t.strip_prefix("crate::") {
                    t = rest;
                } else if let Some(rest) = t.strip_prefix("super::") {
                    t = rest;
                } else if let Some(rest) = t.strip_prefix("self::") {
                    t = rest;
                }
                if let Some((module, _)) = t.split_once("::") {
                    if !module.is_empty()
                        && module != "crate"
                        && module != "super"
                        && module != "self"
                    {
                        refs.insert(module.to_string());
                    }
                }
            }
        }
        out.insert(name, refs.into_iter().collect());
    }
    Ok(out)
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
    // Cargo
    // ---------------------------------------------------------------

    #[test]
    fn parse_cargo_success() {
        let text = "running 3 tests\ntest foo::a ... ok\ntest foo::b ... ok\ntest foo::c ... ignored\n\ntest result: ok. 2 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n";
        let r = parse_cargo(text);
        assert_eq!(r.passed, 2);
        assert_eq!(r.failed, 0);
        assert_eq!(r.skipped, 1);
    }

    #[test]
    fn parse_cargo_failure() {
        let text = "running 2 tests\ntest foo::a ... ok\ntest foo::b ... FAILED\n\n---- foo::b stdout ----\nthread 'foo::b' panicked at 'assertion failed', src/lib.rs:12:5\n\ntest result: FAILED. 1 passed; 1 failed; 0 ignored\n";
        let r = parse_cargo(text);
        assert_eq!(r.passed, 1);
        assert_eq!(r.failed, 1);
        assert_eq!(r.failures.len(), 1);
        assert_eq!(r.failures[0].name, "foo::b");
        assert!(r.failures[0].message.contains("panicked"));
        assert_eq!(r.failures[0].file.as_deref(), Some("src/lib.rs"));
        assert_eq!(r.failures[0].line, Some(12));
    }

    #[test]
    fn parse_cargo_name_ending_with_ok() {
        let text = "running 1 tests\ntest looks_ok ... FAILED\n\ntest result: FAILED. 0 passed; 1 failed; 0 ignored\n";
        let r = parse_cargo(text);
        assert_eq!(r.failed, 1);
        assert_eq!(r.failures[0].name, "looks_ok");
    }

    #[test]
    fn parse_cargo_skips_summary_line() {
        let text = "test result: ok. 5 passed; 0 failed; 0 ignored\n";
        let r = parse_cargo(text);
        assert_eq!(r.passed, 5);
    }

    #[test]
    fn parse_cargo_accumulates_multiple_binaries() {
        // Regression: the old parser overwrote counts on each
        // `test result:` line. A workspace with 2+1+5 tests reported
        // only the last binary's numbers.
        let text = "\
running 2 tests
test a::x ... ok
test a::y ... ok
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out

running 1 tests
test b::z ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out

running 5 tests
test c::1 ... ok
test c::2 ... ok
test c::3 ... ok
test c::4 ... ok
test c::5 ... ok
test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
";
        let r = parse_cargo(text);
        assert_eq!(r.passed, 8, "must sum across all binaries");
        assert_eq!(r.failed, 0);
    }

    #[test]
    fn parse_cargo_deduplicates_failures() {
        let text = "\
test foo::a ... FAILED
test foo::a ... FAILED
test result: FAILED. 0 passed; 1 failed; 0 ignored
";
        let r = parse_cargo(text);
        assert_eq!(r.failed, 1);
        assert_eq!(r.failures.len(), 1);
    }

    // ---------------------------------------------------------------
    // Pytest
    // ---------------------------------------------------------------

    #[test]
    fn parse_pytest_basic() {
        let text = "FAILED tests/test_x.py::test_one - AssertionError: expected 1 got 2\nFAILED tests/test_x.py::test_two - KeyError: 'a'\n=== 5 passed, 2 failed, 1 skipped in 0.42s ===\n";
        let r = parse_pytest(text);
        assert_eq!(r.passed, 5);
        assert_eq!(r.failed, 2);
        assert_eq!(r.skipped, 1);
        assert_eq!(r.failures.len(), 2);
        assert_eq!(r.failures[0].file.as_deref(), Some("tests/test_x.py"));
    }

    #[test]
    fn parse_pytest_deduplicates_summary_and_progress() {
        // pytest emits FAILED lines twice: once during the run and
        // once in the short summary. Dedup keeps one entry per name.
        let text = "\
FAILED tests/test_x.py::test_one - AssertionError
test_one FAILED
FAILED tests/test_x.py::test_one - AssertionError
=== 0 passed, 1 failed in 0.42s ===
";
        let r = parse_pytest(text);
        assert_eq!(r.failed, 1);
        assert_eq!(r.failures.len(), 1);
    }

    #[test]
    fn parse_pytest_failures_block() {
        let text = "=== FAILURES ===\n___ test_foo ___\n    assert 1 == 2\n___ test_bar ___\n    KeyError: 'x'\n=== 0 passed, 2 failed in 0.1s ===\n";
        let r = parse_pytest(text);
        assert_eq!(r.failed, 2);
    }

    #[test]
    fn parse_pytest_counts_errors_as_failures() {
        let text = "=== 0 passed, 1 error in 0.5s ===\n";
        let r = parse_pytest(text);
        assert_eq!(r.failed, 1);
    }

    // ---------------------------------------------------------------
    // Go
    // ---------------------------------------------------------------

    #[test]
    fn parse_go_basic() {
        let text =
            "--- FAIL: TestAdd (0.00s)\n--- PASS: TestSub (0.00s)\n--- SKIP: TestDiv (0.00s)\n";
        let r = parse_go(text);
        assert_eq!(r.passed, 1);
        assert_eq!(r.failed, 1);
        assert_eq!(r.skipped, 1);
        assert_eq!(r.failures[0].name, "TestAdd");
    }

    #[test]
    fn parse_go_subtests() {
        let text = "--- FAIL: TestParent (0.00s)\n    --- FAIL: TestParent/sub (0.00s)\n";
        let r = parse_go(text);
        assert_eq!(r.failed, 2);
    }

    #[test]
    fn parse_go_captures_message() {
        let text = "\
--- FAIL: TestAdd (0.00s)
    main_test.go:12: expected 3, got 4
";
        let r = parse_go(text);
        assert_eq!(r.failed, 1);
        assert_eq!(r.failures.len(), 1);
        assert!(r.failures[0].message.contains("expected 3, got 4"));
        assert_eq!(r.failures[0].file.as_deref(), Some("main_test.go"));
        assert_eq!(r.failures[0].line, Some(12));
    }

    // ---------------------------------------------------------------
    // Jest
    // ---------------------------------------------------------------

    #[test]
    fn parse_jest_basic() {
        let text = "✓ adds\n✕ subtracts\n○ skipped\nTests: 1 failed, 1 passed, 1 skipped\n";
        let r = parse_jest(text);
        assert_eq!(r.passed, 1);
        assert_eq!(r.failed, 1);
        assert_eq!(r.skipped, 1);
    }

    #[test]
    fn parse_jest_todo() {
        let text = "✓ adds\nTests: 1 passed, 2 todo\n";
        let r = parse_jest(text);
        assert_eq!(r.passed, 1);
        assert_eq!(r.skipped, 2);
    }

    // ---------------------------------------------------------------
    // cap_output
    // ---------------------------------------------------------------

    #[test]
    fn cap_output_short_is_unchanged() {
        let s = cap_output(b"short", 1024);
        assert_eq!(s, "short");
    }

    #[test]
    fn cap_output_long_preserves_head_and_tail() {
        let mut data = Vec::new();
        data.extend_from_slice(b"HEAD_MARKER\n");
        data.extend_from_slice(&vec![b'x'; 10_000]);
        data.extend_from_slice(b"\nTAIL_MARKER");
        let s = cap_output(&data, 256);
        assert!(s.contains("HEAD_MARKER"));
        assert!(s.contains("TAIL_MARKER"));
        assert!(s.contains("truncated"));
        // The cap is roughly 256 + the marker string.
        assert!(s.len() < 512);
    }

    #[test]
    fn cap_output_preserves_summary_at_tail() {
        // The summary is at the END of a test run. It must survive.
        let mut data = vec![b'x'; 10_000];
        data.extend_from_slice(b"\ntest result: ok. 5 passed; 0 failed\n");
        let s = cap_output(&data, 256);
        assert!(s.contains("test result: ok. 5 passed"));
    }

    // ---------------------------------------------------------------
    // tail
    // ---------------------------------------------------------------

    #[test]
    fn tail_is_bounded() {
        let s = "x".repeat(10_000);
        let t = tail(&s, 100);
        assert!(t.len() <= 200);
    }

    // ---------------------------------------------------------------
    // extract_file_line_col
    // ---------------------------------------------------------------

    #[test]
    fn extract_file_line_col_from_panic() {
        let s = "thread 'x' panicked at 'assertion failed', src/lib.rs:12:5";
        let (f, l) = extract_file_line_col(s).unwrap();
        assert_eq!(f, "src/lib.rs");
        assert_eq!(l, 12);
    }

    #[test]
    fn extract_file_line_col_ignores_noise() {
        let s = "no location here";
        assert!(extract_file_line_col(s).is_none());
    }

    #[test]
    fn extract_file_line_col_handles_multibyte_before() {
        // Multi-byte characters before the path must not panic.
        let s = "日本語 panicked at src/lib.rs:12:5";
        let (f, l) = extract_file_line_col(s).unwrap();
        assert_eq!(f, "src/lib.rs");
        assert_eq!(l, 12);
    }

    // ---------------------------------------------------------------
    // TestResult
    // ---------------------------------------------------------------

    #[test]
    fn test_result_ok_checks_exit_code() {
        let mut r = TestResult::default();
        r.exit_code = 0;
        assert!(r.ok());
        r.timed_out = true;
        assert!(!r.ok());
    }

    #[test]
    fn test_result_summary_timeout() {
        let mut r = TestResult::default();
        r.timed_out = true;
        r.duration_ms = 42;
        assert!(r.summary().contains("timed out"));
    }

    // ---------------------------------------------------------------
    // affected_tests
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn affected_tests_rust() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"demo\"\n",
        )
        .unwrap();
        let src = dir.path().join("src");
        std::fs::create_dir(&src).unwrap();
        std::fs::write(src.join("lib.rs"), "pub mod auth;\npub mod other;\n").unwrap();
        std::fs::write(src.join("auth.rs"), "pub fn login() -> bool { true }\n").unwrap();
        std::fs::write(src.join("other.rs"), "pub fn ping() -> bool { true }\n").unwrap();
        let tests_dir = dir.path().join("tests");
        std::fs::create_dir(&tests_dir).unwrap();
        std::fs::write(
            tests_dir.join("it_auth.rs"),
            "use demo::auth::login;\n#[test]\nfn login_works() { assert!(login()); }\n",
        )
        .unwrap();
        std::fs::write(
            tests_dir.join("it_other.rs"),
            "use demo::other::ping;\n#[test]\nfn ping_works() { assert!(ping()); }\n",
        )
        .unwrap();

        let changed = vec!["src/auth.rs".to_string()];
        let detailed = affected_tests_detailed(dir.path(), &changed).await.unwrap();
        assert!(
            detailed.filters.iter().any(|s| s.contains("login_works")),
            "expected the test that calls login(), got {:?}",
            detailed.filters,
        );
        assert!(
            !detailed.filters.iter().any(|s| s.contains("ping_works")),
            "the unrelated test must not be selected, got {:?}",
            detailed.filters,
        );
    }

    #[tokio::test]
    async fn affected_tests_empty_when_nothing_matches() {
        let dir = tempfile::tempdir().unwrap();
        // A path the graph has never seen cannot be bounded, and an
        // unbounded blast radius is a full run, which is an empty filter
        // list. That is the opposite of the old behaviour, which
        // returned an empty list for "nothing matched" and a plausible
        // looking list for everything else.
        let changed = vec!["something/else.zzz".to_string()];
        let detailed = affected_tests_detailed(dir.path(), &changed).await.unwrap();
        assert!(detailed.full_run);
        assert!(detailed
            .reasons
            .iter()
            .any(|r| r.contains("not in the graph")));
        let affected = affected_tests(dir.path(), &changed).await.unwrap();
        assert!(affected.is_empty());
    }

    // ---------------------------------------------------------------
    // Runner detection
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn runner_detection_rust() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "").unwrap();
        let s = TestSuite::detect(dir.path()).await.unwrap();
        assert_eq!(s.kind, RunnerKind::Cargo);
    }

    #[tokio::test]
    async fn runner_detection_bun() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), "{}").unwrap();
        std::fs::write(dir.path().join("bun.lockb"), "").unwrap();
        let s = TestSuite::detect(dir.path()).await.unwrap();
        assert_eq!(s.kind, RunnerKind::Bun);
    }

    #[tokio::test]
    async fn runner_detection_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(TestSuite::detect(dir.path()).await.is_err());
    }

    // ---------------------------------------------------------------
    // Timeout clamping
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn with_timeout_clamps_to_min() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "").unwrap();
        let s = TestSuite::detect(dir.path())
            .await
            .unwrap()
            .with_timeout(Duration::ZERO);
        assert!(s.timeout >= MIN_TIMEOUT);
    }

    #[tokio::test]
    async fn run_timeout_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "").unwrap();
        let s = TestSuite::detect(dir.path())
            .await
            .unwrap()
            .with_timeout(Duration::from_millis(1));
        let r = s.run().await.unwrap();
        assert!(r.timed_out || r.exit_code != 0);
    }

    // ---------------------------------------------------------------
    // Parallel
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn run_parallel_empty() {
        let out = run_parallel(vec![], Duration::from_secs(1)).await;
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn run_parallel_respects_budget() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "").unwrap();
        let s1 = TestSuite::detect(dir.path())
            .await
            .unwrap()
            .with_timeout(Duration::from_millis(50));
        let s2 = TestSuite::detect(dir.path())
            .await
            .unwrap()
            .with_timeout(Duration::from_millis(50));
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            run_parallel(vec![s1, s2], Duration::from_millis(1)),
        )
        .await
        .expect("run_parallel must respect the budget");
        assert_eq!(out.len(), 2);
    }

    // ---------------------------------------------------------------
    // Coverage map
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn coverage_map_skips_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let tests_dir = dir.path().join("tests");
        std::fs::create_dir(&tests_dir).unwrap();
        let big = "x".repeat((MAX_COVERAGE_FILE_BYTES + 100) as usize);
        std::fs::write(tests_dir.join("big.rs"), big).unwrap();
        std::fs::write(tests_dir.join("small.rs"), "use crate::foo::bar;\n").unwrap();

        let map = coverage_map(dir.path()).await.unwrap();
        assert!(!map.contains_key("big.rs"));
        assert!(map.contains_key("small.rs"));
    }

    #[tokio::test]
    async fn coverage_map_strips_crate_prefix() {
        // Regression: `crate::foo::bar` used to yield `("crate",
        // "foo::bar")` and be discarded.
        let dir = tempfile::tempdir().unwrap();
        let tests_dir = dir.path().join("tests");
        std::fs::create_dir(&tests_dir).unwrap();
        std::fs::write(
            tests_dir.join("a.rs"),
            "use crate::foo::bar;\nuse super::baz::qux;\nuse self::alpha::beta;\n",
        )
        .unwrap();
        let map = coverage_map(dir.path()).await.unwrap();
        let refs = map.get("a.rs").unwrap();
        assert!(refs.contains(&"foo".to_string()));
        assert!(refs.contains(&"baz".to_string()));
        assert!(refs.contains(&"alpha".to_string()));
    }
}
