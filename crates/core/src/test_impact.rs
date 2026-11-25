// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// TEST IMPACT ANALYSIS
// ============================================================================
//
// Turns a change set into a decision about which tests to run, and that
// decision into a runnable command line.
//
// This is the consumer of `test_graph`. The graph knows what tests exist
// and what they touch; this module answers "given these files changed,
// what must run" and refuses to narrow the answer when the evidence is
// not there.
//
// THE ONE RULE THAT MATTERS HERE
// ------------------------------
//
// **A selection that cannot bound its own blast radius is a full run.**
//
// Every narrowing decision this module makes is a claim: "changing
// `foo.rs` cannot affect `bar_test.rs` because no edge joins them". A
// wrong claim is a test that silently stops running, which is the one
// failure mode a verification tool must never have. So each way the
// claim can fail has a named `FullRunReason` that forces the plan back
// to the whole suite:
//
//   * a changed file the graph has never seen — deleted, renamed, or in
//     a language the walker skipped;
//   * a graph whose snapshot no longer matches the tree;
//   * a traversal that hit its depth ceiling;
//   * a selection that hit its size ceiling;
//   * an edge budget the build exhausted.
//
// The default is therefore "run everything unless something was proven",
// and `ImpactConfig::fail_closed` exists so that a caller who genuinely
// wants a fast, optimistic answer can ask for one and get the warnings
// that say what was skipped.
//
// CONFIDENCE IS INTEGER BASIS POINTS
// ---------------------------------
//
// The workspace denies `integer_division`, which makes a float ladder
// (`0.95 * decay`) a `as u16` away from a silent truncation and a
// platform-dependent drift. `Confidence` is a `u16` in hundredths of a
// percent and every operation on it is `saturating_mul` plus
// `div_euclid`, so a confidence can only ever lose ground on an extra
// hop, and two runs of the same analysis produce the same number.
//
// WHAT THIS IS NOT
// ----------------
//
// It is not a coverage tool and it does not pretend to be one. The graph
// resolves a test to the SYMBOLS its body names, which is a sound
// over-approximation of "what this test reads" for static languages and
// a guess for anything with reflection or dynamic dispatch. It is also
// not a substitute for running the suite before a release; the plan says
// which tests are *worth* running for a change, and the release gate
// still says run everything.
//
// DESIGN CONTRACT
// ---------------
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops or `div_euclid`.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Deterministic: the same graph, change set and config produce a
//      byte-identical report hash.
//   6. Fail-closed: an unbounded blast radius produces a full run, not
//      a smaller selection.
//   7. The client cannot widen its own trust: a change set is a list of
//      paths, and every path is validated before it is looked up.
//   8. A plan step is an argv, never a shell string, so nothing in a
//      test name can become a command.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::test_graph::{StalenessReport, TargetKind, TestGraph, TestHarness, TestKind, TestNode};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const REPORT_VERSION: &str = "milo-test-impact-v1";

/// One hundred percent, in hundredths of a percent.
pub const BP_FULL: u16 = 10_000;

/// Default traversal depth for the file dependency graph.
pub const DEFAULT_MAX_TRANSITIVE_DEPTH: usize = 3;

/// Hard cap on traversal depth.
pub const HARD_MAX_TRANSITIVE_DEPTH: usize = 12;

/// Default selection ceiling.
pub const DEFAULT_MAX_SELECTED: usize = 5_000;

/// Hard cap on selection size.
pub const HARD_MAX_SELECTED: usize = 200_000;

/// Maximum number of files a change set may name.
pub const MAX_CHANGE_FILES: usize = 20_000;

/// Maximum number of explicitly named symbols a change set may carry.
pub const MAX_CHANGE_SYMBOLS: usize = 2_048;

/// Maximum bytes of a change-set path.
pub const MAX_CHANGE_PATH_BYTES: usize = 4_096;

/// Maximum bytes of a change-set symbol.
pub const MAX_CHANGE_SYMBOL_BYTES: usize = 256;

/// Maximum files visited by one transitive traversal.
pub const MAX_TRANSITIVE_FILES: usize = 50_000;

/// Maximum reasons recorded for one selected test.
pub const MAX_REASONS_PER_TEST: usize = 8;

/// Maximum sample names carried by one plan step.
pub const MAX_SAMPLE_NAMES: usize = 8;

/// Maximum argv entries in one plan step.
pub const MAX_STEP_ARGS: usize = 512;

/// Maximum filters a single Cargo step may carry. Past this the step
/// drops its filters and runs the whole target instead, because a
/// truncated filter list runs the wrong tests, while no filters run
/// slightly more.
pub const MAX_CARGO_FILTERS: usize = 64;

/// Maximum terms in one pytest `-k` expression.
pub const MAX_PYTEST_TERMS: usize = 64;

/// Maximum alternatives in one `-run` / `--testNamePattern` regex.
pub const MAX_REGEX_TERMS: usize = 64;

/// Maximum characters in a generated regex. Regex engines have their own
/// size ceilings and a long alternation can blow one up.
pub const MAX_REGEX_BYTES: usize = 8 * 1024;

/// Maximum bytes of a rendered report.
pub const MAX_REPORT_RENDER_BYTES: usize = 32 * 1024;

/// Maximum bytes of a rendered plan.
pub const MAX_PLAN_RENDER_BYTES: usize = 16 * 1024;

/// Maximum commits read when building co-change pairs.
pub const DEFAULT_MAX_COCHANGE_COMMITS: usize = 200;

/// Hard cap on commits read for co-change pairs.
pub const HARD_MAX_COCHANGE_COMMITS: usize = 2_000;

/// Maximum changed files in one commit that still contributes pairs.
/// A commit touching more files than this says "everything depends on
/// everything" and would produce a full co-change matrix that says
/// nothing.
pub const MAX_COCHANGE_COMMIT_FILES: usize = 48;

/// Maximum pairs retained from history.
pub const MAX_COCHANGE_PAIRS: usize = 200_000;

/// Confidence ladder. The order is the argument: a test that lives in a
/// changed file is certain, a test that names a symbol a changed file
/// defines is nearly certain, a test three hops away is a guess, and a
/// co-change edge is a guess with a footnote.
const CONF_TEST_FILE_CHANGED: Confidence = Confidence(10_000);
const CONF_REFERENCES_SYMBOL: Confidence = Confidence(9_500);
const CONF_SHARED_TARGET: Confidence = Confidence(9_000);
const CONF_TRANSITIVE_BASE: Confidence = Confidence(8_500);
const CONF_COCHANGE_BASE: Confidence = Confidence(6_000);
const CONF_COCHANGE_STEP: Confidence = Confidence(200);
const CONF_COCHANGE_CEILING: Confidence = Confidence(8_000);
/// Per-hop decay of the transitive rule, as a fraction.
const DECAY_NUM: u16 = 3;
const DECAY_DEN: u16 = 4;

// ============================================================================
// CONFIDENCE
// ============================================================================

/// How sure the analyzer is that a test must run, in hundredths of a
/// percent. `10_000` is certainty; `0` is "we have no idea".
///
/// Deliberately not a float. The decay ladder, the comparison and the
/// tie-break are all integer, which is what makes a report reproducible
/// across platforms and across a re-run of the same change set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Confidence(u16);

impl Confidence {
    /// Full confidence.
    pub const FULL: Self = Self(BP_FULL);
    /// No confidence.
    pub const ZERO: Self = Self(0);

    /// Build from hundredths of a percent, clamping to `0..=10_000`.
    pub const fn from_bp(bp: u16) -> Self {
        Self(if bp > BP_FULL { BP_FULL } else { bp })
    }

    /// The raw hundredths of a percent.
    pub const fn bp(self) -> u16 {
        self.0
    }

    /// Multiply by a rational factor, rounding DOWN.
    ///
    /// Rounding down is the whole point: an extra hop can only ever cost
    /// confidence, never manufacture it. `den == 0` yields `ZERO` rather
    /// than panicking.
    pub fn scale(self, num: u16, den: u16) -> Self {
        if den == 0 {
            return Self::ZERO;
        }
        let product = u32::from(self.0).saturating_mul(u32::from(num));
        Self::from_bp(u16::try_from(product.div_euclid(u32::from(den))).unwrap_or(0))
    }

    /// Add another confidence, keeping the stronger of the two.
    pub fn max_of(self, other: Self) -> Self {
        if other.0 > self.0 {
            other
        } else {
            self
        }
    }

    /// The weaker of the two.
    pub fn min_of(self, other: Self) -> Self {
        if other.0 < self.0 {
            other
        } else {
            self
        }
    }

    /// Whether this clears a floor.
    pub fn clears(self, floor: Self) -> bool {
        self.0 >= floor.0
    }

    /// A human label, bucketed. A report that printed `9500` would be
    /// honest and unreadable.
    pub fn label(self) -> &'static str {
        if self.0 >= BP_FULL {
            "certain"
        } else if self.0 >= 9_000 {
            "high"
        } else if self.0 >= 7_000 {
            "medium"
        } else if self.0 >= 5_000 {
            "low"
        } else if self.0 > 0 {
            "weak"
        } else {
            "none"
        }
    }

    /// The value as a whole-number percentage, for display.
    pub fn percent(self) -> u16 {
        self.0.div_euclid(100)
    }
}

// ============================================================================
// CONFIDENCE REASON
// ============================================================================

/// Why a test was selected. Every variant names the thing that made the
/// selection true, so a user can disagree with one decision without
/// having to reverse-engineer the whole report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConfidenceReason {
    /// The test's own file is in the change set.
    FileChanged,
    /// The test's file shares a compilation target with a changed file,
    /// so a change to one can break the other at compile time.
    SharedTarget { target: String },
    /// The test body names a symbol defined in a changed file.
    SymbolReferenced { symbol: String, defined_in: String },
    /// The test body names a symbol reachable from a changed file
    /// through the file dependency graph, `depth` hops away.
    TransitiveSymbol {
        symbol: String,
        defined_in: String,
        via: String,
        depth: u8,
    },
    /// History says this file and the test's file changed together often
    /// enough to be worth trusting when no static edge explains it.
    CoChange { with: String, support: u32 },
    /// The test's file is reachable from a changed file, `depth` hops
    /// away, even though no symbol edge explains why.
    TransitiveFile { via: String, depth: u8 },
    /// Selected by policy: the name matches an operator-configured
    /// always-run pattern.
    AlwaysRun { pattern: String },
}

impl ConfidenceReason {
    pub fn render(&self) -> String {
        match self {
            Self::FileChanged => "file changed".to_string(),
            Self::SharedTarget { target } => format!("shared target {target}"),
            Self::SymbolReferenced { symbol, defined_in } => {
                format!("references {symbol} (defined in {defined_in})")
            }
            Self::TransitiveSymbol {
                symbol,
                defined_in,
                via,
                depth,
            } => format!("references {symbol} ({defined_in}), {depth} hop(s) from {via}"),
            Self::CoChange { with, support } => {
                format!("co-changed with {with} in {support} commit(s)")
            }
            Self::TransitiveFile { via, depth } => {
                format!("{depth} hop(s) from {via}")
            }
            Self::AlwaysRun { pattern } => {
                format!("always-run pattern {pattern:?}")
            }
        }
    }

    /// The distance from the change set, for sorting. `0` means "this is
    /// the changed file itself".
    pub fn depth(&self) -> u8 {
        match self {
            Self::FileChanged
            | Self::SharedTarget { .. }
            | Self::SymbolReferenced { .. }
            | Self::AlwaysRun { .. } => 0,
            Self::TransitiveSymbol { depth, .. } | Self::TransitiveFile { depth, .. } => {
                u8::try_from(*depth).unwrap_or(u8::MAX)
            }
            Self::CoChange { .. } => 1,
        }
    }
}

// ============================================================================
// FULL-RUN REASON
// ============================================================================

/// A reason the analyzer cannot narrow the blast radius and is therefore
/// running everything. `fail_closed == false` downgrades these to
/// warnings; it never removes them from the report.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FullRunReason {
    /// A changed file the graph has never seen. Most often a deleted or
    /// renamed file, or one in a language the walker does not parse.
    UnknownChangedFile { path: String },
    /// A changed file the graph knows but whose target the analyzer
    /// cannot bound, because the file itself declares no target.
    UnboundTarget { path: String },
    /// The graph's snapshot no longer matches the tree.
    GraphStale {
        added: usize,
        modified: usize,
        deleted: usize,
    },
    /// The transitive walk hit its depth ceiling, so there may be
    /// reachable tests it did not reach.
    DepthLimit { limit: usize },
    /// The transitive walk hit its file ceiling.
    TraversalLimit { limit: usize },
    /// The selection exceeded its ceiling. Run everything rather than
    /// silently drop the overflow.
    SelectionLimit { limit: usize, selected: usize },
    /// The change set names no file at all.
    EmptyChangeSet,
    /// The graph contains no tests, so "run everything" is the empty
    /// run and the caller needs to know that is why.
    GraphHasNoTests,
}

impl FullRunReason {
    pub fn render(&self) -> String {
        match self {
            Self::UnknownChangedFile { path } => {
                format!("changed file is not in the graph: {path}")
            }
            Self::UnboundTarget { path } => {
                format!("changed file has no bounded target: {path}")
            }
            Self::GraphStale {
                added,
                modified,
                deleted,
            } => format!("graph is stale: +{added} ~{modified} -{deleted}"),
            Self::DepthLimit { limit } => {
                format!("transitive traversal stopped at depth {limit}")
            }
            Self::TraversalLimit { limit } => {
                format!("transitive traversal visited the ceiling of {limit} file(s)")
            }
            Self::SelectionLimit { limit, selected } => {
                format!("selection of {selected} test(s) exceeds the ceiling of {limit}")
            }
            Self::EmptyChangeSet => "change set is empty".to_string(),
            Self::GraphHasNoTests => "graph contains no tests".to_string(),
        }
    }
}

// ============================================================================
// CHANGE SET
// ============================================================================

/// What changed. Validated on construction: every path must be
/// repository-relative, must not escape the root, and must be bounded.
///
/// This is the security boundary of the whole module. The analyzer looks
/// paths up in a graph keyed by workspace-relative path, so a path with
/// `..` in it is a lookup that would silently miss — which, under
/// fail-closed, means "run everything", and under fail-open, means "run
/// nothing". Neither is a thing a caller should be able to cause by
/// passing `../../.ssh/id_rsa` from a web form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangeSet {
    /// Repository-relative paths that changed.
    files: Vec<String>,
    /// Symbols the caller asserts changed. A hint, not a claim: a symbol
    /// the graph does not know contributes nothing.
    symbols: Vec<String>,
    /// Whether the change is a whole-tree rewrite. Everything is treated
    /// as changed, and the report says so rather than pretending the
    /// analysis narrowed anything.
    everything: bool,
}

impl ChangeSet {
    /// Build a change set from raw paths, normalizing and validating.
    pub fn new<I, S>(files: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut out = Self {
            files: Vec::new(),
            symbols: Vec::new(),
            everything: false,
        };
        for raw in files {
            let raw = raw.into();
            if raw.trim().is_empty() {
                continue;
            }
            if out.files.len() >= MAX_CHANGE_FILES {
                return Err(anyhow!("change set exceeds {MAX_CHANGE_FILES} file(s)"));
            }
            out.files.push(normalize_change_path(&raw)?);
        }
        out.files.sort();
        out.files.dedup();
        Ok(out)
    }

    /// The whole-tree change set. Every file in the graph is treated as
    /// changed, which is the same verdict as "we cannot tell", reached
    /// honestly rather than by accident.
    pub fn everything() -> Self {
        Self {
            files: Vec::new(),
            symbols: Vec::new(),
            everything: true,
        }
    }

    /// Name symbols that changed, in addition to files.
    pub fn with_symbols<I, S>(mut self, symbols: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for raw in symbols {
            let raw = raw.into();
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            if self.symbols.len() >= MAX_CHANGE_SYMBOLS {
                return Err(anyhow!("change set exceeds {MAX_CHANGE_SYMBOLS} symbol(s)"));
            }
            if raw.len() > MAX_CHANGE_SYMBOL_BYTES {
                return Err(anyhow!(
                    "symbol name exceeds {MAX_CHANGE_SYMBOL_BYTES} bytes"
                ));
            }
            if raw.chars().any(char::is_control) {
                return Err(anyhow!("symbol name contains a control character"));
            }
            self.symbols.push(raw.to_string());
        }
        self.symbols.sort();
        self.symbols.dedup();
        Ok(self)
    }

    pub fn files(&self) -> &[String] {
        &self.files
    }

    pub fn symbols(&self) -> &[String] {
        &self.symbols
    }

    pub fn is_everything(&self) -> bool {
        self.everything
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.symbols.is_empty() && !self.everything
    }

    pub fn render(&self) -> String {
        if self.everything {
            return "everything".to_string();
        }
        let mut parts: Vec<String> = Vec::with_capacity(self.files.len());
        for f in &self.files {
            parts.push(f.clone());
        }
        for s in &self.symbols {
            parts.push(format!("#{s}"));
        }
        parts.join(" ")
    }
}

/// Normalize and validate a change-set path.
///
/// Returns an error for anything that is not a plain repository-relative
/// path: absolute paths, drive letters, `..` segments, NUL, control
/// characters, and over-long names. The backslash is folded to a forward
/// slash first, because a Windows caller writing `src\a.rs` means the
/// same file as `src/a.rs` and a silent miss would be a full run for a
/// reason the user cannot see.
fn normalize_change_path(raw: &str) -> Result<String> {
    let unified = raw.replace('\\', "/");
    if unified.len() > MAX_CHANGE_PATH_BYTES {
        return Err(anyhow!("path exceeds {MAX_CHANGE_PATH_BYTES} bytes"));
    }
    if unified.contains('\0') {
        return Err(anyhow!("path contains a NUL byte"));
    }
    if unified.chars().any(char::is_control) {
        return Err(anyhow!("path contains a control character"));
    }
    // A repository-relative path starts with a name segment. Absolute
    // POSIX paths and Windows drive letters are a different namespace;
    // accepting `C:/repo/src/a.rs` as a pseudo-relative key would turn a
    // caller mistake into a lookup miss that only the full-run fallback
    // hides. Reject it here, where the message still names the input.
    let bytes = unified.as_bytes();
    if unified.starts_with('/')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
    {
        return Err(anyhow!("path must be repository-relative: {raw:?}"));
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in unified.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                return Err(anyhow!("path escapes the workspace: {raw:?}"));
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Err(anyhow!("path is empty after normalization: {raw:?}"));
    }
    Ok(parts.join("/"))
}

// ============================================================================
// CONFIG
// ============================================================================

/// Analyzer knobs. Every default is the conservative one.
#[derive(Debug, Clone)]
pub struct ImpactConfig {
    /// How many hops to walk the file dependency graph.
    pub max_transitive_depth: usize,
    /// Selections below this confidence are dropped from the plan.
    pub min_confidence: Confidence,
    /// Ceiling on selected tests before the plan falls back to a full
    /// run.
    pub max_selected: usize,
    /// Include benchmarks and fuzz targets, which are not part of a
    /// normal verification run.
    pub include_benchmarks: bool,
    /// Include `#[ignore]` / `xit` / `pytest.mark.skip` tests. Off by
    /// default: an ignored test is skipped by its own runner too, so
    /// including it produces a plan that cannot fail.
    pub include_ignored: bool,
    /// Include doc tests.
    pub include_doctests: bool,
    /// Tests whose name or file matches one of these are always run.
    pub always_run_patterns: Vec<String>,
    /// Trust co-change history when it was supplied.
    pub use_cochange: bool,
    /// When false, an unbounded blast radius becomes a warning instead of
    /// a full run. Off-by-default is not the point: the point is that
    /// flipping this is a visible, recorded decision.
    pub fail_closed: bool,
}

impl Default for ImpactConfig {
    fn default() -> Self {
        Self {
            max_transitive_depth: DEFAULT_MAX_TRANSITIVE_DEPTH,
            min_confidence: Confidence::from_bp(5_000),
            max_selected: DEFAULT_MAX_SELECTED,
            include_benchmarks: false,
            include_ignored: false,
            include_doctests: true,
            always_run_patterns: Vec::new(),
            use_cochange: true,
            fail_closed: true,
        }
    }
}

impl ImpactConfig {
    pub fn with_depth(mut self, n: usize) -> Self {
        self.max_transitive_depth = n;
        self
    }

    pub fn with_min_confidence(mut self, bp: u16) -> Self {
        self.min_confidence = Confidence::from_bp(bp);
        self
    }

    pub fn with_max_selected(mut self, n: usize) -> Self {
        self.max_selected = n;
        self
    }

    pub fn with_benchmarks(mut self, on: bool) -> Self {
        self.include_benchmarks = on;
        self
    }

    pub fn with_ignored(mut self, on: bool) -> Self {
        self.include_ignored = on;
        self
    }

    pub fn with_doctests(mut self, on: bool) -> Self {
        self.include_doctests = on;
        self
    }

    pub fn with_always_run<I, S>(mut self, patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for p in patterns {
            let p = p.into();
            if p.trim().is_empty() {
                continue;
            }
            if self.always_run_patterns.len() >= MAX_REASONS_PER_TEST.saturating_mul(8) {
                break;
            }
            self.always_run_patterns
                .push(crate::bounded::safe_truncate_string(
                    p,
                    MAX_CHANGE_SYMBOL_BYTES,
                ));
        }
        self
    }

    pub fn with_cochange(mut self, on: bool) -> Self {
        self.use_cochange = on;
        self
    }

    pub fn with_fail_closed(mut self, on: bool) -> Self {
        self.fail_closed = on;
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_transitive_depth == 0 || self.max_transitive_depth > HARD_MAX_TRANSITIVE_DEPTH {
            return Err(anyhow!(
                "max_transitive_depth out of range: {} (allowed 1..={HARD_MAX_TRANSITIVE_DEPTH})",
                self.max_transitive_depth
            ));
        }
        if self.max_selected == 0 || self.max_selected > HARD_MAX_SELECTED {
            return Err(anyhow!(
                "max_selected out of range: {} (allowed 1..={HARD_MAX_SELECTED})",
                self.max_selected
            ));
        }
        for p in &self.always_run_patterns {
            if p.chars().any(char::is_control) {
                return Err(anyhow!("always-run pattern contains a control character"));
            }
        }
        Ok(())
    }

    pub fn clamped(mut self) -> Self {
        self.max_transitive_depth = self
            .max_transitive_depth
            .clamp(1, HARD_MAX_TRANSITIVE_DEPTH);
        self.max_selected = self.max_selected.clamp(1, HARD_MAX_SELECTED);
        self.min_confidence = Confidence::from_bp(self.min_confidence.bp());
        self
    }
}

// ============================================================================
// SELECTED TEST
// ============================================================================

/// One test the analyzer decided to run, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedTest {
    pub test_id: u64,
    pub qualified_name: String,
    pub file_path: String,
    pub target: String,
    pub harness: TestHarness,
    pub kind: TestKind,
    /// The strongest single reason's confidence.
    pub confidence: Confidence,
    /// Every reason that survived, strongest first.
    pub reasons: Vec<ConfidenceReason>,
}

impl SelectedTest {
    pub fn render(&self) -> String {
        format!(
            "{}  {:>3}% {}  [{}]",
            self.qualified_name,
            self.confidence.percent(),
            self.harness.label(),
            self.reasons[0].render(),
        )
    }
}

// ============================================================================
// TEST PLAN
// ============================================================================

/// One command that runs a slice of the suite.
///
/// The step is an argv, not a shell string. That is not stylistic: a
/// test name is attacker-influenced in any repository that accepts
/// patches, and `cargo test -- <name>` hands it to a process launcher
/// that does not re-parse it, while `format!("cargo test -- {name}")`
/// handed to a shell does. The renderer quotes for DISPLAY; the
/// executor would receive `argv`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestPlanStep {
    pub harness: TestHarness,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub kind: TargetKind,
    /// Workspace-relative directory the command runs in. Never absolute:
    /// a persisted plan has to stay valid on another machine.
    pub working_dir: String,
    /// argv[0].
    pub command: String,
    /// argv[1..].
    pub args: Vec<String>,
    /// How many tests this step covers.
    pub tests: usize,
    /// A bounded sample of the test names, for a human reading the plan.
    pub sample: Vec<String>,
    /// Things a reader must know before trusting this step: an assumed
    /// harness, a dropped filter list, a target that could not be
    /// narrowed.
    pub notes: Vec<String>,
}

impl TestPlanStep {
    /// The command as a copy-pasteable line, quoted for display only.
    pub fn command_line(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.command);
        for a in &self.args {
            out.push(' ');
            out.push_str(&quote_arg(a));
        }
        out
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        if self.working_dir.is_empty() || self.working_dir == "." {
            out.push_str(&self.command_line());
        } else {
            out.push_str(&format!(
                "cd {} && {}",
                self.working_dir,
                self.command_line()
            ));
        }
        out.push_str(&format!("   # {} test(s)", self.tests));
        for note in &self.notes {
            out.push_str(&format!("\n   # note: {note}"));
        }
        out
    }
}

/// An ordered set of commands that together run the selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestPlan {
    pub schema: u32,
    pub version: String,
    /// True when the plan covers the entire suite rather than a
    /// selection. A plan that says `full_run: false` is making a claim;
    /// one that says `true` is making none.
    pub full_run: bool,
    pub steps: Vec<TestPlanStep>,
    pub estimated_tests: usize,
    pub warnings: Vec<String>,
    pub report_hash: String,
    pub generated_at_unix: i64,
}

impl TestPlan {
    /// The whole-suite plan, used whenever the blast radius could not be
    /// bounded.
    pub fn full_run(graph: &TestGraph, reasons: &[FullRunReason]) -> Self {
        let mut steps: Vec<TestPlanStep> = Vec::new();
        let mut warnings: Vec<String> = reasons.iter().map(FullRunReason::render).collect();

        // One step per target that actually contains tests, in a stable
        // order. Empty targets are skipped: `cargo test --test foo` for a
        // target with no tests is a command that does nothing.
        let mut by_target: BTreeMap<String, Vec<&TestNode>> = BTreeMap::new();
        for t in graph.tests() {
            let key = graph
                .target_of(&t.file_path)
                .map(super::test_graph::TestTarget::key)
                .unwrap_or_else(|| "unknown:unknown:unknown".to_string());
            by_target.entry(key).or_default().push(t);
        }

        for (key, tests) in &by_target {
            let Some(target) = graph.targets().find(|t| &t.key() == key) else {
                continue;
            };
            let filters: Vec<String> = tests
                .iter()
                .filter_map(|t| t.shell_safe_filter())
                .map(ToString::to_string)
                .collect();
            let mut step = build_step(target, filters, tests.len(), false);
            if !target.harness_detected {
                step.notes
                    .push("harness assumed from convention, not found in the tree".to_string());
            }
            steps.push(step);
        }
        if steps.is_empty() {
            warnings.push("the graph contains no runnable test target".to_string());
        }

        let estimated_tests = steps
            .iter()
            .fold(0usize, |acc, s| acc.saturating_add(s.tests));
        let mut plan = Self {
            schema: SCHEMA_VERSION,
            version: REPORT_VERSION.to_string(),
            full_run: true,
            steps,
            estimated_tests,
            warnings,
            report_hash: String::new(),
            generated_at_unix: now_unix(),
        };
        plan.report_hash = plan.compute_hash();
        plan
    }

    pub fn from_selection(
        selected: &[SelectedTest],
        graph: &TestGraph,
        warnings: Vec<String>,
    ) -> Self {
        let mut by_target: BTreeMap<String, Vec<&SelectedTest>> = BTreeMap::new();
        for s in selected {
            by_target.entry(s.target.clone()).or_default().push(s);
        }
        let mut warnings = warnings;
        let mut steps: Vec<TestPlanStep> = Vec::new();
        for (key, tests) in &by_target {
            // `key` is `&String` and `t.key()` returns `String`. `String == &String` is
            // not a trait impl, so the comparison is made on `&str`, which
            // both sides do implement. Going through `as_str` also keeps
            // `key` borrowed instead of moving out of it.
            let Some(target) = graph.targets().find(|t| t.key() == key.as_str()) else {
                continue;
            };
            let filters: Vec<String> = tests
                .iter()
                .filter_map(|t| graph.test(t.test_id))
                .filter_map(|t| t.shell_safe_filter())
                .map(ToString::to_string)
                .collect();
            let mut step = build_step(target, filters, tests.len(), true);
            if !target.harness_detected {
                step.notes
                    .push("harness assumed from convention, not found in the tree".to_string());
            }
            if step.notes.iter().any(|n| n.contains("filter list")) {
                warnings.push(format!(
                    "target {}: the filter list exceeded its ceiling and the step runs the \
                     whole target",
                    target.name
                ));
            }
            steps.push(step);
        }
        let estimated_tests = steps
            .iter()
            .fold(0usize, |acc, s| acc.saturating_add(s.tests));
        let mut plan = Self {
            schema: SCHEMA_VERSION,
            version: REPORT_VERSION.to_string(),
            full_run: false,
            steps,
            estimated_tests,
            warnings,
            report_hash: String::new(),
            generated_at_unix: now_unix(),
        };
        plan.report_hash = plan.compute_hash();
        plan
    }

    fn compute_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-test-plan-v1\x00");
        h.update([self.full_run as u8]);
        h.update(self.estimated_tests.to_le_bytes());
        for step in &self.steps {
            h.update(step.harness.label().as_bytes());
            h.update(b"\x00");
            h.update(step.target.as_bytes());
            h.update(b"\x00");
            h.update(step.command.as_bytes());
            h.update(b"\x00");
            for a in &step.args {
                h.update(a.as_bytes());
                h.update(b"\x01");
            }
            h.update(step.tests.to_le_bytes());
            h.update(b"\x02");
        }
        for w in &self.warnings {
            h.update(w.as_bytes());
            h.update(b"\x03");
        }
        hex::encode(h.finalize())
    }

    /// Recompute and compare. A plan whose hash does not match was
    /// edited after the fact, which for a plan means someone changed
    /// what will run without changing the report that said so.
    pub fn verify(&self) -> Result<()> {
        let expected = self.compute_hash();
        if expected != self.report_hash {
            return Err(anyhow!(
                "test plan hash mismatch: stored {} != computed {}",
                short(&self.report_hash),
                short(&expected),
            ));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(2_048);
        out.push_str(if self.full_run {
            "test plan: FULL RUN\n"
        } else {
            "test plan: selection\n"
        });
        out.push_str(&format!(
            "{} step(s), ~{} test(s)\n",
            self.steps.len(),
            self.estimated_tests
        ));
        for (i, step) in self.steps.iter().enumerate() {
            let ordinal = u32::try_from(i).unwrap_or(u32::MAX).saturating_add(1);
            out.push_str(&format!("  [{ordinal}] {}\n", step.render()));
        }
        for w in &self.warnings {
            out.push_str(&format!("  ! {w}\n"));
        }
        if out.len() > MAX_PLAN_RENDER_BYTES {
            // Reserve the marker before cutting: `String::truncate` also
            // panics on a non-boundary index, so a test name with a
            // multi-byte character straddling the cap would take down
            // the caller instead of rendering a shorter plan.
            let marker = "\n…[plan render truncated]\n";
            out = crate::bounded::safe_truncate_string(
                out,
                MAX_PLAN_RENDER_BYTES.saturating_sub(marker.len()),
            );
            out.push_str(marker);
        }
        out
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

// ============================================================================
// CO-CHANGE HISTORY
// ============================================================================

/// File pairs that changed together in history, with an observation
/// count.
///
/// This is the only non-static input to the analyzer, and it is optional
/// in the strongest sense: no history means no co-change edges and a
/// slightly smaller selection, never a wrong one. Pairs below
/// `MIN_COCHANGE_SUPPORT` are dropped, because "changed once" is noise.
pub type CoChange = BTreeMap<(String, String), u32>;

/// Build co-change pairs from git history.
///
/// Bounded on three axes, all of which matter:
///
///   * commits read (`max_commits`), oldest first from HEAD;
///   * files per commit (`MAX_COCHANGE_COMMIT_FILES`) — a commit that
///     touches everything says nothing about what depends on what, and
///     counting it would make every pair co-change with every other;
///   * pairs retained (`MAX_COCHANGE_PAIRS`).
///
/// A tree with no repository is not an error. It returns an empty map,
/// and the report says the history was unavailable rather than
/// pretending the static analysis was complete on its own.
pub fn cochange_from_git(root: &Path, max_commits: usize) -> Result<CoChange> {
    let max_commits = max_commits.clamp(1, HARD_MAX_COCHANGE_COMMITS);
    let repo = match git2::Repository::open(root).or_else(|_| git2::Repository::discover(root)) {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!("test impact: no git repository at {}: {e}", root.display());
            return Ok(BTreeMap::new());
        }
    };
    if repo.head().is_err() {
        tracing::debug!("test impact: repository has no HEAD");
        return Ok(BTreeMap::new());
    }
    let mut walk = match repo.revwalk() {
        Ok(w) => w,
        Err(e) => {
            tracing::debug!("test impact: revwalk failed: {e}");
            return Ok(BTreeMap::new());
        }
    };
    if walk.push_head().is_err() {
        return Ok(BTreeMap::new());
    }

    let root_canonical = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut pairs: CoChange = BTreeMap::new();
    let mut examined = 0usize;

    for oid in walk.flatten() {
        if examined >= max_commits {
            break;
        }
        let Ok(commit) = repo.find_commit(oid) else {
            continue;
        };
        if commit.parent_count() > 1 {
            // A merge commit's changed set is the union of two branches.
            continue;
        }
        examined = examined.saturating_add(1);
        let Some(parent) = commit.parent(0).ok() else {
            continue;
        };
        let Some(tree) = commit.tree().ok() else {
            continue;
        };
        let Some(parent_tree) = parent.tree().ok() else {
            continue;
        };
        let Ok(diff) = repo.diff_tree_to_tree(Some(&parent_tree), Some(&tree), None) else {
            continue;
        };
        let mut files: Vec<String> = Vec::new();
        for delta in diff.deltas() {
            let Some(new_path) = delta.new_file().path() else {
                continue;
            };
            let Some(rel) = workspace_relative(&root_canonical, new_path) else {
                continue;
            };
            if !files.contains(&rel) {
                files.push(rel);
            }
            if files.len() > MAX_COCHANGE_COMMIT_FILES {
                break;
            }
        }
        if files.len() > MAX_COCHANGE_COMMIT_FILES {
            // Too broad to say anything. Skipping is the honest move.
            continue;
        }
        files.sort();
        for i in 0..files.len() {
            for j in i.saturating_add(1).min(files.len())..files.len() {
                let Some(a) = files.get(i) else { continue };
                let Some(b) = files.get(j) else { continue };
                let key = (a.clone(), b.clone());
                let slot = pairs.entry(key).or_insert(0);
                *slot = slot.saturating_add(1);
            }
        }
        if pairs.len() >= MAX_COCHANGE_PAIRS {
            break;
        }
    }

    pairs.retain(|_, count| *count >= crate::test_graph::MIN_COCHANGE_SUPPORT);
    Ok(pairs)
}

fn workspace_relative(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let s = rel.to_string_lossy().replace('\\', "/");
    if s.is_empty() {
        return None;
    }
    Some(crate::bounded::safe_truncate_string(
        s,
        MAX_CHANGE_PATH_BYTES,
    ))
}

// ============================================================================
// ANALYZER
// ============================================================================

/// Answers "which tests must run for this change", and with what
/// confidence.
#[derive(Debug)]
pub struct ImpactAnalyzer<'g> {
    graph: &'g TestGraph,
    config: ImpactConfig,
    cochange: CoChange,
}

impl<'g> ImpactAnalyzer<'g> {
    pub fn new(graph: &'g TestGraph, config: ImpactConfig) -> Self {
        Self {
            graph,
            config: config.clamped(),
            cochange: BTreeMap::new(),
        }
    }

    /// Attach co-change history. Without it the static analysis stands
    /// alone; with it, pairs that history has seen get a floor of
    /// confidence they would not otherwise have.
    pub fn with_cochange(mut self, cochange: CoChange) -> Self {
        self.cochange = cochange;
        self
    }

    pub fn config(&self) -> &ImpactConfig {
        &self.config
    }

    /// Run the analysis. Pure and synchronous: it reads the graph, not
    /// the filesystem, so it is safe to call in a loop.
    pub fn analyze(&self, change: &ChangeSet) -> Result<ImpactReport> {
        self.config.validate()?;
        self.analyze_inner(change, None)
    }

    /// Run the analysis and first check that the graph still matches the
    /// tree. Slower — it re-reads every file — and the difference in the
    /// report is the difference between "these 40 tests cover the change"
    /// and "these 40 tests cover the change *as of the last index*".
    pub async fn analyze_checked(&self, change: &ChangeSet) -> Result<ImpactReport> {
        self.config.validate()?;
        let staleness = self.graph.staleness().await?;
        self.analyze_inner(change, Some(&staleness))
    }

    fn analyze_inner(
        &self,
        change: &ChangeSet,
        staleness: Option<&StalenessReport>,
    ) -> Result<ImpactReport> {
        let total_tests = self.graph.test_count();
        let mut full_run_reasons: Vec<FullRunReason> = Vec::new();

        if let Some(s) = staleness {
            if s.is_stale() {
                full_run_reasons.push(FullRunReason::GraphStale {
                    added: s.added.len(),
                    modified: s.modified.len(),
                    deleted: s.deleted.len(),
                });
            }
        }
        if total_tests == 0 {
            full_run_reasons.push(FullRunReason::GraphHasNoTests);
        }
        if change.is_empty() {
            full_run_reasons.push(FullRunReason::EmptyChangeSet);
        }

        // A whole-tree change is the same verdict as an unbounded one,
        // reached by an honest route.
        let changed: BTreeSet<String> = if change.is_everything() {
            self.graph.files().map(|s| s.path.clone()).collect()
        } else {
            change.files().iter().cloned().collect()
        };

        let mut scored: BTreeMap<u64, Vec<(Confidence, ConfidenceReason)>> = BTreeMap::new();
        let mut visited: BTreeMap<String, u8> = BTreeMap::new();
        let mut queue: VecDeque<(String, u8)> = VecDeque::new();
        let mut touched_files: u64 = 0;

        for path in &changed {
            if !self.graph.knows_path(path) {
                full_run_reasons.push(FullRunReason::UnknownChangedFile { path: path.clone() });
                continue;
            }
            queue.push_back((path.clone(), 0));
        }

        while let Some((path, depth)) = queue.pop_front() {
            // The literal `1` would infer as `usize` here; the accumulator is `u64`.
            // Spelling the literal pins the arithmetic to the accumulator's
            // own type instead of forcing a widening at the call.
            touched_files = touched_files.saturating_add(1u64);
            let traversal_ceiling = u64::try_from(MAX_TRANSITIVE_FILES).unwrap_or(u64::MAX);
            if touched_files > traversal_ceiling {
                full_run_reasons.push(FullRunReason::TraversalLimit {
                    limit: MAX_TRANSITIVE_FILES,
                });
                break;
            }
            if let Some(seen) = visited.get(&path) {
                if *seen <= depth {
                    continue;
                }
            }
            visited.insert(path.clone(), depth);
            if !self.graph.knows_path(&path) {
                full_run_reasons.push(FullRunReason::UnknownChangedFile { path: path.clone() });
                continue;
            }

            let depth_u8 = u8::try_from(depth).unwrap_or(u8::MAX);
            let here = if depth == 0 {
                Confidence::FULL
            } else {
                let mut c = CONF_TRANSITIVE_BASE;
                for _ in 1..=depth_u8 {
                    c = c.scale(DECAY_NUM, DECAY_DEN);
                }
                c
            };

            // 1. tests in this file
            for t in self.graph.tests_in_file(&path) {
                push_score(
                    &mut scored,
                    t.id,
                    if depth == 0 {
                        CONF_TEST_FILE_CHANGED
                    } else {
                        here
                    },
                    ConfidenceReason::FileChanged,
                );
            }

            // 2. tests in the same compilation target. A change to any
            //    file of a target can break every test in it at compile
            //    time, which no symbol edge describes.
            let target_key = self
                .graph
                .target_of(&path)
                .map(super::test_graph::TestTarget::key)
                .unwrap_or_else(|| {
                    full_run_reasons.push(FullRunReason::UnboundTarget { path: path.clone() });
                    String::new()
                });
            if !target_key.is_empty() {
                for t in self.graph.tests_in_target(&target_key) {
                    push_score(
                        &mut scored,
                        t.id,
                        CONF_SHARED_TARGET,
                        ConfidenceReason::SharedTarget {
                            target: target_key.clone(),
                        },
                    );
                }
            }

            // 3. tests that name a symbol this file defines
            let defined = self.graph.symbols_defined_in(&path);
            for sym in defined.iter().take(MAX_CHANGE_SYMBOLS) {
                for t in self.graph.tests_referencing(sym) {
                    let reason = if depth == 0 {
                        ConfidenceReason::SymbolReferenced {
                            symbol: sym.clone(),
                            defined_in: path.clone(),
                        }
                    } else {
                        ConfidenceReason::TransitiveSymbol {
                            symbol: sym.clone(),
                            defined_in: path.clone(),
                            via: path.clone(),
                            depth: depth_u8,
                        }
                    };
                    let confidence = if depth == 0 {
                        CONF_REFERENCES_SYMBOL
                    } else {
                        here
                    };
                    push_score(&mut scored, t.id, confidence, reason);
                }
            }

            // 4. enqueue dependents
            // `depth` is a `u8` and the config limit is a `usize`, so the
            // comparison goes through `usize::from` rather than a cast.
            // The ceiling is checked, not just honoured: a graph deeper
            // than `--depth` has files we did not look at, and a plan that
            // pretends otherwise is the one failure this module exists to
            // prevent.
            if usize::from(depth) < self.config.max_transitive_depth {
                let next = depth.saturating_add(1u8);
                for dep in self.graph.dependents_of(&path) {
                    queue.push_back((dep.to_string(), next));
                }
            } else if !self.graph.dependents_of(&path).is_empty() {
                full_run_reasons.push(FullRunReason::DepthLimit {
                    limit: self.config.max_transitive_depth,
                });
            }
        }

        // 5. caller-named symbols
        if !change.symbols().is_empty() {
            let ids = self.graph.tests_touching(change.symbols());
            for id in ids {
                if let Some(t) = self.graph.test(id) {
                    let sym = t
                        .symbols
                        .first()
                        .cloned()
                        .unwrap_or_else(|| t.qualified_name.clone());
                    push_score(
                        &mut scored,
                        t.id,
                        CONF_REFERENCES_SYMBOL,
                        ConfidenceReason::SymbolReferenced {
                            symbol: sym,
                            defined_in: "(named by caller)".to_string(),
                        },
                    );
                }
            }
        }

        // 6. always-run patterns
        for pattern in &self.config.always_run_patterns {
            for t in self.graph.tests() {
                if glob_match(pattern, &t.qualified_name) || glob_match(pattern, &t.file_path) {
                    push_score(
                        &mut scored,
                        t.id,
                        Confidence::FULL,
                        ConfidenceReason::AlwaysRun {
                            pattern: pattern.clone(),
                        },
                    );
                }
            }
        }

        // 7. co-change history
        if self.config.use_cochange && !self.cochange.is_empty() {
            let test_files: BTreeSet<String> = self
                .graph
                .files()
                .filter(|s| !s.tests.is_empty())
                .map(|s| s.path.clone())
                .collect();
            for changed_file in &changed {
                for test_file in &test_files {
                    if test_file == changed_file {
                        continue;
                    }
                    let support = lookup_cochange(&self.cochange, changed_file, test_file);
                    if support < crate::test_graph::MIN_COCHANGE_SUPPORT {
                        continue;
                    }
                    // Support above the minimum adds confidence in steps, up to a
                    // ceiling. History is a hint; it must never outrank a
                    // static edge, which is what the ceiling enforces.
                    let extra_support = support
                        .saturating_sub(crate::test_graph::MIN_COCHANGE_SUPPORT)
                        .saturating_mul(2);
                    let raw = CONF_COCHANGE_BASE.bp().saturating_add(
                        u16::try_from(extra_support)
                            .unwrap_or(u16::MAX)
                            .saturating_mul(CONF_COCHANGE_STEP.bp()),
                    );
                    let confidence = Confidence::from_bp(raw).min_of(CONF_COCHANGE_CEILING);
                    for t in self.graph.tests_in_file(test_file) {
                        push_score(
                            &mut scored,
                            t.id,
                            confidence,
                            ConfidenceReason::CoChange {
                                with: changed_file.clone(),
                                support,
                            },
                        );
                    }
                }
            }
        }

        // ---- materialize
        let mut selected: Vec<SelectedTest> = Vec::with_capacity(scored.len());
        for (id, mut entries) in scored {
            entries.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| a.1.depth().cmp(&b.1.depth()))
                    .then_with(|| a.1.render().cmp(&b.1.render()))
            });
            entries.dedup_by(|a, b| a.1 == b.1);
            entries.truncate(MAX_REASONS_PER_TEST);
            let Some(test) = self.graph.test(id) else {
                continue;
            };
            if !self.admits(test) {
                continue;
            }
            let best = entries.first().map(|e| e.0).unwrap_or(Confidence::ZERO);
            if !best.clears(self.config.min_confidence) {
                continue;
            }
            let target = self
                .graph
                .target_of(&test.file_path)
                .map(super::test_graph::TestTarget::key)
                .unwrap_or_else(|| "unknown:unknown:unknown".to_string());
            selected.push(SelectedTest {
                test_id: test.id,
                qualified_name: test.qualified_name.clone(),
                file_path: test.file_path.clone(),
                target,
                harness: test.harness,
                kind: test.kind,
                confidence: best,
                reasons: entries.into_iter().map(|e| e.1).collect(),
            });
        }

        if selected.len() > self.config.max_selected {
            full_run_reasons.push(FullRunReason::SelectionLimit {
                limit: self.config.max_selected,
                selected: selected.len(),
            });
            selected.clear();
        }

        full_run_reasons.sort();
        full_run_reasons.dedup();

        let full_run = if !self.config.fail_closed {
            false
        } else {
            !full_run_reasons.is_empty()
        };

        let plan = if full_run {
            TestPlan::full_run(self.graph, &full_run_reasons)
        } else {
            let mut warnings: Vec<String> =
                full_run_reasons.iter().map(FullRunReason::render).collect();
            if self.cochange.is_empty() {
                warnings
                    .push("no co-change history available; selection is purely static".to_string());
            }
            TestPlan::from_selection(&selected, self.graph, warnings)
        };

        let mut report = ImpactReport {
            schema: SCHEMA_VERSION,
            version: REPORT_VERSION.to_string(),
            change: change.render(),
            changed_files: changed.into_iter().collect(),
            total_tests,
            selected: selected.len(),
            selected_tests: selected,
            full_run,
            full_run_reasons,
            warnings: Vec::new(),
            plan,
            report_hash: String::new(),
            generated_at_unix: now_unix(),
        };
        report.report_hash = report.compute_hash();
        Ok(report)
    }

    /// Whether a test's kind is admitted by the config at all.
    fn admits(&self, test: &TestNode) -> bool {
        if test.attributes.ignored && !self.config.include_ignored {
            return false;
        }
        match test.kind {
            TestKind::Benchmark | TestKind::Fuzz => self.config.include_benchmarks,
            TestKind::Doc => self.config.include_doctests,
            TestKind::Unit
            | TestKind::Integration
            | TestKind::Property
            | TestKind::Mutation
            | TestKind::EndToEnd
            | TestKind::Snapshot
            | TestKind::Example => true,
        }
    }
}

fn push_score(
    scored: &mut BTreeMap<u64, Vec<(Confidence, ConfidenceReason)>>,
    id: u64,
    confidence: Confidence,
    reason: ConfidenceReason,
) {
    let slot = scored.entry(id).or_default();
    if slot.len() >= MAX_REASONS_PER_TEST.saturating_mul(2) {
        return;
    }
    if slot.iter().any(|(_, r)| *r == reason) {
        return;
    }
    slot.push((confidence, reason));
}

/// Co-change is stored with the pair sorted, so both lookup directions
/// must canonicalize before reading.
fn lookup_cochange(map: &CoChange, a: &str, b: &str) -> u32 {
    // `a` and `b` are already `&str`. `.as_str()` on a `&str` resolves to
    // `str_as_str`, which is still unstable on this toolchain, so the
    // comparison is made directly.
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    map.get(&(lo.to_string(), hi.to_string()))
        .copied()
        .unwrap_or(0)
}

// ============================================================================
// REPORT
// ============================================================================

/// The whole answer: what changed, what was selected, what was refused,
/// and the command to run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImpactReport {
    pub schema: u32,
    pub version: String,
    /// The change set, rendered.
    pub change: String,
    pub changed_files: Vec<String>,
    pub total_tests: usize,
    pub selected: usize,
    pub selected_tests: Vec<SelectedTest>,
    /// True when the plan runs everything.
    pub full_run: bool,
    /// Why. Empty exactly when `full_run` is false under a fail-closed
    /// config, and possibly non-empty otherwise.
    pub full_run_reasons: Vec<FullRunReason>,
    pub warnings: Vec<String>,
    pub plan: TestPlan,
    pub report_hash: String,
    pub generated_at_unix: i64,
}

impl ImpactReport {
    fn compute_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"milo-test-impact-v1\x00");
        h.update(self.change.as_bytes());
        h.update(b"\x00");
        h.update(self.total_tests.to_le_bytes());
        h.update(self.selected.to_le_bytes());
        h.update([self.full_run as u8]);
        for t in &self.selected_tests {
            h.update(t.test_id.to_le_bytes());
            h.update(t.qualified_name.as_bytes());
            h.update(b"\x00");
            h.update(t.confidence.bp().to_le_bytes());
            h.update(b"\x01");
            for r in &t.reasons {
                h.update(r.render().as_bytes());
                h.update(b"\x02");
            }
        }
        for r in &self.full_run_reasons {
            h.update(r.render().as_bytes());
            h.update(b"\x03");
        }
        h.update(self.plan.report_hash.as_bytes());
        hex::encode(h.finalize())
    }

    /// Recompute and compare. A report whose hash does not match was
    /// edited, and an edited selection is a selection nobody reasoned
    /// about.
    pub fn verify(&self) -> Result<()> {
        let expected = self.compute_hash();
        if expected != self.report_hash {
            return Err(anyhow!(
                "impact report hash mismatch: stored {} != computed {}",
                short(&self.report_hash),
                short(&expected),
            ));
        }
        self.plan.verify()
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(4_096);
        out.push_str(&format!(
            "test impact: {} of {} test(s) selected for {} changed file(s)\n",
            self.selected,
            self.total_tests,
            self.changed_files.len(),
        ));
        if self.full_run {
            out.push_str("  verdict: FULL RUN\n");
            for r in &self.full_run_reasons {
                out.push_str(&format!("    - {}\n", r.render()));
            }
        } else {
            out.push_str("  verdict: selection\n");
        }
        for t in self.selected_tests.iter().take(50) {
            out.push_str(&format!("    {}\n", t.render()));
        }
        if self.selected_tests.len() > 50 {
            out.push_str(&format!(
                "    … and {} more\n",
                self.selected_tests.len() - 50
            ));
        }
        out.push_str(&self.plan.render());
        if out.len() > MAX_REPORT_RENDER_BYTES {
            // Same rule as the plan renderer: the marker is part of the
            // budget, and the cut must land on a character boundary.
            let marker = "\n…[report render truncated]\n";
            out = crate::bounded::safe_truncate_string(
                out,
                MAX_REPORT_RENDER_BYTES.saturating_sub(marker.len()),
            );
            out.push_str(marker);
        }
        out
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

// ============================================================================
// STEP CONSTRUCTION
// ============================================================================

/// Build one argv for a target and a set of test filters.
///
/// The three Cargo shapes, the pytest shape and the two regex shapes
/// differ enough that a single "append the filters" line would be
/// wrong for at least two of them. Cargo takes several positional
/// filters after `--` and ORs them; pytest takes one boolean expression
/// in `-k`; Jest and Vitest take one alternation in `--testNamePattern`;
/// Go takes one alternation in `-run`. Getting this wrong does not
/// error — it runs the wrong number of tests — which is why each branch
/// is spelled out here instead of shared.
fn build_step(
    target: &crate::test_graph::TestTarget,
    filters: Vec<String>,
    test_count: usize,
    narrowed: bool,
) -> TestPlanStep {
    let mut args: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    let working_dir = if target.root.is_empty() {
        ".".to_string()
    } else {
        target.root.clone()
    };

    match target.harness {
        TestHarness::CargoTest => {
            args.push("test".to_string());
            if let Some(pkg) = &target.package {
                args.push("-p".to_string());
                args.push(pkg.clone());
            }
            args.push("--no-fail-fast".to_string());
            match target.kind {
                TargetKind::Unit => args.push("--lib".to_string()),
                TargetKind::Doc => args.push("--doc".to_string()),
                TargetKind::Integration => {
                    args.push("--test".to_string());
                    args.push(target.name.clone());
                }
                TargetKind::Benchmark => {
                    args.push("--bench".to_string());
                    args.push(target.name.clone());
                }
                TargetKind::Example => {
                    args.push("--example".to_string());
                    args.push(target.name.clone());
                }
                TargetKind::Module => {
                    notes.push(
                        "target is not a declared Cargo target; falling back to the \
                         package-wide test selection"
                            .to_string(),
                    );
                }
            }
            if narrowed && !filters.is_empty() {
                if filters.len() > MAX_CARGO_FILTERS {
                    notes.push(format!(
                        "{} filter(s) exceeded the ceiling of {MAX_CARGO_FILTERS}; running the \
                         whole target instead",
                        filters.len()
                    ));
                } else {
                    args.push("--".to_string());
                    // Cloned, not moved: `filters` is read further down to
                    // build the alternation pattern and the change sample.
                    // `args.extend(filters)` consumed it here, so both of
                    // those later borrows failed. The vector is bounded by
                    // `MAX_CARGO_FILTERS` on this branch, so the clone is
                    // a handful of short strings, not a real cost.
                    args.extend(filters.iter().cloned());
                }
            }
        }
        TestHarness::Pytest => {
            args.push("-m".to_string());
            args.push("pytest".to_string());
            args.push("-q".to_string());
            args.push("--color=no".to_string());
            if narrowed && !filters.is_empty() {
                let terms: Vec<String> = filters
                    .iter()
                    .take(MAX_PYTEST_TERMS)
                    .map(|f| {
                        let short = f.rsplit("::").next().unwrap_or(f);
                        let short = short.rsplit('.').next().unwrap_or(short);
                        format!("{short:?}")
                    })
                    .collect();
                if terms.is_empty() {
                    notes.push(format!(
                        "{} filter(s) exceeded the ceiling of {MAX_PYTEST_TERMS}; running the \
                         whole selection",
                        filters.len()
                    ));
                } else {
                    args.push("-k".to_string());
                    args.push(terms.join(" or "));
                }
            }
        }
        TestHarness::GoTest => {
            let pkg = if target.root.is_empty() {
                "./...".to_string()
            } else {
                format!("./{}...", target.root)
            };
            args.push("test".to_string());
            args.push(pkg);
            if narrowed && !filters.is_empty() {
                let pattern = alternation(&filters, MAX_REGEX_TERMS);
                if pattern.is_empty() {
                    notes.push("no usable test name survived the regex ceiling".to_string());
                } else {
                    args.push("-run".to_string());
                    args.push(pattern);
                }
            }
        }
        TestHarness::Vitest | TestHarness::Jest => {
            args.push(if target.harness == TestHarness::Vitest {
                "vitest".to_string()
            } else {
                "jest".to_string()
            });
            args.push("run".to_string());
            args.push("--silent".to_string());
            if narrowed && !filters.is_empty() {
                let pattern = alternation(&filters, MAX_REGEX_TERMS);
                if pattern.is_empty() {
                    notes.push("no usable test name survived the regex ceiling".to_string());
                } else {
                    args.push("--testNamePattern".to_string());
                    args.push(pattern);
                }
            }
        }
        TestHarness::CTest => {
            args.push("--output-on-failure".to_string());
            if narrowed && !filters.is_empty() {
                let pattern = alternation(&filters, MAX_REGEX_TERMS);
                if pattern.is_empty() {
                    notes.push("no usable test name survived the regex ceiling".to_string());
                } else {
                    args.push("-R".to_string());
                    args.push(pattern);
                }
            }
        }
    }

    args.truncate(MAX_STEP_ARGS);
    let mut sample: Vec<String> = Vec::new();
    for f in &filters {
        if sample.len() >= MAX_SAMPLE_NAMES {
            break;
        }
        let entry = crate::bounded::safe_truncate_string(f.clone(), MAX_CHANGE_SYMBOL_BYTES);
        if !sample.contains(&entry) {
            sample.push(entry);
        }
    }

    TestPlanStep {
        // (harness, command) are both properties of `target`; nothing
        // else is threaded through.
        harness: target.harness,
        target: target.key(),
        package: target.package.clone(),
        kind: target.kind,
        working_dir,
        command: target.harness.command().to_string(),
        args,
        tests: test_count,
        sample,
        notes,
    }
}

/// A `^(a|b|c)$` alternation, with every name escaped.
///
/// The names are regex text to Go, Jest and Vitest, and all three treat
/// an unescaped `(` as a group. Test names contain `::`, `>` and `.` but
/// also, in generated suites, genuinely contain metacharacters — so
/// this escapes rather than hopes.
fn alternation(names: &[String], max_terms: usize) -> String {
    let mut parts: Vec<String> = Vec::new();
    for n in names.iter().take(max_terms) {
        if n.is_empty() {
            continue;
        }
        parts.push(regex_escape(n));
        if parts.join("|").len() > MAX_REGEX_BYTES {
            parts.pop();
            break;
        }
    }
    if parts.is_empty() {
        return String::new();
    }
    format!("^({})$", parts.join("|"))
}

fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if "\\^$.|?*+()[]{}".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

// ============================================================================
// HELPERS
// ============================================================================

/// `*` / `?` glob match over `char`s.
///
/// Written out rather than pulled from a dependency because it is nine
/// lines and the dependency would be nine lines plus a version. The
/// backtracking budget is what matters: a pattern like `a*a*a*a*b`
/// against a long `a` string is exponential, so a match that exceeds
/// [`GLOB_STEP_BUDGET`] comparisons is reported as no-match. An
/// always-run pattern that cannot be evaluated is an always-run pattern
/// that is quietly not honoured, so the budget errs toward "no".
const GLOB_STEP_BUDGET: u32 = 1 << 16;

pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_here(&p, &t, 0, 0, &mut 0u32)
}

fn glob_here(p: &[char], t: &[char], pi: usize, ti: usize, budget: &mut u32) -> bool {
    *budget = budget.saturating_add(1);
    if *budget > GLOB_STEP_BUDGET {
        return false;
    }
    if pi == p.len() {
        return ti == t.len();
    }
    match p[pi] {
        '*' => {
            for skip in ti..=t.len() {
                if glob_here(p, t, pi.saturating_add(1), skip, budget) {
                    return true;
                }
            }
            false
        }
        '?' => ti < t.len() && glob_here(p, t, pi.saturating_add(1), ti.saturating_add(1), budget),
        c => {
            ti < t.len()
                && t[ti] == c
                && glob_here(p, t, pi.saturating_add(1), ti.saturating_add(1), budget)
        }
    }
}

fn quote_arg(a: &str) -> String {
    if a.is_empty() {
        return "\"\"".to_string();
    }
    let safe = a
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-_=./:,+@".contains(c));
    if safe {
        return a.to_string();
    }
    format!("{a:?}")
}

fn short(s: &str) -> &str {
    let mut cut = s.len().min(16);
    while cut > 0 && !s.is_char_boundary(cut) {
        cut = cut.saturating_sub(1);
    }
    s.get(..cut).unwrap_or_default()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn change_paths_are_relative_and_normalized() {
        // The documented boundary: absolute paths are refused because
        // the graph keys are repository-relative. The old check only
        // caught a bare `C:` and let `C:/repo/src/a.rs` through as the
        // pseudo-relative key `C:/repo/src/a.rs`, which could only ever
        // miss.
        for raw in [
            "/etc/passwd",
            "C:/repo/src/a.rs",
            "c:relative",
            "//server/share",
        ] {
            assert!(
                normalize_change_path(raw).is_err(),
                "absolute form accepted: {raw:?}"
            );
        }
        assert_eq!(
            normalize_change_path("src\\a.rs").expect("backslash folds"),
            "src/a.rs"
        );
        assert_eq!(
            normalize_change_path("./src//a.rs").expect("dot and empty segments drop"),
            "src/a.rs"
        );
        assert!(normalize_change_path("src/../secret").is_err());
    }

    #[tokio::test]
    async fn an_unknown_file_never_becomes_a_silent_selection() {
        // A path outside the graph must force the full-run verdict. This
        // is the fail-closed half of the path boundary: the alternative
        // would be an empty selection that reads as "nothing affected".
        let dir = tempfile::tempdir().expect("tempdir");
        let graph = TestGraph::build(dir.path(), crate::test_graph::TestGraphConfig::default())
            .await
            .expect("an empty directory builds an empty graph");
        let change = ChangeSet::new(["src/not/in/the/graph.rs"]).expect("valid shape");
        let report = ImpactAnalyzer::new(&graph, ImpactConfig::default())
            .analyze(&change)
            .expect("analysis runs");
        assert!(report.full_run, "an unknown file must not narrow the run");
        assert!(
            report
                .full_run_reasons
                .iter()
                .any(|r| matches!(r, FullRunReason::UnknownChangedFile { .. })),
            "the reason must name the unknown file: {:?}",
            report.full_run_reasons
        );
    }
}
