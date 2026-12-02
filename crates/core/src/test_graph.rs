// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// TEST GRAPH
// ============================================================================
//
// A deterministic, mission-bound index of every test in a repository, plus
// the edges that decide which tests a change can affect.
//
// This is the fourth pillar of the Software World Model, after `index.rs`
// (text), `symbol_graph.rs` (symbols) and `git_history.rs` (time). It
// answers the three questions that `cargo test`, `pytest` and `vitest`
// cannot answer cheaply on a large tree:
//
//   * "What tests exist, and which runner owns each one?"
//   * "Which production symbols does this test actually touch?"
//   * "If I change this file, which tests are no longer trustworthy?"
//
// WHY THIS IS NOT A PARSER
// ------------------------
// The crate has `tree-sitter` in `Cargo.toml` and zero uses of it. That is
// a deliberate non-goal, not an oversight, and the same reasoning applies
// here: this module runs on every file of an untrusted repository, before
// anyone has decided the tree is worth compiling. A line scanner with a
// real comment/string masker is total (it always terminates, never needs a
// grammar), allocation-bounded, and immune to the half-parsed-tree failure
// mode that makes a grammar-based analyser untrustworthy on broken input.
//
// The masker is the part that carries the weight. `extract_tokens` runs on
// masked text, so a `#[test]` inside a doc comment, a `test(` inside a
// template literal, or a `def test_x` inside a Python docstring is NOT a
// test. Every extraction below consumes masked lines; the only thing that
// ever sees raw lines is the doc-test fence scanner, which is looking for
// literal fence characters and must not have them masked away.
//
// HONEST LIMITS OF THE SCANNER (read before trusting a selection)
// ---------------------------------------------------------------
//
//   1. A JS template literal containing a nested template literal is
//      masked to the FIRST closing backtick. Code after that point is
//      scanned as code, so a `` `${x}` `test(`y`)` `` line can yield a
//      phantom test. Conservative in the safe direction (over-selection),
//      and the only known false-positive source.
//
//   2. Rust lifetimes are distinguished from char literals by a two-byte
//      lookahead (`'\x'`, `'\\'`). A pathological `'a'` written with a
//      unicode escape and no closing quote on the same scan window is read
//      as a lifetime. Again: at worst a missed string, never a crash.
//
//   3. Python test bodies end at the next line at or below the `def`
//      indent. A body closed by an inconsistent dedent ends early and the
//      remaining lines are attributed to the enclosing scope.
//
//   4. Co-change edges come from git history and are therefore OPTIONAL.
//      A tree with no `.git` produces no co-change edges, not wrong ones.
//
// None of these can make the module claim a test exists where none does
// in Rust, Python or Go — the masker makes that structurally impossible
// for the common case — and every one of them errs toward running more
// tests, which is the direction that keeps a selection honest.
//
// DESIGN CONTRACT
// ---------------
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Deterministic: building the graph twice from the same tree with
//      the same config produces byte-identical content hashes.
//   6. Mission-bound: a graph built for mission A cannot answer for
//      mission B without failing verification.
//   7. Ticket-aware: when a `TicketConsumer` is attached, every build
//      and query is authorized through it.
//   8. The graph never executes code and never writes.
//   9. The walker never follows symlinks and never leaves the root.
//  10. Node ids are content-derived, not sequential. A test that moves
//      within a file keeps its id across rebuilds, so an incremental
//      refresh does not invalidate every edge that mentions it.
//  11. Reference resolution OVER-selects. An identifier that happens to
//      share a name with a definition elsewhere in the tree produces an
//      edge. A missed edge is a test that silently stops running; a
//      spurious edge is a test that runs for nothing. Only one of those
//      is a correctness defect.
//  12. Persistence is versioned and atomic. A tampered file fails hash
//      verification on load rather than silently loading.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tracing::debug;

use crate::execution_ticket::{RequestedAction, TicketConsumer};
use crate::index::Language;

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
pub const GRAPH_VERSION: &str = "milo-test-graph-v1";

/// Default ceiling on extracted test nodes.
pub const DEFAULT_MAX_TESTS: usize = 100_000;

/// Hard cap on extracted test nodes.
pub const HARD_MAX_TESTS: usize = 1_000_000;

/// Default ceiling on indexed source files.
pub const DEFAULT_MAX_FILES: usize = 20_000;

/// Hard cap on indexed source files.
pub const HARD_MAX_FILES: usize = 200_000;

/// Default ceiling on resolution edges (test->symbol plus file->file).
pub const DEFAULT_MAX_EDGES: usize = 400_000;

/// Hard cap on resolution edges.
pub const HARD_MAX_EDGES: usize = 4_000_000;

/// Default per-file byte ceiling. Larger files are skipped, not truncated.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1_048_576;

/// Hard cap on per-file bytes.
pub const HARD_MAX_FILE_BYTES: u64 = 16 * 1_048_576;

/// Default total-bytes budget for one build.
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 256 * 1_048_576;

/// Hard cap on the total-bytes budget.
pub const HARD_MAX_TOTAL_BYTES: u64 = 4 * 1024 * 1_048_576;

/// Default concurrent read fan-out.
pub const DEFAULT_MAX_CONCURRENT_READS: usize = 8;

/// Hard cap on concurrent reads.
pub const HARD_MAX_CONCURRENT_READS: usize = 64;

/// Maximum bytes of a repository-relative path.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum bytes of a test name.
pub const MAX_TEST_NAME_BYTES: usize = 512;

/// Maximum bytes of a module path.
pub const MAX_MODULE_PATH_BYTES: usize = 512;

/// Maximum bytes of a mission hash.
pub const MAX_MISSION_HASH_BYTES: usize = 64;

/// Maximum bytes of a target name.
pub const MAX_TARGET_NAME_BYTES: usize = 256;

/// Maximum bytes of an attribute blob carried on one node.
pub const MAX_ATTRIBUTES_BYTES: usize = 4_096;

/// Maximum resolved production symbols recorded per test.
pub const MAX_SYMBOLS_PER_TEST: usize = 64;

/// Maximum local helper names recorded per test.
pub const MAX_HELPERS_PER_TEST: usize = 32;

/// Maximum definitions recorded per file.
pub const MAX_DEFINITIONS_PER_FILE: usize = 8_192;

/// Maximum file-level dependency edges recorded per file.
pub const MAX_DEPS_PER_FILE: usize = 4_096;

/// Maximum identifiers tokenised from one file.
pub const MAX_IDENTIFIERS_PER_FILE: usize = 16_384;

/// Maximum identifiers tokenised from one test body.
pub const MAX_IDENTIFIERS_PER_TEST: usize = 512;

/// Maximum stack depth of the walker.
pub const MAX_WALK_DEPTH: usize = 64;

/// Maximum lines scanned backwards when attributing a test to a
/// surrounding macro block (`proptest!`, `fuzz_target!`, `criterion_group!`).
pub const MAX_MACRO_LOOKBACK_LINES: usize = 256;

/// Maximum bytes of a rendered graph.
pub const MAX_RENDER_BYTES: usize = 32 * 1024;

/// Maximum co-change pairs carried in one analysis.
pub const MAX_COCHANGE_PAIRS: usize = 20_000;

/// Minimum co-change observations before a history pair is trusted.
pub const MIN_COCHANGE_SUPPORT: u32 = 2;

/// Directories pruned by the walker.
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".cache",
    "vendor",
    "venv",
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".gradle",
    ".idea",
    ".vscode",
    ".milo",
];

/// Rust keywords and path roots that can never name a definition.
/// Kept deliberately short: every entry removed here is an entry that
/// cannot produce a spurious edge, but also cannot produce a real one.
const RUST_NOISE: &[&str] = &[
    "crate", "self", "super", "std", "core", "alloc", "impl", "fn", "let", "mut", "pub", "use",
    "mod", "struct", "enum", "trait", "const", "static", "type", "where", "match", "if", "else",
    "for", "while", "loop", "in", "return", "async", "await", "move", "ref", "as", "dyn", "unsafe",
    "true", "false", "break", "continue", "default", "Some", "None", "Ok", "Err",
];

/// Identifiers that are language noise in every one of the supported
/// languages, and therefore never resolve to a definition here.
const COMMON_NOISE: &[&str] = &[
    "def",
    "class",
    "return",
    "import",
    "from",
    "assert",
    "with",
    "lambda",
    "pass",
    "None",
    "True",
    "False",
    "elif",
    "except",
    "finally",
    "raise",
    "yield",
    "global",
    "nonlocal",
    "del",
    "print",
    "function",
    "const",
    "let",
    "var",
    "new",
    "this",
    "typeof",
    "instanceof",
    "await",
    "async",
    "function",
    "interface",
    "type",
    "export",
    "default",
    "extends",
    "implements",
    "package",
];

// ============================================================================
// TEST KIND
// ============================================================================

/// What kind of test a node is. Drives runner flags and the plan, not
/// just display: a benchmark is a different command than a unit test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestKind {
    Unit,
    Integration,
    Doc,
    Property,
    Fuzz,
    Mutation,
    EndToEnd,
    Benchmark,
    Snapshot,
    Example,
}

impl TestKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Integration => "integration",
            Self::Doc => "doc",
            Self::Property => "property",
            Self::Fuzz => "fuzz",
            Self::Mutation => "mutation",
            Self::EndToEnd => "end_to_end",
            Self::Benchmark => "benchmark",
            Self::Snapshot => "snapshot",
            Self::Example => "example",
        }
    }

    /// Whether a runner executes this kind under the normal test command.
    /// Benchmarks and fuzz corpora are opt-in and are excluded from a
    /// default selection; excluding them from `cargo test` is the
    /// runner's decision, not ours, so the caller decides via config.
    pub fn is_runnable_by_default(&self) -> bool {
        !matches!(self, Self::Benchmark | Self::Fuzz)
    }

    /// Whether the kind is compiled into a separate target rather than
    /// living inside a library's unit-test module.
    pub fn is_separate_target(&self) -> bool {
        matches!(self, Self::Integration | Self::Benchmark | Self::Example)
    }
}

// ============================================================================
// TEST HARNESS
// ============================================================================

/// The runner that owns a test. Derived from the file's language plus
/// repository layout evidence; never guessed from a filename alone when
/// evidence is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestHarness {
    CargoTest,
    Pytest,
    Vitest,
    Jest,
    GoTest,
    CTest,
}

impl TestHarness {
    pub fn label(&self) -> &'static str {
        match self {
            Self::CargoTest => "cargo",
            Self::Pytest => "pytest",
            Self::Vitest => "vitest",
            Self::Jest => "jest",
            Self::GoTest => "go",
            Self::CTest => "ctest",
        }
    }

    /// The executable a plan step invokes for this harness.
    pub fn command(&self) -> &'static str {
        match self {
            Self::CargoTest => "cargo",
            Self::Pytest => "python",
            Self::Vitest | Self::Jest => "npx",
            Self::GoTest => "go",
            Self::CTest => "ctest",
        }
    }

    /// Whether a single name filter is enough to select one test.
    ///
    /// `cargo test -- <name>` matches a substring of the test path and
    /// takes many names. `pytest -k` takes a boolean expression. Jest and
    /// Vitest take one regex in `-t`. `go test -run` takes one regex. This
    /// is the difference between "emit one filter per test" and "emit one
    /// alternation per target", and getting it wrong produces a plan that
    /// silently runs the wrong number of tests.
    pub fn accepts_multiple_filters(&self) -> bool {
        matches!(self, Self::CargoTest)
    }

    /// Whether the name filter is a regex rather than a substring.
    pub fn filter_is_regex(&self) -> bool {
        matches!(self, Self::GoTest | Self::Jest | Self::Vitest)
    }
}

// ============================================================================
// TARGET KIND
// ============================================================================

/// The compilation or collection unit a test belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// `src/**` of a crate: compiled into the library or binary.
    Unit,
    /// `tests/<name>.rs`: one Cargo target per file.
    Integration,
    /// Doc tests harvested from public documentation.
    Doc,
    /// `benches/**`.
    Benchmark,
    /// `examples/**`.
    Example,
    /// A language without a target concept (python module, JS file).
    Module,
}

impl TargetKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Integration => "integration",
            Self::Doc => "doc",
            Self::Benchmark => "benchmark",
            Self::Example => "example",
            Self::Module => "module",
        }
    }

    /// The `cargo test` selector for this target kind, if any.
    pub fn cargo_selector(&self) -> Option<&'static str> {
        match self {
            Self::Unit => Some("--lib"),
            Self::Doc => Some("--doc"),
            Self::Integration => Some("--test"),
            Self::Benchmark => Some("--bench"),
            Self::Example => Some("--example"),
            Self::Module => None,
        }
    }
}

// ============================================================================
// EDGE KIND
// ============================================================================

/// Why a test is attached to a symbol or a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// The test body names a symbol defined in another file.
    DirectSymbol,
    /// The test body names a symbol defined in the test's own file.
    /// Recorded so a change inside a `#[cfg(test)] mod tests` block can
    /// be traced to the tests that live in it.
    LocalHelper,
    /// Two files reference a symbol defined in a third. Used at file
    /// granularity to walk the call graph.
    FileDependency,
    /// The pair appeared together in enough commits.
    CoChange,
}

impl EdgeKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::DirectSymbol => "direct_symbol",
            Self::LocalHelper => "local_helper",
            Self::FileDependency => "file_dependency",
            Self::CoChange => "co_change",
        }
    }
}

// ============================================================================
// TEST ATTRIBUTES
// ============================================================================

/// Decorations that change how a runner treats a test.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestAttributes {
    /// `#[ignore]`, `xit`, `test.skip`, `@pytest.mark.skip`.
    pub ignored: bool,
    /// `#[should_panic]`.
    pub should_panic: bool,
    /// `#[tokio::test]`, `async def test_`.
    pub is_async: bool,
    /// `#[serial]`.
    pub serial: bool,
    /// `#[cfg(target_os = "linux")]` and friends, verbatim and bounded.
    pub cfgs: Vec<String>,
    /// Free-form markers from the attribute block (`slow`, `regression`,
    /// `case1` from `#[case]`), used as extra filter material.
    pub markers: Vec<String>,
    /// Whether a Rust doc-test block is compiled but not run (`ignore`).
    pub compile_only: bool,
}

impl TestAttributes {
    /// How many attribute attributes we are willing to carry.
    pub const MAX_CFGS: usize = 8;
    /// Marker ceiling; see [`TestAttributes::MAX_CFGS`].
    pub const MAX_MARKERS: usize = 16;
    /// Byte ceiling for a single cfg or marker string.
    pub const MAX_TOKEN_BYTES: usize = 128;

    pub fn has_cfg(&self, needle: &str) -> bool {
        self.cfgs.iter().any(|c| c == needle)
    }

    pub fn has_marker(&self, needle: &str) -> bool {
        self.markers.iter().any(|m| m == needle)
    }

    fn push_cfg(&mut self, value: String) {
        if self.cfgs.len() >= Self::MAX_CFGS {
            return;
        }
        let v = truncate_string(value, Self::MAX_TOKEN_BYTES);
        if !v.is_empty() && !self.cfgs.contains(&v) {
            self.cfgs.push(v);
        }
    }

    fn push_marker(&mut self, value: String) {
        if self.markers.len() >= Self::MAX_MARKERS {
            return;
        }
        let v = truncate_string(value, Self::MAX_TOKEN_BYTES);
        if !v.is_empty() && !self.markers.contains(&v) {
            self.markers.push(v);
        }
    }

    pub fn render(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if self.ignored {
            parts.push("ignored");
        }
        if self.should_panic {
            parts.push("should_panic");
        }
        if self.is_async {
            parts.push("async");
        }
        if self.serial {
            parts.push("serial");
        }
        if self.compile_only {
            parts.push("compile_only");
        }
        for c in &self.cfgs {
            parts.push(c);
        }
        if parts.is_empty() {
            "none".to_string()
        } else {
            parts.join(",")
        }
    }
}

// ============================================================================
// TEST TARGET
// ============================================================================

/// A compilation or collection unit. The unit a plan step runs against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestTarget {
    /// Runner-visible name: the Cargo target name, the pytest node root,
    /// the JS file stem, or the Go package directory.
    pub name: String,
    pub kind: TargetKind,
    pub harness: TestHarness,
    /// False when `harness` is a language convention rather than
    /// something the tree proved. Only the JavaScript runners can be
    /// unproven, and a plan built on an unproven harness says so instead
    /// of asserting it.
    pub harness_detected: bool,
    /// The owning package, when the tree has one (`[package].name`).
    /// Only Cargo needs it, but it is recorded for every target so a
    /// rendered plan never has to re-read a manifest to be readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// Workspace-relative directory that owns this target.
    pub root: String,
}

impl TestTarget {
    /// Stable key used as the graph's map key. Includes the harness and
    /// kind so a python module and a Cargo target with the same stem in
    /// the same directory do not collide.
    pub fn key(&self) -> String {
        format!(
            "{}:{}:{}",
            self.harness.label(),
            self.kind.label(),
            self.name
        )
    }

    pub fn render(&self) -> String {
        match &self.package {
            Some(p) => format!(
                "{} [{}] {}",
                self.kind.label(),
                self.harness.label(),
                format_args!("{p}:{}", self.name)
            ),
            None => format!(
                "{} [{}] {}",
                self.kind.label(),
                self.harness.label(),
                self.name
            ),
        }
    }
}

// ============================================================================
// TEST NODE
// ============================================================================

/// One test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestNode {
    /// Content-derived id: stable across rebuilds while the test stays in
    /// place. See the module header, design point 10.
    pub id: u64,
    /// Short name as written (`test_foo`, `TestBar`, `it('works')`).
    pub name: String,
    /// Name qualified by its enclosing modules, joiner depends on
    /// language. This is what a runner matches against.
    pub qualified_name: String,
    pub kind: TestKind,
    pub file_path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub harness: TestHarness,
    pub attributes: TestAttributes,
    /// Production symbols the body names, resolved against the tree and
    /// sorted. Symbols defined in this test's own file are NOT here; they
    /// are in `helpers`.
    pub symbols: Vec<String>,
    /// Symbols defined in this test's own file and named by its body.
    pub helpers: Vec<String>,
}

impl TestNode {
    /// The string a runner matches on.
    pub fn filter(&self) -> &str {
        &self.qualified_name
    }

    /// True when the test is skipped unless explicitly requested.
    pub fn is_skipped_by_default(&self) -> bool {
        self.attributes.ignored || !self.kind.is_runnable_by_default()
    }

    /// A name that is safe to paste into a shell as a single argument.
    /// Returns `None` when the name contains a control character, which
    /// no runner would accept and no plan should emit.
    pub fn shell_safe_filter(&self) -> Option<&str> {
        if self.filter().chars().any(char::is_control) {
            return None;
        }
        Some(self.filter())
    }

    pub fn render(&self) -> String {
        format!(
            "{} {} @ {}:{}-{} [{}]{}",
            self.kind.label(),
            self.qualified_name,
            self.file_path,
            self.start_line,
            self.end_line,
            self.harness.label(),
            if self.attributes.ignored {
                " (ignored)"
            } else {
                ""
            },
        )
    }
}

// ============================================================================
// TEST EDGE
// ============================================================================

/// A resolved link between a test and the code it exercises.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TestEdge {
    pub test_id: u64,
    pub test_file: String,
    pub symbol: String,
    pub target_file: String,
    pub kind: EdgeKind,
}

impl TestEdge {
    pub fn render(&self) -> String {
        format!(
            "{} {} -> {} ({})",
            self.test_file,
            self.symbol,
            self.target_file,
            self.kind.label()
        )
    }
}

// ============================================================================
// FILE SCAN
// ============================================================================

/// Everything one source file contributes. This is the unit of
/// incremental refresh: a file whose digest is unchanged reuses its scan
/// verbatim, which is where the cost of a refresh actually lives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileScan {
    pub path: String,
    /// SHA-256 of the exact bytes read, domain-separated.
    pub digest: String,
    pub language: Language,
    pub harness: TestHarness,
    /// False when the harness is the language convention rather than
    /// something the tree proved (JS without a config file). A plan built
    /// on such a target carries the assumption to the user.
    pub harness_detected: bool,
    /// Owning crate directory (Cargo) or empty. Part of the reuse key,
    /// because a moved file can change its target without changing bytes.
    pub crate_key: String,
    pub target: TestTarget,
    /// Enclosing module path, as written.
    pub module_path: String,
    /// Whether this file is a test source by repository convention
    /// (`tests/`, `*_test.py`, `*.test.ts`, `*_test.go`, ...). A file
    /// with `#[test]` functions but a production name is still recorded;
    /// the flag only drives how a change to it is treated.
    pub is_test_source: bool,
    /// Symbols this file defines, sorted.
    pub definitions: Vec<String>,
    /// Files whose symbols this file names, sorted. The file-level call
    /// graph; recomputed by `resolve` and verified by the content hash.
    pub dependencies: Vec<String>,
    pub tests: Vec<TestNode>,
    /// True when at least one body in this file could not be bounded
    /// (unbalanced braces, an unterminated signature). Surfaced as a
    /// build statistic and never silently absorbed, because it means the
    /// file's test boundaries are guesses.
    pub unbalanced: bool,
    // ---- transient, never persisted -----------------------------------
    //
    // These two carry the raw identifier tokens a file and its test
    // bodies contain. They exist only between extraction and `resolve`,
    // which turns them into the resolved `symbols` / `helpers` /
    // `dependencies` above. Persisting them would store every local
    // variable name in the repository in order to recompute, on load, a
    // cross-file index that is already correct in the snapshot. The
    // content hash covers the resolved form, so a tampered snapshot is
    // still caught.
    #[serde(skip)]
    pub(crate) tokens: Vec<String>,
    #[serde(skip)]
    pub(crate) test_tokens: BTreeMap<u64, Vec<String>>,
}

impl FileScan {
    pub fn test_count(&self) -> usize {
        self.tests.len()
    }
}

// ============================================================================
// CONFIG
// ============================================================================

/// Build knobs. Every ceiling has a hard counterpart, so a caller cannot
/// ask for a structure larger than the module is able to defend against.
#[derive(Debug, Clone)]
pub struct TestGraphConfig {
    pub max_tests: usize,
    pub max_files: usize,
    pub max_edges: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_concurrent_reads: usize,
    pub extra_skip_dirs: Vec<String>,
    /// The mission this graph is bound to. `None` = unbound.
    pub mission_hash: Option<String>,
}

impl Default for TestGraphConfig {
    fn default() -> Self {
        Self {
            max_tests: DEFAULT_MAX_TESTS,
            max_files: DEFAULT_MAX_FILES,
            max_edges: DEFAULT_MAX_EDGES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            max_concurrent_reads: DEFAULT_MAX_CONCURRENT_READS,
            extra_skip_dirs: Vec::new(),
            mission_hash: None,
        }
    }
}

impl TestGraphConfig {
    pub fn with_mission(mut self, hash: impl Into<String>) -> Self {
        self.mission_hash = Some(truncate_string(hash.into(), MAX_MISSION_HASH_BYTES));
        self
    }

    pub fn with_max_tests(mut self, n: usize) -> Self {
        self.max_tests = n;
        self
    }

    pub fn with_max_files(mut self, n: usize) -> Self {
        self.max_files = n;
        self
    }

    pub fn with_max_edges(mut self, n: usize) -> Self {
        self.max_edges = n;
        self
    }

    pub fn with_max_total_bytes(mut self, n: u64) -> Self {
        self.max_total_bytes = n;
        self
    }

    pub fn with_skip_dir(mut self, d: impl Into<String>) -> Self {
        self.extra_skip_dirs.push(d.into());
        self
    }

    pub fn validate(&self) -> Result<()> {
        check_range("max_tests", self.max_tests, 1, HARD_MAX_TESTS)?;
        check_range("max_files", self.max_files, 1, HARD_MAX_FILES)?;
        check_range("max_edges", self.max_edges, 1, HARD_MAX_EDGES)?;
        check_range_u64(
            "max_file_bytes",
            self.max_file_bytes,
            1,
            HARD_MAX_FILE_BYTES,
        )?;
        check_range_u64(
            "max_total_bytes",
            self.max_total_bytes,
            1,
            HARD_MAX_TOTAL_BYTES,
        )?;
        check_range(
            "max_concurrent_reads",
            self.max_concurrent_reads,
            1,
            HARD_MAX_CONCURRENT_READS,
        )?;
        if let Some(m) = &self.mission_hash {
            if m.trim().is_empty() {
                return Err(anyhow!("mission_hash must be non-empty if set"));
            }
            if m.chars().any(char::is_control) {
                return Err(anyhow!("mission_hash contains control characters"));
            }
        }
        for d in &self.extra_skip_dirs {
            if d.is_empty() || d.contains('/') || d.contains('\\') || d.starts_with('.') {
                return Err(anyhow!("extra_skip_dirs entry is not a bare name: {d:?}"));
            }
        }
        Ok(())
    }

    pub fn clamped(mut self) -> Self {
        self.max_tests = self.max_tests.clamp(1, HARD_MAX_TESTS);
        self.max_files = self.max_files.clamp(1, HARD_MAX_FILES);
        self.max_edges = self.max_edges.clamp(1, HARD_MAX_EDGES);
        self.max_file_bytes = self.max_file_bytes.clamp(1, HARD_MAX_FILE_BYTES);
        self.max_total_bytes = self.max_total_bytes.clamp(1, HARD_MAX_TOTAL_BYTES);
        self.max_concurrent_reads = self
            .max_concurrent_reads
            .clamp(1, HARD_MAX_CONCURRENT_READS);
        self
    }

    fn should_skip_dir(&self, name: &str) -> bool {
        if SKIP_DIRS.contains(&name) {
            return true;
        }
        if self.extra_skip_dirs.iter().any(|d| d == name) {
            return true;
        }
        if name.starts_with('.') {
            if name == ".github" {
                return false;
            }
            return true;
        }
        false
    }
}

fn check_range(what: &str, value: usize, lo: usize, hi: usize) -> Result<()> {
    if value < lo || value > hi {
        return Err(anyhow!(
            "{what} out of range: {value} (allowed {lo}..={hi})"
        ));
    }
    Ok(())
}

fn check_range_u64(what: &str, value: u64, lo: u64, hi: u64) -> Result<()> {
    if value < lo || value > hi {
        return Err(anyhow!(
            "{what} out of range: {value} (allowed {lo}..={hi})"
        ));
    }
    Ok(())
}

// ============================================================================
// STATS
// ============================================================================

/// What the build saw, including what it refused to look at. Every counter
/// saturates; a number that cannot be represented stops growing rather
/// than wrapping into a small lie.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TestGraphStats {
    pub files_scanned: u64,
    pub files_reused: u64,
    pub files_skipped_size: u64,
    pub files_skipped_binary: u64,
    pub files_skipped_budget: u64,
    pub files_unsupported: u64,
    pub files_failed: u64,
    pub files_unbalanced: u64,
    pub tests_extracted: u64,
    pub edges_resolved: u64,
    pub edges_dropped: u64,
    pub dependencies_dropped: u64,
    pub by_kind: BTreeMap<String, u64>,
    pub by_harness: BTreeMap<String, u64>,
    pub by_target_kind: BTreeMap<String, u64>,
}

impl TestGraphStats {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "test graph: {} file(s) scanned, {} reused, {} test(s), {} edge(s)\n",
            self.files_scanned, self.files_reused, self.tests_extracted, self.edges_resolved,
        ));
        out.push_str(&format!(
            "  skipped: {} size, {} binary, {} budget, {} unsupported, {} failed, {} unbalanced\n",
            self.files_skipped_size,
            self.files_skipped_binary,
            self.files_skipped_budget,
            self.files_unsupported,
            self.files_failed,
            self.files_unbalanced,
        ));
        out.push_str(&format!(
            "  dropped: {} edge(s), {} dependency edge(s)\n",
            self.edges_dropped, self.dependencies_dropped
        ));
        for (label, map) in [
            ("kind", &self.by_kind),
            ("harness", &self.by_harness),
            ("target", &self.by_target_kind),
        ] {
            if map.is_empty() {
                continue;
            }
            out.push_str(&format!("  by {label}:\n"));
            for (k, n) in map {
                out.push_str(&format!("    {k}: {n}\n"));
            }
        }
        out
    }
}

// ============================================================================
// STALENESS
// ============================================================================

/// How far a persisted graph has drifted from the tree it describes.
///
/// This is the D11 "stale invalidation" question asked honestly: not
/// "has anything changed" but "which files, in which direction". A
/// deleted file is the case a naive mtime cache gets wrong.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StalenessReport {
    /// Files on disk that the graph has never seen.
    pub added: Vec<String>,
    /// Files whose digest changed.
    pub modified: Vec<String>,
    /// Files the graph knows that are gone.
    pub deleted: Vec<String>,
    /// Files whose digest matched.
    pub unchanged: usize,
    /// Whether the walk was cut short by a ceiling, in which case
    /// `unchanged` is a lower bound and the report is not conclusive.
    pub truncated: bool,
}

impl StalenessReport {
    /// Whether the graph must be refreshed before it can answer.
    pub fn is_stale(&self) -> bool {
        !self.added.is_empty() || !self.modified.is_empty() || !self.deleted.is_empty()
    }

    pub fn changed_count(&self) -> usize {
        self.added
            .len()
            .saturating_add(self.modified.len())
            .saturating_add(self.deleted.len())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "staleness: {} added, {} modified, {} deleted, {} unchanged{}\n",
            self.added.len(),
            self.modified.len(),
            self.deleted.len(),
            self.unchanged,
            if self.truncated { ", truncated" } else { "" },
        ));
        for (label, list) in [
            ("+", &self.added),
            ("~", &self.modified),
            ("-", &self.deleted),
        ] {
            for p in list {
                out.push_str(&format!("  {label} {p}\n"));
            }
        }
        out
    }
}

// ============================================================================
// MASKING
// ============================================================================
//
// The lexer. It rewrites a file so that every byte inside a comment or a
// string literal body becomes a space, keeping byte offsets and line
// structure intact. Everything downstream reads masked text; the raw text
// survives only for the doc-test fence scanner, which needs the literal
// fence characters that masking would have eaten.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MaskLang {
    Rust,
    Python,
    Js,
    Go,
}

impl MaskLang {
    fn of(language: Language) -> Option<Self> {
        match language {
            Language::Rust => Some(Self::Rust),
            Language::Python => Some(Self::Python),
            Language::TypeScript | Language::JavaScript => Some(Self::Js),
            Language::Go => Some(Self::Go),
            Language::Java
            | Language::Kotlin
            | Language::Swift
            | Language::CSharp
            | Language::C
            | Language::Cpp
            | Language::Ruby
            | Language::Php
            | Language::Shell
            | Language::Markdown
            | Language::Toml
            | Language::Yaml
            | Language::Json
            | Language::Xml
            | Language::Html
            | Language::Css
            | Language::Sql
            | Language::Dockerfile
            | Language::Makefile
            | Language::Other => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lex {
    Normal,
    BlockComment {
        depth: u32,
    },
    Quoted {
        quote: u8,
        raw: bool,
        hashes: u8,
        triple: bool,
    },
}

/// Result of trying to open a string literal at a byte offset.
struct StringOpen {
    /// Bytes consumed by the literal and any prefix (quotes included).
    prefix_len: usize,
    quote: u8,
    raw: bool,
    hashes: u8,
    triple: bool,
}

/// Mask `lines` for `lang`, returning exactly one output line per input
/// line with byte offsets preserved.
fn mask_source(lines: &[&str], lang: MaskLang) -> Vec<String> {
    let text = lines.join("\n");
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    let mut state = Lex::Normal;

    while i < n {
        match state {
            Lex::Normal => {
                let c = bytes[i];
                let line_comment = match lang {
                    MaskLang::Python => c == b'#',
                    MaskLang::Rust | MaskLang::Js | MaskLang::Go => {
                        c == b'/' && i.saturating_add(1) < n && bytes[i + 1] == b'/'
                    }
                };
                if line_comment {
                    while i < n && bytes[i] != b'\n' {
                        out[i] = b' ';
                        i = i.saturating_add(1);
                    }
                    continue;
                }
                if c == b'/' && i.saturating_add(1) < n && bytes[i + 1] == b'*' {
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i = i.saturating_add(2);
                    state = Lex::BlockComment { depth: 1 };
                    continue;
                }
                if lang == MaskLang::Rust && c == b'\'' {
                    match rust_char_literal(bytes, i) {
                        Some(len) => {
                            #[allow(clippy::needless_range_loop)]
                            for k in i..i.saturating_add(len) {
                                out[k] = b' ';
                            }
                            i = i.saturating_add(len);
                        }
                        // A lifetime: leave it alone and move on.
                        None => {
                            i = i.saturating_add(1);
                        }
                    }
                    continue;
                }
                if lang == MaskLang::Go && c == b'\'' {
                    match rust_char_literal(bytes, i) {
                        Some(len) => {
                            #[allow(clippy::needless_range_loop)]
                            for k in i..i.saturating_add(len) {
                                out[k] = b' ';
                            }
                            i = i.saturating_add(len);
                        }
                        None => {
                            i = i.saturating_add(1);
                        }
                    }
                    continue;
                }
                if let Some(open) = open_string(bytes, i, lang) {
                    state = Lex::Quoted {
                        quote: open.quote,
                        raw: open.raw,
                        hashes: open.hashes,
                        triple: open.triple,
                    };
                    i = i.saturating_add(open.prefix_len);
                    continue;
                }
                i = i.saturating_add(1);
            }
            Lex::BlockComment { depth } => {
                let c = bytes[i];
                if c == b'/' && i.saturating_add(1) < n && bytes[i + 1] == b'*' {
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i = i.saturating_add(2);
                    state = Lex::BlockComment {
                        depth: depth.saturating_add(1),
                    };
                    continue;
                }
                if c == b'*' && i.saturating_add(1) < n && bytes[i + 1] == b'/' {
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i = i.saturating_add(2);
                    state = match depth.saturating_sub(1) {
                        0 => Lex::Normal,
                        d => Lex::BlockComment { depth: d },
                    };
                    continue;
                }
                if c != b'\n' {
                    out[i] = b' ';
                }
                i = i.saturating_add(1);
            }
            Lex::Quoted {
                quote,
                raw,
                hashes,
                triple,
            } => {
                let c = bytes[i];
                if raw {
                    if c == quote {
                        let mut j = i.saturating_add(1);
                        let mut seen = 0u8;
                        while seen < hashes && j < n && bytes[j] == b'#' {
                            j = j.saturating_add(1);
                            seen = seen.saturating_add(1);
                        }
                        if seen == hashes {
                            #[allow(clippy::needless_range_loop)]
                            for k in i..j {
                                out[k] = b' ';
                            }
                            i = j;
                            state = Lex::Normal;
                            continue;
                        }
                    }
                    if c != b'\n' {
                        out[i] = b' ';
                    }
                    i = i.saturating_add(1);
                    continue;
                }
                if c == b'\\' {
                    out[i] = b' ';
                    if i.saturating_add(1) < n && bytes[i + 1] != b'\n' {
                        out[i + 1] = b' ';
                        i = i.saturating_add(2);
                    } else {
                        i = i.saturating_add(1);
                    }
                    continue;
                }
                if c == quote {
                    if triple {
                        if i.saturating_add(2) < n && bytes[i + 1] == quote && bytes[i + 2] == quote
                        {
                            out[i] = b' ';
                            out[i + 1] = b' ';
                            out[i + 2] = b' ';
                            i = i.saturating_add(3);
                            state = Lex::Normal;
                            continue;
                        }
                    } else {
                        out[i] = b' ';
                        i = i.saturating_add(1);
                        state = Lex::Normal;
                        continue;
                    }
                }
                // A single-line literal that never closed: give the quote
                // back at the newline instead of swallowing the file.
                if c == b'\n' && !triple && quote != b'`' {
                    state = Lex::Normal;
                    continue;
                }
                if c != b'\n' {
                    out[i] = b' ';
                }
                i = i.saturating_add(1);
            }
        }
    }

    let joined = match String::from_utf8(out) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    };
    joined.split('\n').map(ToString::to_string).collect()
}

/// Byte length of a `'…'` char or rune literal at `i`, or `None` when the
/// apostrophe is a Rust lifetime / Go label rather than a literal.
///
/// The two-byte lookahead is the whole algorithm: an escape or a closing
/// quote at `i + 2` means a literal, anything else means punctuation. See
/// the honesty note in the module header for what a pathological input
/// costs.
fn rust_char_literal(bytes: &[u8], i: usize) -> Option<usize> {
    let n = bytes.len();
    if i.saturating_add(1) >= n {
        return None;
    }
    if bytes[i + 1] == b'\\' {
        let mut j = i.saturating_add(2);
        while j < n {
            if bytes[j] == b'\'' {
                return Some(j.saturating_sub(i).saturating_add(1));
            }
            if bytes[j] == b'\n' {
                return None;
            }
            j = j.saturating_add(1);
        }
        return None;
    }
    if i.saturating_add(2) < n && bytes[i + 2] == b'\'' {
        return Some(3);
    }
    None
}

/// Try to open a string literal at byte offset `i`.
fn open_string(bytes: &[u8], i: usize, lang: MaskLang) -> Option<StringOpen> {
    let n = bytes.len();
    if i >= n {
        return None;
    }
    let c = bytes[i];
    match lang {
        MaskLang::Rust => {
            // Raw and byte strings: r"", r#"", br"", cr#"" and so on.
            let mut p = i;
            let mut seen_prefix = 0u8;
            while p < n && seen_prefix < 2 && matches!(bytes[p], b'r' | b'b' | b'c' | b'R' | b'B') {
                seen_prefix = seen_prefix.saturating_add(1);
                p = p.saturating_add(1);
            }
            if seen_prefix > 0 && p < n && bytes[p] == b'"' {
                let hashes = count_hashes(bytes, p.saturating_add(1));
                return Some(StringOpen {
                    prefix_len: (p.saturating_add(1)).saturating_sub(i),
                    quote: b'"',
                    raw: true,
                    hashes,
                    triple: false,
                });
            }
            if c == b'"' {
                return Some(StringOpen {
                    prefix_len: 1,
                    quote: b'"',
                    raw: false,
                    hashes: 0,
                    triple: false,
                });
            }
            None
        }
        MaskLang::Python => {
            let mut p = i;
            while p < n && p.saturating_sub(i) < 3 && is_python_prefix(bytes[p]) {
                p = p.saturating_add(1);
            }
            if p >= n {
                return None;
            }
            let q = bytes[p];
            if q != b'"' && q != b'\'' {
                return None;
            }
            let triple = p.saturating_add(2) < n && bytes[p + 1] == q && bytes[p + 2] == q;
            let len = if triple { 3 } else { 1 };
            let raw = (i..p).any(|k| matches!(bytes[k], b'r' | b'R'));
            Some(StringOpen {
                prefix_len: p.saturating_add(len).saturating_sub(i),
                quote: q,
                raw,
                hashes: 0,
                triple,
            })
        }
        MaskLang::Js => {
            if c == b'"' || c == b'\'' {
                return Some(StringOpen {
                    prefix_len: 1,
                    quote: c,
                    raw: false,
                    hashes: 0,
                    triple: false,
                });
            }
            if c == b'`' {
                return Some(StringOpen {
                    prefix_len: 1,
                    quote: b'`',
                    raw: true,
                    hashes: 0,
                    triple: false,
                });
            }
            None
        }
        MaskLang::Go => {
            if c == b'"' {
                return Some(StringOpen {
                    prefix_len: 1,
                    quote: b'"',
                    raw: false,
                    hashes: 0,
                    triple: false,
                });
            }
            if c == b'`' {
                return Some(StringOpen {
                    prefix_len: 1,
                    quote: b'`',
                    raw: true,
                    hashes: 0,
                    triple: false,
                });
            }
            None
        }
    }
}

fn is_python_prefix(b: u8) -> bool {
    matches!(b, b'r' | b'R' | b'b' | b'B' | b'u' | b'U' | b'f' | b'F')
}

fn count_hashes(bytes: &[u8], from: usize) -> u8 {
    let mut k = 0u8;
    let mut j = from;
    while j < bytes.len() && bytes[j] == b'#' && k < 16 {
        k = k.saturating_add(1);
        j = j.saturating_add(1);
    }
    k
}

/// Cumulative brace depth before each line, length `lines.len() + 1`.
/// `depth[i]` is the depth an item on line `i` starts at. Saturating, so
/// a file with more `}` than `{` cannot underflow into a panic.
fn brace_depths(masked: &[String]) -> Vec<i32> {
    let mut depth = Vec::with_capacity(masked.len().saturating_add(1));
    let mut d: i32 = 0;
    depth.push(d);
    for line in masked {
        let mut delta: i32 = 0;
        for b in line.bytes() {
            if b == b'{' {
                delta = delta.saturating_add(1);
            } else if b == b'}' {
                delta = delta.saturating_sub(1);
            }
        }
        d = d.saturating_add(delta);
        if d < 0 {
            d = 0;
        }
        depth.push(d);
    }
    depth
}

// ============================================================================
// TOKENIZATION
// ============================================================================

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}

fn is_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Split a masked line into identifier tokens.
///
/// One-character tokens are dropped. They are locals and lifetimes in
/// essentially every body, and admitting them would triple the token
/// count to chase a definition named `T`. Every dropped token is a local
/// by construction: a one-character exported name is not a thing.
fn tokenize_identifiers(line: &str, out: &mut Vec<String>, cap: usize) {
    if out.len() >= cap {
        return;
    }
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_ident_start(bytes[i]) {
            let start = i;
            i = i.saturating_add(1);
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i = i.saturating_add(1);
            }
            let len = i.saturating_sub(start);
            if len >= 2 {
                if let Ok(tok) = std::str::from_utf8(&bytes[start..i]) {
                    if out.len() < cap {
                        out.push(tok.to_string());
                    }
                }
            }
        } else {
            i = i.saturating_add(1);
        }
    }
}

fn is_noise(token: &str) -> bool {
    RUST_NOISE.contains(&token) || COMMON_NOISE.contains(&token)
}

// ============================================================================
// RAW-TEXT HELPERS
// ============================================================================

/// The first quoted string on a raw line, unescaped where cheap.
///
/// Used for JavaScript and Go, where the interesting name lives inside a
/// string literal that masking (correctly) blanked out.
fn first_string_literal(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if c != b'"' && c != b'\'' && c != b'`' {
            i = i.saturating_add(1);
            continue;
        }
        let quote = c;
        let mut j = i.saturating_add(1);
        let mut buf = String::new();
        let mut closed = false;
        while j < bytes.len() {
            let b = bytes[j];
            if b == b'\\' && j.saturating_add(1) < bytes.len() {
                buf.push(unescape_byte(bytes[j + 1]));
                j = j.saturating_add(2);
                continue;
            }
            if b == quote {
                closed = true;
                break;
            }
            if b == b'\n' && quote != b'`' {
                break;
            }
            if let Ok(ch) = std::str::from_utf8(&bytes[j..j.saturating_add(1)]) {
                buf.push_str(ch);
            }
            j = j.saturating_add(1);
        }
        if closed && !buf.is_empty() {
            return Some(truncate_string(buf, MAX_TEST_NAME_BYTES));
        }
        i = if closed {
            j.saturating_add(1)
        } else {
            i.saturating_add(1)
        };
    }
    None
}

/// Decode the byte after a backslash. Unknown escapes decode to
/// themselves, which is what every reader in this crate wants: the
/// output is a human-facing test name, not a security boundary.
fn unescape_byte(b: u8) -> char {
    match b {
        b'n' => '\n',
        b't' => '\t',
        b'r' => '\r',
        b'0' => '\0',
        other => char::from(other),
    }
}

// ============================================================================
// EXTRACTION RESULT
// ============================================================================

/// What one language pass produced for one file.
struct ExtractedFile {
    tests: Vec<TestNode>,
    definitions: Vec<String>,
    module_path: String,
    /// True when a brace-matching or indentation pass could not find the
    /// end of at least one body. Reported, never silently absorbed.
    unbalanced: bool,
}

impl ExtractedFile {
    fn empty() -> Self {
        Self {
            tests: Vec::new(),
            definitions: Vec::new(),
            module_path: String::new(),
            unbalanced: false,
        }
    }
}

/// Whether a file is a test source by repository convention. This is a
/// filename-and-location rule, stated once so every language agrees.
fn is_test_source(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    let name = segments.last().copied().unwrap_or("");
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let stem = name.split('.').next().unwrap_or("");
    let dirs = &segments[..segments.len().saturating_sub(1)];

    let in_test_dir = dirs.iter().any(|d| {
        matches!(
            *d,
            "tests" | "test" | "__tests__" | "spec" | "benches" | "e2e"
        )
    });

    match ext {
        "rs" => in_test_dir,
        "py" | "pyi" => stem.starts_with("test_") || stem.ends_with("_test") || in_test_dir,
        "go" => stem.ends_with("_test"),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => {
            name.contains(".test.") || name.contains(".spec.") || in_test_dir
        }
        "c" | "cc" | "cpp" | "cxx" | "h" | "hpp" => in_test_dir,
        _ => false,
    }
}

// ============================================================================
// RUST EXTRACTION
// ============================================================================

/// One enclosing scope frame.
///
/// `col` is the field the language's scope rule keys on, and its unit is
/// therefore language-specific: an indentation column for Rust and Python,
/// a brace depth for JavaScript. Both are "the position at which this
/// frame was opened", which is all the pop condition needs.
#[derive(Debug, Clone)]
struct ModFrame {
    col: usize,
    name: String,
    test_scope: bool,
}

/// Split a masked attribute buffer into individual `#[..]` bodies.
fn split_attributes(buf: &str) -> Vec<String> {
    let bytes = buf.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'#' {
            i = i.saturating_add(1);
            continue;
        }
        let mut j = i.saturating_add(1);
        if j < bytes.len() && bytes[j] == b'!' {
            j = j.saturating_add(1);
        }
        if j >= bytes.len() || bytes[j] != b'[' {
            i = i.saturating_add(1);
            continue;
        }
        let mut depth: i32 = 0;
        let mut k = j;
        while k < bytes.len() {
            match bytes[k] {
                b'[' => depth = depth.saturating_add(1),
                b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            k = k.saturating_add(1);
        }
        if k >= bytes.len() {
            break;
        }
        let inner = buf.get(j.saturating_add(1)..k).unwrap_or("");
        let trimmed = inner.trim();
        if !trimmed.is_empty() {
            out.push(truncate_string(trimmed.to_string(), MAX_ATTRIBUTES_BYTES));
        }
        i = k.saturating_add(1);
    }
    out
}

/// The last `::` segment of an attribute path, lowercased for matching.
fn attr_last_segment(attr: &str) -> String {
    let head = attr
        .split('(')
        .next()
        .unwrap_or(attr)
        .split('=')
        .next()
        .unwrap_or(attr)
        .trim()
        .trim_end_matches('!');
    head.rsplit("::")
        .next()
        .unwrap_or(head)
        .trim()
        .to_ascii_lowercase()
}

/// The full attribute path, lowercased.
fn attr_full_path(attr: &str) -> String {
    attr.split('(')
        .next()
        .unwrap_or(attr)
        .split('=')
        .next()
        .unwrap_or(attr)
        .trim()
        .trim_end_matches('!')
        .to_ascii_lowercase()
}

/// Whether a `cfg(...)` / `cfg_attr(...)` attribute mentions `test`.
fn attr_is_cfg_test(attr: &str) -> bool {
    let path = attr_full_path(attr);
    if path != "cfg" && path != "cfg_attr" {
        return false;
    }
    let inner_start = match attr.find('(') {
        Some(i) => i.saturating_add(1),
        None => return false,
    };
    let inner = attr
        .get(inner_start..)
        .unwrap_or("")
        .trim_end_matches(']')
        .trim_end_matches(')');
    inner
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|t| t == "test")
}

/// Split `cfg(a, b = "c", all(d))` into bare tokens. String bodies were
/// masked, so `b = "c"` contributes `b`. That is the useful half.
fn cfg_tokens(attr: &str) -> Vec<String> {
    let inner_start = match attr.find('(') {
        Some(i) => i.saturating_add(1),
        None => return Vec::new(),
    };
    let inner = attr
        .get(inner_start..)
        .unwrap_or("")
        .trim_end_matches(']')
        .trim_end_matches(')');
    inner
        .split(',')
        .filter_map(|part| {
            let head = part.split('=').next().unwrap_or(part).trim();
            if head.is_empty() || !head.chars().all(|c| c.is_alphanumeric() || c == '_') {
                return None;
            }
            Some(head.to_string())
        })
        .take(TestAttributes::MAX_CFGS.saturating_mul(4))
        .collect()
}

/// What an attribute block says about the item below it.
#[derive(Debug, Clone, Default)]
struct RustAttrs {
    is_test: bool,
    kind: Option<TestKind>,
    attributes: TestAttributes,
}

fn classify_rust_attrs(buf: &str) -> RustAttrs {
    let mut out = RustAttrs::default();
    for attr in split_attributes(buf) {
        let last = attr_last_segment(&attr);
        let full = attr_full_path(&attr);
        match last.as_str() {
            "test" => {
                // `#[test]`, `#[tokio::test]`, `#[test_case::test]` and
                // `#[wasm_bindgen_test]`'s sibling all end in `test`.
                // `#[test_case(...)]` is a generator, not a test, and is
                // matched below before this arm can see it.
                if full == "test" || full.ends_with("::test") {
                    out.is_test = true;
                    if full.starts_with("tokio::") {
                        out.attributes.is_async = true;
                    }
                }
            }
            "test_case" | "rstest" | "wasm_bindgen_test" => {
                let has_args = attr.contains('(');
                if last == "wasm_bindgen_test" {
                    out.is_test = true;
                } else if last == "rstest" {
                    out.is_test = true;
                    if has_args {
                        out.attributes.markers.push("case".to_string());
                    }
                }
            }
            "ignore" => out.attributes.ignored = true,
            "should_panic" => out.attributes.should_panic = true,
            "serial" => out.attributes.serial = true,
            "bench" => out.kind = Some(TestKind::Benchmark),
            "cfg" | "cfg_attr" => {
                for t in cfg_tokens(&attr) {
                    if t == "test" || t == "mutation" || t.starts_with("target_") || t == "feature"
                    {
                        out.attributes.push_cfg(t);
                    }
                }
            }
            _ => {}
        }
        if attr_is_cfg_test(&attr) {
            out.attributes.push_cfg("test".to_string());
        }
    }
    if out.attributes.markers.len() > TestAttributes::MAX_MARKERS {
        out.attributes.markers.truncate(TestAttributes::MAX_MARKERS);
    }
    out
}

fn attrs_declare_test_module(buf: &str) -> bool {
    split_attributes(buf).iter().any(|a| attr_is_cfg_test(a))
}

/// Strip leading modifiers from a Rust item line and return the `fn`
/// name, if the line declares a free or inherent function.
fn parse_rust_fn_name(trimmed: &str) -> Option<String> {
    let mut rest = trimmed;
    loop {
        let t = rest.trim_start();
        if t.is_empty() {
            return None;
        }
        if let Some(r) = t.strip_prefix("pub ") {
            rest = r;
            continue;
        }
        if t.starts_with("pub(") {
            {
                let i = t.find(')')?;
                rest = t.get(i.saturating_add(1)..).unwrap_or("");
                continue;
            }
        }
        if let Some(r) = t.strip_prefix("const ") {
            rest = r;
            continue;
        }
        if let Some(r) = t.strip_prefix("async ") {
            rest = r;
            continue;
        }
        if let Some(r) = t.strip_prefix("unsafe ") {
            rest = r;
            continue;
        }
        if let Some(r) = t.strip_prefix("extern ") {
            let e = r.trim_start();
            if let Some(q) = e.strip_prefix("\"C\"") {
                rest = q;
                continue;
            }
        }
        rest = t;
        break;
    }
    let r = rest.strip_prefix("fn ")?;
    let name: String = r
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// Parse a `mod` declaration. Returns `(name, opens_block, test_scope)`.
fn parse_mod_decl(trimmed: &str, attrs: &str) -> Option<(String, bool, bool)> {
    let t = trimmed;
    let rest = if let Some(r) = t.strip_prefix("pub ") {
        r
    } else if t.starts_with("pub(") {
        let idx = t.find(" mod ")?;
        t.get(idx.saturating_add(5)..)?
    } else if let Some(r) = t.strip_prefix("unsafe ") {
        r
    } else if let Some(r) = t.strip_prefix("pub mod ") {
        r
    } else {
        t
    };
    let r = rest.strip_prefix("mod ")?;
    let name: String = r
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        return None;
    }
    let opens = r.contains('{');
    let test_scope = opens && attrs_declare_test_module(attrs);
    Some((name, opens, test_scope))
}

/// Definitions for non-`fn` Rust items: `struct`, `enum`, `trait`,
/// `type`, `const`, `static`, `macro_rules!`, and the type named by an
/// `impl`.
fn parse_rust_item_name(trimmed: &str) -> Option<String> {
    let t = trimmed.trim_start_matches("pub ").trim_start();
    for kw in ["struct ", "enum ", "trait ", "union "] {
        if let Some(r) = t.strip_prefix(kw) {
            let name: String = r
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            return if name.is_empty() { None } else { Some(name) };
        }
    }
    if let Some(r) = t.strip_prefix("type ") {
        let name: String = r
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        return if name.is_empty() { None } else { Some(name) };
    }
    for kw in ["const ", "static "] {
        if let Some(r) = t.strip_prefix(kw) {
            let r = r.trim_start_matches("mut ");
            let name: String = r
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            return if name.is_empty() { None } else { Some(name) };
        }
    }
    if let Some(r) = t.strip_prefix("macro_rules! ") {
        let name: String = r
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        return if name.is_empty() { None } else { Some(name) };
    }
    if let Some(r) = t.strip_prefix("impl") {
        // `impl Foo`, `impl<T> Foo`, `impl Foo for Bar`, `impl dyn Foo`.
        let r = r.trim_start();
        let r = match r.split_once('<') {
            Some((head, _)) => head.trim_start(),
            None => r,
        };
        let r = r.trim_start();
        if r.starts_with("dyn ") || r.starts_with('!') {
            return None;
        }
        let r = r.trim_start_matches("unsafe ");
        let r = r.trim_start_matches("impl");
        let name: String = r
            .chars()
            .skip_while(|c| c.is_whitespace())
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        return if name.is_empty() { None } else { Some(name) };
    }
    None
}

/// The macro block a `fn` sits inside, if any. Used to tell a proptest
/// case from a unit test without a parser.
fn enclosing_macro(masked: &[String], depths: &[i32], fn_line: usize) -> Option<&'static str> {
    let fn_depth = depths.get(fn_line).copied().unwrap_or(0);
    let low = fn_line.saturating_sub(MAX_MACRO_LOOKBACK_LINES);
    let mut k = fn_line;
    while k > low {
        k = k.saturating_sub(1);
        let d = depths.get(k).copied().unwrap_or(0);
        if d.saturating_add(1) != fn_depth {
            continue;
        }
        let Some(raw_line) = masked.get(k) else {
            continue;
        };
        let t = raw_line.trim_start();
        if t.starts_with("proptest!") || t.starts_with("quickcheck!") {
            return Some("property");
        }
        if t.starts_with("fuzz_target!") || t.starts_with("libfuzzer_sys") {
            return Some("fuzz");
        }
        if t.starts_with("criterion_group!") || t.starts_with("criterion_main!") {
            return Some("benchmark");
        }
    }
    None
}

/// End of a brace-delimited block starting on or after `start`.
/// Returns `(line_index, balanced)`.
fn find_block_end(masked: &[String], depths: &[i32], start: usize) -> (usize, bool) {
    if masked.is_empty() {
        return (0, false);
    }
    let last = masked.len().saturating_sub(1);
    let mut open: Option<(usize, usize)> = None;
    for i in start..masked.len() {
        if let Some(pos) = masked[i].find('{') {
            open = Some((i, pos));
            break;
        }
        // A signature can span lines; keep looking, but do not run past a
        // line that clearly starts a new item.
        let t = masked[i].trim_start();
        if t.starts_with("fn ") && open.is_none() && i > start {
            let next = masked.get(i.saturating_add(1)).map(|l| l.trim_start());
            if let Some(n) = next {
                if n.starts_with("fn ") || n.is_empty() {
                    break;
                }
            }
        }
    }
    let Some((ol, oc)) = open else {
        return (start.saturating_add(1).min(last), false);
    };
    let base = depths.get(ol).copied().unwrap_or(0).max(0);
    let mut d = base;
    let mut seen_open = false;
    for (li, _item) in masked.iter().enumerate().skip(ol) {
        let bytes = masked[li].as_bytes();
        let from = if li == ol { oc } else { 0 };
        let mut k = from;
        while k < bytes.len() {
            match bytes[k] {
                b'{' => {
                    d = d.saturating_add(1);
                    seen_open = true;
                }
                b'}' => {
                    d = d.saturating_sub(1);
                    if seen_open && d <= base {
                        return (li, true);
                    }
                }
                _ => {}
            }
            k = k.saturating_add(1);
        }
    }
    (last, false)
}

fn render_module_path(modules: &[ModFrame]) -> String {
    if modules.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = modules.iter().map(|m| m.name.as_str()).collect();
    truncate_string(parts.join("::"), MAX_MODULE_PATH_BYTES)
}

/// Info-string tokens that mean "this code block is not Rust", so rustdoc
/// never sees it as a doc test.
const DOC_NON_RUST_TOKENS: &[&str] = &[
    "text",
    "plaintext",
    "txt",
    "toml",
    "json",
    "json5",
    "yaml",
    "yml",
    "xml",
    "bash",
    "sh",
    "shell",
    "zsh",
    "console",
    "shell-session",
    "python",
    "py",
    "javascript",
    "js",
    "jsx",
    "typescript",
    "ts",
    "tsx",
    "html",
    "css",
    "scss",
    "sql",
    "ini",
    "cfg",
    "dot",
    "mermaid",
    "latex",
    "diff",
    "env",
    "properties",
    "svg",
    "rust-regex",
    "sqlx",
];

/// First token of a doc fence that makes it a Rust doc test.
fn doc_fence_is_rust(info: &str) -> bool {
    let first = info
        .split(|c: char| c.is_whitespace() || c == ',')
        .find(|t| !t.is_empty())
        .unwrap_or("")
        .to_ascii_lowercase();
    if first.is_empty() {
        return true;
    }
    if DOC_NON_RUST_TOKENS.contains(&first.as_str()) {
        return false;
    }
    matches!(
        first.as_str(),
        "rust"
            | "no_run"
            | "compile_fail"
            | "should_panic"
            | "ignore"
            | "standalone_crate"
            | "custom"
    ) || first.starts_with("edition20")
}

/// Doc tests are harvested from raw lines, because the fence characters
/// are exactly what masking removes.
fn extract_rust_doctests(
    rel: &str,
    raw: &[&str],
    target: &TestTarget,
    module_path: &str,
    out: &mut Vec<TestNode>,
) {
    if target.kind != TargetKind::Unit {
        return;
    }
    let mut in_fence = false;
    let mut fence_info = String::new();
    let mut fence_start = 0usize;
    for (i, line) in raw.iter().enumerate() {
        let t = line.trim_start();
        let is_doc = t.starts_with("///") || t.starts_with("//!");
        if !is_doc {
            if in_fence {
                in_fence = false;
            }
            continue;
        }
        let body = t.trim_start_matches('/').trim();
        #[allow(clippy::if_same_then_else)]
        let fence = if body.starts_with("```") {
            Some((3usize, body))
        } else if body.starts_with("~~~") {
            Some((3usize, body))
        } else {
            None
        };
        let Some((_ticks, info_line)) = fence else {
            continue;
        };
        if !in_fence {
            let info = info_line
                .trim_start_matches('`')
                .trim_start_matches('~')
                .trim();
            if doc_fence_is_rust(info) {
                in_fence = true;
                fence_info = truncate_string(info.to_string(), MAX_ATTRIBUTES_BYTES);
                fence_start = i;
            }
            continue;
        }
        // Closing fence.
        in_fence = false;
        let line_no = u32::try_from(fence_start.saturating_add(1)).unwrap_or(u32::MAX);
        let end_no = u32::try_from(i.saturating_add(1)).unwrap_or(u32::MAX);
        let name = format!("{rel} - line {line_no}");
        let qualified = if module_path.is_empty() {
            name.clone()
        } else {
            format!("{module_path}::{name}")
        };
        let mut attributes = TestAttributes {
            compile_only: fence_info
                .split(|c: char| c.is_whitespace() || c == ',')
                .any(|t| t == "ignore"),
            ..TestAttributes::default()
        };
        for token in fence_info.split(|c: char| c.is_whitespace() || c == ',') {
            if DOC_NON_RUST_TOKENS.contains(&token) {
                continue;
            }
            if !token.is_empty() {
                attributes.push_marker(token.to_string());
            }
        }
        out.push(TestNode {
            id: test_id(rel, &qualified, line_no),
            name,
            qualified_name: truncate_string(qualified, MAX_TEST_NAME_BYTES),
            kind: TestKind::Doc,
            file_path: rel.to_string(),
            start_line: line_no,
            end_line: end_no,
            harness: TestHarness::CargoTest,
            attributes,
            symbols: Vec::new(),
            helpers: Vec::new(),
        });
    }
}

fn extract_rust(
    rel: &str,
    masked: &[String],
    raw: &[&str],
    depths: &[i32],
    target: &TestTarget,
    is_test_file: bool,
) -> ExtractedFile {
    let mut out = ExtractedFile::empty();
    let mut modules: Vec<ModFrame> = Vec::new();
    let mut defs: BTreeSet<String> = BTreeSet::new();
    let mut attr_buf = String::new();
    let mut attr_depth: i32 = 0;

    for idx in 0..masked.len() {
        let line = masked[idx].as_str();
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            // Blank or fully masked (comment) line: a comment between an
            // attribute and its item must not break the block.
            continue;
        }
        let col = line.len().saturating_sub(trimmed.len());
        while let Some(top) = modules.last() {
            if top.col >= col {
                modules.pop();
            } else {
                break;
            }
        }

        if let Some((name, opens, test_scope)) = parse_mod_decl(trimmed, &attr_buf) {
            if defs.len() < MAX_DEFINITIONS_PER_FILE {
                defs.insert(name.clone());
            }
            if opens {
                modules.push(ModFrame {
                    col,
                    name,
                    test_scope,
                });
            }
            attr_buf.clear();
            attr_depth = 0;
            continue;
        }

        if trimmed.starts_with("#[") {
            attr_buf.push_str(trimmed);
            attr_buf.push('\n');
            attr_depth = attr_depth.saturating_add(count_byte(trimmed, b'['));
            attr_depth = attr_depth.saturating_sub(count_byte(trimmed, b']'));
            if attr_buf.len() > MAX_ATTRIBUTES_BYTES {
                attr_buf.truncate(MAX_ATTRIBUTES_BYTES);
            }
            continue;
        }
        if trimmed.starts_with("#![") {
            attr_buf.clear();
            attr_depth = 0;
            continue;
        }
        if attr_depth > 0 {
            // Continuation of a multi-line attribute.
            attr_buf.push_str(trimmed);
            attr_buf.push('\n');
            attr_depth = attr_depth.saturating_add(count_byte(trimmed, b'['));
            attr_depth = attr_depth.saturating_sub(count_byte(trimmed, b']'));
            continue;
        }

        if let Some(fname) = parse_rust_fn_name(trimmed) {
            let attrs = classify_rust_attrs(&attr_buf);
            let module_path = render_module_path(&modules);
            if attrs.is_test {
                let (end_idx, balanced) = find_block_end(masked, depths, idx);
                if !balanced {
                    out.unbalanced = true;
                }
                let in_test_mod = modules.iter().any(|m| m.test_scope);
                let macro_kind = enclosing_macro(masked, depths, idx);
                let kind = attrs.kind.unwrap_or_else(|| match macro_kind {
                    Some("property") => TestKind::Property,
                    Some("fuzz") => TestKind::Fuzz,
                    Some("benchmark") => TestKind::Benchmark,
                    _ => {
                        #[allow(clippy::if_same_then_else)]
                        if attrs.attributes.has_cfg("mutation") {
                            TestKind::Mutation
                        } else if is_test_file {
                            TestKind::Integration
                        } else if in_test_mod || module_path.contains("test") {
                            TestKind::Unit
                        } else {
                            TestKind::Unit
                        }
                    }
                });
                let start_line = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
                let end_line = u32::try_from(end_idx.saturating_add(1)).unwrap_or(u32::MAX);
                let qualified = if module_path.is_empty() {
                    fname.clone()
                } else {
                    format!("{module_path}::{fname}")
                };
                out.tests.push(TestNode {
                    id: test_id(rel, &qualified, start_line),
                    name: truncate_string(fname.clone(), MAX_TEST_NAME_BYTES),
                    qualified_name: truncate_string(qualified.clone(), MAX_TEST_NAME_BYTES),
                    kind,
                    file_path: rel.to_string(),
                    start_line,
                    end_line,
                    harness: TestHarness::CargoTest,
                    attributes: attrs.attributes,
                    symbols: Vec::new(),
                    helpers: Vec::new(),
                });
            } else if defs.len() < MAX_DEFINITIONS_PER_FILE {
                defs.insert(fname);
            }
            attr_buf.clear();
            attr_depth = 0;
            continue;
        }

        if let Some(item) = parse_rust_item_name(trimmed) {
            if defs.len() < MAX_DEFINITIONS_PER_FILE {
                defs.insert(item);
            }
            attr_buf.clear();
            attr_depth = 0;
            continue;
        }

        attr_buf.clear();
        attr_depth = 0;
    }

    let module_path = render_module_path(&modules);
    out.module_path = module_path.clone();
    extract_rust_doctests(rel, raw, target, &module_path, &mut out.tests);
    out.definitions = defs.into_iter().collect();
    out
}

// ============================================================================
// PYTHON EXTRACTION
// ============================================================================

fn parse_py_def(trimmed: &str) -> Option<(String, bool)> {
    let r = trimmed.strip_prefix("async ").unwrap_or(trimmed);
    let r = r.strip_prefix("def ")?;
    let name: String = r
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        None
    } else {
        Some((name, trimmed.starts_with("async ")))
    }
}

fn parse_py_class(trimmed: &str) -> Option<String> {
    let r = trimmed.strip_prefix("class ")?;
    let name: String = r
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn py_class_is_test(name: &str, trimmed: &str) -> bool {
    name.starts_with("Test")
        || trimmed.contains("unittest.TestCase")
        || trimmed.contains("(TestCase")
}

fn classify_python_decorators(buf: &str) -> (TestAttributes, Option<TestKind>) {
    let mut attrs = TestAttributes::default();
    let mut kind: Option<TestKind> = None;
    for line in buf.lines() {
        let t = line.trim().trim_start_matches('@').trim();
        if t.is_empty() {
            continue;
        }
        let lower = t.to_ascii_lowercase();
        let last = lower.rsplit('.').next().unwrap_or("").trim().to_string();
        match last.as_str() {
            "skip" | "skipif" | "unittest.skip" => attrs.ignored = true,
            "xfail" | "parametrize" | "asyncio" | "fixture" => {
                if last == "asyncio" {
                    attrs.is_async = true;
                } else {
                    attrs.push_marker(last.clone());
                }
            }
            "given" => kind = Some(TestKind::Property),
            _ => {
                if lower.starts_with("unittest.skip") {
                    attrs.ignored = true;
                } else if lower.contains("hypothesis") && lower.contains("given") {
                    kind = Some(TestKind::Property);
                } else if !last.is_empty() && last.chars().all(|c| c.is_alphanumeric() || c == '_')
                {
                    attrs.push_marker(last.clone());
                }
            }
        }
    }
    (attrs, kind)
}

/// Python bodies end at the next line at or below the `def` indent.
fn find_py_block_end(masked: &[String], start: usize, col: usize) -> usize {
    let last = masked.len().saturating_sub(1);
    for (i, _item) in masked.iter().enumerate().skip(start.saturating_add(1)) {
        let line = masked[i].trim_end();
        if line.trim().is_empty() {
            continue;
        }
        let lcol = line.len().saturating_sub(line.trim_start().len());
        if lcol <= col {
            return i.saturating_sub(1).max(start);
        }
    }
    last
}

fn extract_python(rel: &str, masked: &[String], target: &TestTarget) -> ExtractedFile {
    let mut out = ExtractedFile::empty();
    let mut defs: BTreeSet<String> = BTreeSet::new();
    let mut classes: Vec<ModFrame> = Vec::new();
    let mut deco = String::new();

    let stem = rel
        .rsplit_once('.')
        .map(|(s, _)| s.to_string())
        .unwrap_or_else(|| rel.to_string());
    out.module_path = truncate_string(stem.replace('/', "."), MAX_MODULE_PATH_BYTES);

    for idx in 0..masked.len() {
        let line = masked[idx].trim_end();
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let col = line.len().saturating_sub(trimmed.len());
        while let Some(top) = classes.last() {
            if top.col >= col {
                classes.pop();
            } else {
                break;
            }
        }
        if trimmed.starts_with('@') {
            if deco.len() < MAX_ATTRIBUTES_BYTES {
                deco.push_str(trimmed);
                deco.push('\n');
            }
            continue;
        }
        if let Some((name, is_async)) = parse_py_def(trimmed) {
            let (mut attributes, kind) = classify_python_decorators(&deco);
            if is_async {
                attributes.is_async = true;
            }
            let in_test_class = classes.iter().any(|c| c.test_scope);
            if name.starts_with("test_") && name.len() > 5 {
                let end_idx = find_py_block_end(masked, idx, col);
                let parts: Vec<&str> = classes.iter().map(|c| c.name.as_str()).collect();
                let mut qualified = out.module_path.clone();
                if !parts.is_empty() {
                    if !qualified.is_empty() {
                        qualified.push('.');
                    }
                    qualified.push_str(&parts.join("."));
                }
                if !qualified.is_empty() {
                    qualified.push('.');
                }
                qualified.push_str(&name);
                let start_line = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
                let end_line = u32::try_from(end_idx.saturating_add(1)).unwrap_or(u32::MAX);
                let test_kind = kind.unwrap_or(if in_test_class {
                    TestKind::Unit
                } else {
                    TestKind::Integration
                });
                out.tests.push(TestNode {
                    id: test_id(rel, &qualified, start_line),
                    name: truncate_string(name.clone(), MAX_TEST_NAME_BYTES),
                    qualified_name: truncate_string(qualified.clone(), MAX_TEST_NAME_BYTES),
                    kind: test_kind,
                    file_path: rel.to_string(),
                    start_line,
                    end_line,
                    harness: TestHarness::Pytest,
                    attributes,
                    symbols: Vec::new(),
                    helpers: Vec::new(),
                });
            } else if defs.len() < MAX_DEFINITIONS_PER_FILE {
                defs.insert(name);
            }
            deco.clear();
            continue;
        }
        if let Some(name) = parse_py_class(trimmed) {
            let is_test = py_class_is_test(&name, trimmed);
            if defs.len() < MAX_DEFINITIONS_PER_FILE {
                defs.insert(name.clone());
            }
            classes.push(ModFrame {
                col,
                name,
                test_scope: is_test,
            });
            deco.clear();
            continue;
        }
        deco.clear();
    }
    let _ = target;
    out.definitions = defs.into_iter().collect();
    out
}

// ============================================================================
// JAVASCRIPT / TYPESCRIPT EXTRACTION
// ============================================================================

/// A JS matcher: `test(`, `it(`, `test.skip(`, `it.each(...)(` and the
/// `bench` family. Returns the canonical form so classification stays in
/// one table.
fn match_js_call(trimmed: &str) -> Option<(JsCall, usize)> {
    let t = trimmed.trim_start_matches("export ").trim_start();
    for (kw, call) in [
        ("test.only", JsCall::Test),
        ("test.skip", JsCall::Test),
        ("test.todo", JsCall::Test),
        ("test.each", JsCall::Test),
        ("test.concurrent", JsCall::Test),
        ("test", JsCall::Test),
        ("it.only", JsCall::Test),
        ("it.skip", JsCall::Test),
        ("it.todo", JsCall::Test),
        ("it.each", JsCall::Test),
        ("it", JsCall::Test),
        ("bench", JsCall::Bench),
        ("describe.only", JsCall::Describe),
        ("describe.skip", JsCall::Describe),
        ("describe.each", JsCall::Describe),
        ("describe", JsCall::Describe),
    ] {
        if let Some(r) = t.strip_prefix(kw) {
            let next = r.chars().next();
            let boundary = matches!(next, None | Some('(') | Some('.') | Some('<'));
            if boundary {
                return Some((call, kw.len()));
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsCall {
    Test,
    Bench,
    Describe,
}

fn classify_js_call(trimmed: &str) -> TestAttributes {
    let t = trimmed.trim_start_matches("export ").trim_start();
    let mut attrs = TestAttributes::default();
    for (kw, ignored) in [
        ("test.skip", true),
        ("it.skip", true),
        ("test.todo", true),
        ("it.todo", true),
        ("xit", true),
        ("xdescribe", true),
        ("describe.skip", true),
    ] {
        if t.starts_with(kw) {
            attrs.ignored = ignored;
            break;
        }
    }
    if t.starts_with("test.concurrent") || t.starts_with("it.concurrent") {
        attrs.is_async = true;
    }
    attrs
}

/// Definitions for JS/TS: functions, classes, and arrow/function
/// constants.
fn collect_js_definitions(trimmed: &str, defs: &mut BTreeSet<String>) {
    if defs.len() >= MAX_DEFINITIONS_PER_FILE {
        return;
    }
    let t = trimmed.trim_start_matches("export ").trim_start();
    if let Some(r) = t.strip_prefix("function ") {
        let name: String = r
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
            .collect();
        if !name.is_empty() {
            defs.insert(name);
        }
        return;
    }
    if let Some(r) = t.strip_prefix("class ") {
        let name: String = r
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
            .collect();
        if !name.is_empty() {
            defs.insert(name);
        }
        return;
    }
    for kw in ["const ", "let ", "var "] {
        if let Some(r) = t.strip_prefix(kw) {
            let name: String = r
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
                .collect();
            if !name.is_empty() {
                defs.insert(name);
            }
            return;
        }
    }
}

/// End of a JS call expression: return to zero paren depth after the
/// opening paren, counting braces so an arrow body is consumed whole.
fn find_js_call_end(masked: &[String], start: usize, col: usize) -> usize {
    let mut paren: i32 = 0;
    let mut brace: i32 = 0;
    let mut seen = false;
    for (li, _item) in masked.iter().enumerate().skip(start) {
        let bytes = masked[li].as_bytes();
        let from = if li == start { col } else { 0 };
        let mut k = from;
        while k < bytes.len() {
            match bytes[k] {
                b'(' => {
                    paren = paren.saturating_add(1);
                    seen = true;
                }
                b')' => {
                    paren = paren.saturating_sub(1);
                    if seen && paren <= 0 && brace <= 0 {
                        return li;
                    }
                }
                b'{' => brace = brace.saturating_add(1),
                b'}' => brace = brace.saturating_sub(1),
                _ => {}
            }
            k = k.saturating_add(1);
        }
    }
    masked.len().saturating_sub(1)
}

fn extract_js(
    rel: &str,
    masked: &[String],
    raw: &[&str],
    depths: &[i32],
    target: &TestTarget,
) -> ExtractedFile {
    let mut out = ExtractedFile::empty();
    let mut defs: BTreeSet<String> = BTreeSet::new();
    let mut describes: Vec<ModFrame> = Vec::new();

    for idx in 0..masked.len() {
        let line = masked[idx].as_str();
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        // Close describes whose body has ended.
        let after = depths.get(idx.saturating_add(1)).copied().unwrap_or(0);
        while let Some(top) = describes.last() {
            if after <= i32::try_from(top.col).unwrap_or(i32::MAX) {
                describes.pop();
            } else {
                break;
            }
        }

        let raw_line = raw.get(idx).copied().unwrap_or("");
        let raw_trimmed = raw_line.trim_start();

        if let Some((call, _kw_len)) = match_js_call(trimmed) {
            let name =
                first_string_literal(raw_trimmed).unwrap_or_else(|| format!("anonymous@{idx}"));
            match call {
                JsCall::Describe => {
                    describes.push(ModFrame {
                        col: usize::try_from(after.max(0)).unwrap_or(usize::MAX),
                        name: truncate_string(name, MAX_TEST_NAME_BYTES),
                        test_scope: false,
                    });
                }
                JsCall::Test => {
                    let end_idx = find_js_call_end(masked, idx, 0);
                    let mut parts: Vec<String> = describes.iter().map(|d| d.name.clone()).collect();
                    parts.push(name);
                    let qualified = parts.join(" > ");
                    let start_line = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
                    let end_line = u32::try_from(end_idx.saturating_add(1)).unwrap_or(u32::MAX);
                    let attributes = classify_js_call(trimmed);
                    let short = qualified
                        .rsplit(" > ")
                        .next()
                        .unwrap_or(&qualified)
                        .to_string();
                    out.tests.push(TestNode {
                        id: test_id(rel, &qualified, start_line),
                        name: truncate_string(short.clone(), MAX_TEST_NAME_BYTES),
                        qualified_name: truncate_string(qualified, MAX_TEST_NAME_BYTES),
                        kind: TestKind::Unit,
                        file_path: rel.to_string(),
                        start_line,
                        end_line,
                        harness: target.harness,
                        attributes,
                        symbols: Vec::new(),
                        helpers: Vec::new(),
                    });
                }
                JsCall::Bench => {
                    let end_idx = find_js_call_end(masked, idx, 0);
                    let mut parts: Vec<String> = describes.iter().map(|d| d.name.clone()).collect();
                    parts.push(name);
                    let qualified = parts.join(" > ");
                    let start_line = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
                    let end_line = u32::try_from(end_idx.saturating_add(1)).unwrap_or(u32::MAX);
                    out.tests.push(TestNode {
                        id: test_id(rel, &qualified, start_line),
                        name: truncate_string(qualified.clone(), MAX_TEST_NAME_BYTES),
                        qualified_name: truncate_string(qualified, MAX_TEST_NAME_BYTES),
                        kind: TestKind::Benchmark,
                        file_path: rel.to_string(),
                        start_line,
                        end_line,
                        harness: target.harness,
                        attributes: TestAttributes::default(),
                        symbols: Vec::new(),
                        helpers: Vec::new(),
                    });
                }
            }
            continue;
        }

        collect_js_definitions(trimmed, &mut defs);
    }

    out.module_path = rel
        .rsplit_once('.')
        .map(|(s, _)| s.to_string())
        .unwrap_or_else(|| rel.to_string());
    out.definitions = defs.into_iter().collect();
    out
}

// ============================================================================
// GO EXTRACTION
// ============================================================================

fn extract_go(rel: &str, masked: &[String], depths: &[i32], target: &TestTarget) -> ExtractedFile {
    let mut out = ExtractedFile::empty();
    let mut defs: BTreeSet<String> = BTreeSet::new();

    for idx in 0..masked.len() {
        let line = masked[idx].as_str();
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("package ") {
            let name = trimmed
                .trim_start_matches("package ")
                .split_whitespace()
                .next()
                .unwrap_or("");
            if !name.is_empty() {
                out.module_path = truncate_string(name.to_string(), MAX_MODULE_PATH_BYTES);
            }
            continue;
        }
        let Some(r) = trimmed.strip_prefix("func ") else {
            if let Some(t) = trimmed.strip_prefix("type ") {
                let name: String = t
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() && defs.len() < MAX_DEFINITIONS_PER_FILE {
                    defs.insert(name);
                }
            }
            continue;
        };
        // `func (r *T) Name(` is a method: the receiver type is the
        // definition, not the method.
        let (recv, sig) = match r.strip_prefix('(') {
            Some(after) => match after.split_once(')') {
                Some((recv, tail)) => (Some(recv.to_string()), tail.trim_start()),
                None => (None, r),
            },
            None => (None, r),
        };
        let _ = recv;
        let name: String = sig
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if name.is_empty() {
            continue;
        }
        let sig_tail = sig.get(name.len()..).unwrap_or("");
        let kind = if name.starts_with("Test") && sig_tail.contains("testing.T") {
            Some(TestKind::Unit)
        } else if name.starts_with("Benchmark") && sig_tail.contains("testing.B") {
            Some(TestKind::Benchmark)
        } else if name.starts_with("Fuzz") && sig_tail.contains("testing.F") {
            Some(TestKind::Fuzz)
        } else if name.starts_with("Example") {
            Some(TestKind::Example)
        } else {
            None
        };
        if defs.len() < MAX_DEFINITIONS_PER_FILE {
            defs.insert(name.clone());
        }
        let Some(kind) = kind else {
            continue;
        };
        if name == "TestMain" {
            continue;
        }
        let (end_idx, balanced) = find_block_end(masked, depths, idx);
        if !balanced {
            out.unbalanced = true;
        }
        let start_line = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
        let end_line = u32::try_from(end_idx.saturating_add(1)).unwrap_or(u32::MAX);
        let qualified = if out.module_path.is_empty() {
            name.clone()
        } else {
            format!("{}.{}", out.module_path, name)
        };
        let mut attributes = TestAttributes::default();
        if sig_tail.contains("*testing.T") && sig_tail.contains("Parallel") {
            attributes.serial = false;
        }
        out.tests.push(TestNode {
            id: test_id(rel, &qualified, start_line),
            name: truncate_string(name.clone(), MAX_TEST_NAME_BYTES),
            qualified_name: truncate_string(qualified, MAX_TEST_NAME_BYTES),
            kind,
            file_path: rel.to_string(),
            start_line,
            end_line,
            harness: TestHarness::GoTest,
            attributes,
            symbols: Vec::new(),
            helpers: Vec::new(),
        });
    }

    let _ = target;
    out.definitions = defs.into_iter().collect();
    out
}

// ============================================================================
// SHARED HELPERS
// ============================================================================

fn count_byte(haystack: &str, needle: u8) -> i32 {
    let mut n: i32 = 0;
    for b in haystack.bytes() {
        if b == needle {
            n = n.saturating_add(1);
        }
    }
    n
}

/// Content-derived test id. See the module header, design point 10.
fn test_id(file_path: &str, qualified_name: &str, start_line: u32) -> u64 {
    let mut h = Sha256::new();
    h.update(b"milo-test-node-v1\x00");
    h.update(file_path.as_bytes());
    h.update(b"\x00");
    h.update(qualified_name.as_bytes());
    h.update(b"\x00");
    h.update(start_line.to_le_bytes());
    let d = h.finalize();
    u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

// ============================================================================
// MANIFEST DISCOVERY
// ============================================================================

/// The parts of a `Cargo.toml` the target resolver needs. Read once per
/// crate and then answered from memory for every file, because target
/// resolution runs per file and re-parsing a manifest per file would make
/// build time quadratic in manifest count.
#[derive(Debug, Clone, Default)]
struct CrateManifest {
    /// Workspace-relative directory holding `Cargo.toml`.
    dir: String,
    /// `[package].name`.
    package: String,
    /// Explicit `[[test]]` targets: name -> workspace-relative path.
    tests: BTreeMap<String, String>,
    benches: BTreeMap<String, String>,
    examples: BTreeMap<String, String>,
    /// `[package] autotests`, default true. `false` means the implicit
    /// `tests/*.rs` discovery does not happen and only `[[test]]`
    /// targets are real.
    autotests: bool,
}

/// Read every `Cargo.toml` under `root`, shallowest first.
///
/// Failure to parse one manifest is a warning, not a fatal error: a tree
/// with a deliberately broken manifest should still produce a graph for
/// everything else, and the files under the broken crate simply fall
/// back to convention.
fn discover_manifests(root: &Path, config: &TestGraphConfig) -> Vec<CrateManifest> {
    let mut out: Vec<CrateManifest> = Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    collect_manifest_paths(root, config, 0, &mut paths);
    paths.sort();
    for abs in paths {
        let Some(rel_dir) = rel_dir_of(root, &abs) else {
            continue;
        };
        let Ok(text) = std::fs::read_to_string(&abs) else {
            continue;
        };
        if text.len() as u64 > HARD_MAX_FILE_BYTES {
            continue;
        }
        match toml::from_str::<toml::Value>(&text) {
            Ok(value) => out.push(parse_manifest(&rel_dir, &value)),
            Err(e) => {
                debug!("test graph: Cargo.toml at {rel_dir} did not parse: {e}");
            }
        }
    }
    // Longest directory first so a nested crate wins over its parent.
    out.sort_by(|a, b| {
        b.dir
            .len()
            .cmp(&a.dir.len())
            .then_with(|| a.dir.cmp(&b.dir))
    });
    out
}

fn collect_manifest_paths(
    dir: &Path,
    config: &TestGraphConfig,
    depth: usize,
    out: &mut Vec<PathBuf>,
) {
    if depth > MAX_WALK_DEPTH || out.len() >= HARD_MAX_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<(String, PathBuf, bool)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            if config.should_skip_dir(&name) {
                continue;
            }
            children.push((name, path, true));
        } else if file_type.is_file() && name == "Cargo.toml" {
            children.push((name, path, false));
        }
    }
    children.sort();
    for (name, path, is_dir) in children {
        if is_dir {
            collect_manifest_paths(&path, config, depth.saturating_add(1), out);
        } else {
            out.push(path);
            if out.len() >= HARD_MAX_FILES {
                return;
            }
        }
        let _ = name;
    }
}

fn parse_manifest(rel_dir: &str, value: &toml::Value) -> CrateManifest {
    let package = value
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(toml::Value::as_str)
        .unwrap_or("")
        .to_string();
    let autotests = value
        .get("package")
        .and_then(|p| p.get("autotests"))
        .and_then(toml::Value::as_bool)
        .unwrap_or(true);
    let mut manifest = CrateManifest {
        dir: rel_dir.to_string(),
        package,
        autotests,
        ..CrateManifest::default()
    };
    for (key, table) in [
        ("test", &mut manifest.tests),
        ("bench", &mut manifest.benches),
        ("example", &mut manifest.examples),
    ] {
        let Some(items) = value.get(key).and_then(|v| v.as_array()) else {
            continue;
        };
        for item in items {
            let name = item.get("name").and_then(toml::Value::as_str).unwrap_or("");
            if name.is_empty() {
                continue;
            }
            let path = item.get("path").and_then(toml::Value::as_str).unwrap_or("");
            let joined = if path.is_empty() {
                default_target_path(key, name)
            } else {
                format!("{rel_dir}/{path}")
            };
            table.insert(
                truncate_string(name.to_string(), MAX_TARGET_NAME_BYTES),
                normalize_rel(&joined),
            );
        }
    }
    manifest
}

fn default_target_path(kind: &str, name: &str) -> String {
    match kind {
        "test" => format!("{}/tests/{name}.rs", rel_dir_placeholder()),
        "bench" => format!("{}/benches/{name}.rs", rel_dir_placeholder()),
        _ => format!("{}/examples/{name}.rs", rel_dir_placeholder()),
    }
}

/// Placeholder used only to build a path template; the caller prefixes
/// the crate directory.
fn rel_dir_placeholder() -> &'static str {
    "{crate}"
}

fn normalize_rel(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

fn rel_dir_of(root: &Path, manifest_path: &Path) -> Option<String> {
    let dir = manifest_path.parent()?;
    let rel = dir.strip_prefix(root).ok()?;
    let s = rel.to_string_lossy().replace('\\', "/");
    Some(s)
}

/// The JS runner, decided once from evidence found during the walk.
///
/// A tree with a `vitest.config.*` gets Vitest; a tree with a
/// `jest.config.*` gets Jest; a tree with neither gets Jest as the
/// convention, and `harness_detected` is `false` so every plan built on
/// it carries the assumption to the user instead of asserting it.
fn detect_js_harness(paths: &[PathBuf]) -> (TestHarness, bool) {
    let mut vitest = false;
    let mut jest = false;
    for p in paths {
        let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with("vitest.config.") || name == "vitest.workspace.ts" {
            vitest = true;
        } else if name.starts_with("jest.config.") || name == "jest.config.js" {
            jest = true;
        }
    }
    if vitest {
        (TestHarness::Vitest, true)
    } else if jest {
        (TestHarness::Jest, true)
    } else {
        (TestHarness::Jest, false)
    }
}

/// Decide the compilation or collection unit a file belongs to.
fn resolve_target(
    rel: &str,
    language: Language,
    manifests: &[CrateManifest],
    js_harness: (TestHarness, bool),
) -> (TestTarget, String) {
    let dir = match rel.rsplit_once('/') {
        Some((d, _)) => d.to_string(),
        None => String::new(),
    };
    let file = rel.rsplit('/').next().unwrap_or(rel);
    let stem = file.split('.').next().unwrap_or(file).to_string();

    match language {
        Language::Rust => {
            let owner = manifests.iter().find(|m| {
                if m.dir.is_empty() {
                    true
                } else {
                    rel.starts_with(&format!("{}/", m.dir))
                }
            });
            let (package, crate_key, autotests) = match owner {
                Some(m) => (
                    if m.package.is_empty() {
                        stem.clone()
                    } else {
                        m.package.clone()
                    },
                    m.dir.clone(),
                    m.autotests,
                ),
                None => (stem.clone(), String::new(), true),
            };
            let rest = if crate_key.is_empty() {
                rel.to_string()
            } else {
                rel.get(crate_key.len().saturating_add(1)..)
                    .unwrap_or(rel)
                    .to_string()
            };
            // An explicit `[[test]] name = "…"` wins over the filename,
            // because Cargo does too and a plan that guesses the file
            // stem would emit `--test <stem>` for a target that does not
            // exist.
            let explicit = |table: &BTreeMap<String, String>| -> Option<String> {
                table
                    .iter()
                    .find(|(_, p)| *p == rel)
                    .map(|(n, _)| n.clone())
            };
            let target = if rest == "src/lib.rs" || rest.starts_with("src/") {
                TestTarget {
                    name: truncate_string(package.clone(), MAX_TARGET_NAME_BYTES),
                    kind: TargetKind::Unit,
                    harness: TestHarness::CargoTest,
                    harness_detected: true,
                    package: Some(package.clone()),
                    root: crate_key.clone(),
                }
            } else if rest.starts_with("tests/") && rest.ends_with(".rs") {
                let name = owner
                    .and_then(|m| explicit(&m.tests))
                    .or_else(|| {
                        if !autotests {
                            return None;
                        }
                        let inner = rest.trim_start_matches("tests/");
                        let base = inner.strip_suffix(".rs").unwrap_or(inner);
                        base.split('/').next().map(ToString::to_string)
                    })
                    .unwrap_or_else(|| stem.clone());
                TestTarget {
                    name: truncate_string(name, MAX_TARGET_NAME_BYTES),
                    kind: TargetKind::Integration,
                    harness: TestHarness::CargoTest,
                    harness_detected: true,
                    package: Some(package.clone()),
                    root: crate_key.clone(),
                }
            } else if rest.starts_with("benches/") && rest.ends_with(".rs") {
                let name = owner
                    .and_then(|m| explicit(&m.benches))
                    .unwrap_or_else(|| stem.clone());
                TestTarget {
                    name: truncate_string(name, MAX_TARGET_NAME_BYTES),
                    kind: TargetKind::Benchmark,
                    harness: TestHarness::CargoTest,
                    harness_detected: true,
                    package: Some(package.clone()),
                    root: crate_key.clone(),
                }
            } else if rest.starts_with("examples/") && rest.ends_with(".rs") {
                let name = owner
                    .and_then(|m| explicit(&m.examples))
                    .unwrap_or_else(|| stem.clone());
                TestTarget {
                    name: truncate_string(name, MAX_TARGET_NAME_BYTES),
                    kind: TargetKind::Example,
                    harness: TestHarness::CargoTest,
                    harness_detected: true,
                    package: Some(package.clone()),
                    root: crate_key.clone(),
                }
            } else {
                TestTarget {
                    name: truncate_string(stem.clone(), MAX_TARGET_NAME_BYTES),
                    kind: TargetKind::Module,
                    harness: TestHarness::CargoTest,
                    harness_detected: true,
                    package: Some(package.clone()),
                    root: crate_key.clone(),
                }
            };
            (target, crate_key)
        }
        Language::Python => {
            let name = rel.strip_suffix(".py").unwrap_or(rel).to_string();
            (
                TestTarget {
                    name: truncate_string(name, MAX_TARGET_NAME_BYTES),
                    kind: TargetKind::Module,
                    harness: TestHarness::Pytest,
                    harness_detected: true,
                    package: None,
                    root: dir,
                },
                String::new(),
            )
        }
        Language::Go => (
            TestTarget {
                name: truncate_string(
                    if dir.is_empty() {
                        ".".to_string()
                    } else {
                        dir.clone()
                    },
                    MAX_TARGET_NAME_BYTES,
                ),
                kind: TargetKind::Module,
                harness: TestHarness::GoTest,
                harness_detected: true,
                package: None,
                root: dir,
            },
            String::new(),
        ),
        Language::TypeScript | Language::JavaScript => (
            TestTarget {
                name: truncate_string(stem.clone(), MAX_TARGET_NAME_BYTES),
                kind: TargetKind::Module,
                harness: js_harness.0,
                harness_detected: js_harness.1,
                package: None,
                root: dir,
            },
            String::new(),
        ),
        Language::Java
        | Language::Kotlin
        | Language::Swift
        | Language::CSharp
        | Language::C
        | Language::Cpp
        | Language::Ruby
        | Language::Php
        | Language::Shell
        | Language::Markdown
        | Language::Toml
        | Language::Yaml
        | Language::Json
        | Language::Xml
        | Language::Html
        | Language::Css
        | Language::Sql
        | Language::Dockerfile
        | Language::Makefile
        | Language::Other => (
            TestTarget {
                name: truncate_string(stem.clone(), MAX_TARGET_NAME_BYTES),
                kind: TargetKind::Module,
                harness: TestHarness::CTest,
                // No CMake tree is read, so this runner is a guess.
                harness_detected: false,
                package: None,
                root: dir,
            },
            String::new(),
        ),
    }
}

// ============================================================================
// TEST GRAPH
// ============================================================================

pub struct TestGraph {
    root: PathBuf,
    config: TestGraphConfig,
    files: BTreeMap<String, FileScan>,
    targets: BTreeMap<String, TestTarget>,
    edges: Vec<TestEdge>,
    edges_by_file: BTreeMap<String, Vec<usize>>,
    tests_by_id: BTreeMap<u64, TestNode>,
    tests_by_file: BTreeMap<String, Vec<u64>>,
    tests_by_symbol: BTreeMap<String, Vec<u64>>,
    def_index: BTreeMap<String, BTreeSet<String>>,
    reverse_deps: BTreeMap<String, BTreeSet<String>>,
    content_hash: String,
    built_at_unix: i64,
    stats: TestGraphStats,
    consumer: Option<Arc<TicketConsumer>>,
}

impl std::fmt::Debug for TestGraph {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestGraph")
            .field("root", &self.root)
            .field("file_count", &self.files.len())
            .field("test_count", &self.tests_by_id.len())
            .field("edge_count", &self.edges.len())
            .field("target_count", &self.targets.len())
            .field("content_hash", &self.content_hash)
            .field("built_at_unix", &self.built_at_unix)
            .field("consumer_present", &self.consumer.is_some())
            .finish()
    }
}

impl TestGraph {
    /// Build a graph from scratch.
    pub async fn build(root: impl Into<PathBuf>, config: TestGraphConfig) -> Result<Self> {
        Self::build_inner(root.into(), config, None).await
    }

    /// Rebuild, reusing every file scan whose bytes did not change.
    ///
    /// Every file is still READ, because the reuse decision is keyed on
    /// the content digest and not on mtime or size. That is the rule the
    /// rest of this workspace follows (`cache.rs` keys
    /// `for_workspace` on a digest for the same reason), and it is the
    /// difference between a cache that is correct and one that is fast
    /// until the first same-second edit.
    pub async fn refresh(previous: Arc<Self>, config: TestGraphConfig) -> Result<Self> {
        let root = previous.root.clone();
        Self::build_inner(root, config, Some(previous)).await
    }

    async fn build_inner(
        root: PathBuf,
        config: TestGraphConfig,
        previous: Option<Arc<Self>>,
    ) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        let canonical = root
            .canonicalize()
            .with_context(|| format!("canonicalize {}", root.display()))?;
        if !canonical.is_dir() {
            return Err(anyhow!("root is not a directory: {}", canonical.display()));
        }
        if let Some(p) = &previous {
            if p.config.mission_hash != config.mission_hash {
                return Err(anyhow!(
                    "cannot refresh a graph bound to mission '{}' into mission '{}'",
                    p.config.mission_hash.as_deref().unwrap_or("(none)"),
                    config.mission_hash.as_deref().unwrap_or("(none)"),
                ));
            }
        }

        let mut graph = Self {
            root: canonical.clone(),
            config: config.clone(),
            files: BTreeMap::new(),
            targets: BTreeMap::new(),
            edges: Vec::new(),
            edges_by_file: BTreeMap::new(),
            tests_by_id: BTreeMap::new(),
            tests_by_file: BTreeMap::new(),
            tests_by_symbol: BTreeMap::new(),
            def_index: BTreeMap::new(),
            reverse_deps: BTreeMap::new(),
            content_hash: String::new(),
            built_at_unix: now_unix(),
            stats: TestGraphStats::default(),
            consumer: previous.as_ref().and_then(|p| p.consumer.clone()),
        };

        graph
            .authorize(Self::build_action(&canonical), "test graph build")
            .await?;

        let manifests = discover_manifests(&canonical, &config);
        let mut paths: Vec<PathBuf> = Vec::new();
        graph.collect_paths(&canonical, &mut paths, 0);
        let js_harness = detect_js_harness(&paths);
        paths.sort();

        let semaphore = Arc::new(Semaphore::new(config.max_concurrent_reads));
        let mut handles: VecDeque<tokio::task::JoinHandle<FileExtractResult>> = VecDeque::new();
        let mut total_bytes: u64 = 0;
        let mut queued = 0usize;
        let mut budget_exhausted = false;

        for path in paths {
            if queued >= config.max_files {
                budget_exhausted = true;
                break;
            }
            let Some(rel) = rel_of(&canonical, &path) else {
                continue;
            };
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            let language = detect_language(&rel, ext);
            let Some(mask_lang) = MaskLang::of(language) else {
                graph.stats.files_unsupported = graph.stats.files_unsupported.saturating_add(1);
                continue;
            };
            let (target, crate_key) = resolve_target(&rel, language, &manifests, js_harness);
            let Ok(meta) = std::fs::metadata(&path) else {
                graph.stats.files_failed = graph.stats.files_failed.saturating_add(1);
                continue;
            };
            let size = meta.len();
            if size > config.max_file_bytes {
                graph.stats.files_skipped_size = graph.stats.files_skipped_size.saturating_add(1);
                continue;
            }
            if total_bytes.saturating_add(size) > config.max_total_bytes {
                graph.stats.files_skipped_budget =
                    graph.stats.files_skipped_budget.saturating_add(1);
                budget_exhausted = true;
                continue;
            }
            total_bytes = total_bytes.saturating_add(size);

            let permit = semaphore.clone().acquire_owned().await?;
            let path_c = path.clone();
            let rel_c = rel.clone();
            let max_file_bytes = config.max_file_bytes;
            let max_tests = config.max_tests.saturating_sub(graph.files.len());
            let prev = previous.clone();
            handles.push_back(tokio::spawn(async move {
                let _permit = permit;
                let bytes = match tokio::fs::read(&path_c).await {
                    Ok(b) => b,
                    Err(e) => return FileExtractResult::Error(format!("{e}")),
                };
                if bytes.len() as u64 > max_file_bytes {
                    return FileExtractResult::SkipSize;
                }
                if is_binary(&bytes) {
                    return FileExtractResult::SkipBinary;
                }
                let digest = sha256_hex(b"milo-test-file-v1\x00", &bytes);
                let reuse_key = ReuseKey {
                    digest: digest.clone(),
                    crate_key: crate_key.clone(),
                    target_key: target.key(),
                };
                if let Some(p) = &prev {
                    if let Some(scan) = p.reusable_scan(&rel_c, &reuse_key) {
                        return FileExtractResult::Reused(scan);
                    }
                }
                let Ok(text) = String::from_utf8(bytes) else {
                    return FileExtractResult::SkipBinary;
                };
                FileExtractResult::Fresh(scan_file(
                    &rel_c,
                    &text,
                    digest,
                    language,
                    mask_lang,
                    &target,
                    &crate_key,
                    max_tests,
                    graph_is_test_source(&rel_c),
                ))
            }));
            queued = queued.saturating_add(1);
        }

        if budget_exhausted {
            graph.stats.files_skipped_budget = graph.stats.files_skipped_budget.saturating_add(1);
        }

        while let Some(handle) = handles.pop_front() {
            match handle.await {
                Ok(FileExtractResult::Fresh(scan)) => {
                    graph.stats.files_scanned = graph.stats.files_scanned.saturating_add(1);
                    absorb(&mut graph, scan);
                }
                Ok(FileExtractResult::Reused(scan)) => {
                    graph.stats.files_reused = graph.stats.files_reused.saturating_add(1);
                    absorb(&mut graph, scan);
                }
                Ok(FileExtractResult::SkipSize) => {
                    graph.stats.files_skipped_size =
                        graph.stats.files_skipped_size.saturating_add(1);
                }
                Ok(FileExtractResult::SkipBinary) => {
                    graph.stats.files_skipped_binary =
                        graph.stats.files_skipped_binary.saturating_add(1);
                }
                Ok(FileExtractResult::Error(e)) => {
                    debug!("test graph: read failed: {e}");
                    graph.stats.files_failed = graph.stats.files_failed.saturating_add(1);
                }
                Err(e) => {
                    debug!("test graph: task join error: {e}");
                    graph.stats.files_failed = graph.stats.files_failed.saturating_add(1);
                }
            }
        }

        graph.resolve();
        graph.recompute_hash();
        Ok(graph)
    }

    fn reusable_scan(&self, rel: &str, key: &ReuseKey) -> Option<FileScan> {
        let scan = self.files.get(rel)?;
        if scan.digest == key.digest
            && scan.crate_key == key.crate_key
            && scan.target.key() == key.target_key
        {
            return Some(scan.clone());
        }
        None
    }

    // ------------------------------------------------------------------
    // AUTHORIZATION
    // ------------------------------------------------------------------

    async fn authorize(&self, action: RequestedAction, what: &str) -> Result<()> {
        let Some(consumer) = &self.consumer else {
            return Ok(());
        };
        consumer
            .authorize(&action)
            .await
            .with_context(|| format!("authorize {what}"))?;
        Ok(())
    }

    fn build_action(root: &Path) -> RequestedAction {
        RequestedAction::RunCommand {
            cmd: "tests".into(),
            args: vec!["build".into(), root.to_string_lossy().to_string()],
        }
    }

    // ------------------------------------------------------------------
    // WALK
    // ------------------------------------------------------------------

    fn collect_paths(&self, dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
        if depth > MAX_WALK_DEPTH || out.len() >= HARD_MAX_FILES {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut children: Vec<(String, PathBuf, bool)> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if self.config.should_skip_dir(&name) {
                    continue;
                }
                children.push((name, path, true));
            } else if file_type.is_file() {
                children.push((name, path, false));
            }
        }
        children.sort();
        for (_name, path, is_dir) in children {
            if is_dir {
                self.collect_paths(&path, out, depth.saturating_add(1));
            } else {
                out.push(path);
                if out.len() >= HARD_MAX_FILES {
                    return;
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // RESOLUTION
    // ------------------------------------------------------------------

    /// Turn raw identifier tokens into cross-file edges.
    ///
    /// Two passes over the scans: the first builds the definition index,
    /// the second resolves. A single pass would silently drop every
    /// reference to a file that had not been read yet, which on an
    /// alphabetical walk means "every reference from `a.rs` to `z.rs`".
    fn resolve(&mut self) {
        self.def_index.clear();
        for (path, scan) in &self.files {
            for def in &scan.definitions {
                self.def_index
                    .entry(def.clone())
                    .or_default()
                    .insert(path.clone());
            }
        }
        self.stats.dependencies_dropped = 0;

        for (path, scan) in &mut self.files {
            let own_defs: BTreeSet<String> = scan.definitions.iter().cloned().collect();

            // ---- file-level dependency edges
            let mut deps: BTreeSet<String> = BTreeSet::new();
            for tok in &scan.tokens {
                if is_noise(tok) || own_defs.contains(tok) {
                    continue;
                }
                let Some(owners) = self.def_index.get(tok) else {
                    continue;
                };
                for owner in owners {
                    if owner == path {
                        continue;
                    }
                    if deps.len() >= MAX_DEPS_PER_FILE {
                        self.stats.dependencies_dropped =
                            self.stats.dependencies_dropped.saturating_add(1);
                        break;
                    }
                    deps.insert(owner.clone());
                }
            }
            scan.dependencies = deps.into_iter().collect();

            // ---- test-level symbol edges
            for test in &mut scan.tests {
                let tokens = scan.test_tokens.get(&test.id).cloned().unwrap_or_default();
                let mut symbols: BTreeSet<String> = BTreeSet::new();
                let mut helpers: BTreeSet<String> = BTreeSet::new();
                for tok in &tokens {
                    if is_noise(tok) {
                        continue;
                    }
                    if own_defs.contains(tok) {
                        if helpers.len() < MAX_HELPERS_PER_TEST {
                            helpers.insert(tok.clone());
                        }
                        continue;
                    }
                    if self.def_index.contains_key(tok) && symbols.len() < MAX_SYMBOLS_PER_TEST {
                        symbols.insert(tok.clone());
                    }
                }
                test.symbols = symbols.into_iter().collect();
                test.helpers = helpers.into_iter().collect();
            }
        }

        self.finalize();
    }

    /// Rebuild every index that is a pure function of `files`.
    ///
    /// Called at the end of a build and again after a load, which is why
    /// it exists as its own function rather than as the tail of
    /// `resolve`: a loaded graph carries resolved data but no raw
    /// tokens, and both paths must arrive at byte-identical indices.
    fn finalize(&mut self) {
        self.def_index.clear();
        self.tests_by_id.clear();
        self.tests_by_file.clear();
        self.tests_by_symbol.clear();
        self.edges.clear();
        self.edges_by_file.clear();
        self.reverse_deps.clear();
        self.targets.clear();
        self.stats.by_kind.clear();
        self.stats.by_harness.clear();
        self.stats.by_target_kind.clear();
        self.stats.tests_extracted = 0;
        self.stats.edges_resolved = 0;
        self.stats.edges_dropped = 0;

        let max_edges = self.config.max_edges;

        for (path, scan) in &self.files {
            for def in &scan.definitions {
                self.def_index
                    .entry(def.clone())
                    .or_default()
                    .insert(path.clone());
            }
            self.targets
                .entry(scan.target.key())
                .or_insert_with(|| scan.target.clone());
        }

        // Every edge is collected, sorted and de-duplicated BEFORE the
        // ceiling is applied. Applying the cap mid-build would keep
        // whichever edges an alphabetical walk happened to reach first,
        // which makes the graph depend on file ordering.
        let mut collected: Vec<TestEdge> = Vec::new();
        for (path, scan) in &self.files {
            for test in &scan.tests {
                for sym in &test.symbols {
                    let owners = self.def_index.get(sym).cloned().unwrap_or_default();
                    for owner in owners {
                        collected.push(TestEdge {
                            test_id: test.id,
                            test_file: path.clone(),
                            symbol: sym.clone(),
                            target_file: owner,
                            kind: EdgeKind::DirectSymbol,
                        });
                    }
                }
                for helper in &test.helpers {
                    collected.push(TestEdge {
                        test_id: test.id,
                        test_file: path.clone(),
                        symbol: helper.clone(),
                        target_file: path.clone(),
                        kind: EdgeKind::LocalHelper,
                    });
                }
            }
            for dep in &scan.dependencies {
                // `test_id == 0` is the sentinel for "this edge has no
                // single owning test": it belongs to the file, not to one
                // function inside it.
                collected.push(TestEdge {
                    test_id: 0,
                    test_file: path.clone(),
                    symbol: String::new(),
                    target_file: dep.clone(),
                    kind: EdgeKind::FileDependency,
                });
            }
        }
        collected.sort();
        collected.dedup();
        let overflow = collected.len().saturating_sub(max_edges);
        self.stats.edges_dropped = u64::try_from(overflow).unwrap_or(u64::MAX);
        collected.truncate(max_edges);
        self.edges = collected;

        for (idx, edge) in self.edges.iter().enumerate() {
            self.edges_by_file
                .entry(edge.test_file.clone())
                .or_default()
                .push(idx);
            if matches!(edge.kind, EdgeKind::DirectSymbol | EdgeKind::FileDependency)
                && !edge.target_file.is_empty()
            {
                self.reverse_deps
                    .entry(edge.target_file.clone())
                    .or_default()
                    .insert(edge.test_file.clone());
            }
        }

        for (path, scan) in &self.files {
            for test in &scan.tests {
                self.tests_by_id.insert(test.id, test.clone());
                self.tests_by_file
                    .entry(path.clone())
                    .or_default()
                    .push(test.id);
                for sym in test.symbols.iter().chain(test.helpers.iter()) {
                    self.tests_by_symbol
                        .entry(sym.clone())
                        .or_default()
                        .push(test.id);
                }
                *self
                    .stats
                    .by_kind
                    .entry(test.kind.label().to_string())
                    .or_insert(0) += 1;
                *self
                    .stats
                    .by_harness
                    .entry(test.harness.label().to_string())
                    .or_insert(0) += 1;
            }
            self.stats.tests_extracted = self
                .stats
                .tests_extracted
                .saturating_add(u64::try_from(scan.tests.len()).unwrap_or(u64::MAX));
            let target_label = scan.target.kind.label().to_string();
            *self.stats.by_target_kind.entry(target_label).or_insert(0) += 1;
        }
        self.stats.edges_resolved = u64::try_from(self.edges.len()).unwrap_or(u64::MAX);
    }

    // ------------------------------------------------------------------
    // QUERIES
    // ------------------------------------------------------------------

    pub fn with_consumer(mut self, consumer: Arc<TicketConsumer>) -> Self {
        self.consumer = Some(consumer);
        self
    }

    pub fn is_enforcing_tickets(&self) -> bool {
        self.consumer.is_some()
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn config(&self) -> &TestGraphConfig {
        &self.config
    }

    pub fn mission_hash(&self) -> Option<&str> {
        self.config.mission_hash.as_deref()
    }

    pub fn content_hash(&self) -> &str {
        &self.content_hash
    }

    pub fn built_at_unix(&self) -> i64 {
        self.built_at_unix
    }

    pub fn stats(&self) -> &TestGraphStats {
        &self.stats
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn test_count(&self) -> usize {
        self.tests_by_id.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn files(&self) -> impl Iterator<Item = &FileScan> {
        self.files.values()
    }

    pub fn targets(&self) -> impl Iterator<Item = &TestTarget> {
        self.targets.values()
    }

    pub fn edges(&self) -> impl Iterator<Item = &TestEdge> {
        self.edges.iter()
    }

    /// Every test, in file-then-line order.
    pub fn tests(&self) -> impl Iterator<Item = &TestNode> {
        self.files.values().flat_map(|scan| scan.tests.iter())
    }

    pub fn test(&self, id: u64) -> Option<&TestNode> {
        self.tests_by_id.get(&id)
    }

    pub fn scan(&self, path: &str) -> Option<&FileScan> {
        self.files.get(path)
    }

    pub fn target_of(&self, path: &str) -> Option<&TestTarget> {
        self.files.get(path).map(|s| &s.target)
    }

    pub fn tests_in_file(&self, path: &str) -> Vec<&TestNode> {
        match self.files.get(path) {
            Some(scan) => scan.tests.iter().collect(),
            None => Vec::new(),
        }
    }

    pub fn tests_in_target(&self, target_key: &str) -> Vec<&TestNode> {
        let Some(t) = self.targets.get(target_key) else {
            return Vec::new();
        };
        let key = t.key();
        self.files
            .values()
            .filter(|s| s.target.key() == key)
            .flat_map(scan_and_tests)
            .collect()
    }

    /// Tests that name `symbol` in their body.
    pub fn tests_referencing(&self, symbol: &str) -> Vec<&TestNode> {
        match self.tests_by_symbol.get(symbol) {
            Some(ids) => ids
                .iter()
                .filter_map(|id| self.tests_by_id.get(id))
                .collect(),
            None => Vec::new(),
        }
    }

    /// Files that directly reference symbols defined in `path`.
    pub fn dependents_of(&self, path: &str) -> Vec<&str> {
        match self.reverse_deps.get(path) {
            Some(set) => set.iter().map(String::as_str).collect(),
            None => Vec::new(),
        }
    }

    /// Symbols defined in `path`.
    pub fn symbols_defined_in(&self, path: &str) -> &[String] {
        match self.files.get(path) {
            Some(scan) => scan.definitions.as_slice(),
            None => &[],
        }
    }

    /// Whether the graph knows this path at all. A caller that gets
    /// `false` for a changed file must not treat "no tests selected" as
    /// "nothing to run".
    pub fn knows_path(&self, path: &str) -> bool {
        self.files.contains_key(path)
    }

    /// Tests whose body names any of `symbols`.
    pub fn tests_touching(&self, symbols: &[String]) -> BTreeSet<u64> {
        let mut out = BTreeSet::new();
        for s in symbols {
            if let Some(ids) = self.tests_by_symbol.get(s) {
                out.extend(ids.iter().copied());
            }
        }
        out
    }

    // ------------------------------------------------------------------
    // STALENESS
    // ------------------------------------------------------------------

    /// Compare the persisted digests against the tree.
    pub async fn staleness(&self) -> Result<StalenessReport> {
        self.authorize(Self::build_action(&self.root), "test graph staleness")
            .await?;
        let mut report = StalenessReport::default();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut paths: Vec<PathBuf> = Vec::new();
        // `collect_paths` needs nothing but the walk config, which `self`
        // already carries, so the walk is the graph's own walk — not a
        // second one that could disagree about what is in the tree.
        self.collect_paths(&self.root, &mut paths, 0);
        if paths.len() >= HARD_MAX_FILES {
            report.truncated = true;
        }
        for path in paths {
            let Some(rel) = rel_of(&self.root, &path) else {
                continue;
            };
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if MaskLang::of(detect_language(&rel, ext)).is_none() {
                continue;
            }
            seen.insert(rel.clone());
            let Ok(bytes) = tokio::fs::read(&path).await else {
                report.added.push(rel);
                continue;
            };
            let digest = sha256_hex(b"milo-test-file-v1\x00", &bytes);
            match self.files.get(&rel) {
                Some(scan) if scan.digest == digest => {
                    report.unchanged = report.unchanged.saturating_add(1);
                }
                Some(_) => report.modified.push(rel),
                None => report.added.push(rel),
            }
            if report.modified.len().saturating_add(report.added.len()) >= HARD_MAX_FILES {
                report.truncated = true;
                break;
            }
        }
        for known in self.files.keys() {
            if !seen.contains(known) {
                report.deleted.push(known.clone());
            }
        }
        Ok(report)
    }

    // ------------------------------------------------------------------
    // VERIFICATION
    // ------------------------------------------------------------------

    fn recompute_hash(&mut self) {
        self.content_hash = compute_graph_hash(
            self.config.mission_hash.as_deref(),
            &self.files,
            &self.targets,
        );
    }

    pub fn recompute_content_hash(&self) -> String {
        compute_graph_hash(
            self.config.mission_hash.as_deref(),
            &self.files,
            &self.targets,
        )
    }

    pub fn verify(&self) -> Result<()> {
        let expected = self.recompute_content_hash();
        if expected != self.content_hash {
            return Err(anyhow!(
                "test graph content hash mismatch: stored {} != computed {}",
                short(&self.content_hash),
                short(&expected),
            ));
        }
        Ok(())
    }

    pub fn matches_mission(&self, expected: Option<&str>) -> bool {
        match expected {
            None => true,
            Some(m) => self.config.mission_hash.as_deref() == Some(m),
        }
    }

    pub fn require_mission(&self, expected: &str) -> Result<()> {
        if !self.matches_mission(Some(expected)) {
            return Err(anyhow!(
                "test graph is bound to mission '{}' but caller expects '{}'",
                self.config
                    .mission_hash
                    .as_deref()
                    .map(short)
                    .unwrap_or("(none)"),
                short(expected),
            ));
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // RENDERING
    // ------------------------------------------------------------------

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(2_048);
        out.push_str(&format!(
            "test graph: root={} hash={} mission={}\n",
            self.root.display(),
            short(&self.content_hash),
            self.config
                .mission_hash
                .as_deref()
                .map(short)
                .unwrap_or("(none)"),
        ));
        out.push_str(&self.stats.render());
        out
    }

    /// A prompt-ready block for the planner: the biggest targets and a
    /// sample of their tests, so the model can see what verification is
    /// available without the whole graph.
    pub fn to_planning_input(&self, max_tests: usize) -> String {
        let max_tests = max_tests.clamp(1, 512);
        let mut out = String::with_capacity(2_048);
        out.push_str("<test_graph>\n");
        out.push_str(&format!("content_hash: {}\n", self.content_hash));
        out.push_str(&format!("files: {}\n", self.files.len()));
        out.push_str(&format!("tests: {}\n", self.tests_by_id.len()));
        out.push_str(&format!("targets: {}\n", self.targets.len()));
        out.push_str("targets:\n");
        for t in self.targets.values().take(32) {
            out.push_str(&format!(
                "  - {} [{}] {}\n",
                escape_xml(t.kind.label()),
                escape_xml(t.harness.label()),
                escape_xml(&t.name),
            ));
        }
        out.push_str("sample_tests:\n");
        let mut sampled: Vec<&TestNode> = self.tests().filter(|t| !t.attributes.ignored).collect();
        sampled.truncate(max_tests);
        for t in sampled {
            out.push_str(&format!(
                "  - {} {} @ {}\n",
                escape_xml(t.kind.label()),
                escape_xml(&t.qualified_name),
                escape_xml(&t.file_path),
            ));
        }
        out.push_str("</test_graph>");
        if out.len() > MAX_RENDER_BYTES {
            out.truncate(MAX_RENDER_BYTES);
        }
        out
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save(&self, path: &Path) -> Result<()> {
        let state = self.persisted();
        let bytes = serde_json::to_vec(&state).context("serialize test graph")?;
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
        let state: PersistedGraph =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "test graph schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        if state.graph_version != GRAPH_VERSION {
            return Err(anyhow!(
                "test graph version mismatch: file={} expected={}",
                state.graph_version,
                GRAPH_VERSION
            ));
        }

        let mut files: BTreeMap<String, FileScan> = BTreeMap::new();
        for mut scan in state.files.into_iter().take(HARD_MAX_FILES) {
            // `for t in &scan.tests` borrows each test immutably, so `truncate` - which
            // needs `&mut Vec` - does not compile through it. Iterating with
            // `iter_mut` gives the loop the mutable borrow it needs, and
            // `scan` is only inserted into the map after the loop, so
            // nothing else holds a borrow of it meanwhile.
            scan.tests.truncate(HARD_MAX_TESTS);
            for t in scan.tests.iter_mut() {
                t.symbols.truncate(MAX_SYMBOLS_PER_TEST);
                t.helpers.truncate(MAX_HELPERS_PER_TEST);
            }
            scan.dependencies.truncate(MAX_DEPS_PER_FILE);
            files.insert(scan.path.clone(), scan);
        }

        let mut graph = Self {
            root: PathBuf::from(state.root),
            config: TestGraphConfig {
                mission_hash: state.mission_hash,
                ..TestGraphConfig::default()
            },
            files,
            targets: state.targets.into_iter().map(|t| (t.key(), t)).collect(),
            edges: Vec::new(),
            edges_by_file: BTreeMap::new(),
            tests_by_id: BTreeMap::new(),
            tests_by_file: BTreeMap::new(),
            tests_by_symbol: BTreeMap::new(),
            def_index: BTreeMap::new(),
            reverse_deps: BTreeMap::new(),
            content_hash: state.content_hash,
            built_at_unix: state.built_at_unix,
            stats: state.stats,
            consumer: None,
        };
        // Rebuild every derived index from the persisted, already
        // resolved data. Nothing here re-reads the tree: the snapshot is
        // the answer, and `verify` proves the snapshot was not edited.
        graph.finalize();
        graph.verify()?;
        Ok(Some(graph))
    }

    fn persisted(&self) -> PersistedGraph {
        PersistedGraph {
            schema: SCHEMA_VERSION,
            graph_version: GRAPH_VERSION.to_string(),
            root: self.root.to_string_lossy().to_string(),
            mission_hash: self.config.mission_hash.clone(),
            content_hash: self.content_hash.clone(),
            built_at_unix: self.built_at_unix,
            files: self.files.values().cloned().collect(),
            targets: self.targets.values().cloned().collect(),
            stats: self.stats.clone(),
        }
    }

    pub async fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(&self.persisted())?)
    }
}

fn scan_and_tests(scan: &FileScan) -> impl Iterator<Item = &TestNode> {
    scan.tests.iter()
}

fn absorb(graph: &mut TestGraph, scan: FileScan) {
    if scan.unbalanced {
        graph.stats.files_unbalanced = graph.stats.files_unbalanced.saturating_add(1);
    }
    graph
        .targets
        .entry(scan.target.key())
        .or_insert_with(|| scan.target.clone());
    graph.files.insert(scan.path.clone(), scan);
}

// ============================================================================
// WORKER RESULT
// ============================================================================

enum FileExtractResult {
    Fresh(FileScan),
    Reused(FileScan),
    SkipSize,
    SkipBinary,
    Error(String),
}

/// The three facts that must agree for a previous scan to be reused.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReuseKey {
    digest: String,
    crate_key: String,
    target_key: String,
}

// ============================================================================
// FILE SCAN CONSTRUCTION
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn scan_file(
    rel: &str,
    text: &str,
    digest: String,
    language: Language,
    mask_lang: MaskLang,
    target: &TestTarget,
    crate_key: &str,
    max_tests: usize,
    is_test_file: bool,
) -> FileScan {
    let lines: Vec<&str> = text.lines().collect();
    let masked = mask_source(&lines, mask_lang);
    let depths = brace_depths(&masked);
    let is_test_source = is_test_file || is_test_source(rel);

    let extracted = match mask_lang {
        MaskLang::Rust => extract_rust(rel, &masked, &lines, &depths, target, is_test_source),
        MaskLang::Python => extract_python(rel, &masked, target),
        MaskLang::Js => extract_js(rel, &masked, &lines, &depths, target),
        MaskLang::Go => extract_go(rel, &masked, &depths, target),
    };

    let mut tests = extracted.tests;
    tests.truncate(max_tests);
    // Ids are content-derived, so a collision is astronomically unlikely
    // and impossible to ignore: it would merge two tests into one.
    let mut seen: BTreeSet<u64> = BTreeSet::new();
    for t in tests.iter_mut() {
        while !seen.insert(t.id) {
            t.id = t.id.wrapping_add(1);
        }
    }

    let mut tokens: Vec<String> = Vec::new();
    for line in &masked {
        tokenize_identifiers(line, &mut tokens, MAX_IDENTIFIERS_PER_FILE);
    }

    let mut test_tokens: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for t in &tests {
        let mut toks: Vec<String> = Vec::new();
        let start = usize::try_from(t.start_line).unwrap_or(0);
        let end = usize::try_from(t.end_line).unwrap_or(start);
        for line in masked.iter().take(end.min(masked.len())).skip(start) {
            tokenize_identifiers(line, &mut toks, MAX_IDENTIFIERS_PER_TEST);
        }
        test_tokens.insert(t.id, toks);
    }

    FileScan {
        path: rel.to_string(),
        digest,
        language,
        harness: target.harness,
        harness_detected: target.harness_detected,
        crate_key: crate_key.to_string(),
        target: target.clone(),
        module_path: extracted.module_path,
        is_test_source,
        definitions: extracted.definitions,
        dependencies: Vec::new(),
        tests,
        unbalanced: extracted.unbalanced,
        tokens,
        test_tokens,
    }
}

fn graph_is_test_source(rel: &str) -> bool {
    is_test_source(rel)
}

// ============================================================================
// PERSISTENCE SHAPE
// ============================================================================

#[derive(Debug, Serialize, Deserialize)]
struct PersistedGraph {
    schema: u32,
    graph_version: String,
    root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mission_hash: Option<String>,
    content_hash: String,
    built_at_unix: i64,
    files: Vec<FileScan>,
    targets: Vec<TestTarget>,
    stats: TestGraphStats,
}

// ============================================================================
// HELPERS
// ============================================================================

fn detect_language(rel: &str, ext: &str) -> Language {
    if let Some(l) = Language::from_filename(rel.rsplit('/').next().unwrap_or(rel)) {
        return l;
    }
    if !ext.is_empty() {
        return Language::from_extension(ext);
    }
    let name = rel.rsplit('/').next().unwrap_or(rel);
    match name.split_once('.') {
        Some((_, e)) => Language::from_extension(e),
        None => Language::Other,
    }
}

fn is_binary(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(8 * 1024)].contains(&0u8)
}

fn rel_of(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let s = rel.to_string_lossy().replace('\\', "/");
    if s.is_empty() {
        return None;
    }
    let capped = truncate_string(s, MAX_PATH_BYTES);
    if capped.len() >= MAX_PATH_BYTES {
        return None;
    }
    Some(capped)
}

fn sha256_hex(domain: &[u8], data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(data);
    hex::encode(h.finalize())
}

fn compute_graph_hash(
    mission_hash: Option<&str>,
    files: &BTreeMap<String, FileScan>,
    targets: &BTreeMap<String, TestTarget>,
) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-test-graph-content-v1\x00");
    match mission_hash {
        Some(m) => {
            h.update(b"mission:");
            h.update(m.as_bytes());
        }
        None => h.update(b"mission:none"),
    }
    h.update(b"\x00");
    for (key, target) in targets {
        h.update(key.as_bytes());
        h.update(b"\x00");
        h.update(target.root.as_bytes());
        h.update(b"\x01");
    }
    for (path, scan) in files {
        h.update(path.as_bytes());
        h.update(b"\x00");
        h.update(scan.digest.as_bytes());
        h.update(b"\x01");
        h.update(scan.target.key().as_bytes());
        h.update(b"\x02");
        for dep in &scan.dependencies {
            h.update(dep.as_bytes());
            h.update(b"\x03");
        }
        for t in &scan.tests {
            h.update(t.id.to_le_bytes());
            h.update(t.qualified_name.as_bytes());
            h.update(b"\x00");
            h.update(t.kind.label().as_bytes());
            h.update(b"\x00");
            h.update(t.start_line.to_le_bytes());
            h.update(t.attributes.render().as_bytes());
            h.update(b"\x04");
            for s in t.symbols.iter().chain(t.helpers.iter()) {
                h.update(s.as_bytes());
                h.update(b"\x05");
            }
        }
        h.update(b"\x06");
    }
    hex::encode(h.finalize())
}

/// Truncation is delegated to the crate's single implementation so there
/// is one rule for "cap a string at N bytes" rather than one per module.
fn truncate_string(s: String, max: usize) -> String {
    crate::bounded::safe_truncate_string(s, max)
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
    truncate_string(out, MAX_PATH_BYTES)
}

fn short(s: &str) -> &str {
    let end = s.len().min(16);
    let mut cut = end;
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
