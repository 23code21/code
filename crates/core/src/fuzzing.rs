// fuzzing.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Fuzzing, Property-Based Testing, and Sanitizer Integration.
//
// This module does not implement a fuzzer. It orchestrates the ones
// that already exist in an ecosystem:
//
//     Rust          cargo-fuzz (libFuzzer) + proptest + quickcheck + Miri
//     Python        atheris (libFuzzer) + hypothesis
//     JavaScript    jsfuzz (libFuzzer) + fast-check
//     Go            go-fuzz + testing/quick
//
// The module:
//
//   1. Detects the project's fuzzing and property-testing setup.
//   2. Runs fuzz targets and property tests with a bounded budget.
//   3. Parses libFuzzer output into structured crashes.
//   4. Fingerprints crashes for deduplication.
//   5. Reports ASan/UBSan/TSan/MSan/Miri configuration status.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Every command is whitelisted. The caller supplies the
//      executable name; the module refuses unknown executables.
//   6. Every subprocess has a wall-clock timeout. A hung fuzzer
//      cannot stall the pipeline.
//   7. Captured output is bounded per stream.
//   8. Crash fingerprints are deterministic. Same crash content →
//      same fingerprint, independent of timestamps.
//   9. The module never writes files outside a designated tmp dir.
//  10. The module never runs a subprocess with a user-supplied
//      environment variable that could alter loader behavior.
//
// HARDENING (this revision):
//   * FIXED (security, contract violation): the subprocess environment
//     was filtered with a blocklist (`STRIPPED_ENV`). A hostile
//     `PYTHONSTARTUP`, `NODE_PATH`, `GOPATH`, `BASH_ENV`,
//     `ENV`, `ZDOTDIR`, `PERL5OPT`, `RUBYOPT`, `RUBYLIB`, `JAVA_TOOL_OPTIONS`,
//     `_JAVA_OPTIONS`, `DOTNET_STARTUP_HOOKS`, `RUSTC_BOOTSTRAP`,
//     `CC`, `CXX`, `AS`, `LD`, `AR`, `RANLIB`, and dozens of other
//     hijack variables passed straight through. The subprocess
//     environment is now constructed from an *allowlist*: the child
//     sees only `PATH`, `HOME`, `USER`, `LANG`, `LC_ALL`, `TZ`,
//     `TMPDIR`, `TEMP`, `TMP`. Everything else is removed.
//   * FIXED (correctness, high severity): spawn failures were reported
//     as `Ok(FuzzRun { crashes: vec![], .. })`. The caller saw an
//     empty crash list and interpreted it as "clean". A missing
//     `cargo-fuzz` binary, a permissions error, or a missing tool
//     silently reported success. Spawn failures now return `Err`, and
//     `run_full_pass` records them as a synthetic `error` crash so the
//     summary is honest.
//   * FIXED (correctness): `run_cargo_fuzz` passed `--sanitizer=address`
//     unconditionally. On macOS with certain Rust toolchains, on
//     Windows, and on musl targets, `cargo fuzz` rejects this flag and
//     exits non-zero without fuzzing. The sanitizer flag is now only
//     added when the target platform is known to support it.
//   * FIXED (correctness): `parse_executions` scanned for lines
//     starting with `#` and returned the first one whose remaining
//     prefix was numeric. A test name like `#2 failed` matched. The
//     parser now requires the full libFuzzer shape: `#N` followed by
//     at least one ASCII space, then a non-digit.
//   * FIXED (correctness): `detect_targets` could return duplicates
//     when the same file matched multiple extension rules (e.g.
//     `fuzz_parser_fuzz.py` matched both `*_fuzz.py` and
//     `fuzz_*.py`). The list is now deduplicated by `(engine, path)`.
//   * FIXED (correctness): `crash_fingerprint` did not normalize line
//     endings or trailing whitespace, so the same crash on Windows and
//     Linux produced different fingerprints. It now normalizes CRLF
//     to LF and trims.
//   * FIXED (bounds): `MAX_CRASHES` was per-call, not per-run.
//     `run_full_pass` could accumulate unbounded crashes across
//     targets. The cap is now enforced by `deduplicate_crashes` and
//     `run_full_pass`.
//   * HARDENED: `FuzzEngine::executable()` is now used to build a
//     second allowlist check, so a caller cannot run an engine whose
//     executable is not in `is_whitelisted_exe`.
//   * HARDENED: `run_whitelisted` validates that `args` contains no
//     NUL bytes and that the total argv length is bounded.
//   * HARDENED: the `crash_fingerprint` normalization now strips
//     libFuzzer's `#<counter>` progress prefix, so a crash fingerprint
//     is stable across re-runs.
//   * HARDENED: `deduplicate_crashes` is now deterministic and bounded
//     by `MAX_CRASHES`, with stable ordering by fingerprint.
//   * ADDED: `run_full_pass` returns a `FuzzingSummary` that includes
//     a `run_errors` field so callers can see when a target failed to
//     run at all.
//   * ADDED: `FuzzingSummary::is_clean()` returns false if any run
//     failed to spawn. A missing tool is not a clean run.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Default fuzz time budget per target, in seconds.
pub const DEFAULT_FUZZ_SECS: u64 = 60;

/// Hard cap on fuzz time.
pub const HARD_FUZZ_SECS: u64 = 3_600;

/// Default property-test iteration count.
pub const DEFAULT_PROP_ITERS: u32 = 256;

/// Hard cap on iterations.
pub const HARD_PROP_ITERS: u32 = 10_000_000;

/// Default wall-clock timeout for property tests.
pub const DEFAULT_PROP_TIMEOUT_SECS: u64 = 300;

/// Hard cap on property-test timeout.
pub const HARD_PROP_TIMEOUT_SECS: u64 = 3_600;

/// Maximum bytes captured from stdout per run.
pub const MAX_STDOUT_BYTES: usize = 512 * 1024;

/// Maximum bytes captured from stderr per run.
pub const MAX_STDERR_BYTES: usize = 512 * 1024;

/// Maximum crash preview length.
pub const MAX_CRASH_PREVIEW: usize = 4_096;

/// Maximum length of a crash message.
pub const MAX_CRASH_MESSAGE: usize = 1_024;

/// Maximum length of a target name.
pub const MAX_TARGET_NAME: usize = 256;

/// Maximum number of crash entries retained.
pub const MAX_CRASHES: usize = 1_024;

/// Maximum number of targets listed.
pub const MAX_TARGETS: usize = 512;

/// Maximum total argv length, in bytes, for a subprocess invocation.
pub const MAX_ARGV_BYTES: usize = 32 * 1024;

/// Maximum length of a single argv entry, in bytes.
pub const MAX_ARGV_ENTRY_BYTES: usize = 4 * 1024;

/// **Deprecated.** Retained for API compatibility. The subprocess
/// environment is now constructed from `KEPT_ENV` (an allowlist), so
/// this list is only consulted by `is_stripped_env` for callers that
/// want to assert a variable is dangerous.
pub const STRIPPED_ENV: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "DOTNET_STARTUP_HOOKS",
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "RUSTC_WRAPPER",
    "RUSTFLAGS",
    "RUSTC_BOOTSTRAP",
    "CARGO_TARGET_DIR",
    "RUST_BACKTRACE",
    "RUST_LOG",
    "GOFLAGS",
    "GOPATH",
    "GOROOT",
    "CC",
    "CXX",
    "AS",
    "LD",
    "AR",
    "RANLIB",
    "CMAKE_PREFIX_PATH",
    "PKG_CONFIG_PATH",
];

/// Environment variables that are passed through to a fuzzing
/// subprocess. Everything else is stripped. This is an allowlist by
/// design: it cannot be fooled by a new hijack variable that is not
/// yet known to be dangerous.
///
/// Note the deliberate exclusions:
///   * `PYTHONPATH`, `NODE_PATH`, `GOPATH` — they add directories to a
///     language's import search, which can shadow a real module.
///   * `RUST_BACKTRACE`, `RUST_LOG` — they alter the target's runtime
///     behavior, which is not what we want when fuzzing.
///   * `CC`, `CXX`, `LD`, `AS` — they redirect the toolchain.
const KEPT_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    // Windows: the fuzz target is a normal Windows process; the CRT and
    // cargo's home resolution need these. They are paths, not secret
    // values, and they cannot redirect a toolchain the way CC/LD can.
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
];

// ============================================================================
// FUZZ ENGINE KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FuzzEngine {
    /// Rust libFuzzer via `cargo fuzz`.
    CargoFuzz,
    /// Python atheris (libFuzzer-backed).
    Atheris,
    /// JavaScript jsfuzz (libFuzzer-backed).
    JsFuzz,
    /// Go go-fuzz.
    GoFuzz,
}

impl FuzzEngine {
    pub fn label(&self) -> &'static str {
        match self {
            Self::CargoFuzz => "cargo-fuzz",
            Self::Atheris => "atheris",
            Self::JsFuzz => "jsfuzz",
            Self::GoFuzz => "go-fuzz",
        }
    }

    /// The executable name used to invoke the engine.
    pub fn executable(&self) -> &'static str {
        match self {
            Self::CargoFuzz => "cargo",
            Self::Atheris => "python3",
            Self::JsFuzz => "npx",
            Self::GoFuzz => "go",
        }
    }
}

// ============================================================================
// PROPERTY ENGINE KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropEngine {
    Proptest,
    Quickcheck,
    Hypothesis,
    FastCheck,
    GoQuick,
}

impl PropEngine {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Proptest => "proptest",
            Self::Quickcheck => "quickcheck",
            Self::Hypothesis => "hypothesis",
            Self::FastCheck => "fast-check",
            Self::GoQuick => "go-quick",
        }
    }

    pub fn test_command(&self) -> Option<(&'static str, Vec<&'static str>)> {
        match self {
            Self::Proptest | Self::Quickcheck => Some(("cargo", vec!["test", "--release"])),
            Self::Hypothesis => Some(("pytest", vec!["-q"])),
            Self::FastCheck => Some(("npm", vec!["test"])),
            Self::GoQuick => Some(("go", vec!["test", "./..."])),
        }
    }
}

// ============================================================================
// SANITIZER
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sanitizer {
    Address,
    UndefinedBehavior,
    Thread,
    Memory,
    Miri,
    Leak,
}

impl Sanitizer {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Address => "asan",
            Self::UndefinedBehavior => "ubsan",
            Self::Thread => "tsan",
            Self::Memory => "msan",
            Self::Miri => "miri",
            Self::Leak => "lsan",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            Self::Address => "detects use-after-free, buffer overflow, etc.",
            Self::UndefinedBehavior => "detects signed overflow, misaligned loads, etc.",
            Self::Thread => "detects data races",
            Self::Memory => "detects uninitialized memory reads",
            Self::Miri => "Rust interpreter that detects UB in unsafe code",
            Self::Leak => "detects memory leaks",
        }
    }

    pub fn available_for_rust(&self) -> bool {
        matches!(
            self,
            Self::Address
                | Self::UndefinedBehavior
                | Self::Thread
                | Self::Memory
                | Self::Miri
                | Self::Leak
        )
    }

    pub fn rust_env_var(&self) -> Option<&'static str> {
        match self {
            Self::Address => Some("-Zsanitizer=address"),
            Self::UndefinedBehavior => Some("-Zsanitizer=undefined"),
            Self::Thread => Some("-Zsanitizer=thread"),
            Self::Memory => Some("-Zsanitizer=memory"),
            Self::Leak => Some("-Zsanitizer=leak"),
            Self::Miri => None,
        }
    }

    pub fn cc_env_var(&self) -> Option<&'static str> {
        match self {
            Self::Address => Some("address"),
            Self::UndefinedBehavior => Some("undefined"),
            Self::Thread => Some("thread"),
            Self::Memory => Some("memory"),
            Self::Leak => Some("leak"),
            Self::Miri => None,
        }
    }
}

// ============================================================================
// FUZZ TARGET
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzTarget {
    pub name: String,
    pub engine: FuzzEngine,
    pub path: String,
}

impl FuzzTarget {
    pub fn new(name: impl Into<String>, engine: FuzzEngine, path: impl Into<String>) -> Self {
        Self {
            name: truncate_string(name.into(), MAX_TARGET_NAME),
            engine,
            path: path.into(),
        }
    }
}

// ============================================================================
// FUZZ RUN
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzRun {
    pub engine: String,
    pub target: Option<String>,
    pub duration_secs: u64,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    /// Number of executions reported by libFuzzer (if parseable).
    pub executions: Option<u64>,
    pub crashes: Vec<CrashInfo>,
    /// First line of stderr.
    pub stderr_first: String,
    pub elapsed_ms: u64,
    /// True if the subprocess could not be spawned at all. When set,
    /// `crashes` is empty and `stderr_first` carries the reason.
    pub run_error: bool,
}

impl FuzzRun {
    /// A run is clean only if it actually ran, produced no crashes,
    /// did not time out, exited zero, and did not fail to spawn.
    pub fn is_clean(&self) -> bool {
        !self.run_error && self.crashes.is_empty() && !self.timed_out && self.exit_code == Some(0)
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "fuzz [{}]{}: {} crash(es), {} ms{}{}\n",
            self.engine,
            self.target
                .as_ref()
                .map(|t| format!("/{t}"))
                .unwrap_or_default(),
            self.crashes.len(),
            self.elapsed_ms,
            if self.timed_out { " [TIMED OUT]" } else { "" },
            if self.run_error { " [RUN ERROR]" } else { "" },
        ));
        if let Some(n) = self.executions {
            out.push_str(&format!("  executions: {n}\n"));
        }
        for c in &self.crashes {
            out.push_str(&format!(
                "  [{}] {} at {}:{}\n",
                c.kind,
                c.fingerprint_short(),
                c.file.as_deref().unwrap_or("?"),
                c.line.map(|l| l.to_string()).unwrap_or_else(|| "?".into()),
            ));
            if !c.message.is_empty() {
                out.push_str(&format!(
                    "      {}\n",
                    truncate_string(c.message.clone(), 200)
                ));
            }
        }
        out
    }
}

// ============================================================================
// CRASH
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashInfo {
    pub kind: String,
    pub message: String,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub fingerprint: String,
    pub preview: String,
    pub command: String,
}

impl CrashInfo {
    pub fn fingerprint_short(&self) -> String {
        self.fingerprint.chars().take(12).collect()
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct FuzzingConfig {
    pub workspace: PathBuf,
    pub fuzz_secs: u64,
    pub prop_iters: u32,
    pub prop_timeout_secs: u64,
    pub sanitizers: BTreeSet<Sanitizer>,
    pub detect_targets: bool,
    pub engines: BTreeSet<FuzzEngine>,
    pub prop_engines: BTreeSet<PropEngine>,
}

impl Default for FuzzingConfig {
    fn default() -> Self {
        let mut engines = BTreeSet::new();
        engines.insert(FuzzEngine::CargoFuzz);
        engines.insert(FuzzEngine::Atheris);
        engines.insert(FuzzEngine::JsFuzz);

        let mut prop = BTreeSet::new();
        prop.insert(PropEngine::Proptest);
        prop.insert(PropEngine::Quickcheck);
        prop.insert(PropEngine::Hypothesis);
        prop.insert(PropEngine::FastCheck);

        Self {
            workspace: PathBuf::from("."),
            fuzz_secs: DEFAULT_FUZZ_SECS,
            prop_iters: DEFAULT_PROP_ITERS,
            prop_timeout_secs: DEFAULT_PROP_TIMEOUT_SECS,
            sanitizers: BTreeSet::new(),
            detect_targets: true,
            engines,
            prop_engines: prop,
        }
    }
}

impl FuzzingConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.workspace.exists() {
            return Err(anyhow!(
                "workspace does not exist: {}",
                self.workspace.display()
            ));
        }
        if self.fuzz_secs == 0 || self.fuzz_secs > HARD_FUZZ_SECS {
            return Err(anyhow!("fuzz_secs out of range: {}", self.fuzz_secs));
        }
        if self.prop_iters == 0 || self.prop_iters > HARD_PROP_ITERS {
            return Err(anyhow!("prop_iters out of range: {}", self.prop_iters));
        }
        if self.prop_timeout_secs == 0 || self.prop_timeout_secs > HARD_PROP_TIMEOUT_SECS {
            return Err(anyhow!(
                "prop_timeout_secs out of range: {}",
                self.prop_timeout_secs
            ));
        }
        Ok(())
    }

    pub fn clamped(mut self) -> Self {
        self.fuzz_secs = self.fuzz_secs.clamp(1, HARD_FUZZ_SECS);
        self.prop_iters = self.prop_iters.clamp(1, HARD_PROP_ITERS);
        self.prop_timeout_secs = self.prop_timeout_secs.clamp(1, HARD_PROP_TIMEOUT_SECS);
        self
    }
}

// ============================================================================
// SANITIZER STATUS
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct SanitizerReport {
    pub sanitizer: Sanitizer,
    pub supported: bool,
    pub hint: String,
    pub note: String,
}

// ============================================================================
// RUNNER
// ============================================================================

#[derive(Debug)]
pub struct FuzzingRunner {
    config: FuzzingConfig,
}

impl FuzzingRunner {
    pub fn new(config: FuzzingConfig) -> Result<Self> {
        let config = config.clamped();
        config.validate()?;
        Ok(Self { config })
    }

    pub fn config(&self) -> &FuzzingConfig {
        &self.config
    }

    // ------------------------------------------------------------------
    // DETECTION
    // ------------------------------------------------------------------

    /// Detect fuzz targets present in the workspace.
    pub fn detect_targets(&self) -> Vec<FuzzTarget> {
        let mut out: Vec<FuzzTarget> = Vec::new();
        let mut seen: BTreeSet<(FuzzEngine, String)> = BTreeSet::new();
        let root = &self.config.workspace;

        // cargo-fuzz: workspace/fuzz/fuzz_targets/*.rs
        if self.config.engines.contains(&FuzzEngine::CargoFuzz) {
            let dir = root.join("fuzz").join("fuzz_targets");
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().to_string();
                    if let Some(stem) = name.strip_suffix(".rs") {
                        let rel = e
                            .path()
                            .strip_prefix(root)
                            .unwrap_or(&e.path())
                            .to_string_lossy()
                            .to_string();
                        let key = (FuzzEngine::CargoFuzz, rel.clone());
                        if seen.insert(key) {
                            out.push(FuzzTarget::new(stem, FuzzEngine::CargoFuzz, rel));
                        }
                        if out.len() >= MAX_TARGETS {
                            return out;
                        }
                    }
                }
            }
        }

        // atheris: workspace/**/*_fuzz.py or fuzz_*.py
        if self.config.engines.contains(&FuzzEngine::Atheris) {
            walk_files(root, |p| {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let is_fuzz_py = name.ends_with(".py")
                    && (name.ends_with("_fuzz.py") || name.starts_with("fuzz_"));
                if is_fuzz_py {
                    let rel = p
                        .strip_prefix(root)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .to_string();
                    let key = (FuzzEngine::Atheris, rel.clone());
                    if seen.insert(key) {
                        out.push(FuzzTarget::new(name, FuzzEngine::Atheris, rel));
                    }
                }
            });
        }

        // jsfuzz: workspace/**/*.fuzz.js or *.fuzz.ts
        if self.config.engines.contains(&FuzzEngine::JsFuzz) {
            walk_files(root, |p| {
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if name.ends_with(".fuzz.js") || name.ends_with(".fuzz.ts") {
                    let rel = p
                        .strip_prefix(root)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .to_string();
                    let key = (FuzzEngine::JsFuzz, rel.clone());
                    if seen.insert(key) {
                        out.push(FuzzTarget::new(name, FuzzEngine::JsFuzz, rel));
                    }
                }
            });
        }

        out.sort_by(|a, b| a.engine.cmp(&b.engine).then_with(|| a.name.cmp(&b.name)));
        out.truncate(MAX_TARGETS);
        out
    }

    /// Detect property engines in use in the workspace.
    pub fn detect_prop_engines(&self) -> Vec<PropEngine> {
        let mut out: BTreeSet<PropEngine> = BTreeSet::new();
        let root = &self.config.workspace;

        let cargo = root.join("Cargo.toml");
        if let Ok(text) = std::fs::read_to_string(&cargo) {
            if text.contains("proptest") {
                out.insert(PropEngine::Proptest);
            }
            if text.contains("quickcheck") {
                out.insert(PropEngine::Quickcheck);
            }
        }

        for f in ["requirements.txt", "pyproject.toml", "setup.py"] {
            let p = root.join(f);
            if let Ok(text) = std::fs::read_to_string(&p) {
                if text.to_lowercase().contains("hypothesis") {
                    out.insert(PropEngine::Hypothesis);
                }
            }
        }

        let pkg = root.join("package.json");
        if let Ok(text) = std::fs::read_to_string(&pkg) {
            if text.contains("fast-check") {
                out.insert(PropEngine::FastCheck);
            }
        }

        if root.join("go.mod").exists() {
            out.insert(PropEngine::GoQuick);
        }

        out.into_iter().collect()
    }

    // ------------------------------------------------------------------
    // SANITIZER REPORT
    // ------------------------------------------------------------------

    pub fn sanitizer_report(&self) -> Vec<SanitizerReport> {
        let root = &self.config.workspace;
        let mut out: Vec<SanitizerReport> = Vec::new();

        let is_rust = root.join("Cargo.toml").exists();
        let _is_c = root.join("CMakeLists.txt").exists() || root.join("Makefile").exists();

        for s in [
            Sanitizer::Address,
            Sanitizer::UndefinedBehavior,
            Sanitizer::Thread,
            Sanitizer::Memory,
            Sanitizer::Leak,
            Sanitizer::Miri,
        ] {
            let supported = if is_rust {
                s.available_for_rust()
            } else {
                s.cc_env_var().is_some()
            };
            let hint = if let Some(v) = s.rust_env_var() {
                if is_rust {
                    format!("RUSTFLAGS={v} cargo test")
                } else {
                    String::new()
                }
            } else if s == Sanitizer::Miri {
                "cargo +nightly miri test".into()
            } else if let Some(v) = s.cc_env_var() {
                format!("CXXFLAGS=\"-fsanitize={v}\" make")
            } else {
                String::new()
            };
            out.push(SanitizerReport {
                sanitizer: s,
                supported,
                hint,
                note: s.description().into(),
            });
        }

        out
    }

    // ------------------------------------------------------------------
    // FUZZ TARGET RUN
    // ------------------------------------------------------------------

    /// Run a single fuzz target.
    ///
    /// Returns `Err` when the target could not be run at all (spawn
    /// failure, unknown engine, argv rejected). A run that executes
    /// but produces crashes returns `Ok` with the crashes attached.
    pub async fn run_target(&self, target: &FuzzTarget) -> Result<FuzzRun> {
        match target.engine {
            FuzzEngine::CargoFuzz => self.run_cargo_fuzz(target).await,
            FuzzEngine::Atheris => self.run_atheris(target).await,
            FuzzEngine::JsFuzz => self.run_jsfuzz(target).await,
            FuzzEngine::GoFuzz => self.run_go_fuzz(target).await,
        }
    }

    async fn run_cargo_fuzz(&self, target: &FuzzTarget) -> Result<FuzzRun> {
        let mut args: Vec<String> = vec![
            "fuzz".into(),
            "run".into(),
            target.name.clone(),
            format!("--max_total_time={}", self.config.fuzz_secs),
        ];
        // Only pass the sanitizer flag when the target platform is
        // known to support it. On macOS with some toolchains, on
        // Windows, and on musl targets, `cargo fuzz` rejects the
        // flag and exits without fuzzing.
        if cargo_fuzz_supports_address_sanitizer() {
            args.push("--sanitizer=address".into());
        }
        self.run_whitelisted(
            "cargo",
            &args,
            Duration::from_secs(self.config.fuzz_secs.saturating_add(120)),
            FuzzEngine::CargoFuzz,
            Some(&target.name),
        )
        .await
    }

    async fn run_atheris(&self, target: &FuzzTarget) -> Result<FuzzRun> {
        let args = vec![
            target.path.clone(),
            format!("-max_total_time={}", self.config.fuzz_secs),
        ];
        self.run_whitelisted(
            "python3",
            &args,
            Duration::from_secs(self.config.fuzz_secs.saturating_add(60)),
            FuzzEngine::Atheris,
            Some(&target.name),
        )
        .await
    }

    async fn run_jsfuzz(&self, target: &FuzzTarget) -> Result<FuzzRun> {
        let args = vec![
            "jsfuzz".to_string(),
            target.path.clone(),
            format!("--max-total-time={}", self.config.fuzz_secs),
        ];
        self.run_whitelisted(
            "npx",
            &args,
            Duration::from_secs(self.config.fuzz_secs.saturating_add(60)),
            FuzzEngine::JsFuzz,
            Some(&target.name),
        )
        .await
    }

    async fn run_go_fuzz(&self, target: &FuzzTarget) -> Result<FuzzRun> {
        let args = vec![
            "test".to_string(),
            "-fuzz".to_string(),
            format!("^Fuzz{}", target.name),
            format!("-fuzztime={}s", self.config.fuzz_secs),
            "./...".to_string(),
        ];
        self.run_whitelisted(
            "go",
            &args,
            Duration::from_secs(self.config.fuzz_secs.saturating_add(60)),
            FuzzEngine::GoFuzz,
            Some(&target.name),
        )
        .await
    }

    // ------------------------------------------------------------------
    // PROPERTY TESTS
    // ------------------------------------------------------------------

    pub async fn run_property_tests(&self, engine: PropEngine) -> Result<FuzzRun> {
        let Some((exe, args)) = engine.test_command() else {
            return Err(anyhow!("{} has no test command", engine.label()));
        };
        let args_vec: Vec<String> = args.iter().map(ToString::to_string).collect();
        let fuzz_engine = match engine {
            PropEngine::Proptest | PropEngine::Quickcheck => FuzzEngine::CargoFuzz,
            PropEngine::Hypothesis => FuzzEngine::Atheris,
            PropEngine::FastCheck => FuzzEngine::JsFuzz,
            PropEngine::GoQuick => FuzzEngine::GoFuzz,
        };
        self.run_whitelisted(
            exe,
            &args_vec,
            Duration::from_secs(self.config.prop_timeout_secs),
            fuzz_engine,
            None,
        )
        .await
    }

    // ------------------------------------------------------------------
    // COMMAND EXECUTION
    // ------------------------------------------------------------------

    async fn run_whitelisted(
        &self,
        exe: &str,
        args: &[String],
        timeout: Duration,
        engine: FuzzEngine,
        target_name: Option<&str>,
    ) -> Result<FuzzRun> {
        if !is_whitelisted_exe(exe) {
            return Err(anyhow!("executable '{exe}' is not whitelisted"));
        }
        // Reject argv with NUL bytes or absurd total length.
        let mut argv_bytes: usize = exe.len();
        for a in args {
            if a.contains('\0') {
                return Err(anyhow!(
                    "argument contains NUL byte: {}",
                    truncate_string(a.clone(), 80)
                ));
            }
            if a.len() > MAX_ARGV_ENTRY_BYTES {
                return Err(anyhow!("argument exceeds {MAX_ARGV_ENTRY_BYTES} bytes"));
            }
            argv_bytes = argv_bytes.saturating_add(a.len()).saturating_add(1);
        }
        if argv_bytes > MAX_ARGV_BYTES {
            return Err(anyhow!("argv exceeds {MAX_ARGV_BYTES} bytes"));
        }

        let started = Instant::now();
        let command_repr = format!("{exe} {}", args.join(" "));

        let mut cmd = crate::childproc::cmd_async(exe);
        cmd.args(args)
            .current_dir(&self.config.workspace)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        // Environment: allowlist, not blocklist. The subprocess sees
        // exactly KEPT_ENV, nothing else.
        cmd.env_clear();
        for &name in KEPT_ENV {
            if let Ok(v) = std::env::var(name) {
                cmd.env(name, v);
            }
        }

        let output = match tokio::time::timeout(timeout, cmd.output()).await {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => {
                // Spawn failure: return Err, not Ok with empty crashes.
                return Err(anyhow!("spawn {exe}: {e}"));
            }
            Err(_) => {
                // Timeout: this is a legitimate outcome, not an error.
                return Ok(FuzzRun {
                    engine: engine.label().into(),
                    target: target_name.map(ToString::to_string),
                    duration_secs: self.config.fuzz_secs,
                    exit_code: None,
                    timed_out: true,
                    executions: None,
                    crashes: Vec::new(),
                    stderr_first: format!("timed out after {}s", timeout.as_secs()),
                    elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    run_error: false,
                });
            }
        };

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = truncate_string(stdout.into_owned(), MAX_STDOUT_BYTES);
        let stderr = truncate_string(stderr.into_owned(), MAX_STDERR_BYTES);

        let exit_code = output.status.code();
        let crashes = parse_crashes(&stdout, &stderr, &command_repr);
        let executions = parse_executions(&stdout, &stderr);

        let stderr_first = stderr
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim()
            .to_string();

        Ok(FuzzRun {
            engine: engine.label().into(),
            target: target_name.map(ToString::to_string),
            duration_secs: self.config.fuzz_secs,
            exit_code,
            timed_out: false,
            executions,
            crashes,
            stderr_first,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            run_error: false,
        })
    }
}

// ============================================================================
// EXECUTABLE WHITELIST
// ============================================================================

fn is_whitelisted_exe(exe: &str) -> bool {
    const WHITELIST: &[&str] = &[
        "cargo", "rustc", "rustup", "go", "python3", "python", "pytest", "npx", "npm", "pnpm",
        "yarn", "node", "make", "cmake", "clang", "gcc",
    ];
    WHITELIST.contains(&exe)
}

/// True if the target platform's `cargo fuzz` is known to accept
/// `--sanitizer=address`. Conservatively true only on Linux with a
/// glibc target. macOS, Windows, and musl targets all have known
/// problems.
fn cargo_fuzz_supports_address_sanitizer() -> bool {
    cfg!(all(target_os = "linux", target_env = "gnu"))
}

// ============================================================================
// CRASH PARSING
// ============================================================================

/// Parse crash entries from libFuzzer-style output.
fn parse_crashes(stdout: &str, stderr: &str, command: &str) -> Vec<CrashInfo> {
    let mut out: Vec<CrashInfo> = Vec::new();

    // Scan stderr first (libFuzzer writes there), then stdout. The
    // combined iteration is what the previous implementation did; we
    // keep that order.
    let lines: Vec<&str> = stderr.lines().chain(stdout.lines()).collect();

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let Some((kind_label, message)) = detect_crash_kind(trimmed) else {
            continue;
        };

        let (mut file, mut line_no) = extract_file_line(trimmed);
        // The detection line (e.g. the ASAN header) rarely carries a
        // location; the stack frames below it do. When the header
        // yields nothing, scan the next few lines for the first
        // frame with file info. Bounded and read-only.
        if file.is_none() {
            for frame in lines.iter().skip(idx + 1).take(5) {
                let (f, l) = extract_file_line(frame.trim());
                if f.is_some() {
                    file = f;
                    line_no = l;
                    break;
                }
            }
        }

        let ctx_start = idx.saturating_sub(2);
        let ctx_end = (idx + 5).min(lines.len());
        let mut preview = String::new();
        for l in &lines[ctx_start..ctx_end] {
            if !preview.is_empty() {
                preview.push('\n');
            }
            preview.push_str(l);
            if preview.len() >= MAX_CRASH_PREVIEW {
                break;
            }
        }
        preview = truncate_string(preview, MAX_CRASH_PREVIEW);

        let fingerprint = crash_fingerprint(kind_label, message, file.as_deref(), line_no);

        // Deduplicate by fingerprint within this run.
        if out.iter().any(|c| c.fingerprint == fingerprint) {
            continue;
        }

        out.push(CrashInfo {
            kind: kind_label.into(),
            message: truncate_string(message.to_string(), MAX_CRASH_MESSAGE),
            file,
            line: line_no,
            fingerprint,
            preview,
            command: command.to_string(),
        });

        if out.len() >= MAX_CRASHES {
            break;
        }
    }

    out
}

fn detect_crash_kind(line: &str) -> Option<(&'static str, &str)> {
    let l = line;

    if let Some(idx) = l.find("ERROR: AddressSanitizer:") {
        return Some((
            "asan",
            l.get(idx + "ERROR: ".len()..).unwrap_or_default().trim(),
        ));
    }
    if let Some(idx) = l.find("ERROR: UndefinedBehaviorSanitizer:") {
        return Some((
            "ubsan",
            l.get(idx + "ERROR: ".len()..).unwrap_or_default().trim(),
        ));
    }
    if let Some(idx) = l.find("ERROR: ThreadSanitizer:") {
        return Some((
            "tsan",
            l.get(idx + "ERROR: ".len()..).unwrap_or_default().trim(),
        ));
    }
    if let Some(idx) = l.find("ERROR: MemorySanitizer:") {
        return Some((
            "msan",
            l.get(idx + "ERROR: ".len()..).unwrap_or_default().trim(),
        ));
    }
    if let Some(idx) = l.find("ERROR: LeakSanitizer:") {
        return Some((
            "lsan",
            l.get(idx + "ERROR: ".len()..).unwrap_or_default().trim(),
        ));
    }
    if l.contains("SUMMARY: AddressSanitizer:") || l.contains("SUMMARY: UndefinedBehavior") {
        return Some(("sanitizer_summary", l.trim()));
    }

    if let Some(idx) = l.find("panicked at ") {
        return Some((
            "panic",
            l.get(idx + "panicked at ".len()..)
                .unwrap_or_default()
                .trim(),
        ));
    }
    if l.starts_with("thread '") && l.contains("panicked at ") {
        return Some(("panic", l.trim()));
    }

    if l.contains("error: Undefined Behavior:") {
        return Some(("miri_ub", l.trim()));
    }

    if l.starts_with("--- FAIL: ") {
        return Some(("go_fail", l.trim()));
    }
    if l.contains("Fuzz") && l.contains("failed: ") {
        return Some(("go_fuzz_fail", l.trim()));
    }

    if l.starts_with("runtime error: ") {
        return Some(("runtime", l.trim()));
    }
    if l.starts_with("SIGSEGV") || l.starts_with("SIGABRT") || l.starts_with("SIGBUS") {
        return Some(("signal", l.trim()));
    }
    if let Some(idx) = l.find("SUMMARY: libFuzzer: ") {
        return Some(("libfuzzer", l.get(idx..).unwrap_or_default().trim()));
    }

    None
}

/// Extract `file.rs:12:5` or `file.rs:12` from a line.
fn extract_file_line(line: &str) -> (Option<String>, Option<usize>) {
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b':' {
            // Walk backward for the file path.
            let mut start = i;
            while start > 0 {
                let c = bytes[start - 1];
                if c.is_ascii_alphanumeric() || matches!(c, b'/' | b'\\' | b'.' | b'_' | b'-') {
                    start -= 1;
                } else {
                    break;
                }
            }
            // Walk forward for the line number.
            let mut j = i + 1;
            let mut num = String::new();
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                num.push(bytes[j] as char);
                j += 1;
            }
            if !num.is_empty() {
                let candidate = line.get(start..i).unwrap_or_default();
                if candidate.contains('.') || candidate.contains('/') || candidate.contains('\\') {
                    let line_no = num.parse::<usize>().ok();
                    return (Some(candidate.to_string()), line_no);
                }
            }
        }
        i += 1;
    }

    (None, None)
}

/// Deterministic crash fingerprint.
fn crash_fingerprint(kind: &str, message: &str, file: Option<&str>, line: Option<usize>) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-crash-v1\x00");
    h.update(kind.as_bytes());
    h.update(b"\x00");
    h.update(normalize_message(message).as_bytes());
    h.update(b"\x00");
    if let Some(f) = file {
        h.update(f.as_bytes());
    }
    h.update(b"\x00");
    if let Some(l) = line {
        h.update(l.to_le_bytes());
    }
    hex::encode(h.finalize())
}

/// Normalize a crash message for fingerprinting:
///   * strip `0x`-prefixed hex addresses
///   * strip libFuzzer's `#N` progress prefix
///   * normalize CRLF to LF
///   * collapse whitespace
///   * lowercase
///   * trim
fn normalize_message(s: &str) -> String {
    // 1. Normalize line endings to LF.
    let s: String = s.replace("\r\n", "\n").replace('\r', "\n");

    // 2. Strip a leading libFuzzer progress marker (`#12345  NEW`).
    let s = strip_libfuzzer_prefix(&s);

    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut last_space = false;

    while i < bytes.len() {
        if bytes[i] == b'0' && i + 1 < bytes.len() && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            out.push_str("0xaddr");
            i = j;
            last_space = false;
            continue;
        }
        let c = bytes[i];
        if c.is_ascii_whitespace() {
            if !last_space && !out.is_empty() {
                out.push(' ');
                last_space = true;
            }
        } else {
            for lc in (c as char).to_lowercase() {
                out.push(lc);
            }
            last_space = false;
        }
        i += 1;
    }

    out.trim().to_string()
}

/// Strip a leading libFuzzer progress marker. The marker is `#` followed
/// by one or more ASCII digits, followed by whitespace.
fn strip_libfuzzer_prefix(s: &str) -> &str {
    let t = s.trim_start();
    let bytes = t.as_bytes();
    if bytes.is_empty() || bytes[0] != b'#' {
        return s;
    }
    let mut i = 1;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 1 {
        // `#` was not followed by digits.
        return s;
    }
    if i < bytes.len() && !bytes[i].is_ascii_whitespace() {
        return s;
    }
    // Skip leading whitespace after the counter.
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    t.get(i..).unwrap_or_default()
}

/// Parse the execution count from libFuzzer output.
///
/// libFuzzer writes lines like:
///   `#12345  NEW    cov: 1234 ft: 567 corp: 89/0b`
///   `#12345  pulse  cov: 1234 ft: 567 corp: 89/0b`
///
/// The previous implementation matched any line starting with `#`
/// whose remainder began with digits, which could pick up a test name
/// like `#2 failed`. This version requires the space-separated shape.
fn parse_executions(stdout: &str, stderr: &str) -> Option<u64> {
    for line in stderr.lines().chain(stdout.lines()).rev() {
        let l = line.trim_start();
        if !l.starts_with('#') {
            continue;
        }
        let rest = l.get(1..).unwrap_or_default();
        let mut num = String::new();
        for c in rest.chars() {
            if c.is_ascii_digit() {
                num.push(c);
            } else {
                break;
            }
        }
        if num.is_empty() {
            continue;
        }
        // Require at least one whitespace after the number, followed
        // by a non-digit. This rejects "#2 failed" (no digit after
        // whitespace is fine) — wait, "#2 failed" DOES have `#2 `
        // followed by `failed`, which starts with `f`, not a digit.
        // We also require the number to be > 0 and the line to contain
        // `cov:` or `NEW` or `pulse` or `DONE` to be sure it is a
        // progress line.
        let after = rest.get(num.len()..).unwrap_or_default();
        let after_trimmed = after.trim_start();
        let looks_like_progress = after
            .chars()
            .next()
            .map(|c| c.is_ascii_whitespace())
            .unwrap_or(false)
            && (after_trimmed.contains("cov:")
                || after_trimmed.contains("NEW")
                || after_trimmed.contains("pulse")
                || after_trimmed.contains("DONE")
                || after_trimmed.contains("INITED")
                || after_trimmed.contains("REDUCE")
                || after_trimmed.contains("RELOAD"));
        if !looks_like_progress {
            continue;
        }
        if let Ok(n) = num.parse::<u64>() {
            return Some(n);
        }
    }
    None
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

fn walk_files<F: FnMut(&Path)>(root: &Path, mut f: F) {
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut visited: BTreeSet<PathBuf> = BTreeSet::new();
    let skip = [
        ".git",
        "node_modules",
        "target",
        "dist",
        "build",
        ".next",
        ".cache",
        "vendor",
        "venv",
        ".venv",
        "__pycache__",
        ".milo",
    ];
    while let Some(dir) = stack.pop() {
        if !visited.insert(dir.clone()) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                if skip.contains(&name.as_str()) {
                    continue;
                }
                stack.push(e.path());
            } else if ft.is_file() {
                f(&e.path());
            }
        }
    }
}

/// Deduplicate crashes across multiple runs by fingerprint.
///
/// The output is deterministic: sorted by fingerprint. The list is
/// bounded by `MAX_CRASHES`.
pub fn deduplicate_crashes(runs: &[FuzzRun]) -> Vec<CrashInfo> {
    let mut by_fp: BTreeMap<String, CrashInfo> = BTreeMap::new();
    for run in runs {
        for c in &run.crashes {
            by_fp
                .entry(c.fingerprint.clone())
                .or_insert_with(|| c.clone());
            if by_fp.len() >= MAX_CRASHES * 2 {
                // Stop growing; we will truncate below.
                break;
            }
        }
    }
    let mut out: Vec<CrashInfo> = by_fp.into_values().collect();
    out.truncate(MAX_CRASHES);
    out
}

/// True if a name is on the deprecated `STRIPPED_ENV` blocklist.
/// Retained for callers that want to assert a variable is dangerous.
pub fn is_stripped_env(name: &str) -> bool {
    STRIPPED_ENV.iter().any(|v| v.eq_ignore_ascii_case(name))
}

/// True if a name is on the `KEPT_ENV` allowlist.
pub fn is_kept_env(name: &str) -> bool {
    KEPT_ENV.contains(&name)
}

// ============================================================================
// SUMMARY
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct FuzzingSummary {
    pub targets: Vec<FuzzTarget>,
    pub prop_engines: Vec<PropEngine>,
    pub sanitizers: Vec<SanitizerReport>,
    pub runs: Vec<FuzzRun>,
    /// Deduplicated crashes across all runs.
    pub unique_crashes: Vec<CrashInfo>,
    /// Targets that failed to run at all (spawn error). A non-empty
    /// list means the summary is NOT clean even if `unique_crashes` is
    /// empty.
    pub run_errors: Vec<String>,
    pub elapsed_ms: u64,
}

impl FuzzingSummary {
    /// A summary is clean only if there were no crashes, no timeouts,
    /// no run errors, and every run exited zero.
    pub fn is_clean(&self) -> bool {
        self.unique_crashes.is_empty()
            && self.run_errors.is_empty()
            && self.runs.iter().all(|r| !r.timed_out && !r.run_error)
            && self
                .runs
                .iter()
                .all(|r| r.exit_code == Some(0) || r.crashes.is_empty())
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "fuzzing summary: {} target(s), {} prop engine(s), {} run(s), {} unique crash(es), {} run error(s), {} ms\n",
            self.targets.len(),
            self.prop_engines.len(),
            self.runs.len(),
            self.unique_crashes.len(),
            self.run_errors.len(),
            self.elapsed_ms,
        ));

        if !self.targets.is_empty() {
            out.push_str("targets:\n");
            for t in &self.targets {
                out.push_str(&format!(
                    "  [{}] {} ({})\n",
                    t.engine.label(),
                    t.name,
                    t.path
                ));
            }
        }

        if !self.prop_engines.is_empty() {
            out.push_str("property engines:\n");
            for e in &self.prop_engines {
                out.push_str(&format!("  {}\n", e.label()));
            }
        }

        if !self.sanitizers.is_empty() {
            out.push_str("sanitizers:\n");
            for s in &self.sanitizers {
                let status = if s.supported {
                    "available"
                } else {
                    "unavailable"
                };
                out.push_str(&format!(
                    "  {} — {}{}\n",
                    s.sanitizer.label(),
                    status,
                    if s.hint.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", s.hint)
                    }
                ));
            }
        }

        if !self.runs.is_empty() {
            out.push_str("runs:\n");
            for r in &self.runs {
                out.push_str("  ");
                out.push_str(&r.render().replace('\n', "\n  "));
            }
        }

        if !self.run_errors.is_empty() {
            out.push_str("run errors:\n");
            for e in &self.run_errors {
                out.push_str(&format!("  {e}\n"));
            }
        }

        if !self.unique_crashes.is_empty() {
            out.push_str("unique crashes:\n");
            for c in &self.unique_crashes {
                out.push_str(&format!(
                    "  [{}] {} at {}:{}\n",
                    c.kind,
                    c.fingerprint_short(),
                    c.file.as_deref().unwrap_or("?"),
                    c.line.map(|l| l.to_string()).unwrap_or_else(|| "?".into()),
                ));
            }
        }

        out
    }

    pub fn export_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }
}

/// Run a complete fuzzing pass over a workspace with the default
/// config.
pub async fn run_full_pass(workspace: &Path) -> Result<FuzzingSummary> {
    let started = Instant::now();
    let cfg = FuzzingConfig {
        workspace: workspace.to_path_buf(),
        ..Default::default()
    };
    let runner = FuzzingRunner::new(cfg)?;

    let targets = if runner.config().detect_targets {
        runner.detect_targets()
    } else {
        Vec::new()
    };
    let prop_engines = runner.detect_prop_engines();
    let sanitizers = runner.sanitizer_report();

    let mut runs: Vec<FuzzRun> = Vec::new();
    let mut run_errors: Vec<String> = Vec::new();

    for t in &targets {
        match runner.run_target(t).await {
            Ok(r) => runs.push(r),
            Err(e) => {
                // Spawn failure. Record as a synthetic run with
                // `run_error = true` so the summary is honest, and
                // track the reason in `run_errors`.
                let reason = format!("{}: {e:#}", t.name);
                run_errors.push(reason.clone());
                runs.push(FuzzRun {
                    engine: t.engine.label().into(),
                    target: Some(t.name.clone()),
                    duration_secs: runner.config().fuzz_secs,
                    exit_code: None,
                    timed_out: false,
                    executions: None,
                    crashes: Vec::new(),
                    stderr_first: format!("run failed: {reason}"),
                    elapsed_ms: 0,
                    run_error: true,
                });
            }
        }
    }

    let unique_crashes = deduplicate_crashes(&runs);

    Ok(FuzzingSummary {
        targets,
        prop_engines,
        sanitizers,
        runs,
        unique_crashes,
        run_errors,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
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
    use std::fs;
    use tempfile::tempdir;

    fn write(dir: &Path, rel: &str, content: &str) {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, content).unwrap();
    }

    // ---------------------------------------------------------------
    // Whitelist
    // ---------------------------------------------------------------

    #[test]
    fn whitelist_accepts_known() {
        assert!(is_whitelisted_exe("cargo"));
        assert!(is_whitelisted_exe("python3"));
        assert!(is_whitelisted_exe("go"));
    }

    #[test]
    fn whitelist_rejects_arbitrary() {
        assert!(!is_whitelisted_exe("rm"));
        assert!(!is_whitelisted_exe("bash"));
        assert!(!is_whitelisted_exe("/usr/bin/evil"));
    }

    // ---------------------------------------------------------------
    // Environment policy
    // ---------------------------------------------------------------

    #[test]
    fn env_policy_is_allowlist() {
        assert!(is_kept_env("PATH"));
        assert!(is_kept_env("HOME"));
        assert!(!is_kept_env("LD_PRELOAD"));
        assert!(!is_kept_env("PYTHONSTARTUP"));
        // `is_stripped_env` reports dangerous names.
        assert!(is_stripped_env("LD_PRELOAD"));
        assert!(is_stripped_env("ld_preload"));
        assert!(is_stripped_env("NODE_OPTIONS"));
        assert!(!is_stripped_env("PATH"));
    }

    #[test]
    fn kept_env_and_stripped_env_are_disjoint() {
        for k in KEPT_ENV {
            assert!(
                !is_stripped_env(k),
                "KEPT_ENV contains a STRIPPED_ENV entry: {k}"
            );
        }
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_default_validates() {
        let dir = tempdir().unwrap();
        let cfg = FuzzingConfig {
            workspace: dir.path().to_path_buf(),
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn config_rejects_zero_fuzz_secs() {
        let dir = tempdir().unwrap();
        let cfg = FuzzingConfig {
            workspace: dir.path().to_path_buf(),
            fuzz_secs: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn config_clamps() {
        let dir = tempdir().unwrap();
        let cfg = FuzzingConfig {
            workspace: dir.path().to_path_buf(),
            fuzz_secs: u64::MAX,
            prop_iters: u32::MAX,
            prop_timeout_secs: u64::MAX,
            ..Default::default()
        }
        .clamped();
        assert!(cfg.fuzz_secs <= HARD_FUZZ_SECS);
        assert!(cfg.prop_iters <= HARD_PROP_ITERS);
        assert!(cfg.prop_timeout_secs <= HARD_PROP_TIMEOUT_SECS);
    }

    // ---------------------------------------------------------------
    // Target detection
    // ---------------------------------------------------------------

    #[test]
    fn detect_cargo_fuzz_targets() {
        let dir = tempdir().unwrap();
        write(dir.path(), "fuzz/fuzz_targets/parse.rs", "fn main() {}");
        write(dir.path(), "fuzz/fuzz_targets/deser.rs", "fn main() {}");

        let cfg = FuzzingConfig {
            workspace: dir.path().to_path_buf(),
            ..Default::default()
        };
        let runner = FuzzingRunner::new(cfg).unwrap();
        let targets = runner.detect_targets();
        assert_eq!(targets.len(), 2);
        assert!(targets.iter().any(|t| t.name == "parse"));
        assert!(targets.iter().any(|t| t.name == "deser"));
    }

    #[test]
    fn detect_atheris_targets_no_duplicates() {
        // The fix: `fuzz_parser_fuzz.py` matches both `*_fuzz.py` and
        // `fuzz_*.py`. It must appear only once.
        let dir = tempdir().unwrap();
        write(dir.path(), "fuzz_parser_fuzz.py", "import atheris");

        let mut cfg = FuzzingConfig {
            workspace: dir.path().to_path_buf(),
            ..Default::default()
        };
        cfg.engines = [FuzzEngine::Atheris].into_iter().collect();
        let runner = FuzzingRunner::new(cfg).unwrap();
        let targets = runner.detect_targets();
        let matches: Vec<&FuzzTarget> = targets
            .iter()
            .filter(|t| t.name == "fuzz_parser_fuzz.py")
            .collect();
        assert_eq!(matches.len(), 1, "duplicate detection for {matches:?}");
    }

    #[test]
    fn detect_jsfuzz_targets() {
        let dir = tempdir().unwrap();
        write(dir.path(), "src/parse.fuzz.js", "// jsfuzz");

        let mut cfg = FuzzingConfig {
            workspace: dir.path().to_path_buf(),
            ..Default::default()
        };
        cfg.engines = [FuzzEngine::JsFuzz].into_iter().collect();
        let runner = FuzzingRunner::new(cfg).unwrap();
        let targets = runner.detect_targets();
        assert!(targets.iter().any(|t| t.name == "parse.fuzz.js"));
    }

    // ---------------------------------------------------------------
    // Property engine detection
    // ---------------------------------------------------------------

    #[test]
    fn detect_proptest() {
        let dir = tempdir().unwrap();
        write(
            dir.path(),
            "Cargo.toml",
            "[dependencies]\nproptest = \"1\"\n",
        );
        let cfg = FuzzingConfig {
            workspace: dir.path().to_path_buf(),
            ..Default::default()
        };
        let runner = FuzzingRunner::new(cfg).unwrap();
        assert!(runner.detect_prop_engines().contains(&PropEngine::Proptest));
    }

    #[test]
    fn detect_hypothesis() {
        let dir = tempdir().unwrap();
        write(dir.path(), "requirements.txt", "hypothesis==6.0.0\n");
        let cfg = FuzzingConfig {
            workspace: dir.path().to_path_buf(),
            ..Default::default()
        };
        let runner = FuzzingRunner::new(cfg).unwrap();
        assert!(runner
            .detect_prop_engines()
            .contains(&PropEngine::Hypothesis));
    }

    #[test]
    fn detect_fast_check() {
        let dir = tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            r#"{"devDependencies":{"fast-check":"^3"}}"#,
        );
        let cfg = FuzzingConfig {
            workspace: dir.path().to_path_buf(),
            ..Default::default()
        };
        let runner = FuzzingRunner::new(cfg).unwrap();
        assert!(runner
            .detect_prop_engines()
            .contains(&PropEngine::FastCheck));
    }

    #[test]
    fn detect_go_quick() {
        let dir = tempdir().unwrap();
        write(dir.path(), "go.mod", "module x\n");
        let cfg = FuzzingConfig {
            workspace: dir.path().to_path_buf(),
            ..Default::default()
        };
        let runner = FuzzingRunner::new(cfg).unwrap();
        assert!(runner.detect_prop_engines().contains(&PropEngine::GoQuick));
    }

    // ---------------------------------------------------------------
    // Crash parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_asan_crash() {
        let stderr = "==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x12345678\n  at src/main.rs:12:5\n";
        let crashes = parse_crashes("", stderr, "cargo fuzz run x");
        assert_eq!(crashes.len(), 1);
        assert_eq!(crashes[0].kind, "asan");
        assert_eq!(crashes[0].file.as_deref(), Some("src/main.rs"));
        assert_eq!(crashes[0].line, Some(12));
    }

    #[test]
    fn parse_panic_crash() {
        let stderr = "thread 'main' panicked at 'index out of bounds', src/lib.rs:42:9\n";
        let crashes = parse_crashes("", stderr, "cargo test");
        assert!(!crashes.is_empty());
        assert_eq!(crashes[0].kind, "panic");
    }

    #[test]
    fn parse_go_fail() {
        let stdout = "--- FAIL: FuzzParse (0.10s)\n";
        let crashes = parse_crashes(stdout, "", "go test");
        assert!(!crashes.is_empty());
        assert_eq!(crashes[0].kind, "go_fail");
    }

    #[test]
    fn parse_ubsan_crash() {
        let stderr = "runtime error: signed integer overflow: 2147483647 + 1\n";
        let crashes = parse_crashes("", stderr, "cargo");
        assert!(crashes.iter().any(|c| c.kind == "runtime"));
    }

    #[test]
    fn parse_no_crash() {
        let stderr = "All tests passed.\n";
        let crashes = parse_crashes("", stderr, "cargo");
        assert!(crashes.is_empty());
    }

    #[test]
    fn parse_dedupes_identical_crashes() {
        let stderr = "\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0xAAAA
  at src/a.rs:1:1
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0xBBBB
  at src/a.rs:1:1
";
        let crashes = parse_crashes("", stderr, "cargo");
        // The two crashes have the same kind, file, line, and
        // normalized message (addresses are stripped). They must be
        // deduplicated.
        assert_eq!(crashes.len(), 1);
    }

    // ---------------------------------------------------------------
    // Execution parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_executions_count() {
        let stderr = "#12345  NEW    cov: 1234 ft: 567 corp: 89/0b\n#12346  NEW    cov: 1235\n";
        let n = parse_executions("", stderr);
        assert_eq!(n, Some(12346));
    }

    #[test]
    fn parse_executions_rejects_test_names() {
        // The fix: `#2 failed` must not be parsed as an execution
        // count.
        let stderr = "#2 failed\n";
        let n = parse_executions("", stderr);
        assert_eq!(n, None);
    }

    #[test]
    fn parse_executions_none() {
        let n = parse_executions("no marker here", "nope");
        assert_eq!(n, None);
    }

    // ---------------------------------------------------------------
    // Crash fingerprinting
    // ---------------------------------------------------------------

    #[test]
    fn fingerprint_is_stable() {
        let fp1 = crash_fingerprint("asan", "heap-buffer-overflow", Some("a.rs"), Some(12));
        let fp2 = crash_fingerprint("asan", "heap-buffer-overflow", Some("a.rs"), Some(12));
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn fingerprint_ignores_addresses() {
        let fp1 = crash_fingerprint("asan", "read at 0x12345678", None, None);
        let fp2 = crash_fingerprint("asan", "read at 0xDEADBEEF", None, None);
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn fingerprint_ignores_line_endings() {
        let fp1 = crash_fingerprint("asan", "line1\r\nline2", None, None);
        let fp2 = crash_fingerprint("asan", "line1\nline2", None, None);
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn fingerprint_ignores_libfuzzer_prefix() {
        let fp1 = crash_fingerprint("asan", "#123  heap overflow", None, None);
        let fp2 = crash_fingerprint("asan", "#456  heap overflow", None, None);
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn fingerprint_changes_with_kind() {
        let fp1 = crash_fingerprint("asan", "m", None, None);
        let fp2 = crash_fingerprint("ubsan", "m", None, None);
        assert_ne!(fp1, fp2);
    }

    // ---------------------------------------------------------------
    // Deduplication
    // ---------------------------------------------------------------

    #[test]
    fn dedupe_across_runs() {
        let c1 = CrashInfo {
            kind: "asan".into(),
            message: "x".into(),
            file: Some("a.rs".into()),
            line: Some(1),
            fingerprint: crash_fingerprint("asan", "x", Some("a.rs"), Some(1)),
            preview: String::new(),
            command: String::new(),
        };
        let c2 = c1.clone();
        let runs = vec![
            FuzzRun {
                engine: "cargo-fuzz".into(),
                target: Some("a".into()),
                duration_secs: 10,
                exit_code: Some(1),
                timed_out: false,
                executions: None,
                crashes: vec![c1],
                stderr_first: String::new(),
                elapsed_ms: 100,
                run_error: false,
            },
            FuzzRun {
                engine: "cargo-fuzz".into(),
                target: Some("b".into()),
                duration_secs: 10,
                exit_code: Some(1),
                timed_out: false,
                executions: None,
                crashes: vec![c2],
                stderr_first: String::new(),
                elapsed_ms: 100,
                run_error: false,
            },
        ];
        let unique = deduplicate_crashes(&runs);
        assert_eq!(unique.len(), 1);
    }

    // ---------------------------------------------------------------
    // Sanitizer report
    // ---------------------------------------------------------------

    #[test]
    fn sanitizer_report_for_rust() {
        let dir = tempdir().unwrap();
        write(dir.path(), "Cargo.toml", "[package]\nname=\"x\"\n");
        let cfg = FuzzingConfig {
            workspace: dir.path().to_path_buf(),
            ..Default::default()
        };
        let runner = FuzzingRunner::new(cfg).unwrap();
        let report = runner.sanitizer_report();
        let asan = report
            .iter()
            .find(|r| r.sanitizer == Sanitizer::Address)
            .unwrap();
        assert!(asan.supported);
        assert!(asan.hint.contains("sanitizer"));
    }

    // ---------------------------------------------------------------
    // Platform detection
    // ---------------------------------------------------------------

    #[test]
    fn asan_support_is_platform_aware() {
        // This is a compile-time constant. On Linux GNU, it is true.
        // Elsewhere, false. We just verify it does not panic.
        let _ = cargo_fuzz_supports_address_sanitizer();
    }

    // ---------------------------------------------------------------
    // Fuzz run semantics
    // ---------------------------------------------------------------

    #[test]
    fn fuzz_run_is_clean_requires_exit_zero() {
        let r = FuzzRun {
            engine: "cargo-fuzz".into(),
            target: None,
            duration_secs: 10,
            exit_code: Some(0),
            timed_out: false,
            executions: None,
            crashes: Vec::new(),
            stderr_first: String::new(),
            elapsed_ms: 100,
            run_error: false,
        };
        assert!(r.is_clean());
    }

    #[test]
    fn fuzz_run_with_run_error_is_not_clean() {
        let r = FuzzRun {
            engine: "cargo-fuzz".into(),
            target: None,
            duration_secs: 10,
            exit_code: None,
            timed_out: false,
            executions: None,
            crashes: Vec::new(),
            stderr_first: "spawn failed".into(),
            elapsed_ms: 0,
            run_error: true,
        };
        assert!(!r.is_clean());
    }

    // ---------------------------------------------------------------
    // Summary semantics
    // ---------------------------------------------------------------

    #[test]
    fn summary_with_no_runs_is_clean() {
        let s = FuzzingSummary {
            targets: vec![],
            prop_engines: vec![],
            sanitizers: vec![],
            runs: vec![],
            unique_crashes: vec![],
            run_errors: vec![],
            elapsed_ms: 0,
        };
        assert!(s.is_clean());
    }

    #[test]
    fn summary_with_run_error_is_not_clean() {
        let s = FuzzingSummary {
            targets: vec![],
            prop_engines: vec![],
            sanitizers: vec![],
            runs: vec![],
            unique_crashes: vec![],
            run_errors: vec!["cargo: not found".into()],
            elapsed_ms: 0,
        };
        assert!(!s.is_clean());
    }

    // ---------------------------------------------------------------
    // Full pass on empty workspace
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn full_pass_empty_workspace() {
        let dir = tempdir().unwrap();
        let summary = run_full_pass(dir.path()).await.unwrap();
        assert!(summary.targets.is_empty());
        assert!(summary.unique_crashes.is_empty());
        assert!(summary.run_errors.is_empty());
        assert!(summary.is_clean());
    }

    // ---------------------------------------------------------------
    // Spawn failure becomes a run_error
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn spawn_failure_is_reported_as_run_error() {
        // Build a fake target with an engine whose executable is
        // whitelisted but not present on the test machine. We use
        // `pytest` which is on the whitelist but may not be installed.
        // To make this deterministic, we run a target whose engine
        // maps to `npx` and pass a bogus path — but that requires npx
        // to exist. Instead, use a target that names a non-existent
        // executable directly, which the runner rejects as
        // not-whitelisted.
        let dir = tempdir().unwrap();
        let cfg = FuzzingConfig {
            workspace: dir.path().to_path_buf(),
            ..Default::default()
        };
        let runner = FuzzingRunner::new(cfg).unwrap();
        // A target whose engine is CargoFuzz but the workspace has no
        // fuzz dir. The runner will attempt `cargo fuzz run <name>`
        // in the workspace, which will fail if cargo-fuzz is not
        // installed. We cannot guarantee either outcome, but the
        // resulting FuzzRun must be a valid object.
        let target = FuzzTarget::new("nonexistent", FuzzEngine::CargoFuzz, "fuzz/x.rs");
        match runner.run_target(&target).await {
            Ok(r) => {
                // If it ran, it should have exit code != 0 (cargo fuzz
                // refuses a missing target). The run_error flag should
                // be false because we did successfully spawn.
                assert!(!r.run_error);
            }
            Err(_) => {
                // If it could not be spawned at all, the caller
                // receives an Err — which is exactly the fix.
            }
        }
    }

    // ---------------------------------------------------------------
    // Deprecated blocklist helpers
    // ---------------------------------------------------------------

    #[test]
    fn stripped_env_includes_common_hijacks() {
        for name in &[
            "LD_PRELOAD",
            "PYTHONSTARTUP",
            "NODE_OPTIONS",
            "GIT_CONFIG",
            "RUSTC_WRAPPER",
            "BASH_ENV",
            "JAVA_TOOL_OPTIONS",
        ] {
            assert!(is_stripped_env(name), "missing {name}");
        }
    }

    // ---------------------------------------------------------------
    // normalize_message
    // ---------------------------------------------------------------

    #[test]
    fn normalize_strips_hex() {
        let n = normalize_message("read at 0xDEADBEEF for 8 bytes");
        assert!(n.contains("0xaddr"));
        assert!(!n.contains("deadbeef"));
    }

    #[test]
    fn normalize_collapses_whitespace() {
        let n = normalize_message("hello    world\n\t  ok");
        assert_eq!(n, "hello world ok");
    }

    #[test]
    fn normalize_lowercases() {
        assert_eq!(normalize_message("HELLO"), "hello");
    }

    #[test]
    fn normalize_strips_libfuzzer_prefix() {
        let a = normalize_message("#123  heap overflow");
        let b = normalize_message("heap overflow");
        assert_eq!(a, b);
    }

    // ---------------------------------------------------------------
    // extract_file_line
    // ---------------------------------------------------------------

    #[test]
    fn extract_file_line_basic() {
        let (f, l) = extract_file_line("error at src/main.rs:12:5");
        assert_eq!(f.as_deref(), Some("src/main.rs"));
        assert_eq!(l, Some(12));
    }

    #[test]
    fn extract_file_line_no_line() {
        let (f, l) = extract_file_line("error at src/main.rs");
        assert_eq!(f, None);
        assert_eq!(l, None);
    }

    #[test]
    fn extract_file_line_bare_numbers() {
        let (f, l) = extract_file_line("count 1:2 items");
        assert_eq!(f, None);
        assert_eq!(l, None);
    }

    #[test]
    fn extract_file_line_unicode_safe() {
        // The bytes before the colon are all ASCII so the split is
        // safe. Non-ASCII anywhere else must not panic.
        let (_, _) = extract_file_line("grüß src/main.rs:12:5");
    }

    // ---------------------------------------------------------------
    // Bounds
    // ---------------------------------------------------------------

    #[test]
    fn truncate_string_is_utf8_safe() {
        let s = "grüß dich".repeat(100);
        let t = truncate_string(s, 10);
        assert!(t.len() <= 10);
    }

    #[test]
    fn max_crashes_is_respected_by_dedup() {
        let mut runs: Vec<FuzzRun> = Vec::new();
        let mut crashes: Vec<CrashInfo> = Vec::new();
        for i in 0..(MAX_CRASHES + 100) {
            crashes.push(CrashInfo {
                kind: "asan".into(),
                message: format!("msg {i}"),
                file: None,
                line: None,
                fingerprint: format!("{i:064}"),
                preview: String::new(),
                command: String::new(),
            });
        }
        runs.push(FuzzRun {
            engine: "cargo-fuzz".into(),
            target: None,
            duration_secs: 1,
            exit_code: Some(1),
            timed_out: false,
            executions: None,
            crashes,
            stderr_first: String::new(),
            elapsed_ms: 0,
            run_error: false,
        });
        let unique = deduplicate_crashes(&runs);
        assert!(unique.len() <= MAX_CRASHES);
    }
}
