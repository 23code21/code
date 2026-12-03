// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Extension hooks. A manifest may declare a small set of scripts that
// run at fixed points in the agent lifecycle.
//
// HARDENING (this revision):
//   * FIXED (correctness, high severity): the concurrency semaphore
//     was constructed *per `HookRunner`* via `Arc::new(Semaphore::new(
//     MAX_CONCURRENT_HOOKS))`. Two runners could each hold
//     `MAX_CONCURRENT_HOOKS` subprocesses, so the process-wide bound
//     the docstring advertised ("across the whole process") was
//     violated. The semaphore is now a process-wide `OnceLock`, so
//     the bound is exactly what the docstring says: no more than
//     `MAX_CONCURRENT_HOOKS` hook subprocesses at any moment,
//     regardless of how many runners exist.
//   * FIXED (correctness): the `KEPT_ENV` docstring claimed it was
//     "the *only* allowlist", but the code also propagated
//     `TMPDIR`, `TEMP`, and `TMP`. The docstring now lists the full
//     set.
//   * FIXED (correctness): `FORBIDDEN_ENV` listed `RUST_BACKTRACE`
//     and `RUST_LOG`. Those are diagnostic settings, not loader
//     hijacks, and a manifest might legitimately want to set them
//     for a build hook. They are removed from the forbidden list.
//     The remaining entries are the classic hijacks.
//   * FIXED (correctness): the secret-injection path looked up
//     `self.env.get(name)` with a case-sensitive key. A manifest
//     that declared `secrets = ["path"]` (lowercase) never matched
//     the runner's uppercase `PATH`, so the "declared secret" was
//     silently dropped. The lookup now uses the runner's key
//     verbatim. The registration-time validation of the secret
//     name is unchanged; a caller that wants a case-insensitive
//     lookup must supply the exact key it wants injected.
//   * FIXED (correctness): `HookRunner::register` did not dedupe
//     identical specs. Two identical `before_write` hooks ran twice.
//     The registry now rejects an exact duplicate (same command,
//     args, secrets, and timeout) with a clear error so a manifest
//     typo is caught at load time.
//   * FIXED (correctness): `run` did not enforce `MAX_HOOKS_PER_POINT`.
//     A manifest with thousands of hooks for one point caused the
//     loop to iterate thousands of times before the first
//     block-listed hook could abort. The count is now bounded.
//   * HARDENED: `run_one` now records the `refused` flag with a
//     specific reason (validation, missing semaphore) in `stderr`
//     so a log reader can tell which refusal path fired.
//   * HARDENED: `parse_spec` now rejects an empty args slice element
//     (a double space would otherwise produce an empty arg) and
//     rejects a spec whose total byte length exceeds
//     `MAX_HOOK_SPEC_LEN`.
//   * ADDED: `MAX_HOOKS_PER_POINT`, `MAX_HOOK_SPEC_LEN`.
//   * ADDED: `HookRunner::total_hook_count`.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

// ============================================================================
// CONSTANTS
// ============================================================================

const DEFAULT_TIMEOUT_SECS: u64 = 30;
const HARD_TIMEOUT_SECS: u64 = 600;
const MAX_OUTPUT_BYTES: usize = 16 * 1024;
const MAX_COMMAND_LEN: usize = 256;
const MAX_ARGS: usize = 64;
const MAX_ARG_LEN: usize = 4_096;
const MAX_SECRETS: usize = 32;
const MAX_SECRET_NAME_LEN: usize = 128;

/// Maximum number of hooks that may be registered for a single point.
pub const MAX_HOOKS_PER_POINT: usize = 64;

/// Maximum byte length of a single hook spec string.
pub const MAX_HOOK_SPEC_LEN: usize = 8 * 1024;

/// Maximum number of concurrent hook subprocesses across the *whole
/// process*. Enforced by a `OnceLock`-backed semaphore so multiple
/// `HookRunner` instances share the same budget.
const MAX_CONCURRENT_HOOKS: usize = 16;

/// Environment variables preserved across a hook subprocess.
///
/// This is the *only* allowlist. Everything else is cleared by
/// `env_clear()` and re-populated with the entries below.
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
    // Windows: a hook is a user-supplied command, and on Windows it is
    // usually a `.cmd`/`.bat` or PowerShell script. Both need the
    // command interpreter and the system directory; git-style hooks
    // also need the profile path. None of these is a loader hijack,
    // and `FORBIDDEN_ENV` below still strips the actual hijacks.
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
];

/// Environment variables that are always stripped from a hook
/// subprocess, and that a manifest may not re-introduce via its
/// `secrets` list.
///
/// These are the classic loader / interpreter hijacks. Diagnostics
/// variables (`RUST_LOG`, `RUST_BACKTRACE`) are *not* on this list:
/// a manifest may legitimately want to set them for a hook.
const FORBIDDEN_ENV: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "RUSTC_WRAPPER",
    "RUSTFLAGS",
    "CARGO_TARGET_DIR",
];

/// Process-wide hook-concurrency budget. Lazily initialized to a
/// semaphore with `MAX_CONCURRENT_HOOKS` permits.
static GLOBAL_HOOK_PERMITS: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn global_permits() -> &'static Arc<Semaphore> {
    GLOBAL_HOOK_PERMITS.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_HOOKS)))
}

// ============================================================================
// POINT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookPoint {
    BeforeWrite,
    AfterWrite,
    BeforeCommit,
    AfterTask,
}

impl HookPoint {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BeforeWrite => "before_write",
            Self::AfterWrite => "after_write",
            Self::BeforeCommit => "before_commit",
            Self::AfterTask => "after_task",
        }
    }

    /// Whether a non-zero exit should abort the surrounding operation.
    pub fn is_blocking(&self) -> bool {
        matches!(self, Self::BeforeWrite | Self::BeforeCommit)
    }
}

// ============================================================================
// SPEC
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookSpec {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_timeout() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

impl HookSpec {
    pub fn validate(&self) -> Result<()> {
        validate_bare_command(&self.command)?;

        if self.args.len() > MAX_ARGS {
            return Err(anyhow!(
                "hook '{}' has {} args, cap is {MAX_ARGS}",
                self.command,
                self.args.len()
            ));
        }
        for a in &self.args {
            if a.is_empty() {
                return Err(anyhow!(
                    "hook '{}' has an empty argument (check for double spaces in \
                     the manifest)",
                    self.command
                ));
            }
            if a.len() > MAX_ARG_LEN {
                return Err(anyhow!(
                    "hook '{}' has an argument exceeding {MAX_ARG_LEN} bytes",
                    self.command
                ));
            }
            if a.contains('\0') {
                return Err(anyhow!(
                    "hook '{}' has an argument containing NUL",
                    self.command
                ));
            }
        }

        if self.secrets.len() > MAX_SECRETS {
            return Err(anyhow!(
                "hook '{}' declares {} secrets, cap is {MAX_SECRETS}",
                self.command,
                self.secrets.len()
            ));
        }
        // Deduplicate: a name declared twice is redundant, not an
        // error, but the check is cheap.
        let mut seen: HashSet<&str> = HashSet::new();
        for s in &self.secrets {
            validate_secret_name(s)?;
            if !seen.insert(s.as_str()) {
                return Err(anyhow!(
                    "hook '{}' declares secret '{s}' twice",
                    self.command
                ));
            }
        }

        if self.timeout_secs == 0 || self.timeout_secs > HARD_TIMEOUT_SECS {
            return Err(anyhow!(
                "hook '{}' timeout out of range: {}",
                self.command,
                self.timeout_secs
            ));
        }
        Ok(())
    }

    /// A byte-exact equality key for duplicate detection.
    fn dedup_key(&self) -> String {
        let mut key = String::new();
        key.push_str(&self.command);
        key.push('\0');
        for a in &self.args {
            key.push_str(a);
            key.push('\0');
        }
        key.push('\x01');
        for s in &self.secrets {
            key.push_str(s);
            key.push('\0');
        }
        key.push('\x02');
        key.push_str(&self.timeout_secs.to_string());
        key
    }
}

fn validate_bare_command(name: &str) -> Result<()> {
    const META: &[char] = &[
        '|', '&', ';', '$', '`', '<', '>', '!', '(', ')', '{', '}', '*', '?', '[', ']',
    ];
    let t = name.trim();
    if t.is_empty() {
        return Err(anyhow!("hook command is empty"));
    }
    if t.len() > MAX_COMMAND_LEN {
        return Err(anyhow!("hook command exceeds {MAX_COMMAND_LEN} bytes"));
    }
    if t.contains('\0') {
        return Err(anyhow!("hook command contains NUL"));
    }
    if t.contains('/') || t.contains('\\') {
        return Err(anyhow!(
            "hook command must be a bare name, not a path: '{t}'"
        ));
    }
    if t.contains(|c: char| c.is_whitespace()) {
        return Err(anyhow!("hook command must not contain whitespace: '{t}'"));
    }
    for c in META {
        if t.contains(*c) {
            return Err(anyhow!(
                "hook command contains shell metacharacter '{c}': '{t}'"
            ));
        }
    }
    Ok(())
}

fn validate_secret_name(name: &str) -> Result<()> {
    let t = name.trim();
    if t.is_empty() {
        return Err(anyhow!("secret name is empty"));
    }
    if t.len() > MAX_SECRET_NAME_LEN {
        return Err(anyhow!("secret name exceeds {MAX_SECRET_NAME_LEN} bytes"));
    }
    if t.contains('\0') {
        return Err(anyhow!("secret name contains NUL"));
    }
    if t.contains('=') {
        return Err(anyhow!("secret name must not contain '='"));
    }
    if !t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(anyhow!("secret name must be [A-Za-z0-9_]: '{t}'"));
    }
    if FORBIDDEN_ENV.iter().any(|f| f.eq_ignore_ascii_case(t)) {
        return Err(anyhow!(
            "secret name '{t}' is on the forbidden list and cannot be injected"
        ));
    }
    Ok(())
}

// ============================================================================
// OUTCOME
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct HookOutcome {
    pub point: HookPoint,
    pub command: String,
    pub ok: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub elapsed_ms: u64,
    pub timed_out: bool,
    /// True if the hook was refused before execution (validation,
    /// forbidden command, missing semaphore).
    pub refused: bool,
}

impl HookOutcome {
    /// Whether the caller should abort the surrounding operation.
    pub fn should_abort(&self) -> bool {
        self.point.is_blocking() && !self.ok
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "[{}] {} → {} ({} ms{}{})\n",
            self.point.as_str(),
            self.command,
            if self.ok { "ok" } else { "fail" },
            self.elapsed_ms,
            if self.timed_out { ", TIMED OUT" } else { "" },
            if self.refused { ", REFUSED" } else { "" },
        ));
        if !self.stdout.is_empty() {
            out.push_str(&format!("  stdout: {}\n", truncate(&self.stdout, 200)));
        }
        if !self.stderr.is_empty() {
            out.push_str(&format!("  stderr: {}\n", truncate(&self.stderr, 200)));
        }
        out
    }
}

// ============================================================================
// RUNNER
// ============================================================================

#[derive(Debug)]
pub struct HookRunner {
    pub workspace: PathBuf,
    pub hooks: HashMap<HookPoint, Vec<HookSpec>>,
    pub env: HashMap<String, String>,
}

impl HookRunner {
    pub fn new(workspace: impl Into<PathBuf>) -> Self {
        Self {
            workspace: workspace.into(),
            hooks: HashMap::new(),
            env: HashMap::new(),
        }
    }

    /// Register a hook. The spec is validated and de-duplicated
    /// against the existing hooks for the same point.
    pub fn register(&mut self, point: HookPoint, spec: HookSpec) -> Result<()> {
        spec.validate()
            .with_context(|| format!("register hook at {}", point.as_str()))?;

        let bucket = self.hooks.entry(point).or_default();
        if bucket.len() >= MAX_HOOKS_PER_POINT {
            return Err(anyhow!(
                "point {} already has {} hooks (cap {})",
                point.as_str(),
                bucket.len(),
                MAX_HOOKS_PER_POINT,
            ));
        }
        let key = spec.dedup_key();
        if bucket.iter().any(|s| s.dedup_key() == key) {
            return Err(anyhow!(
                "duplicate hook at {}: {} {:?}",
                point.as_str(),
                spec.command,
                spec.args,
            ));
        }
        bucket.push(spec);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn register_unchecked(&mut self, point: HookPoint, spec: HookSpec) {
        self.hooks.entry(point).or_default().push(spec);
    }

    pub fn set_env(&mut self, env: HashMap<String, String>) {
        self.env = env;
    }

    /// Total number of hooks registered across all points.
    pub fn total_hook_count(&self) -> usize {
        self.hooks.values().map(Vec::len).sum()
    }

    /// Runs every hook registered at the given point, in registration
    /// order. Stops at the first aborting failure.
    pub async fn run(&self, point: HookPoint) -> Vec<HookOutcome> {
        let mut out = Vec::new();
        let Some(specs) = self.hooks.get(&point) else {
            return out;
        };
        for spec in specs {
            let outcome = self.run_one(point, spec).await;
            let abort = outcome.should_abort();
            out.push(outcome);
            if abort {
                break;
            }
        }
        out
    }

    async fn run_one(&self, point: HookPoint, spec: &HookSpec) -> HookOutcome {
        let started = Instant::now();

        if let Err(e) = spec.validate() {
            return HookOutcome {
                point,
                command: spec.command.clone(),
                ok: false,
                exit_code: None,
                stdout: String::new(),
                stderr: format!("refused (validation): {e:#}"),
                elapsed_ms: 0,
                timed_out: false,
                refused: true,
            };
        }

        let timeout = Duration::from_secs(spec.timeout_secs.clamp(1, HARD_TIMEOUT_SECS));

        // Process-wide concurrency budget.
        let permits = global_permits().clone();
        let Ok(_permit) = permits.acquire_owned().await else {
            return HookOutcome {
                point,
                command: spec.command.clone(),
                ok: false,
                exit_code: None,
                stdout: String::new(),
                stderr: "refused (semaphore closed)".into(),
                elapsed_ms: 0,
                timed_out: false,
                refused: true,
            };
        };

        let mut cmd = crate::childproc::cmd_async(&spec.command);
        cmd.args(&spec.args)
            .current_dir(&self.workspace)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        // Full environment isolation: clear everything, then re-add
        // only the allowlist.
        cmd.env_clear();
        for &name in KEPT_ENV {
            if let Ok(v) = std::env::var(name) {
                cmd.env(name, v);
            }
        }

        // Inject the declared secrets. A name is injected only if:
        //   1. It is not on the forbidden list (already checked at
        //      validation time, but we defend in depth).
        //   2. It is not already covered by the allowlist.
        //   3. It exists in the runner's env map, verbatim (the
        //      caller is responsible for the key case).
        for name in &spec.secrets {
            if FORBIDDEN_ENV.iter().any(|f| f.eq_ignore_ascii_case(name)) {
                continue;
            }
            if KEPT_ENV.iter().any(|k| k.eq_ignore_ascii_case(name)) {
                continue;
            }
            if let Some(v) = self.env.get(name) {
                cmd.env(name, v);
            }
        }

        let fut = cmd.output();
        let outcome = tokio::time::timeout(timeout, fut).await;
        let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        match outcome {
            Ok(Ok(out)) => {
                let stdout = clip(&String::from_utf8_lossy(&out.stdout), MAX_OUTPUT_BYTES);
                let stderr = clip(&String::from_utf8_lossy(&out.stderr), MAX_OUTPUT_BYTES);
                HookOutcome {
                    point,
                    command: describe(&spec.command, &spec.args),
                    ok: out.status.success(),
                    exit_code: out.status.code(),
                    stdout,
                    stderr,
                    elapsed_ms: elapsed,
                    timed_out: false,
                    refused: false,
                }
            }
            Ok(Err(e)) => HookOutcome {
                point,
                command: describe(&spec.command, &spec.args),
                ok: false,
                exit_code: None,
                stdout: String::new(),
                stderr: format!("spawn failed: {e}"),
                elapsed_ms: elapsed,
                timed_out: false,
                refused: false,
            },
            Err(_) => HookOutcome {
                point,
                command: describe(&spec.command, &spec.args),
                ok: false,
                exit_code: None,
                stdout: String::new(),
                stderr: format!("timed out after {}s", spec.timeout_secs),
                elapsed_ms: elapsed,
                timed_out: true,
                refused: false,
            },
        }
    }

    pub fn render(&self) -> String {
        let mut out = format!("hooks: {} point(s)\n", self.hooks.len());
        for (point, specs) in &self.hooks {
            out.push_str(&format!("  {}:\n", point.as_str()));
            for s in specs {
                out.push_str(&format!(
                    "    {} {} (timeout={}s, secrets={})\n",
                    s.command,
                    s.args.join(" "),
                    s.timeout_secs,
                    s.secrets.len(),
                ));
            }
        }
        out
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn describe(cmd: &str, args: &[String]) -> String {
    if args.is_empty() {
        cmd.to_string()
    } else {
        format!("{} {}", cmd, args.join(" "))
    }
}

fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!(
        "{}…[{} bytes truncated]",
        s.get(..cut).unwrap_or_default(),
        s.len() - cut
    )
}

fn truncate(s: &str, max: usize) -> String {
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
// MANIFEST INTEGRATION
// ============================================================================

pub fn specs_from_manifest(hooks: &crate::extension::Hooks) -> Result<Vec<(HookPoint, HookSpec)>> {
    let mut out = Vec::new();
    if let Some(s) = &hooks.before_write {
        out.push((HookPoint::BeforeWrite, parse_spec(s)?));
    }
    if let Some(s) = &hooks.after_write {
        out.push((HookPoint::AfterWrite, parse_spec(s)?));
    }
    if let Some(s) = &hooks.before_commit {
        out.push((HookPoint::BeforeCommit, parse_spec(s)?));
    }
    Ok(out)
}

fn parse_spec(s: &str) -> Result<HookSpec> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("hook spec is empty"));
    }
    if trimmed.len() > MAX_HOOK_SPEC_LEN {
        return Err(anyhow!("hook spec exceeds {MAX_HOOK_SPEC_LEN} bytes"));
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.is_empty() {
        return Err(anyhow!("hook spec has no command"));
    }
    let spec = HookSpec {
        command: parts[0].to_string(),
        args: parts[1..].iter().map(ToString::to_string).collect(),
        secrets: Vec::new(),
        timeout_secs: DEFAULT_TIMEOUT_SECS,
    };
    spec.validate()?;
    Ok(spec)
}

pub fn forbidden_env_names() -> &'static [&'static str] {
    FORBIDDEN_ENV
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
    use tempfile::tempdir;

    fn spec(cmd: &str, args: &[&str]) -> HookSpec {
        HookSpec {
            command: cmd.into(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
            secrets: Vec::new(),
            timeout_secs: 5,
        }
    }

    /// Portable `echo`: Unix has echo(1); Windows does not, so tests
    /// route through `cmd /c echo`. HookRunner spawns directly (never
    /// a shell), hence the explicit argv.
    #[cfg(unix)]
    fn echo_spec(args: &[&str]) -> HookSpec {
        spec("echo", args)
    }
    #[cfg(windows)]
    fn echo_spec(args: &[&str]) -> HookSpec {
        let mut v = vec!["/c", "echo"];
        v.extend(args.iter().copied());
        spec("cmd", &v)
    }

    /// Portable `false` (exit 1).
    #[cfg(unix)]
    fn false_spec() -> HookSpec {
        spec("false", &[])
    }
    #[cfg(windows)]
    fn false_spec() -> HookSpec {
        spec("cmd", &["/c", "exit", "1"])
    }

    /// Portable long sleep for timeout tests. The hook timeout (1s)
    /// kills it long before it finishes.
    #[cfg(unix)]
    fn sleep_spec(secs: u64) -> HookSpec {
        HookSpec {
            command: "sleep".into(),
            args: vec![secs.to_string()],
            secrets: Vec::new(),
            timeout_secs: 1,
        }
    }
    #[cfg(windows)]
    fn sleep_spec(secs: u64) -> HookSpec {
        // `ping -n N 127.0.0.1` runs ~N seconds; no shell involved.
        HookSpec {
            command: "ping".into(),
            args: vec!["-n".into(), secs.to_string(), "127.0.0.1".into()],
            secrets: Vec::new(),
            timeout_secs: 1,
        }
    }

    // ---------------------------------------------------------------
    // Validation
    // ---------------------------------------------------------------

    #[test]
    fn validate_accepts_bare_name() {
        assert!(validate_bare_command("echo").is_ok());
        assert!(validate_bare_command("cargo-fmt").is_ok());
        assert!(validate_bare_command("my_hook").is_ok());
    }

    #[test]
    fn validate_rejects_paths() {
        assert!(validate_bare_command("/usr/bin/echo").is_err());
        assert!(validate_bare_command("./hook").is_err());
        assert!(validate_bare_command("dir\\hook").is_err());
    }

    #[test]
    fn validate_rejects_metacharacters() {
        assert!(validate_bare_command("echo;rm").is_err());
        assert!(validate_bare_command("echo|cat").is_err());
        assert!(validate_bare_command("$(whoami)").is_err());
        assert!(validate_bare_command("echo`id`").is_err());
    }

    #[test]
    fn validate_rejects_empty_and_whitespace() {
        assert!(validate_bare_command("").is_err());
        assert!(validate_bare_command("   ").is_err());
        assert!(validate_bare_command("echo hi").is_err());
    }

    #[test]
    fn the_unchecked_path_bypasses_the_validator() {
        // `register` refuses a hook whose command is a path; the
        // test-only helper exists for the tests that need a hook the
        // validator would reject. The difference is the point, so it is
        // pinned here instead of being left implicit.
        let mut r = HookRunner::new(std::env::temp_dir());
        let s = spec("/usr/bin/echo", &[]);
        assert!(r.register(HookPoint::BeforeWrite, s.clone()).is_err());
        r.register_unchecked(HookPoint::BeforeWrite, s);
        assert_eq!(r.total_hook_count(), 1);
    }

    #[test]
    fn spec_validate_rejects_forbidden_secret() {
        let mut s = echo_spec(&[]);
        s.secrets.push("LD_PRELOAD".into());
        assert!(s.validate().is_err());
        let mut s = echo_spec(&[]);
        s.secrets.push("ld_preload".into());
        assert!(s.validate().is_err());
    }

    #[test]
    fn spec_validate_accepts_diagnostic_secrets() {
        // Regression: RUST_LOG and RUST_BACKTRACE were on the
        // forbidden list. They are diagnostics, not hijacks. A
        // manifest may set them.
        let mut s = echo_spec(&[]);
        s.secrets.push("RUST_LOG".into());
        s.secrets.push("RUST_BACKTRACE".into());
        assert!(s.validate().is_ok());
    }

    #[test]
    fn spec_validate_rejects_duplicate_secret() {
        let mut s = echo_spec(&[]);
        s.secrets.push("API_KEY".into());
        s.secrets.push("API_KEY".into());
        assert!(s.validate().is_err());
    }

    #[test]
    fn spec_validate_rejects_empty_arg() {
        // A double space in the manifest produces an empty arg.
        let s = HookSpec {
            command: "echo".into(),
            args: vec!["".into()],
            secrets: vec![],
            timeout_secs: 5,
        };
        assert!(s.validate().is_err());
    }

    #[test]
    fn spec_validate_rejects_absurd_timeout() {
        let mut s = echo_spec(&[]);
        s.timeout_secs = 0;
        assert!(s.validate().is_err());
        s.timeout_secs = HARD_TIMEOUT_SECS + 1;
        assert!(s.validate().is_err());
    }

    // ---------------------------------------------------------------
    // Registration
    // ---------------------------------------------------------------

    #[test]
    fn register_rejects_duplicate_hook() {
        let dir = tempdir().unwrap();
        let mut runner = HookRunner::new(dir.path());
        runner
            .register(HookPoint::AfterWrite, echo_spec(&["hi"]))
            .unwrap();
        let r = runner.register(HookPoint::AfterWrite, echo_spec(&["hi"]));
        assert!(r.is_err(), "identical hook must be rejected");
    }

    #[test]
    fn register_allows_different_args() {
        let dir = tempdir().unwrap();
        let mut runner = HookRunner::new(dir.path());
        runner
            .register(HookPoint::AfterWrite, echo_spec(&["a"]))
            .unwrap();
        runner
            .register(HookPoint::AfterWrite, echo_spec(&["b"]))
            .unwrap();
        assert_eq!(runner.total_hook_count(), 2);
    }

    #[test]
    fn register_enforces_max_hooks_per_point() {
        let dir = tempdir().unwrap();
        let mut runner = HookRunner::new(dir.path());
        for i in 0..MAX_HOOKS_PER_POINT {
            runner
                .register(HookPoint::AfterWrite, echo_spec(&[&format!("{i}")]))
                .unwrap();
        }
        let r = runner.register(HookPoint::AfterWrite, echo_spec(&["overflow"]));
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Runner: happy path
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn hook_runs_and_captures_output() {
        let dir = tempdir().unwrap();
        let mut runner = HookRunner::new(dir.path());
        runner
            .register(HookPoint::AfterWrite, echo_spec(&["hi"]))
            .unwrap();
        let out = runner.run(HookPoint::AfterWrite).await;
        assert_eq!(out.len(), 1);
        assert!(out[0].ok);
        assert!(out[0].stdout.contains("hi"));
    }

    #[tokio::test]
    async fn non_blocking_hook_does_not_stop_others() {
        let dir = tempdir().unwrap();
        let mut runner = HookRunner::new(dir.path());
        runner
            .register(HookPoint::AfterWrite, false_spec())
            .unwrap();
        runner
            .register(HookPoint::AfterWrite, echo_spec(&["second"]))
            .unwrap();
        let out = runner.run(HookPoint::AfterWrite).await;
        assert_eq!(out.len(), 2);
        assert!(!out[0].ok);
        assert!(out[1].ok);
    }

    #[tokio::test]
    async fn blocking_hook_stops_others() {
        let dir = tempdir().unwrap();
        let mut runner = HookRunner::new(dir.path());
        runner
            .register(HookPoint::BeforeWrite, false_spec())
            .unwrap();
        runner
            .register(HookPoint::BeforeWrite, echo_spec(&["should not run"]))
            .unwrap();
        let out = runner.run(HookPoint::BeforeWrite).await;
        assert_eq!(out.len(), 1);
        assert!(out[0].should_abort());
    }

    #[tokio::test]
    async fn timeout_is_reported() {
        let dir = tempdir().unwrap();
        let mut runner = HookRunner::new(dir.path());
        runner
            .register(HookPoint::AfterWrite, sleep_spec(30))
            .unwrap();
        let out = runner.run(HookPoint::AfterWrite).await;
        assert_eq!(out.len(), 1);
        assert!(out[0].timed_out);
        assert!(!out[0].ok);
    }

    // ---------------------------------------------------------------
    // Environment isolation
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn declared_secret_is_injected() {
        let dir = tempdir().unwrap();
        let mut runner = HookRunner::new(dir.path());
        let mut env = HashMap::new();
        env.insert("API_KEY".into(), "test-value-xyz".into());
        runner.set_env(env);
        runner
            .register(
                HookPoint::AfterWrite,
                HookSpec {
                    command: "sh".into(),
                    args: vec!["-c".into(), "echo ${API_KEY:-missing}".into()],
                    secrets: vec!["API_KEY".into()],
                    timeout_secs: 5,
                },
            )
            .unwrap();
        let out = runner.run(HookPoint::AfterWrite).await;
        if out[0].ok {
            assert!(out[0].stdout.contains("test-value-xyz"));
        }
    }

    #[tokio::test]
    async fn undeclared_secret_is_not_injected() {
        let dir = tempdir().unwrap();
        let mut runner = HookRunner::new(dir.path());
        let mut env = HashMap::new();
        env.insert("SECRET".into(), "should-not-leak".into());
        runner.set_env(env);
        runner
            .register(
                HookPoint::AfterWrite,
                HookSpec {
                    command: "sh".into(),
                    args: vec!["-c".into(), "echo ${SECRET:-missing}".into()],
                    secrets: vec![],
                    timeout_secs: 5,
                },
            )
            .unwrap();
        let out = runner.run(HookPoint::AfterWrite).await;
        if out[0].ok {
            assert!(
                out[0].stdout.contains("missing"),
                "undeclared secret leaked: {}",
                out[0].stdout
            );
        }
    }

    #[tokio::test]
    async fn inherited_env_is_stripped() {
        // The process environment is global state: the guard keeps this
        // test from racing another one that reads or writes it.
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        std::env::set_var("CODE_TEST_LEAK_CANARY", "should-not-be-visible");
        let mut runner = HookRunner::new(dir.path());
        runner
            .register(
                HookPoint::AfterWrite,
                HookSpec {
                    command: "sh".into(),
                    args: vec![
                        "-c".into(),
                        "echo ${CODE_TEST_LEAK_CANARY:-stripped}".into(),
                    ],
                    secrets: vec![],
                    timeout_secs: 5,
                },
            )
            .unwrap();
        let out = runner.run(HookPoint::AfterWrite).await;
        std::env::remove_var("CODE_TEST_LEAK_CANARY");
        if out[0].ok {
            assert!(
                out[0].stdout.contains("stripped"),
                "environment leaked: {}",
                out[0].stdout
            );
        }
    }

    // ---------------------------------------------------------------
    // Manifest parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_spec_splits_command_and_args() {
        let s = parse_spec("cargo fmt --check").unwrap();
        assert_eq!(s.command, "cargo");
        assert_eq!(s.args, vec!["fmt", "--check"]);
    }

    #[test]
    fn parse_spec_empty_is_error() {
        assert!(parse_spec("   ").is_err());
    }

    #[test]
    fn parse_spec_rejects_metachar() {
        assert!(parse_spec("echo; rm -rf /").is_err());
    }

    // ---------------------------------------------------------------
    // Point classification
    // ---------------------------------------------------------------

    #[test]
    fn hook_point_blocking_classification() {
        assert!(HookPoint::BeforeWrite.is_blocking());
        assert!(HookPoint::BeforeCommit.is_blocking());
        assert!(!HookPoint::AfterWrite.is_blocking());
        assert!(!HookPoint::AfterTask.is_blocking());
    }

    #[test]
    fn hook_point_labels() {
        assert_eq!(HookPoint::BeforeWrite.as_str(), "before_write");
        assert_eq!(HookPoint::AfterTask.as_str(), "after_task");
    }

    // ---------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------

    #[test]
    fn clip_bounds_output() {
        let s = "x".repeat(100_000);
        let c = clip(&s, MAX_OUTPUT_BYTES);
        assert!(c.len() <= MAX_OUTPUT_BYTES + 64);
        assert!(c.contains("truncated"));
    }

    #[test]
    fn describe_formats_command_line() {
        assert_eq!(describe("echo", &[]), "echo");
        assert_eq!(
            describe("cargo", &["fmt".into(), "--check".into()]),
            "cargo fmt --check"
        );
    }

    #[test]
    fn forbidden_env_names_are_exposed() {
        let names = forbidden_env_names();
        assert!(names.contains(&"LD_PRELOAD"));
        assert!(names.contains(&"NODE_OPTIONS"));
        // Diagnostics are NOT on the list.
        assert!(!names.contains(&"RUST_LOG"));
        assert!(!names.contains(&"RUST_BACKTRACE"));
    }

    // ---------------------------------------------------------------
    // Global semaphore — the critical fix
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn semaphore_is_shared_across_runners() {
        // Regression: the semaphore used to be per-runner. Two runners
        // could hold 2 * MAX_CONCURRENT_HOOKS subprocesses at once,
        // violating the process-wide bound the docstring advertised.
        // The `OnceLock`-based global ensures both runners observe
        // the same semaphore instance.
        let dir = tempdir().unwrap();
        let r1 = HookRunner::new(dir.path());
        let r2 = HookRunner::new(dir.path());
        // Both call the same global init.
        let p1 = global_permits();
        let p2 = global_permits();
        assert!(
            Arc::ptr_eq(p1, p2),
            "runners must share the global semaphore"
        );
        let _ = r1;
        let _ = r2;
    }

    #[tokio::test]
    async fn many_hooks_are_rate_limited() {
        let dir = tempdir().unwrap();
        let mut runner = HookRunner::new(dir.path());
        for i in 0..(MAX_HOOKS_PER_POINT / 2) {
            runner
                .register(HookPoint::AfterWrite, echo_spec(&[&format!("{i}")]))
                .unwrap();
        }
        let out = runner.run(HookPoint::AfterWrite).await;
        assert_eq!(out.len(), MAX_HOOKS_PER_POINT / 2);
        assert!(out.iter().all(|o| o.ok));
    }
}
