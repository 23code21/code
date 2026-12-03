//! CLI smoke tests.
//!
//! Tests the compiled `code` binary as a black box. Every assertion
//! is about what a user sees: exit codes, stdout/stderr separation,
//! JSON mode, dry-run interception, and error paths.
//!
//! Run with:
//!
//!     cargo test -p code-cli --test cli_smoke
//!
//! Fast tests run by default. Four slow tests — the full Phase-1
//! exit gate and the hermetic E2E proof — are `#[ignore]`-marked.
//! CI runs them explicitly:
//!
//!     cargo test -p code-cli --test cli_smoke -- --include-ignored
//!
//! The binary path comes from Cargo's `CARGO_BIN_EXE_code` env var,
//! which Cargo sets for integration tests of a crate that produces a
//! binary named `code`. This avoids any dependency on the working
//! directory or on `PATH`.
//!
//! Every subprocess call runs under a wall-clock timeout. A hang
//! fails the test with a precise message instead of hanging CI.
//!
//! Design contract:
//!
//!   * No dependency on a shell. The binary is invoked directly.
//!   * No dependency on the runner's environment. Every test passes
//!     `--root` pointing at a scratch directory.
//!   * No test asserts anything about the internal state of the
//!     kernel. Every assertion is about the process's observable
//!     behaviour.
//!   * The exit codes tested here match the CLI's documented
//!     convention:
//!
//!         0  — success
//!         1  — runtime failure
//!         2  — usage error
//!         3  — security gate refusal

// Test code is allowed to unwrap and to panic: a failed assertion IS the
// report. The production paths these tests cover are the ones that must
// not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ============================================================================
// Constants
// ============================================================================

/// The compiled binary, resolved by Cargo.
///
/// `CARGO_BIN_EXE_<name>` is set by Cargo for every integration test
/// in a crate that produces a binary called `<name>`. The env var is
/// a `&'static str` at compile time, so it cannot fail at runtime.
const BIN: &str = env!("CARGO_BIN_EXE_code");

/// Exit codes, matching the CLI's documented convention.
const EXIT_OK: i32 = 0;
const EXIT_RUNTIME: i32 = 1;
const EXIT_USAGE: i32 = 2;

/// Timeout for a fast test. Every command listed below finishes in
/// well under a second on a normal machine; 30 s is generous.
const FAST_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout for a slow test (the exit gate, the E2E proof).
const SLOW_TIMEOUT: Duration = Duration::from_secs(1_800);

// ============================================================================
// Harness
// ============================================================================

/// The observable result of running the binary.
#[derive(Debug)]
struct Outcome {
    /// The process's exit code, or `-1` if it was killed by a signal.
    code: i32,
    /// Everything the process wrote to stdout.
    stdout: String,
    /// Everything the process wrote to stderr.
    stderr: String,
}

impl Outcome {
    fn success(&self) -> bool {
        self.code == EXIT_OK
    }

    /// Render a diagnostic string for an assertion failure.
    fn report(&self) -> String {
        format!(
            "exit={}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.code,
            if self.stdout.is_empty() {
                "(empty)"
            } else {
                &self.stdout
            },
            if self.stderr.is_empty() {
                "(empty)"
            } else {
                &self.stderr
            },
        )
    }
}

/// A scratch directory unique to the calling test.
fn scratch(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "code-cli-smoke-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create scratch directory");
    dir
}

/// Run the binary with `args`. No root. No env overrides.
fn run(args: &[&str], timeout: Duration) -> Outcome {
    run_with(args, None, timeout)
}

/// Run the binary with `args` against a model endpoint that cannot
/// answer.
///
/// The "no model" tests need a host where no model is reachable. CI has
/// none, but a developer machine often has an Ollama daemon on
/// :11434 - and then the run does not fail fast, it waits for a real
/// generation (tens of seconds) and the test measures the machine's
/// model speed instead of the contract. The premise is therefore made
/// explicit here: the child gets an address where the connection is
/// refused immediately.
fn run_without_a_model(args: &[&str], timeout: Duration) -> Outcome {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env("CODE_OLLAMA_URL", "http://127.0.0.1:1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    run_with_timeout(cmd, timeout)
}

/// Run the binary with `args` and an optional `--root`.
fn run_with(args: &[&str], root: Option<&Path>, timeout: Duration) -> Outcome {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // If a root is supplied, splice `--root <path>` in front of the
    // subcommand. The CLI treats `--root` as a global flag, so
    // either position works; the front position is unambiguous.
    if let Some(r) = root {
        let mut with_root: Vec<String> = vec!["--root".into(), r.display().to_string()];
        for a in args {
            with_root.push((*a).into());
        }
        cmd = Command::new(BIN);
        cmd.args(&with_root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }

    run_with_timeout(cmd, timeout)
}

/// Spawn `cmd`, wait for it to exit (bounded by `timeout`), capture
/// stdout and stderr, and return the outcome.
///
/// The child is spawned on a helper thread that blocks on
/// `Command::output`. The main thread waits on an mpsc channel with a
/// timeout. On timeout, the test fails with a precise message. The
/// spawned child is not explicitly killed on timeout; the CI runner
/// reaps the whole process group when the test binary exits.
fn run_with_timeout(mut cmd: Command, timeout: Duration) -> Outcome {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = cmd.output();
        let _ = tx.send(result);
    });

    match rx.recv_timeout(timeout) {
        Ok(Ok(output)) => Outcome {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        },
        Ok(Err(e)) => panic!("failed to spawn `{BIN}`: {e}"),
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("`{BIN}` did not exit within {timeout:?}"),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            panic!("`{BIN}` helper thread panicked before sending a result")
        }
    }
}

/// Assert that `stdout` is valid JSON and return the parsed value.
fn parse_json(stdout: &str) -> serde_json::Value {
    serde_json::from_str(stdout)
        .unwrap_or_else(|e| panic!("stdout is not valid JSON: {e}\n--- stdout ---\n{stdout}"))
}

// ============================================================================
// Section A — Process basics
// ============================================================================
//
// The binary must be reachable, must accept `--help`, and must
// return a non-zero exit code for a missing or unknown subcommand.
// These are the assertions that catch a broken build script or a
// clap misconfiguration.

#[test]
fn binary_exists_and_is_executable() {
    // `Command::new(BIN)` with no args spawns the binary. If the
    // binary is missing or not executable, the spawn fails and the
    // helper thread panics with a precise message.
    let _ = run(&[], FAST_TIMEOUT);
    // Reaching this line proves the binary is reachable.
}

#[test]
fn help_exits_zero() {
    let out = run(&["--help"], FAST_TIMEOUT);
    assert!(out.success(), "`--help` must exit 0:\n{}", out.report());
    assert!(
        out.stdout.contains("code") || out.stdout.contains("Code"),
        "help output must mention the binary name:\n{}",
        out.report()
    );
}

#[test]
fn no_subcommand_exits_two() {
    // clap's `arg_required_else_help = true` prints usage and exits
    // with clap's "usage error" code. The CLI sets that to 2 by
    // convention.
    let out = run(&[], FAST_TIMEOUT);
    assert!(
        out.code == EXIT_USAGE,
        "no subcommand must exit {EXIT_USAGE}:\n{}",
        out.report()
    );
}

#[test]
fn unknown_subcommand_exits_two() {
    let out = run(&["xyzzy"], FAST_TIMEOUT);
    assert!(
        out.code == EXIT_USAGE,
        "unknown subcommand must exit {EXIT_USAGE}:\n{}",
        out.report()
    );
}

// ============================================================================
// Section B — `version`
// ============================================================================
//
// `version` is handled entirely by the CLI; it never boots a kernel
// and never touches the filesystem. It is the fastest possible path.

#[test]
fn version_prints_a_line_and_exits_zero() {
    let out = run(&["version"], FAST_TIMEOUT);
    assert!(out.success(), "`version` must exit 0:\n{}", out.report());
    assert!(
        out.stdout.contains("code"),
        "version output must mention the binary name:\n{}",
        out.report()
    );
    assert!(
        out.stdout.contains(env!("CARGO_PKG_VERSION")) || out.stdout.contains('.'),
        "version output must contain a version string:\n{}",
        out.report()
    );
}

#[test]
fn version_json_is_valid_json() {
    let out = run(&["--json", "version"], FAST_TIMEOUT);
    assert!(
        out.success(),
        "`version --json` must exit 0:\n{}",
        out.report()
    );
    let v = parse_json(&out.stdout);
    assert!(
        v.get("version").is_some(),
        "JSON version output must have a `version` key:\n{}",
        out.report()
    );
    assert_eq!(
        v["binary"].as_str().unwrap_or(""),
        "code",
        "JSON version output must name the binary:\n{}",
        out.report()
    );
}

// ============================================================================
// Section C — Dry run
// ============================================================================
//
// `--dry-run` must intercept every subcommand before it boots a
// kernel and before it calls the command surface. The flag must
// work in both global position and post-subcommand position.

#[test]
fn doctor_dry_run_does_not_run_the_gate() {
    let out = run(&["--dry-run", "doctor"], FAST_TIMEOUT);
    assert!(
        out.success(),
        "`doctor --dry-run` must exit 0 without running the gate:\n{}",
        out.report()
    );
    assert!(
        out.stdout.contains("dry-run"),
        "dry-run output must announce itself:\n{}",
        out.report()
    );
}

#[test]
fn status_dry_run_does_not_boot_a_kernel() {
    let out = run(&["--dry-run", "status"], FAST_TIMEOUT);
    assert!(
        out.success(),
        "`status --dry-run` must exit 0 without booting a kernel:\n{}",
        out.report()
    );
    assert!(
        out.stdout.contains("dry-run"),
        "dry-run output must announce itself:\n{}",
        out.report()
    );
    assert!(
        out.stdout.contains("would boot"),
        "status dry-run must announce its intent:\n{}",
        out.report()
    );
}

#[test]
fn dry_run_works_after_the_subcommand() {
    // `--dry-run` is a global clap flag; it must be accepted on
    // either side of the subcommand name.
    let out = run(&["doctor", "--dry-run"], FAST_TIMEOUT);
    assert!(
        out.success(),
        "`doctor --dry-run` must exit 0:\n{}",
        out.report()
    );
    assert!(
        out.stdout.contains("dry-run"),
        "dry-run output must announce itself:\n{}",
        out.report()
    );
}

// ============================================================================
// Section D — Argument validation
// ============================================================================
//
// The CLI must reject a missing argument with `EXIT_USAGE`, not
// with a panic and not with `EXIT_RUNTIME`. This is the assertion
// that catches a missing `#[arg(required = true)]`.

#[test]
fn run_without_intent_exits_two() {
    let out = run(&["run"], FAST_TIMEOUT);
    assert!(
        out.code == EXIT_USAGE,
        "`run` without an intent must exit {EXIT_USAGE}:\n{}",
        out.report()
    );
}

#[test]
fn deploy_without_arguments_exits_two() {
    let out = run(&["deploy"], FAST_TIMEOUT);
    assert!(
        out.code == EXIT_USAGE,
        "`deploy` without arguments must exit {EXIT_USAGE}:\n{}",
        out.report()
    );
}

#[test]
fn vm_start_without_a_name_exits_two() {
    let out = run(&["vm", "start"], FAST_TIMEOUT);
    assert!(
        out.code == EXIT_USAGE,
        "`vm start` without a name must exit {EXIT_USAGE}:\n{}",
        out.report()
    );
}

// ============================================================================
// Section E — Security-gate refusals
// ============================================================================
//
// The CLI maps three error classes to `EXIT_GATE`:
//
//   * `CommandError::KillSwitch`
//   * `CommandError::KernelShutdown`
//   * `CommandError::SubsystemUnavailable`
//
// Each of these is a refusal that a script should be able to
// distinguish from a runtime failure. `run --real` used to be the
// cleanest way to trigger `SubsystemUnavailable` (the CLI wired no
// pipeline). Since the CLI now wires the canonical `RealPipeline`
// itself, `run --real` runs the proof and reports a runtime
// failure when the model is unreachable — exit 1, not exit 3.

#[test]
fn run_real_without_a_model_reports_a_runtime_failure() {
    // Default provider is `local` (Ollama `llama3.2`). The proof must
    // run and fail honestly with a runtime error - never claim success,
    // never exit 3. The endpoint is pinned to an address that refuses
    // the connection, so the test measures the contract and not the
    // speed of a model that happens to run on this host.
    let out = run_without_a_model(&["run", "--real", "test intent"], FAST_TIMEOUT);
    assert!(
        out.code == EXIT_RUNTIME,
        "`run --real` without a reachable model must exit {EXIT_RUNTIME}:\n{}",
        out.report()
    );
    let combined = format!("{}{}", out.stdout, out.stderr);
    assert!(
        combined.contains("phase1_e2e_proof") || combined.contains("mission"),
        "the failure must name the proof or the mission compiler:\n{}",
        out.report()
    );
}

// ============================================================================
// Section F — Status on a scratch root
// ============================================================================
//
// `status` boots a kernel and prints a snapshot. On a scratch root
// this must succeed. The output must be structured.

#[test]
fn status_on_a_scratch_root_exits_zero() {
    let root = scratch("status");
    let out = run_with(&["status"], Some(&root), FAST_TIMEOUT);
    assert!(
        out.success(),
        "`status` on a scratch root must exit 0:\n{}",
        out.report()
    );
    assert!(
        out.stdout.contains("[status]"),
        "status output must have the `[status]` marker:\n{}",
        out.report()
    );
}

#[test]
fn status_json_is_valid_json() {
    let root = scratch("status-json");
    let out = run_with(&["--json", "status"], Some(&root), FAST_TIMEOUT);
    assert!(
        out.success(),
        "`status --json` on a scratch root must exit 0:\n{}",
        out.report()
    );
    let v = parse_json(&out.stdout);
    // The output is `CommandOutput::Status(StatusOutput)` with a
    // `kind` tag. Both must be present.
    assert_eq!(
        v["kind"].as_str().unwrap_or(""),
        "status",
        "JSON status output must be tagged `status`:\n{}",
        out.report()
    );
    assert!(
        v.get("session_id").is_some(),
        "JSON status output must contain the session id:\n{}",
        out.report()
    );
}

#[test]
fn status_rejects_a_missing_root() {
    // A `--root` that does not exist cannot be canonicalized. The
    // CLI must refuse rather than silently fall back to the current
    // directory.
    let missing = std::env::temp_dir().join(format!(
        "code-cli-smoke-missing-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    // Deliberately do not create it.
    let out = run_with(&["status"], Some(&missing), FAST_TIMEOUT);
    assert!(
        !out.success(),
        "`status` with a missing --root must fail:\n{}",
        out.report()
    );
    assert!(
        out.code == EXIT_RUNTIME || out.code == EXIT_USAGE,
        "the failure must be a runtime or usage error, got {}:\n{}",
        out.code,
        out.report()
    );
}

// ============================================================================
// Section G — Slow tests (the exit gate and the E2E proof)
// ============================================================================
//
// These tests run the full Phase-1 exit gate or a real `cargo
// build`. They are `#[ignore]`-marked so the default `cargo test`
// stays fast. CI runs them explicitly:
//
//     cargo test -p code-cli --test cli_smoke -- --include-ignored
//
// The `status` tests above already prove that a kernel can be
// booted and that a command surface can produce structured output.
// These tests prove the two heavyweight operations.

#[test]
#[ignore = "runs the full Phase-1 exit gate; invoke with --include-ignored"]
fn doctor_exits_zero_when_the_gate_is_green() {
    let root = scratch("doctor-slow");
    let out = run_with(&["doctor"], Some(&root), SLOW_TIMEOUT);
    assert!(
        out.success(),
        "`doctor` must exit 0 when the gate is green:\n{}",
        out.report()
    );
    assert!(
        out.stdout.contains("[doctor]"),
        "doctor output must have the `[doctor]` marker:\n{}",
        out.report()
    );
    assert!(
        out.stdout.contains("PASS"),
        "a green doctor run must print PASS:\n{}",
        out.report()
    );
}

#[test]
#[ignore = "runs a real cargo build; invoke with --include-ignored"]
fn run_hermetic_proof_exits_zero() {
    let root = scratch("run-slow");
    let out = run_with(
        &["run", "write a Rust binary that computes 2 + 3"],
        Some(&root),
        SLOW_TIMEOUT,
    );
    assert!(
        out.success(),
        "`run` in hermetic mode must exit 0 when the proof passes:\n{}",
        out.report()
    );
    assert!(
        out.stdout.contains("[run:hermetic]"),
        "run output must have the `[run:hermetic]` marker:\n{}",
        out.report()
    );
}

#[test]
#[ignore = "runs the full Phase-1 exit gate; invoke with --include-ignored"]
fn doctor_json_is_valid_json() {
    let root = scratch("doctor-json-slow");
    let out = run_with(&["--json", "doctor"], Some(&root), SLOW_TIMEOUT);
    assert!(
        out.success(),
        "`doctor --json` must exit 0 when the gate is green:\n{}",
        out.report()
    );
    let v = parse_json(&out.stdout);
    assert_eq!(
        v["kind"].as_str().unwrap_or(""),
        "doctor",
        "JSON doctor output must be tagged `doctor`:\n{}",
        out.report()
    );
    assert!(
        v.get("passed").is_some(),
        "JSON doctor output must include a `passed` field:\n{}",
        out.report()
    );
    assert!(
        v.get("report_hash").is_some(),
        "JSON doctor output must include a `report_hash`:\n{}",
        out.report()
    );
}

#[test]
#[ignore = "runs a real cargo build; invoke with --include-ignored"]
fn run_hermetic_proof_json_is_valid_json() {
    let root = scratch("run-json-slow");
    let out = run_with(
        &["--json", "run", "write a Rust binary that computes 2 + 3"],
        Some(&root),
        SLOW_TIMEOUT,
    );
    assert!(
        out.success(),
        "`run --json` must exit 0 when the proof passes:\n{}",
        out.report()
    );
    let v = parse_json(&out.stdout);
    assert_eq!(
        v["kind"].as_str().unwrap_or(""),
        "run",
        "JSON run output must be tagged `run`:\n{}",
        out.report()
    );
    assert!(
        v.get("report_hash").is_some(),
        "JSON run output must include a `report_hash`:\n{}",
        out.report()
    );
    assert!(
        v.get("stage_count").is_some(),
        "JSON run output must include a `stage_count`:\n{}",
        out.report()
    );
}

// ============================================================================
// Section H — Environment isolation
// ============================================================================
//
// The CLI must not leak the caller's environment into the process
// it spawns. Two tests assert this. The first is about the CLI's
// own behaviour; the second is about the correctness of the CLI's
// use of `--root`.

#[test]
fn cli_does_not_require_a_specific_environment() {
    // The CLI must run with an empty environment apart from PATH.
    // This is a stronger assertion than the previous tests, which
    // inherited the runner's environment.
    let root = scratch("env-iso");
    let mut cmd = Command::new(BIN);
    cmd.args(["--root", &root.display().to_string(), "--dry-run", "status"])
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = run_with_timeout(cmd, FAST_TIMEOUT);
    assert!(
        out.success(),
        "the CLI must run with a cleared environment:\n{}",
        out.report()
    );
}

#[test]
fn cli_does_not_write_to_stdout_on_dry_run_of_a_bad_root() {
    // A bad `--root` must fail with a diagnostic on stderr. The
    // stdout stream must not contain a partial command output. This
    // is the assertion that catches a `println!` placed before a
    // validation step.
    let missing = std::env::temp_dir().join(format!(
        "code-cli-smoke-badroot-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    // Deliberately do not create it.
    let out = run_with(&["--dry-run", "status"], Some(&missing), FAST_TIMEOUT);
    assert!(
        !out.success(),
        "a bad root must fail even in dry-run mode:\n{}",
        out.report()
    );
    assert!(
        out.stdout.is_empty(),
        "stdout must be empty when the root is bad:\n{}",
        out.report()
    );
    assert!(
        !out.stderr.is_empty(),
        "stderr must contain the diagnostic when the root is bad:\n{}",
        out.report()
    );
}

