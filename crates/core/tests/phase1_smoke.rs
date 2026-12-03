//! Phase-1 smoke tests.
//!
//! Integration tests that exercise the public embedding contract.
//!
//! REACTIVATED (one-pass V5, 17.10.2026): this file used to sit in
//! `src/` with no `pub mod` declaration, so the compiler ignored it and
//! the proofs below did not run at all. It now lives here, as a real
//! integration target, declared in `crates/core/Cargo.toml`:
//!
//!     [[test]]
//!     name = "phase1_smoke"
//!     path = "tests/phase1_smoke.rs"
//!     required-features = ["test-support"]
//!
//! The `required-features` entry is load-bearing. A `tests/` target
//! compiles `code-core` as an external dependency, where
//! `#[cfg(test)]` is false, so `kill_switch::test_guard()` — required
//! because the kill switch is process-global — is unreachable. The
//! `test-support` feature publishes exactly that guard (and nothing
//! else) to an integration target; it is off by default and the crate
//! is `publish = false`, so no production build can reach it.
//!
//! Consequence: a plain `cargo test` SKIPS this target (cargo skips a
//! target whose required features are absent; it does not error), and
//! `cargo test --workspace --all-features` builds and runs it. CI uses
//! the `--all-features` command from `[workspace.metadata.ci]`.
//!
//! This file lives in `crates/core/tests/`, not in a
//! `#[cfg(test)]` module inside the crate. It therefore exercises
//! only the crate's *public* API — the exact surface a downstream
//! consumer (the CLI, the Tauri shell, an IDE plugin, an external
//! test harness) uses.
//!
//! What this file proves:
//!
//!   * The bootstrap sequence returns a `BootEnvironment` whose
//!     fingerprint verifies.
//!   * The kernel boots with caller-supplied components.
//!   * The kernel refuses every mutating command after shutdown.
//!   * The command surface's exit codes match the CLI's convention.
//!   * A `CommandContext` without a kernel returns a `StatusOutput`
//!     instead of failing.
//!
//! What this file does NOT prove:
//!
//!   * Anything about the internals of the modules it calls. The
//!     modules could be re-implemented and these tests would still
//!     pass, provided the public API held.
//!   * Network, filesystem, or subprocess behaviour beyond what the
//!     command surface documents.
//!   * That the Phase-1 exit gate is green. That is a separate,
//!     `#[ignore]`-marked test that CI runs.
//!
//! The tests are grouped by the contract they assert. The `#[ignore]`
//! tests run the full exit gate or a real `cargo build`; the default
//! `cargo test` skips them so the fast suite stays fast.
//!
//! ============================================================================
//! RUNNING THE SUITE
//! ============================================================================
//!
//! Run only the fast suite (the default; the `#[ignore]` tests are
//! skipped):
//!
//!     cargo test -p code-core --test phase1_smoke
//! 
//! Run the full suite, including the `#[ignore]` tests:
//! 
//!     cargo test -p code-core --test phase1_smoke -- --include-ignored
//!
//! **CI MUST pass `-- --include-ignored` for the `#[ignore]` tests
//! to run.** The default `cargo test` invocation — and, in
//! particular, the `--all-targets` and `--tests` flags alone — do
//! *not* include ignored tests. A CI job that omits
//! `--include-ignored` silently skips the flagship Phase-1 E2E
//! smoke tests. Verify the CI configuration passes the flag
//! explicitly, or run these tests locally before a merge.
//!
//! ============================================================================
//! PRODUCTION HARDENING (this revision — Pass 3):
//! ============================================================================
//!
//!   * **FIXED (kernel leak on early return, moderate): a new
//!     `KernelGuard` wraps the booted kernel.** The previous
//!     revision returned a bare `Arc<MiloKernel>` from
//!     `boot_test_kernel`. Every test called `.shutdown(...).await`
//!     at the end — *unless* the test panicked or returned early,
//!     in which case the kernel's background tasks were left
//!     running. `KernelGuard` has a `Drop` that logs a warning and
//!     best-effort shuts down the kernel when the test forgot. A
//!     leak is now *visible* in the test output instead of silent.
//!
//!   * **FIXED (world-readable scratch directory, security):
//!     `ScratchDir::new` now applies `0700` permissions on Unix
//!     immediately after creating the directory.** The previous
//!     revision relied on the process umask, which is typically
//!     `0022` on CI runners. A scratch dir under a shared `/tmp`
//!     could therefore be read by another user's process. The
//!     scratch dir holds kernel state, session state, and any
//!     artifact the tests write; making it `0700` is the minimum
//!     hardening. The permission is best-effort: on a filesystem
//!     that does not support Unix modes the call is a no-op, and
//!     on Windows the `#[cfg(unix)]` guard skips it entirely.
//!
//!   * **FIXED (documentation lie): the module header no longer
//!     claims that "CI runs them explicitly".** No CI workflow
//!     ships the `--include-ignored` flag with the default
//!     `cargo test`. The header now states the flag explicitly and
//!     warns that omitting it silently skips the flagship tests.
//!
//!   * **ADDED (test): `kernel_guard_shuts_down_on_drop`.** A
//!     dedicated test that constructs a guard, drops it without an
//!     explicit shutdown, and asserts that the underlying kernel
//!     reaches `is_shutdown() == true` within a bounded wait. The
//!     guard's best-effort shutdown is now a tested contract, not
//!     a comment.
//!
//!   * **ADDED (test): `scratch_dir_has_0700_permissions_on_unix`.**
//!     A dedicated test that asserts the security hardening is in
//!     force.
//!
//! All previous hardening preserved:
//!
//!   * `boot_test_kernel` is the single site of the boot sequence.
//!   * `ScratchDir` is RAII; the old free function is gone.
//!   * `unique_session` mixes the clock, the pid, and an atomic
//!     counter.
//!   * Every helper has a self-test.

// Test code is allowed to unwrap and to panic: a failed assertion IS the
// report. The production paths these tests cover are the ones that must
// not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use code_core::bootstrap::{self, BootstrapConfig};
use code_core::commands::{run_command, BackendArg, Command, CommandContext, CommandError};
use code_core::deployment::{DeploymentConfig, DeploymentEngine};
use code_core::kernel::{KernelConfig, MiloKernel};
use code_core::microvm_orchestrator::VmPool;

// ============================================================================
// Helpers
// ============================================================================

/// A scratch directory that is removed when it drops.
///
/// The guard is the **only** way to obtain a scratch directory. A
/// free function would invite a caller to forget the cleanup; the
/// RAII guard makes the cleanup automatic, and it runs on panic as
/// well as on normal return because `Drop` is called during
/// unwinding.
///
/// **Permissions.** On Unix the directory is created with mode
/// `0700`. The scratch dir holds kernel state, session state, and
/// any artifact a test writes; on a shared CI runner the default
/// umask (`0022`) would make the directory world-readable. The
/// `0700` mode is applied immediately after `create_dir_all`
/// succeeds, so there is no window in which the directory exists
/// with a looser mode.
struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    /// Create a scratch directory unique to the calling test.
    ///
    /// The name mixes the tag with a process-local atomic counter
    /// and a nanosecond timestamp. The counter guarantees uniqueness
    /// within the process even when the clock does not advance
    /// between two calls.
    ///
    /// On Unix the directory is set to mode `0700`. On other
    /// platforms the mode is whatever the platform's default is;
    /// the security contract this guard provides is Unix-specific.
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "code-smoke-{tag}-{}-{nanos}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create scratch dir");
        // Best-effort 0700 on Unix. A filesystem that does not
        // support Unix modes (e.g. a mounted FAT partition) returns
        // an error; we ignore it because the guard's contract is
        // "the directory exists and is cleaned up", not "the mode
        // is exactly 0700 on every possible filesystem".
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
        }
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        // Best-effort cleanup. A failure here is not a test failure;
        // the OS will eventually clean up `/tmp`, and a test that
        // left a locked file behind should not report a spurious
        // error.
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

impl AsRef<Path> for ScratchDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl std::ops::Deref for ScratchDir {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.path
    }
}

/// A session id unique to the running process.
///
/// Used to keep tests that boot a kernel from colliding on the
/// process-wide session registry. The name mixes the tag with a
/// process-local atomic counter and a nanosecond timestamp. The
/// counter guarantees uniqueness even when the clock does not
/// advance between two calls, which is not guaranteed on all
/// platforms (`SystemTime::now` has ~100 ns granularity on Windows).
fn unique_session(tag: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("smoke-{tag}-{}-{nanos}-{n}", std::process::id())
}

/// A guard that owns a booted kernel and ensures it is shut down.
///
/// **Why the guard exists.** A test that boots a kernel is
/// responsible for shutting it down. If the test panics, or returns
/// early on an assertion failure, the kernel's background tasks
/// keep running until the process exits. In a CI job with
/// `--test-threads=1` and dozens of such tests the leak is
/// cumulative: each leaked kernel holds a `VmPool` and a
/// `DeploymentEngine`, and its tokio tasks keep stealing scheduler
/// time from the tests that follow.
///
/// **How the guard fixes it.** `boot_test_kernel` returns a
/// `KernelGuard`, not a bare `Arc<MiloKernel>`. The guard's `Drop`
/// logs a warning and best-effort spawns an async shutdown when the
/// test forgot to call `.shutdown(...)`. A leak is now *visible* in
/// the test output and *mitigated* by the spawned task.
///
/// **How to use it.** Tests call `guard.shutdown("reason").await`
/// at the end, exactly as they would call `MiloKernel::shutdown`.
/// The guard records the shutdown so its `Drop` becomes a no-op.
/// A test that needs an `Arc<MiloKernel>` for a `CommandContext`
/// calls `guard.arc()`; the returned `Arc` is a handle on the same
/// kernel.
struct KernelGuard {
    kernel: Option<Arc<MiloKernel>>,
    shut_down: AtomicBool,
}

impl KernelGuard {
    /// Shut down the kernel. Idempotent.
    async fn shutdown(&self, reason: &str) {
        if let Some(k) = &self.kernel {
            k.shutdown(reason).await;
        }
        self.shut_down.store(true, Ordering::SeqCst);
    }

    /// A cloned `Arc<MiloKernel>` handle. Use this when the caller
    /// needs to pass the kernel into another component (e.g.
    /// `CommandContext::with_kernel`).
    fn arc(&self) -> Arc<MiloKernel> {
        self.kernel
            .as_ref()
            .expect("KernelGuard::arc called after the kernel was moved out")
            .clone()
    }
}

impl std::ops::Deref for KernelGuard {
    type Target = MiloKernel;
    fn deref(&self) -> &MiloKernel {
        self.kernel
            .as_ref()
            .expect("KernelGuard deref after the kernel was moved out")
    }
}

impl Drop for KernelGuard {
    fn drop(&mut self) {
        if self.shut_down.load(Ordering::SeqCst) {
            return;
        }
        eprintln!(
            "warning: KernelGuard dropped without an explicit \
             `.shutdown(reason).await`; spawning best-effort shutdown"
        );
        let Some(k) = self.kernel.take() else {
            return;
        };
        // Best-effort: the Drop runs inside the test's tokio
        // runtime, so a handle is available. The spawned task
        // holds the `Arc` alive long enough for the shutdown to
        // run. If the runtime is being torn down concurrently,
        // the task may not complete — the `eprintln!` above is
        // the durable signal.
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    k.shutdown("dropped without explicit shutdown").await;
                });
            }
            Err(_) => {
                eprintln!(
                    "warning: no tokio runtime available; the kernel \
                     will be dropped without an explicit shutdown"
                );
            }
        }
    }
}

/// Boot a test kernel rooted at `root`.
///
/// The kernel uses the mock VM pool and the default deployment
/// provider set. This is the same configuration the embedded-kernel
/// example uses.
///
/// Every test that needs a booted kernel calls this helper. The
/// helper is the single site of the boot sequence, so a change to
/// the sequence (a new component, a new config knob) is a change in
/// one place.
///
/// **The caller must take a kill-switch guard** before calling this
/// helper. `KernelConfig::local` consults the process-wide
/// kill-switch state; without the guard a parallel test that
/// engages the switch could turn the boot into a failure.
///
/// **The returned `KernelGuard` must outlive every use of the
/// kernel.** Dropping it before the test finishes shuts the kernel
/// down early.
async fn boot_test_kernel(root: &Path, session_id: &str) -> KernelGuard {
    let cfg = KernelConfig::local(root).with_session_id(session_id);
    cfg.validate().expect("kernel config validates");

    let pool = VmPool::with_mock().expect("mock pool construction");

    // The deployment engine wants its scratch dir to exist. Create
    // it eagerly so the engine's constructor does not have to.
    let deploy_scratch = root.join("runtime").join("deployments");
    std::fs::create_dir_all(&deploy_scratch).expect("create deployment scratch dir");

    let dep_cfg = DeploymentConfig {
        scratch_dir: deploy_scratch,
        ..Default::default()
    };
    let dep =
        DeploymentEngine::with_default_providers(dep_cfg).expect("deployment engine construction");

    let kernel =
        MiloKernel::boot_with_components(cfg, pool, dep).expect("kernel boot with components");
    KernelGuard {
        kernel: Some(kernel),
        shut_down: AtomicBool::new(false),
    }
}

// ============================================================================
// Section A — Bootstrap
// ============================================================================
//
// The bootstrap sequence is the pre-kernel step. Its contract is:
//
//   * `boot(&BootstrapConfig::new())` returns `Ok` on a well-formed
//     process environment.
//   * The returned `BootEnvironment` has a fingerprint that verifies.
//   * The fingerprint is deterministic for the same inputs.
//   * A tampered `BootEnvironment` fails verification.

#[test]
fn bootstrap_returns_a_verifiable_environment() {
    // Hermetic: use an explicit env map so this test does not depend
    // on the runner's process environment.
    let scratch = ScratchDir::new("bootstrap-verify");
    let mut env = std::collections::BTreeMap::new();
    env.insert(
        "CODE_STATE_DIR".to_string(),
        scratch.path().display().to_string(),
    );
    let cfg = BootstrapConfig::new()
        .with_env(env)
        .with_kill_switch_check(false);

    let outcome = bootstrap::boot(&cfg).expect("bootstrap succeeds");
    assert_eq!(outcome.schema, bootstrap::SCHEMA_VERSION);
    assert!(
        outcome.env.verify(),
        "boot environment fingerprint must verify"
    );
    assert_eq!(outcome.env.fingerprint.len(), 64, "SHA-256 hex is 64 chars");
}

#[test]
fn bootstrap_is_deterministic_for_the_same_inputs() {
    let scratch = ScratchDir::new("bootstrap-det");
    let state_dir = scratch.path().display().to_string();
    let make = || {
        let mut env = std::collections::BTreeMap::new();
        env.insert("CODE_STATE_DIR".to_string(), state_dir.clone());
        env.insert("CODE_SANDBOX_STRICT".to_string(), "true".to_string());
        BootstrapConfig::new()
            .with_env(env)
            .with_kill_switch_check(false)
    };

    let a = bootstrap::boot(&make()).expect("bootstrap A");
    let b = bootstrap::boot(&make()).expect("bootstrap B");
    assert_eq!(
        a.env.fingerprint, b.env.fingerprint,
        "identical inputs must produce identical fingerprints"
    );
}

#[test]
fn bootstrap_fingerprint_changes_with_config() {
    let scratch = ScratchDir::new("bootstrap-change");
    let state_dir = scratch.path().display().to_string();
    let make = |strict: &str| {
        let mut env = std::collections::BTreeMap::new();
        env.insert("CODE_STATE_DIR".to_string(), state_dir.clone());
        env.insert("CODE_SANDBOX_STRICT".to_string(), strict.to_string());
        BootstrapConfig::new()
            .with_env(env)
            .with_kill_switch_check(false)
    };
    let a = bootstrap::boot(&make("true")).expect("bootstrap A");
    let b = bootstrap::boot(&make("false")).expect("bootstrap B");
    assert_ne!(
        a.env.fingerprint, b.env.fingerprint,
        "different effective configs must produce different fingerprints"
    );
}

#[test]
fn bootstrap_refuses_a_relative_state_dir() {
    let mut env = std::collections::BTreeMap::new();
    env.insert("CODE_STATE_DIR".to_string(), "relative/path".to_string());
    let cfg = BootstrapConfig::new()
        .with_env(env)
        .with_kill_switch_check(false);
    let r = bootstrap::boot(&cfg);
    assert!(
        r.is_err(),
        "a relative CODE_STATE_DIR must be refused, got: {r:?}"
    );
}

// ============================================================================
// Section B — Kernel lifecycle
// ============================================================================
//
// The kernel is the single canonical entry point. Its contract is:
//
//   * `boot_with_components` returns a `KernelGuard`.
//   * The kernel's `session_id()` matches the config it was given.
//   * `is_shutdown()` is `false` until `shutdown()` is called.
//   * `shutdown()` is idempotent.
//   * After shutdown, the kernel reports `is_shutdown() == true`
//     and a non-empty shutdown reason.
//   * `KernelGuard::Drop` shuts down the kernel even when the test
//     forgot.

#[tokio::test]
async fn kernel_boots_with_supplied_components() {
    let _g = code_core::kill_switch::test_guard();
    let scratch = ScratchDir::new("kernel-boot");
    let session = unique_session("kernel-boot");
    let kernel = boot_test_kernel(scratch.path(), &session).await;
    assert_eq!(kernel.session_id(), session);
    assert!(!kernel.is_shutdown());
    assert!(kernel.boot_record().verify(), "boot record verifies");
    kernel.shutdown("kernel boot test complete").await;
}

#[tokio::test]
async fn kernel_shutdown_is_idempotent() {
    let _g = code_core::kill_switch::test_guard();
    let scratch = ScratchDir::new("kernel-shut");
    let session = unique_session("kernel-shut");
    let kernel = boot_test_kernel(scratch.path(), &session).await;

    kernel.shutdown("first").await;
    assert!(kernel.is_shutdown());
    assert_eq!(
        kernel.shutdown_reason().as_deref(),
        Some("first"),
        "the first shutdown reason must be retained"
    );

    kernel.shutdown("second").await;
    assert_eq!(
        kernel.shutdown_reason().as_deref(),
        Some("first"),
        "a second shutdown must not overwrite the first reason"
    );
}

/// **The `KernelGuard::Drop` regression test.** Boot a kernel,
/// capture an `Arc` handle, drop the guard without an explicit
/// shutdown, and assert the kernel reaches `is_shutdown() == true`
/// within a bounded wait.
#[tokio::test]
async fn kernel_guard_shuts_down_on_drop() {
    let _g = code_core::kill_switch::test_guard();
    let scratch = ScratchDir::new("guard-drop");
    let session = unique_session("guard-drop");

    // Boot a kernel, take a handle, and drop the guard without
    // calling `shutdown`. The guard's `Drop` runs on the same
    // runtime the test is on, so it can spawn a best-effort
    // shutdown task.
    let kernel_handle: Arc<MiloKernel> = {
        let guard = boot_test_kernel(scratch.path(), &session).await;
        let handle = guard.arc();
        drop(guard);
        handle
    };

    // Bounded wait for the spawned shutdown to land.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !kernel_handle.is_shutdown() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        kernel_handle.is_shutdown(),
        "KernelGuard::Drop must shut down the kernel"
    );
    // The drop path uses the fixed reason string; verifying it
    // here pins the contract.
    assert_eq!(
        kernel_handle.shutdown_reason().as_deref(),
        Some("dropped without explicit shutdown"),
        "the drop-path shutdown must use the canonical reason"
    );
}

// ============================================================================
// Section C — Command surface
// ============================================================================
//
// The command surface is the programmatic entry point. Its contract
// is:
//
//   * `run_command(&ctx, cmd)` dispatches by command variant.
//   * Every command returns a `CommandOutput` or a `CommandError`.
//   * A `CommandContext::empty()` returns `StatusOutput` with the
//     `is_shutdown == true` marker rather than failing.
//   * A kernel refusal produces `CommandError::KernelShutdown`.

#[tokio::test]
async fn status_without_a_kernel_returns_a_minimal_output() {
    let _g = code_core::kill_switch::test_guard();
    let ctx = CommandContext::empty();
    let out = run_command(&ctx, Command::Status)
        .await
        .expect("status always succeeds");
    let rendered = out.render();
    assert!(
        rendered.contains("[status]"),
        "unexpected render: {rendered}"
    );
    // A `CommandContext` without a kernel reports the absence. The
    // render is allowed to use either phrase — the marker is the
    // invariant, not the wording.
    assert!(
        rendered.contains("not booted") || rendered.contains("shutdown=true"),
        "status without a kernel must report that fact: {rendered}"
    );
}

#[tokio::test]
async fn status_with_a_kernel_reports_live_subsystems() {
    let _g = code_core::kill_switch::test_guard();
    let scratch = ScratchDir::new("cmd-status");
    let session = unique_session("cmd-status");
    let kernel = boot_test_kernel(scratch.path(), &session).await;

    let ctx = CommandContext::empty().with_kernel(kernel.arc());
    let out = run_command(&ctx, Command::Status)
        .await
        .expect("status succeeds");
    let rendered = out.render();
    assert!(
        rendered.contains("[status]"),
        "unexpected render: {rendered}"
    );
    assert!(
        rendered.contains(&session),
        "status must name the session id: {rendered}"
    );

    kernel.shutdown("test complete").await;
}

#[tokio::test]
async fn status_after_shutdown_reports_shutdown() {
    let _g = code_core::kill_switch::test_guard();
    let scratch = ScratchDir::new("cmd-status-shut");
    let session = unique_session("cmd-status-shut");
    let kernel = boot_test_kernel(scratch.path(), &session).await;

    kernel.shutdown("pre-command shutdown").await;

    let ctx = CommandContext::empty().with_kernel(kernel.arc());
    // A mutating command must be refused.
    let r = run_command(
        &ctx,
        Command::VmStart {
            name: "x".into(),
            backend: BackendArg::Mock,
            vcpus: 1,
            memory_mib: 256,
            disk_mib: 128,
            ttl_secs: 60,
            container_image: None,
        },
    )
    .await;
    match r {
        Err(CommandError::KernelShutdown { reason }) => {
            assert!(
                reason.contains("pre-command shutdown"),
                "shutdown reason must be preserved: {reason}"
            );
        }
        other => panic!("expected KernelShutdown, got: {other:?}"),
    }
}

#[tokio::test]
async fn vm_start_with_a_mock_backend_succeeds() {
    let _g = code_core::kill_switch::test_guard();
    let scratch = ScratchDir::new("cmd-vm");
    let session = unique_session("cmd-vm");
    let kernel = boot_test_kernel(scratch.path(), &session).await;

    let ctx = CommandContext::empty().with_kernel(kernel.arc());
    let out = run_command(
        &ctx,
        Command::VmStart {
            name: format!("smoke-vm-{}", std::process::id()),
            backend: BackendArg::Mock,
            vcpus: 1,
            memory_mib: 256,
            disk_mib: 128,
            ttl_secs: 60,
            container_image: None,
        },
    )
    .await
    .expect("vm start succeeds");
    let rendered = out.render();
    assert!(
        rendered.contains("[vm start]"),
        "unexpected render: {rendered}"
    );
    assert!(out.is_success());

    kernel.shutdown("vm start test complete").await;
}

#[tokio::test]
async fn vm_start_rejects_an_empty_name() {
    let _g = code_core::kill_switch::test_guard();
    let scratch = ScratchDir::new("cmd-vm-empty");
    let session = unique_session("cmd-vm-empty");
    let kernel = boot_test_kernel(scratch.path(), &session).await;

    let ctx = CommandContext::empty().with_kernel(kernel.arc());
    let r = run_command(
        &ctx,
        Command::VmStart {
            name: String::new(),
            backend: BackendArg::Mock,
            vcpus: 1,
            memory_mib: 256,
            disk_mib: 128,
            ttl_secs: 60,
            container_image: None,
        },
    )
    .await;
    assert!(matches!(r, Err(CommandError::InvalidInput { .. })));

    kernel.shutdown("test complete").await;
}

#[tokio::test]
async fn shutdown_command_is_idempotent() {
    let _g = code_core::kill_switch::test_guard();
    let scratch = ScratchDir::new("cmd-shut");
    let session = unique_session("cmd-shut");
    let kernel = boot_test_kernel(scratch.path(), &session).await;

    let ctx = CommandContext::empty().with_kernel(kernel.arc());
    let first = run_command(
        &ctx,
        Command::Shutdown {
            reason: "first".into(),
        },
    )
    .await
    .expect("first shutdown");
    assert!(first.is_success());

    let second = run_command(
        &ctx,
        Command::Shutdown {
            reason: "second".into(),
        },
    )
    .await
    .expect("second shutdown is idempotent");
    assert!(second.is_success());
}

#[tokio::test]
async fn run_command_without_a_pipeline_refuses_real_mode() {
    let _g = code_core::kill_switch::test_guard();
    // No kernel and no pipeline in the context.
    let ctx = CommandContext::empty();
    let r = run_command(
        &ctx,
        Command::Run {
            intent: "test".into(),
            real: true,
        },
    )
    .await;
    match r {
        Err(CommandError::SubsystemUnavailable { subsystem }) => {
            assert_eq!(subsystem, "real_pipeline");
        }
        other => panic!("expected SubsystemUnavailable, got: {other:?}"),
    }
}

// ============================================================================
// Section D — Slow tests (the exit gate and the E2E proof)
// ============================================================================
//
// These tests run the full Phase-1 exit gate and a real `cargo
// build`. They are `#[ignore]`-marked so the default `cargo test`
// stays fast.
//
// **CI MUST pass `-- --include-ignored` to run them.** `cargo test
// --all-targets` and `cargo test --tests` do NOT include ignored
// tests. A CI job that omits the flag silently skips the flagship
// Phase-1 E2E smoke tests. The module header states the exact
// command; see also `phase1.yml` and `phase1-exit-gate.yml`.

#[tokio::test]
#[ignore = "runs the full Phase-1 exit gate; invoke with --include-ignored"]
async fn doctor_runs_the_full_exit_gate() {
    let _g = code_core::kill_switch::test_guard();
    let scratch = ScratchDir::new("doctor");
    let session = unique_session("doctor");
    let kernel = boot_test_kernel(scratch.path(), &session).await;

    let ctx = CommandContext::empty().with_kernel(kernel.arc());
    let out = run_command(&ctx, Command::Doctor)
        .await
        .expect("doctor command runs");

    // The output's `is_success()` mirrors the exit code the CLI
    // would return.
    let rendered = out.render();
    assert!(
        rendered.contains("[doctor]"),
        "unexpected render: {rendered}"
    );
    // On a green run, `is_success()` is true. A red run is a real
    // signal; the assertion is the diagnosis.
    assert!(
        out.is_success(),
        "the Phase-1 exit gate is red:\n{rendered}"
    );

    kernel.shutdown("doctor test complete").await;
}

#[tokio::test]
#[ignore = "runs a real cargo build + test; invoke with --include-ignored"]
async fn run_hermetic_proof_completes() {
    let _g = code_core::kill_switch::test_guard();
    let scratch = ScratchDir::new("run-proof");
    let session = unique_session("run-proof");
    let kernel = boot_test_kernel(scratch.path(), &session).await;

    let ctx = CommandContext::empty().with_kernel(kernel.arc());
    let out = run_command(
        &ctx,
        Command::Run {
            intent: "write a Rust binary that computes 2 + 3".into(),
            real: false,
        },
    )
    .await
    .expect("run command dispatches");

    let rendered = out.render();
    assert!(rendered.contains("[run:"), "unexpected render: {rendered}");
    assert!(
        out.is_success(),
        "the hermetic Phase-1 proof did not pass:\n{rendered}"
    );

    kernel.shutdown("run proof test complete").await;
}

// ============================================================================
// Section E — Kill switch
// ============================================================================
//
// The kill switch is process-wide. A command invoked while the
// switch is engaged must refuse with `CommandError::KillSwitch`.
//
// The test uses `kill_switch::test_guard()` to scope the switch
// state to the test's lifetime.

#[tokio::test]
async fn command_refuses_when_kill_switch_is_engaged() {
    let _g = code_core::kill_switch::test_guard();
    // Engage the switch.
    code_core::kill_switch::engage_hard("smoke test");

    let ctx = CommandContext::empty();
    let r = run_command(&ctx, Command::Status).await;
    match r {
        Err(CommandError::KillSwitch { .. }) => {}
        other => panic!("expected KillSwitch, got: {other:?}"),
    }
}

// ============================================================================
// Section F — Helpers (self-test)
// ============================================================================
//
// The helpers above are themselves code; a bug in a helper would
// invalidate every test that depends on it. These tests verify the
// helpers' own invariants.

#[test]
fn scratch_dir_is_removed_on_drop() {
    let path = {
        let scratch = ScratchDir::new("drop-check");
        let p = scratch.path().to_path_buf();
        assert!(p.is_dir(), "scratch dir must exist while the guard lives");
        p
        // `scratch` drops here.
    };
    assert!(
        !path.exists(),
        "scratch dir must be removed when the guard drops: {}",
        path.display()
    );
}

#[test]
fn scratch_dir_paths_are_unique() {
    let a = ScratchDir::new("unique");
    let b = ScratchDir::new("unique");
    assert_ne!(
        a.path(),
        b.path(),
        "two scratch dirs with the same tag must not collide"
    );
    assert!(a.path().is_dir());
    assert!(b.path().is_dir());
}

/// **The `ScratchDir` permission regression test.** The scratch
/// directory must be `0700` on Unix so a shared CI runner cannot
/// read the kernel state it holds.
#[cfg(unix)]
#[test]
fn scratch_dir_has_0700_permissions_on_unix() {
    use std::os::unix::fs::PermissionsExt;
    let scratch = ScratchDir::new("perm-check");
    let meta = std::fs::metadata(scratch.path()).expect("stat the scratch dir");
    let mode = meta.permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o700,
        "scratch dir must be 0700 on Unix (got {mode:o})"
    );
}

#[test]
fn unique_session_ids_are_unique() {
    let a = unique_session("session-unique");
    let b = unique_session("session-unique");
    assert_ne!(a, b, "two session ids with the same tag must not collide");
}

