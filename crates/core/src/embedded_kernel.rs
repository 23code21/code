//! A runnable example that shows how an embedding caller uses the
//! Milo Autonomy Kernel.
//!
//! WIRED-EXAMPLE NOTE (§2.2, 16.10.2026): explicit `[[example]]` in
//! `crates/core/Cargo.toml` (`path = "src/embedded_kernel.rs"`) —
//! no move, no duplication, revert = delete those manifest lines.
//! `cargo check -p milo-core --example embedded_kernel` is EXIT 0
//! (log: `docs/verification/check-example.log`). Runtime proof
//! (`cargo run …`) remains open — check proves types, not behavior.
//!
//! Run with:
//!
//!     cargo run -p milo-core --example embedded_kernel
//!
//! The example exercises the full public surface an embedding caller
//! — a Tauri shell, an IDE plugin, an external test harness — would
//! use:
//!
//!     1. bootstrap      → a `BootEnvironment`
//!     2. kernel boot    → a `MiloKernel`
//!     3. doctor         → a `DoctorOutput` (the Phase-1 exit gate)
//!     4. status         → a `StatusOutput`
//!     5. vm start       → a `VmStartOutput`
//!     6. run            → a `RunOutput` (the hermetic E2E proof)
//!     7. shutdown       → a `ShutdownOutput`
//!
//! Every step prints what it produced. A failure at any step is
//! printed and the example exits with the same exit code the CLI
//! would use:
//!
//!     0  — success
//!     1  — runtime failure
//!     2  — usage error
//!     3  — security gate refusal
//!
//! The example is deliberately linear: no abstractions, no error
//! recovery, no retries. It is the smallest possible program that
//! demonstrates the embedding contract.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use milo_core::bootstrap::{self, BootstrapConfig};
use milo_core::commands::{
    run_command, BackendArg, Command, CommandContext, CommandError, CommandOutput,
};
use milo_core::deployment::{DeploymentConfig, DeploymentEngine};
use milo_core::kernel::{KernelConfig, MiloKernel};
use milo_core::microvm_orchestrator::VmPool;

const EXIT_OK: u8 = 0;
const EXIT_RUNTIME: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_GATE: u8 = 3;

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> ExitCode {
    // ------------------------------------------------------------------
    // 1. Bootstrap.
    //
    // `bootstrap::boot` is synchronous and reads the process
    // environment. It returns a `BootEnvironment` with every
    // effective value and a content-addressed fingerprint. A
    // warning is a signal an operator should see; a bootstrap
    // error is a refusal to start.
    // ------------------------------------------------------------------
    let boot = match bootstrap::boot(&BootstrapConfig::new()) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("bootstrap refused: {e}");
            return ExitCode::from(EXIT_GATE);
        }
    };
    println!("=== bootstrap ===");
    print!("{}", boot.render());

    // ------------------------------------------------------------------
    // 2. Determine the workspace root.
    //
    // An embedding caller usually already knows its root. This
    // example uses the current directory. A production caller
    // passes an explicit `PathBuf`.
    // ------------------------------------------------------------------
    let root: PathBuf = match std::env::current_dir() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cannot determine working directory: {e}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    println!("\nworkspace root: {}", root.display());

    // ------------------------------------------------------------------
    // 3. Boot the kernel.
    //
    // `MiloKernel` is the single canonical entry point. It owns the
    // VM pool and the deployment engine, and it exposes one
    // `shutdown` token and one boot record.
    //
    // The example boots with the mock VM pool — the correct local
    // default — and the default deployment provider set.
    // ------------------------------------------------------------------
    let kernel: Arc<MiloKernel> = match boot_kernel(&root).await {
        Ok(k) => k,
        Err(e) => {
            eprintln!("kernel boot failed: {e:#}");
            return ExitCode::from(EXIT_RUNTIME);
        }
    };
    println!(
        "\nkernel booted: session={} boot_hash={}",
        kernel.session_id(),
        &kernel.boot_record().boot_hash[..16]
    );

    // The kernel is shared by every command through a
    // `CommandContext`. The context is cheap to clone; the kernel
    // is one strong reference behind an `Arc`.
    let ctx = CommandContext::empty().with_kernel(kernel.clone());

    // ------------------------------------------------------------------
    // 4. `doctor` — the Phase-1 exit gate.
    //
    // This is the longest step. It runs every Phase-1 security
    // suite. A green run is the precondition for everything below.
    // ------------------------------------------------------------------
    if let Err(code) = dispatch(&ctx, Command::Doctor).await {
        return ExitCode::from(code);
    }

    // ------------------------------------------------------------------
    // 5. `status` — a snapshot of every subsystem.
    // ------------------------------------------------------------------
    if let Err(code) = dispatch(&ctx, Command::Status).await {
        return ExitCode::from(code);
    }

    // ------------------------------------------------------------------
    // 6. `vm start` — start a test VM in the pool.
    //
    // The example uses the mock backend because it does not require
    // a Firecracker binary or a container runtime. A production
    // caller replaces `BackendArg::Mock` with a real backend and
    // configures the kernel with `production = true`.
    // ------------------------------------------------------------------
    if let Err(code) = dispatch(
        &ctx,
        Command::VmStart {
            name: format!("example-vm-{}", std::process::id()),
            backend: BackendArg::Mock,
            vcpus: 1,
            memory_mib: 256,
            disk_mib: 128,
            ttl_secs: 300,
            container_image: None,
        },
    )
    .await
    {
        return ExitCode::from(code);
    }

    // ------------------------------------------------------------------
    // 7. `run` — the hermetic Phase-1 end-to-end proof.
    //
    // This runs the full pipeline: mission → gate → plan → DAG →
    // execution ticket → task machine → implementation → build
    // (fails) → diagnosis → repair → rebuild → test → security →
    // verification → completion gate → deployment → evidence.
    //
    // It is hermetic: no LLM, no network, no external service. The
    // only requirement is a working `cargo` on `$PATH`.
    // ------------------------------------------------------------------
    if let Err(code) = dispatch(
        &ctx,
        Command::Run {
            intent: "write a Rust binary that computes 2 + 3".into(),
            real: false,
        },
    )
    .await
    {
        return ExitCode::from(code);
    }

    // ------------------------------------------------------------------
    // 8. `shutdown` — drain the kernel.
    //
    // Idempotent. A second call is a no-op. After this returns, the
    // kernel refuses every mutating command with
    // `CommandError::KernelShutdown`.
    // ------------------------------------------------------------------
    if let Err(code) = dispatch(
        &ctx,
        Command::Shutdown {
            reason: "embedded_kernel example completed".into(),
        },
    )
    .await
    {
        return ExitCode::from(code);
    }

    // Best-effort: a second shutdown must be a no-op, not an error.
    let _ = run_command(
        &ctx,
        Command::Shutdown {
            reason: "second shutdown".into(),
        },
    )
    .await;

    ExitCode::from(EXIT_OK)
}

// ============================================================================
// Kernel boot
// ============================================================================

/// Boot the kernel with the mock VM pool and the default deployment
/// provider set.
///
/// A production caller replaces the mock pool with
/// `VmPool::new(production_pool_config)` and configures the kernel
/// with `KernelConfig::production(root)`.
async fn boot_kernel(root: &std::path::Path) -> anyhow::Result<Arc<MiloKernel>> {
    let cfg = KernelConfig::local(root);
    cfg.validate()?;

    // The mock VM pool. Test-only; the production posture refuses
    // it. `VmPool::with_mock()` is the honest way to say "I am
    // running a local demonstration".
    let pool = VmPool::with_mock()?;

    // The deployment engine with the default provider set
    // (Local, Docker, Kubernetes, CloudVm). The `Local` provider is
    // test-only; the production posture refuses it.
    let dep_cfg = DeploymentConfig {
        scratch_dir: root.join("runtime").join("deployments"),
        ..Default::default()
    };
    let dep = DeploymentEngine::with_default_providers(dep_cfg)?;

    let kernel = MiloKernel::boot_with_components(cfg, pool, dep)?;
    Ok(kernel)
}

// ============================================================================
// Dispatch
// ============================================================================

/// Run one command against the context, print the result, and return
/// the exit code the CLI would use.
///
/// On success (`Ok(())`), the caller proceeds to the next step.
/// On any error, the caller stops and returns the mapped code.
async fn dispatch(ctx: &CommandContext, cmd: Command) -> Result<(), u8> {
    let label = command_label(&cmd);
    println!("\n=== {label} ===");
    match run_command(ctx, cmd).await {
        Ok(output) => {
            print!("{}", output.render());
            if output.is_success() {
                Ok(())
            } else {
                Err(EXIT_RUNTIME)
            }
        }
        Err(e) => {
            eprintln!("{e}");
            Err(map_error_exit(&e))
        }
    }
}

fn command_label(cmd: &Command) -> &'static str {
    match cmd {
        Command::Doctor => "doctor",
        // Added with the isolation ladder. Without this arm the example does
        // not compile, which takes `cargo check --all-targets` — and therefore
        // the whole CI gate — down with it. A new command variant that is not
        // mirrored here is not "one missing line", it is a broken build.
        Command::Isolation => "isolation",
        Command::Run { .. } => "run",
        Command::Status => "status",
        Command::Deploy { .. } => "deploy",
        Command::VmStart { .. } => "vm start",
        Command::SreTick => "sre tick",
        Command::Shutdown { .. } => "shutdown",
    }
}

fn map_error_exit(e: &CommandError) -> u8 {
    match e {
        CommandError::KillSwitch { .. }
        | CommandError::KernelShutdown { .. }
        | CommandError::SubsystemUnavailable { .. } => EXIT_GATE,
        CommandError::InvalidInput { .. } => EXIT_USAGE,
        CommandError::Timeout { .. }
        | CommandError::SubsystemFailed { .. }
        | CommandError::Other { .. } => EXIT_RUNTIME,
    }
}

// ============================================================================
// Silence the unused-import warnings under narrow cfgs.
// ============================================================================

#[allow(dead_code)]
fn _keep(_: CommandOutput) {}
