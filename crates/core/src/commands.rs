// commands.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// The programmatic command surface.
//
// Every user-facing action in Milo — doctor, run, status, deploy,
// VM start, SRE tick, shutdown — is a function in this module. The
// CLI (`crates/cli/src/main.rs`) is a thin argument parser over
// these functions. The Tauri shell, the IDE bridge, and the test
// suite call the same functions.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. Every public command takes a `&CommandContext` and returns a
//      `Result<CommandOutput, CommandError>`.
//   3. Every `CommandOutput` is `Serialize`. It can be printed as
//      JSON with no additional conversion.
//   4. Every command checks the kernel's shutdown state before
//      doing work. A shut-down kernel refuses every mutating
//      command with `CommandError::KernelShutdown`.
//   5. Every command that runs an external subsystem bounds the
//      wall-clock time it will wait.
//   6. A command that requires a subsystem the context does not
//      carry fails with `CommandError::SubsystemUnavailable`, not
//      with a generic error. The caller can distinguish "not
//      wired" from "wired but failed".
//   7. No command mutates the `CommandContext`. The context is
//      immutable; the state lives in the subsystems.
//   8. Every command's output carries a content-addressed digest
//      when the command produces a non-trivial artifact. The
//      digest is stable across runs with the same inputs.
//
// PRODUCTION HARDENING (first revision):
//
//   * Real doctor that composes the Phase-1 exit gate.
//   * Real run that composes the E2E proof, in hermetic or real mode.
//   * Real status that composes the kernel snapshot.
//   * Real deploy that composes the deployment engine.
//   * Real VM start that composes the VM pool.
//   * Real SRE tick that composes the production SRE engine.
//   * Real shutdown that drains the kernel.
//   * Typed errors. Every failure is a `CommandError` variant.
//   * Structured outputs. Every output is a serializable struct
//     with a stable schema.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use uuid::Uuid;

use crate::deployment::{
    DeploymentArtifact, DeploymentEnvironment, DeploymentSpec, ProviderKind, RolloutStrategy,
};
use crate::kernel::MiloKernel;
use crate::microvm_orchestrator::{BackendKind, VmSpec};
use crate::phase1_e2e_proof::{run_proof, E2eMode, Phase1E2EProofReport, Phase1Pipeline};
use crate::phase1_proof::{self, Phase1ProofConfig};
use crate::production_sre::{SreEngine, SreSnapshot, TickSummary};

// ============================================================================
// CONSTANTS
// ============================================================================

/// Schema version for every command output. Bumped when any output
/// struct changes shape.
pub const COMMAND_SCHEMA_VERSION: u32 = 1;

/// Wall-clock budget for `doctor`.
pub const DOCTOR_TIMEOUT_SECS: u64 = 600;

/// Wall-clock budget for `run` in hermetic mode.
pub const RUN_HERMETIC_TIMEOUT_SECS: u64 = 1_800;

/// Wall-clock budget for `run` in real mode.
pub const RUN_REAL_TIMEOUT_SECS: u64 = 3_600;

/// Wall-clock budget for `deploy`.
pub const DEPLOY_TIMEOUT_SECS: u64 = 1_800;

/// Wall-clock budget for `vm_start`.
pub const VM_START_TIMEOUT_SECS: u64 = 300;

/// Wall-clock budget for `sre_tick`.
pub const SRE_TICK_TIMEOUT_SECS: u64 = 120;

/// Maximum length of a caller-supplied label.
pub const MAX_LABEL_BYTES: usize = 256;

// ============================================================================
// ERRORS
// ============================================================================

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommandError {
    /// The context does not carry the subsystem the command needs.
    SubsystemUnavailable { subsystem: &'static str },
    /// The kernel has been shut down.
    KernelShutdown { reason: String },
    /// The kill switch is engaged.
    KillSwitch { reason: String },
    /// The command's inputs failed validation.
    InvalidInput { reason: String },
    /// The command's underlying subsystem returned an error.
    SubsystemFailed {
        subsystem: &'static str,
        reason: String,
    },
    /// The command timed out.
    Timeout { command: &'static str, secs: u64 },
    /// Any other failure.
    Other { reason: String },
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SubsystemUnavailable { subsystem } => {
                write!(f, "subsystem '{subsystem}' is not configured")
            }
            Self::KernelShutdown { reason } => {
                write!(f, "kernel is shut down: {reason}")
            }
            Self::KillSwitch { reason } => {
                write!(f, "kill switch engaged: {reason}")
            }
            Self::InvalidInput { reason } => {
                write!(f, "invalid input: {reason}")
            }
            Self::SubsystemFailed { subsystem, reason } => {
                write!(f, "subsystem '{subsystem}' failed: {reason}")
            }
            Self::Timeout { command, secs } => {
                write!(f, "command '{command}' timed out after {secs}s")
            }
            Self::Other { reason } => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for CommandError {}

impl From<anyhow::Error> for CommandError {
    fn from(e: anyhow::Error) -> Self {
        Self::Other {
            reason: format!("{e:#}"),
        }
    }
}

// ============================================================================
// COMMAND CONTEXT
// ============================================================================

/// The context every command receives.
///
/// The kernel is optional so a command can run without a booted
/// kernel (e.g. a hermetic `run` that does not need the pool). A
/// command that needs a specific subsystem inspects the context
/// first and returns `SubsystemUnavailable` when the subsystem is
/// missing.
#[derive(Clone)]
pub struct CommandContext {
    kernel: Option<Arc<MiloKernel>>,
    sre: Option<Arc<SreEngine>>,
    /// Optional caller-supplied pipeline for `run --real`. When
    /// `None`, `run --real` fails with `SubsystemUnavailable`.
    real_pipeline: Option<Arc<dyn Phase1Pipeline>>,
}

impl std::fmt::Debug for CommandContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandContext")
            .field("kernel", &self.kernel.is_some())
            .field("sre", &self.sre.is_some())
            .field("real_pipeline", &self.real_pipeline.is_some())
            .finish()
    }
}

impl CommandContext {
    /// A context with no subsystems. Only commands that do not need
    /// a kernel can run (e.g. a hermetic `run`).
    pub fn empty() -> Self {
        Self {
            kernel: None,
            sre: None,
            real_pipeline: None,
        }
    }

    pub fn with_kernel(mut self, kernel: Arc<MiloKernel>) -> Self {
        self.kernel = Some(kernel);
        self
    }

    pub fn with_sre(mut self, sre: Arc<SreEngine>) -> Self {
        self.sre = Some(sre);
        self
    }

    pub fn with_real_pipeline(mut self, p: Arc<dyn Phase1Pipeline>) -> Self {
        self.real_pipeline = Some(p);
        self
    }

    pub fn kernel(&self) -> Option<&Arc<MiloKernel>> {
        self.kernel.as_ref()
    }

    pub fn sre(&self) -> Option<&Arc<SreEngine>> {
        self.sre.as_ref()
    }

    pub fn real_pipeline(&self) -> Option<&Arc<dyn Phase1Pipeline>> {
        self.real_pipeline.as_ref()
    }

    fn require_kernel(&self) -> Result<&Arc<MiloKernel>, CommandError> {
        self.kernel
            .as_ref()
            .ok_or(CommandError::SubsystemUnavailable {
                subsystem: "kernel",
            })
    }

    fn require_sre(&self) -> Result<&Arc<SreEngine>, CommandError> {
        self.sre
            .as_ref()
            .ok_or(CommandError::SubsystemUnavailable { subsystem: "sre" })
    }

    fn require_real_pipeline(&self) -> Result<&Arc<dyn Phase1Pipeline>, CommandError> {
        self.real_pipeline
            .as_ref()
            .ok_or(CommandError::SubsystemUnavailable {
                subsystem: "real_pipeline",
            })
    }

    /// Check the kernel's shutdown state, if a kernel is present.
    fn check_not_shutdown(&self) -> Result<(), CommandError> {
        if let Some(k) = &self.kernel {
            if k.is_shutdown() {
                return Err(CommandError::KernelShutdown {
                    reason: k.shutdown_reason().unwrap_or_else(|| "shutdown".into()),
                });
            }
        }
        Ok(())
    }
}

// ============================================================================
// OUTPUTS
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct DoctorOutput {
    pub schema: u32,
    pub command: &'static str,
    pub passed: bool,
    pub exit_code: u8,
    pub summary: String,
    pub detail: String,
    /// SHA-256 of the JSON-serialized proof report.
    pub report_hash: String,
    pub elapsed_ms: u64,
    /// What this build contains of the staged-module ledger, and whether
    /// the tree behind it is accounted for.
    ///
    /// Part of `doctor` on purpose. A gate that only ever runs from a
    /// separate CI step reports on a schedule; a gate that is part of the
    /// exit verdict cannot be forgotten, because forgetting it is what let
    /// a fifth of this crate stay unreachable.
    pub module_surface: ModuleSurfaceOutput,
    /// Roadmap D11/D12: the staleness fence a result cache would use in
    /// this workspace, and the workspace revision it is bound to.
    ///
    /// In the report and not behind a flag, for the same reason
    /// `module_surface` is: a fence nobody can read is a fence nobody can
    /// audit. A branch, a commit and a verification level are three numbers
    /// an operator needs when a cached read came back wrong — and the
    /// honest answer to "is the cache stale here?" is a fact, not a promise
    /// in a comment.
    pub cache_policy: CachePolicyOutput,
    /// Whether this install can render a video at all, and under whose
    /// terms.
    ///
    /// In `doctor` for the same reason as `module_surface` and
    /// `cache_policy`: "the button is greyed out" is a support question,
    /// and the answer is one env var plus a price rule. Derived from the
    /// environment alone - no key, no database, no request - so doctor
    /// stays safe to run anywhere.
    pub video_studio: VideoStudioReadinessOutput,
    /// The credit slice: the balance, the ledger's chain verdict, and
    /// whether the evidence bundle that records the charges verifies.
    ///
    /// In `doctor` for the same reason as `module_surface` and
    /// `cache_policy`: "is my money still accounted for?" is a support
    /// question, and the answer belongs with the rest of the health
    /// report rather than in a command somebody has to remember.
    pub credits: CreditsDoctorOutput,
}

/// The cache-fence slice of a `doctor` report.
///
/// Reports CONFIGURATION and IDENTITY, never a hit rate: a cache constructed
/// for the duration of this command has no entries, so a `0.0` hit ratio
/// printed here would be a measurement of nothing.
#[derive(Debug, Clone, Serialize)]
pub struct CachePolicyOutput {
    pub schema: u32,
    pub workspace_root: String,
    /// Digest of the canonical root path. Different roots never share it.
    pub workspace_id: String,
    /// Digest of the top-level entry names.
    pub top_level: String,
    /// The git head, when the workspace is a working tree. `None` means
    /// "not a git workspace", which is a state and not a failure.
    pub git: Option<crate::content_address::GitToken>,
    /// `stamp` or `content` — how hard a hit is verified.
    pub verify_on_hit: &'static str,
    pub ttl_ms: u64,
    /// The shorter fence for entries whose dependencies cannot be
    /// enumerated. Printed beside `ttl_ms` so the gap is visible.
    pub aggregate_ttl_ms: u64,
    pub revision_ttl_ms: u64,
    pub max_entries: usize,
    pub max_bytes: u64,
    pub blob_max: usize,
    pub blob_max_bytes: u64,
    /// Whether a workspace root resolved. `false` means every entry would be
    /// aggregate-scope and the cache would degrade to time-only fencing.
    pub fenced: bool,
    pub detail: String,
}

/// Build the cache-fence slice for a repository root.
///
/// Reads the workspace revision rather than instantiating a cache, so the
/// answer describes the WORKSPACE and not an empty container. A root that
/// cannot be read yields `fenced: false` with the reason in `detail` —
/// fail-closed, never a bare `true`.
pub async fn cache_policy_output(repo_root: &std::path::Path) -> CachePolicyOutput {
    let cfg = crate::cache::CacheConfig::default().with_workspace(repo_root.to_path_buf());
    let (workspace_id, top_level, git, fenced, note) =
        match crate::content_address::capture_revision(repo_root).await {
            Ok(r) => (
                r.workspace_id.clone(),
                r.top_level.clone(),
                r.git.clone(),
                r.is_bound(),
                String::new(),
            ),
            Err(e) => (
                String::new(),
                String::new(),
                None,
                false,
                format!("workspace revision unavailable: {e:#}"),
            ),
        };
    let head = git
        .as_ref()
        .map(super::content_address::GitToken::render)
        .unwrap_or_else(|| "not a git workspace".into());
    let detail = if note.is_empty() {
        format!(
            "bound to {} — git head {}; hits are served only when the revision token, \
             every dependency's path epoch, and every dependency's stamp all match",
            repo_root.display(),
            head,
        )
    } else {
        format!("NOT FENCED — {note}; a cache here would degrade to time-only invalidation")
    };
    CachePolicyOutput {
        schema: COMMAND_SCHEMA_VERSION,
        workspace_root: repo_root.display().to_string(),
        workspace_id,
        top_level,
        git,
        verify_on_hit: cfg.verify_on_hit.label(),
        ttl_ms: u64::try_from(cfg.ttl.as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX),
        aggregate_ttl_ms: u64::try_from(cfg.aggregate_ttl.as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
        revision_ttl_ms: u64::try_from(cfg.revision_ttl.as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
        max_entries: cfg.max_entries,
        max_bytes: cfg.max_bytes,
        blob_max: cfg.blobs.max_blobs,
        blob_max_bytes: cfg.blobs.max_bytes,
        fenced,
        detail,
    }
}

/// The module-surface slice of a `doctor` report.
///
/// `audit` is `None` only when the tree could not be read, and `ok` is then
/// false. Fail-closed: a missing verdict is never a passing verdict.
#[derive(Debug, Clone, Serialize)]
pub struct ModuleSurfaceOutput {
    pub schema: u32,
    /// Staged modules compiled into THIS binary. Always 0 in a default build.
    pub staged_total: usize,
    pub staged_in_this_build: usize,
    /// True when no staged module leaked into the default build.
    pub build_clean: bool,
    /// Staged modules with the feature that compiles them.
    pub staged: Vec<StagedRow>,
    /// The reachability verdict, when the source tree was readable.
    pub audit: Option<ModuleAuditOutput>,
}

/// One staged module in a `doctor` report.
#[derive(Debug, Clone, Serialize)]
pub struct StagedRow {
    pub name: &'static str,
    pub feature: &'static str,
    pub compiled: bool,
    pub purpose: &'static str,
}

/// The reachability verdict in a `doctor` report.
#[derive(Debug, Clone, Serialize)]
pub struct ModuleAuditOutput {
    pub ok: bool,
    pub declared: usize,
    pub reachable: usize,
    pub staged: usize,
    pub findings: Vec<crate::module_registry::Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IsolationTierRow {
    pub tier: &'static str,
    pub rank: u8,
    pub kernel_enforced: bool,
    pub available: bool,
    /// `None` when available. Always populated when unavailable — a
    /// bare `false` is not an answer an operator can act on.
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct IsolationOutput {
    pub schema: u32,
    pub command: &'static str,
    pub platform: String,
    pub sandbox_backend: String,
    pub supports_filesystem: bool,
    pub supports_network: bool,
    pub supports_memory_limit: bool,
    pub supports_process_limit: bool,
    /// The strongest tier this host can actually establish.
    pub strongest_available: &'static str,
    pub default_policy: &'static str,
    pub policy_minimum_tier: &'static str,
    pub policy_fail_closed: bool,
    pub ladder: Vec<IsolationTierRow>,
    /// The proof memoised for this process, if one has been
    /// established. `None` before the first run — which is honest:
    /// "not yet enforced" and "enforced and unknown" are different
    /// states and the output distinguishes them.
    pub process_proof: Option<crate::isolation::IsolationProof>,
    pub detail: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunOutput {
    pub schema: u32,
    pub command: &'static str,
    pub mode: &'static str,
    pub intent: String,
    pub verdict: &'static str,
    pub passed: bool,
    pub report_hash: String,
    pub stage_count: usize,
    pub detail: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusOutput {
    pub schema: u32,
    pub command: &'static str,
    pub session_id: String,
    pub root: String,
    pub uptime_secs: u64,
    pub is_shutdown: bool,
    pub shutdown_reason: Option<String>,
    pub boot_hash: String,
    pub vm_pool_enabled: bool,
    pub deployment_enabled: bool,
    pub sre_enabled: bool,
    pub detail: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeployOutput {
    pub schema: u32,
    pub command: &'static str,
    pub deployment_id: String,
    pub service: String,
    pub revision: String,
    pub environment: String,
    pub provider: String,
    pub succeeded: bool,
    pub state: String,
    pub evidence_hash: Option<String>,
    pub detail: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct VmStartOutput {
    pub schema: u32,
    pub command: &'static str,
    pub vm_id: String,
    pub backend: String,
    pub state: String,
    pub pid: Option<u32>,
    pub ttl_secs: u64,
    pub detail: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SreTickOutput {
    pub schema: u32,
    pub command: &'static str,
    pub signals_ingested: usize,
    pub incidents_advanced: usize,
    pub incidents_terminal: usize,
    pub active_incidents: usize,
    pub snapshot: SreSnapshot,
    pub detail: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShutdownOutput {
    pub schema: u32,
    pub command: &'static str,
    pub reason: String,
    pub already_shutdown: bool,
    pub detail: String,
    pub elapsed_ms: u64,
}

// ============================================================================
// COMMAND ENUM
// ============================================================================

#[derive(Debug, Clone)]
pub enum Command {
    /// Run the Phase-1 exit gate.
    Doctor,
    /// Report the isolation tier ladder for this host. Read-only.
    Isolation,
    /// Run the Phase-1 end-to-end proof.
    Run {
        intent: String,
        /// When `true`, use the real pipeline (requires
        /// `CommandContext::real_pipeline`). When `false`, run
        /// hermetically.
        real: bool,
    },
    /// Snapshot the kernel.
    Status,
    /// Deploy a service.
    Deploy {
        service: String,
        revision: String,
        environment: EnvironmentArg,
        provider: ProviderArg,
        strategy: StrategyArg,
        artifact_name: String,
        artifact_reference: String,
        previous_revision: Option<String>,
        namespace: Option<String>,
    },
    /// Start a VM in the pool.
    VmStart {
        name: String,
        backend: BackendArg,
        vcpus: u32,
        memory_mib: u32,
        disk_mib: u32,
        ttl_secs: u64,
        container_image: Option<String>,
    },
    /// Run one SRE tick.
    SreTick,
    /// Shut the kernel down.
    Shutdown { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvironmentArg {
    Dev,
    Staging,
    Production,
}

impl EnvironmentArg {
    fn to_core(self) -> DeploymentEnvironment {
        match self {
            Self::Dev => DeploymentEnvironment::Dev,
            Self::Staging => DeploymentEnvironment::Staging,
            Self::Production => DeploymentEnvironment::Production,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Staging => "staging",
            Self::Production => "production",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderArg {
    Local,
    Docker,
    Kubernetes,
    CloudVm,
}

impl ProviderArg {
    fn to_core(self) -> ProviderKind {
        match self {
            Self::Local => ProviderKind::Local,
            Self::Docker => ProviderKind::Docker,
            Self::Kubernetes => ProviderKind::Kubernetes,
            Self::CloudVm => ProviderKind::CloudVm,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Docker => "docker",
            Self::Kubernetes => "kubernetes",
            Self::CloudVm => "cloud_vm",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrategyArg {
    Recreate,
    Rolling,
    BlueGreen,
    Canary,
}

impl StrategyArg {
    fn to_core(self) -> RolloutStrategy {
        match self {
            Self::Recreate => RolloutStrategy::Recreate,
            Self::Rolling => RolloutStrategy::Rolling,
            Self::BlueGreen => RolloutStrategy::BlueGreen,
            Self::Canary => RolloutStrategy::Canary,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Recreate => "recreate",
            Self::Rolling => "rolling",
            Self::BlueGreen => "blue_green",
            Self::Canary => "canary",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendArg {
    Firecracker,
    Qemu,
    Container,
    Mock,
}

impl BackendArg {
    fn to_core(self) -> BackendKind {
        match self {
            Self::Firecracker => BackendKind::Firecracker,
            Self::Qemu => BackendKind::Qemu,
            Self::Container => BackendKind::Container,
            Self::Mock => BackendKind::Mock,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Firecracker => "firecracker",
            Self::Qemu => "qemu",
            Self::Container => "container",
            Self::Mock => "mock",
        }
    }
}

// ============================================================================
// OUTPUT ENUM
// ============================================================================

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CommandOutput {
    Doctor(DoctorOutput),
    Isolation(IsolationOutput),
    Run(RunOutput),
    Status(StatusOutput),
    Deploy(DeployOutput),
    VmStart(VmStartOutput),
    SreTick(SreTickOutput),
    Shutdown(ShutdownOutput),
}

impl CommandOutput {
    pub fn is_success(&self) -> bool {
        match self {
            Self::Doctor(o) => o.passed,
            // Reporting the ladder is never a failure. A host where
            // only `in_process` is available gets a perfectly
            // successful report saying exactly that.
            Self::Isolation(_) => true,
            Self::Run(o) => o.passed,
            Self::Status(_) => true,
            Self::Deploy(o) => o.succeeded,
            Self::VmStart(_) => true,
            Self::SreTick(_) => true,
            Self::Shutdown(_) => true,
        }
    }

    pub fn command_label(&self) -> &'static str {
        match self {
            Self::Doctor(o) => o.command,
            Self::Isolation(o) => o.command,
            Self::Run(o) => o.command,
            Self::Status(o) => o.command,
            Self::Deploy(o) => o.command,
            Self::VmStart(o) => o.command,
            Self::SreTick(o) => o.command,
            Self::Shutdown(o) => o.command,
        }
    }

    /// Render the output as a human-readable string.
    pub fn render(&self) -> String {
        match self {
            Self::Doctor(o) => {
                // The credit state, in the words an operator reads. The
                // balance is their money and the evidence verdict is
                // the reason they can trust it; a health report that
                // only reports them as JSON is a health report nobody
                // reads before a launch.
                let credits = &o.credits;
                let balance = credits
                    .balance_micros
                    .map(crate::billing::format_credits_exact)
                    .unwrap_or_else(|| "unreadable".to_string());
                let bundle = match credits.evidence_ok {
                    Some(true) => "verifies",
                    Some(false) => "DOES NOT VERIFY",
                    None => "not present",
                };
                format!(
                    "[doctor] {} — exit_code={} ({})\n  {}\n  report_hash: {}\n  elapsed: {}ms\n  \
                     credits: balance {balance}, ledger {}\n  \
                     credits: evidence bundle {bundle} ({} charge(s), {} refusal(s), {})\n",
                    if o.passed { "PASS" } else { "FAIL" },
                    o.exit_code,
                    o.summary,
                    o.detail,
                    o.report_hash
                        .get(..o.report_hash.len().min(16))
                        .unwrap_or_default(),
                    o.elapsed_ms,
                    credits.ledger_chain,
                    credits.settlements,
                    credits.refusals,
                    credits.note,
                )
            }
            Self::Isolation(o) => {
                // `detail` already contains the rendered ladder; this
                // header carries the two facts an operator scans for.
                format!(
                    "[isolation] platform={} backend={} strongest_available={}\n  \
                     default policy: {} (minimum {}, fail_closed={})\n{}\n  elapsed: {}ms\n",
                    o.platform,
                    o.sandbox_backend,
                    o.strongest_available,
                    o.default_policy,
                    o.policy_minimum_tier,
                    o.policy_fail_closed,
                    o.detail,
                    o.elapsed_ms,
                )
            }
            Self::Run(o) => {
                format!(
                    "[run:{}] {} — verdict={} ({} stage(s))\n  {}\n  report_hash: {}\n  elapsed: {}ms\n",
                    o.mode,
                    if o.passed { "PASS" } else { "FAIL" },
                    o.verdict,
                    o.stage_count,
                    o.detail,
                    o.report_hash.get(..o.report_hash.len().min(16)).unwrap_or_default(),
                    o.elapsed_ms,
                )
            }
            Self::Status(o) => {
                format!(
                    "[status] session={} uptime={}s shutdown={}\n  root: {}\n  boot_hash: {}\n  subsystems: vm_pool={} deployment={} sre={}\n  {}\n",
                    o.session_id,
                    o.uptime_secs,
                    o.is_shutdown,
                    o.root,
                    o.boot_hash.get(..o.boot_hash.len().min(16)).unwrap_or_default(),
                    o.vm_pool_enabled,
                    o.deployment_enabled,
                    o.sre_enabled,
                    o.detail,
                )
            }
            Self::Deploy(o) => {
                format!(
                    "[deploy:{}] {} — {}\n  deployment_id: {}\n  service={} revision={} env={}\n  {}\n  elapsed: {}ms\n",
                    o.provider,
                    if o.succeeded { "SUCCEEDED" } else { "FAILED" },
                    o.state,
                    o.deployment_id,
                    o.service,
                    o.revision,
                    o.environment,
                    o.detail,
                    o.elapsed_ms,
                )
            }
            Self::VmStart(o) => {
                format!(
                    "[vm start] id={} backend={} state={}\n  pid={:?} ttl={}s\n  {}\n",
                    o.vm_id, o.backend, o.state, o.pid, o.ttl_secs, o.detail,
                )
            }
            Self::SreTick(o) => {
                format!(
                    "[sre tick] signals={} advanced={} terminal={} active={}\n  {}\n  elapsed: {}ms\n",
                    o.signals_ingested,
                    o.incidents_advanced,
                    o.incidents_terminal,
                    o.active_incidents,
                    o.detail,
                    o.elapsed_ms,
                )
            }
            Self::Shutdown(o) => {
                format!(
                    "[shutdown] reason='{}' already_shutdown={}\n  {}\n",
                    o.reason, o.already_shutdown, o.detail,
                )
            }
        }
    }

    /// Serialize to JSON.
    pub fn to_json(&self) -> Result<String, CommandError> {
        serde_json::to_string_pretty(self).map_err(|e| CommandError::Other {
            reason: format!("serialize output: {e}"),
        })
    }
}

// ============================================================================
// DISPATCHER
// ============================================================================

/// Run a command.
///
/// This is the single entry point every caller uses. The CLI calls
/// it after parsing arguments; the Tauri shell calls it after
/// receiving an IPC message; tests call it directly.
pub async fn run_command(
    ctx: &CommandContext,
    cmd: Command,
) -> Result<CommandOutput, CommandError> {
    // Universal preflight: no command runs against a shut-down
    // kernel, and no command runs while the kill switch is engaged.
    if let Err(e) = crate::kill_switch::check() {
        return Err(CommandError::KillSwitch {
            reason: format!("{e}"),
        });
    }
    ctx.check_not_shutdown().or_else(|e| match cmd {
        // The shutdown command is the ONE command that is allowed to
        // run against a shut-down kernel: shutting down twice must be
        // idempotent, and the handler reports `already_shutdown` instead
        // of failing. Refusing it here made `milo shutdown` fail on the
        // second call, which the phase-1 contract forbids.
        Command::Shutdown { .. } => Ok(()),
        Command::Doctor
        | Command::Isolation
        | Command::Run { .. }
        | Command::Status
        | Command::Deploy { .. }
        | Command::VmStart { .. }
        | Command::SreTick => Err(e),
    })?;

    match cmd {
        Command::Doctor => doctor(ctx).await.map(CommandOutput::Doctor),
        Command::Isolation => isolation(ctx).await.map(CommandOutput::Isolation),
        Command::Run { intent, real } => run(ctx, intent, real).await.map(CommandOutput::Run),
        Command::Status => Ok(status(ctx).await.map(CommandOutput::Status)?),
        Command::Deploy {
            service,
            revision,
            environment,
            provider,
            strategy,
            artifact_name,
            artifact_reference,
            previous_revision,
            namespace,
        } => deploy(
            ctx,
            service,
            revision,
            environment,
            provider,
            strategy,
            artifact_name,
            artifact_reference,
            previous_revision,
            namespace,
        )
        .await
        .map(CommandOutput::Deploy),
        Command::VmStart {
            name,
            backend,
            vcpus,
            memory_mib,
            disk_mib,
            ttl_secs,
            container_image,
        } => vm_start(
            ctx,
            name,
            backend,
            vcpus,
            memory_mib,
            disk_mib,
            ttl_secs,
            container_image,
        )
        .await
        .map(CommandOutput::VmStart),
        Command::SreTick => sre_tick(ctx).await.map(CommandOutput::SreTick),
        Command::Shutdown { reason } => shutdown(ctx, reason).await.map(CommandOutput::Shutdown),
    }
}

// ============================================================================
// doctor
// ============================================================================

pub async fn doctor(ctx: &CommandContext) -> Result<DoctorOutput, CommandError> {
    let started = Instant::now();

    // The doctor command needs a kernel for its root, but a
    // caller might want to run it without a kernel. In that case,
    // use the current working directory as the root.
    let root: PathBuf = match ctx.kernel() {
        Some(k) => k.root().to_path_buf(),
        None => std::env::current_dir().map_err(|e| CommandError::Other {
            reason: format!("cannot determine cwd: {e}"),
        })?,
    };

    // `root` is cloned rather than moved: the module-surface slice
    // below reports the same repository root, and the earlier move left
    // it unavailable there.
    let cfg = Phase1ProofConfig::full(root.clone());
    let proof_fut = phase1_proof::run_phase1_proof(cfg);
    let timeout = Duration::from_secs(DOCTOR_TIMEOUT_SECS);
    let report = tokio::time::timeout(timeout, proof_fut)
        .await
        .map_err(|_| CommandError::Timeout {
            command: "doctor",
            secs: DOCTOR_TIMEOUT_SECS,
        })?;

    let exit_code = u8::try_from(report.exit_code()).unwrap_or(u8::MAX);
    let passed = exit_code == 0;
    let summary = report.summary_line();
    let detail = report.render();
    let report_hash = hash_string(&detail);

    // The module-surface slice. Read from the SOURCE TREE, not from a
    // compiled-in constant, because the question an operator is asking is
    // "does this repository account for every module it declares?" — and the
    // answer changes when somebody adds a file without wiring it.
    //
    // Fail-closed: an unreadable tree yields `ok = false`, never a silent
    // pass. `passed` is deliberately NOT folded in here — the Phase-1 proof
    // owns that verdict and coupling the two would let a documentation gap
    // become a security gate — but the slice is in the same report, so a
    // green `doctor` cannot be shown without it.
    let module_surface = module_surface_output(&root);

    // The staleness-fence slice (roadmap D11/D12). Read from the same root
    // as the module surface, for the same reason: the question is a fact
    // about this workspace, and it changes when the workspace does.
    let cache_policy = cache_policy_output(&root).await;

    Ok(DoctorOutput {
        schema: COMMAND_SCHEMA_VERSION,
        command: "doctor",
        passed,
        exit_code,
        summary: truncate_utf8(&summary, 1_024),
        detail: truncate_utf8(&detail, 4_096),
        report_hash,
        elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
        module_surface,
        cache_policy,
        video_studio: video_studio_output(),
        // The credit state: the balance, the ledger's chain verdict and
        // whether the evidence bundle still verifies. Part of the
        // health report for the same reason the module surface is: a
        // money surface nobody checks is a money surface nobody can
        // trust.
        credits: credits_doctor_output().await,
    })
}

/// Video Studio readiness for this install.
///
/// ENV-ONLY, like every other slice here: no key is opened, no database
/// is opened, no request is made. The three questions an operator has
/// before a paid run — "is a provider configured", "is the price rule
/// valid", "which model and which counterparty" — are all facts about
/// the process environment, and `doctor` must still answer them on a
/// machine with no network.
///
/// WHY IT RE-DERIVES INSTEAD OF CALLING `VideoSession::readiness`.
/// That is the canonical verdict, and it needs a `VideoSession`, which
/// needs a vault — and `doctor` must not require an unlock to answer
/// "can this install render?". So this reads the same two primitives
/// (`SeedanceProvider::from_env`, `PricingPolicy::from_env`) and says so
/// in the field docs. Two facts and an `&&` is not worth a vault prompt
/// in a diagnostic command; a third PLACE that decided pricing would be
/// worth a great deal more care, and there is none.
#[derive(Debug, Clone, Serialize)]
pub struct VideoStudioReadinessOutput {
    /// `true` when `CODE_VIDEO_API_KEY` resolves to a provider.
    pub provider_configured: bool,
    /// `ready` | `not_configured` | `misconfigured`.
    pub readiness: &'static str,
    /// Why not `ready`, in the operator's language. Never empty when
    /// the readiness is not `ready`.
    pub reason: Option<String>,
    pub model: String,
    pub reseller: String,
    pub model_vendor: String,
    /// The customer-price multiplier, e.g. `2.00x`.
    pub price_rule: String,
    pub price_rule_valid: bool,
    /// Per-generation ceiling in micro-EUR, when the policy is valid.
    pub max_charge_micros: Option<i64>,
}

/// Build the Video Studio slice. Pure: reads the environment, nothing else.
pub fn video_studio_output() -> VideoStudioReadinessOutput {
    use crate::video_studio::capabilities::configured_model_id;
    use crate::video_studio::{PricingPolicy, ProviderIdentity, SeedanceProvider};

    let provider = SeedanceProvider::from_env();
    let identity = ProviderIdentity::current();
    let policy = PricingPolicy::from_env();
    let reason = if provider.is_none() {
        Some(format!(
            "No video provider configured: set {} and restart MYLO.",
            crate::video_studio::provider::env_keys::PROVIDER_API_KEY
        ))
    } else if let Err(e) = policy.as_ref() {
        Some(format!("The price configuration is invalid: {e}"))
    } else {
        None
    };
    let readiness = if provider.is_none() {
        "not_configured"
    } else if policy.is_err() {
        "misconfigured"
    } else {
        "ready"
    };
    VideoStudioReadinessOutput {
        provider_configured: provider.is_some(),
        readiness,
        reason,
        model: configured_model_id(),
        reseller: identity.reseller.clone(),
        model_vendor: identity.model_vendor.clone(),
        price_rule: policy
            .as_ref()
            .map(PricingPolicy::multiplier_label)
            .unwrap_or_else(|_| "invalid".into()),
        price_rule_valid: policy.is_ok(),
        max_charge_micros: policy
            .as_ref()
            .ok()
            .map(|p| p.max_charge_micros_eur.cast_signed()),
    }
}

/// The credit slice of a health report: the ledger's balance, the
/// ledger's own chain verdict, and whether the evidence bundle that
/// records the charges still verifies.
///
/// "Is this install healthy?" and "is my charge history intact?" are
/// the same question to an operator, and an install that cannot answer
/// the second one is not healthy in the way that matters. This is part
/// of `doctor` for the same reason the module surface is: a check that
/// lives in a separate command is a check that gets forgotten.
#[derive(Debug, Clone, Serialize)]
pub struct CreditsDoctorOutput {
    /// The ledger directory.
    pub ledger: String,
    /// The balance in micro-credits, when the ledger could be read.
    pub balance_micros: Option<i64>,
    /// The ledger's own chain verdict, rendered.
    pub ledger_chain: String,
    /// The evidence bundle directory.
    pub bundle: String,
    /// Charges recorded in the bundle.
    pub settlements: usize,
    /// Refusals recorded in the bundle.
    pub refusals: usize,
    /// Whether the bundle verifies STRUCTURALLY. `None` when there is
    /// no bundle to check.
    ///
    /// Structural means: the chain links hold and every artifact still
    /// hashes to its recorded digest. Signatures are NOT checked here,
    /// because a health report carries no trusted key, and it says so
    /// rather than implying a trust decision it did not make.
    pub evidence_ok: Option<bool>,
    /// What the operator should know, in one sentence.
    pub note: String,
}

/// Build the credit slice, resolving the ledger directory.
///
/// Best-effort by contract: a diagnostic must never fail because the
/// ledger directory could not be resolved. The state is REPORTED, and
/// the command that fails on a broken chain is `milo credits verify`.
pub async fn credits_doctor_output() -> CreditsDoctorOutput {
    match crate::metering::ledger_dir() {
        Ok(dir) => credits_doctor_in(&dir).await,
        Err(e) => CreditsDoctorOutput {
            ledger: format!("unresolved: {e}"),
            balance_micros: None,
            ledger_chain: "the ledger directory could not be resolved".to_string(),
            bundle: "unresolved".to_string(),
            settlements: 0,
            refusals: 0,
            evidence_ok: None,
            note: "the ledger directory could not be resolved".to_string(),
        },
    }
}

/// Build the credit slice for a known ledger directory.
///
/// The single implementation: the CLI's `credits` commands and the
/// kernel's `doctor` both come here, so the two can never report
/// different things about the same ledger.
pub async fn credits_doctor_in(dir: &std::path::Path) -> CreditsDoctorOutput {
    let evidence = dir.join("evidence");
    let status = crate::metering::status(dir).await.ok();

    let (settlements, refusals, evidence_ok, note) =
        match crate::credit_evidence::verify_bundle(&evidence, &[]).await {
            Ok(report) => {
                let ok = report.chain.chain_ok
                    && report.artifact_failures.is_empty()
                    && report.settlement_failures.is_empty();
                let note = if ok {
                    "digests re-derived; signatures not checked (no trusted key here)".to_string()
                } else {
                    "the evidence bundle does NOT verify - run `milo evidence verify`".to_string()
                };
                (
                    report.settlements.len(),
                    report.refusals.len(),
                    Some(ok),
                    note,
                )
            }
            Err(e) => (0, 0, None, format!("no readable evidence bundle yet ({e})")),
        };

    CreditsDoctorOutput {
        ledger: dir.display().to_string(),
        balance_micros: status.as_ref().map(|s| s.summary.credits_micros),
        ledger_chain: status
            .as_ref()
            .map(|s| s.summary.chain.render())
            .unwrap_or_else(|| "the ledger could not be read".to_string()),
        bundle: evidence.display().to_string(),
        settlements,
        refusals,
        evidence_ok,
        note,
    }
}

/// Build the module-surface slice of a report.
///
/// Total by construction: a missing `lib.rs`, an unreadable manifest or an
/// out-of-bounds source file is an `ok = false` slice, not an error that
/// swallows the rest of `doctor`. The operator still gets the isolation and
/// kill-switch answers they called for, and they also get told that the
/// module audit did not run.
pub fn module_surface_output(repo_root: &std::path::Path) -> ModuleSurfaceOutput {
    let report = crate::module_registry::surface_report();
    let audit = match crate::module_registry::verify(repo_root) {
        Ok(a) => Some(ModuleAuditOutput {
            ok: a.ok,
            declared: a.declared,
            reachable: a.reachable,
            staged: a.staged,
            findings: a.findings,
        }),
        Err(e) => Some(ModuleAuditOutput {
            ok: false,
            declared: 0,
            reachable: 0,
            staged: report.staged_total,
            findings: vec![crate::module_registry::Finding {
                rule: "R0",
                module: repo_root.display().to_string(),
                detail: format!("module audit could not run: {e}"),
            }],
        }),
    };
    ModuleSurfaceOutput {
        schema: COMMAND_SCHEMA_VERSION,
        staged_total: report.staged_total,
        staged_in_this_build: report.staged_in_this_build,
        build_clean: report.ok,
        staged: report
            .staged
            .iter()
            .map(|s| StagedRow {
                name: s.name,
                feature: s.feature,
                compiled: s.compiled,
                purpose: s.purpose,
            })
            .collect(),
        audit,
    }
}

// ============================================================================
// isolation
// ============================================================================

/// Report which isolation tiers this host can establish, and which one
/// this process is actually under.
///
/// This is the operator-facing view of the enforcement point in
/// `crate::isolation`. It applies nothing — `enforce_once` is the only
/// thing that does — so it is safe to run on a machine mid-task.
pub async fn isolation(ctx: &CommandContext) -> Result<IsolationOutput, CommandError> {
    let started = Instant::now();

    let root: PathBuf = match ctx.kernel() {
        Some(k) => k.root().to_path_buf(),
        None => std::env::current_dir().map_err(|e| CommandError::Other {
            reason: format!("cannot determine cwd: {e}"),
        })?,
    };

    let enforcer =
        crate::isolation::IsolationEnforcer::new(crate::isolation::IsolationPolicy::default());
    let report = enforcer.ladder_report();

    let ladder: Vec<IsolationTierRow> = report
        .iter()
        .map(|(tier, avail)| IsolationTierRow {
            tier: tier.label(),
            rank: tier.rank(),
            kernel_enforced: tier.is_kernel_enforced(),
            available: avail.is_available(),
            reason: avail.reason().map(ToString::to_string),
        })
        .collect();

    let strongest = ladder
        .iter()
        .rev()
        .find(|r| r.available)
        .map(|r| r.tier)
        .unwrap_or("none");

    let caps = crate::sandbox::describe();
    let default_policy = crate::isolation::IsolationPolicy::default();

    let mut detail = String::new();
    detail.push_str(&format!(
        "platform={} sandbox_backend={} root={}\n",
        caps.platform,
        caps.backend,
        root.display()
    ));
    detail.push_str(&format!(
        "default policy: minimum_tier={} fail_closed={}\n",
        default_policy.minimum_tier.label(),
        !default_policy.allow_degraded
    ));
    detail.push_str(&format!("strongest tier available here: {strongest}\n\n"));
    for row in &ladder {
        detail.push_str(&format!(
            "  rank {}  {:<12} {:<16} {}\n",
            row.rank,
            row.tier,
            if row.available {
                "AVAILABLE"
            } else {
                "unavailable"
            },
            row.reason.as_deref().unwrap_or("")
        ));
    }
    if let Some(p) = &enforcer_ladder_proof() {
        detail.push('\n');
        detail.push_str(&p.render());
    } else {
        detail.push_str("\nno isolation has been established for this process yet\n");
    }

    Ok(IsolationOutput {
        schema: COMMAND_SCHEMA_VERSION,
        command: "isolation",
        platform: caps.platform.to_string(),
        sandbox_backend: caps.backend.to_string(),
        supports_filesystem: caps.supports_filesystem,
        supports_network: caps.supports_network,
        supports_memory_limit: caps.supports_memory_limit,
        supports_process_limit: caps.supports_process_limit,
        strongest_available: strongest,
        default_policy: if default_policy.allow_degraded {
            "degraded_allowed"
        } else {
            "fail_closed"
        },
        policy_minimum_tier: default_policy.minimum_tier.label(),
        policy_fail_closed: !default_policy.allow_degraded,
        ladder,
        process_proof: enforcer_ladder_proof(),
        detail: truncate_utf8(&detail, 8 * 1024),
        elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
    })
}

/// The process-wide isolation proof, if one exists.
fn enforcer_ladder_proof() -> Option<crate::isolation::IsolationProof> {
    crate::isolation::process_isolation_snapshot()
}

// ============================================================================
// run
// ============================================================================

pub async fn run(
    ctx: &CommandContext,
    intent: String,
    real: bool,
) -> Result<RunOutput, CommandError> {
    let started = Instant::now();
    if intent.trim().is_empty() {
        return Err(CommandError::InvalidInput {
            reason: "intent is empty".into(),
        });
    }
    if intent.len() > 8 * 1024 {
        return Err(CommandError::InvalidInput {
            reason: "intent exceeds 8192 bytes".into(),
        });
    }

    let (mode, timeout_secs, pipeline): (E2eMode, u64, Option<Arc<dyn Phase1Pipeline>>) = if real {
        let pipeline = ctx.require_real_pipeline()?.clone();
        (E2eMode::Real, RUN_REAL_TIMEOUT_SECS, Some(pipeline))
    } else {
        (E2eMode::Hermetic, RUN_HERMETIC_TIMEOUT_SECS, None)
    };

    let proof_fut = run_proof(mode, intent.clone(), pipeline);
    let timeout = Duration::from_secs(timeout_secs);
    let report: Phase1E2EProofReport = tokio::time::timeout(timeout, proof_fut)
        .await
        .map_err(|_| CommandError::Timeout {
            command: "run",
            secs: timeout_secs,
        })?
        .map_err(|e| CommandError::SubsystemFailed {
            subsystem: "phase1_e2e_proof",
            reason: format!("{e:#}"),
        })?;

    // Re-verify the report before trusting it.
    if let Err(e) = crate::phase1_e2e_proof::verify_report(&report) {
        return Err(CommandError::SubsystemFailed {
            subsystem: "phase1_e2e_proof",
            reason: format!("report failed verification: {e:#}"),
        });
    }

    let passed = report.verdict.is_pass();
    let verdict = report.verdict.label();
    let stage_count = report.stages.len();
    let report_hash = report.report_hash.clone();
    let detail = truncate_utf8(&report.summary, 4_096);

    Ok(RunOutput {
        schema: COMMAND_SCHEMA_VERSION,
        command: "run",
        mode: mode.label(),
        intent,
        verdict,
        passed,
        report_hash,
        stage_count,
        detail,
        elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
    })
}

// ============================================================================
// status
// ============================================================================

pub async fn status(ctx: &CommandContext) -> Result<StatusOutput, CommandError> {
    let started = Instant::now();
    let Some(kernel) = ctx.kernel() else {
        // No kernel; return a minimal status.
        return Ok(StatusOutput {
            schema: COMMAND_SCHEMA_VERSION,
            command: "status",
            session_id: String::new(),
            root: String::new(),
            uptime_secs: 0,
            is_shutdown: true,
            shutdown_reason: Some("no kernel in context".into()),
            boot_hash: String::new(),
            vm_pool_enabled: false,
            deployment_enabled: false,
            sre_enabled: ctx.sre().is_some(),
            detail: "kernel not booted".into(),
            elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
        });
    };

    let status = kernel.status().await;
    let detail = kernel.render().await;

    Ok(StatusOutput {
        schema: COMMAND_SCHEMA_VERSION,
        command: "status",
        session_id: status.session_id,
        root: status.root,
        uptime_secs: status.uptime_secs,
        is_shutdown: status.is_shutdown,
        shutdown_reason: status.shutdown_reason,
        boot_hash: status.boot_hash,
        vm_pool_enabled: status.vm_pool.enabled,
        deployment_enabled: status.deployment.enabled,
        sre_enabled: ctx.sre().is_some(),
        detail: truncate_utf8(&detail, 4_096),
        elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
    })
}

// ============================================================================
// deploy
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub async fn deploy(
    ctx: &CommandContext,
    service: String,
    revision: String,
    environment: EnvironmentArg,
    provider: ProviderArg,
    strategy: StrategyArg,
    artifact_name: String,
    artifact_reference: String,
    previous_revision: Option<String>,
    namespace: Option<String>,
) -> Result<DeployOutput, CommandError> {
    let started = Instant::now();

    if service.trim().is_empty() {
        return Err(CommandError::InvalidInput {
            reason: "service is empty".into(),
        });
    }
    if revision.trim().is_empty() {
        return Err(CommandError::InvalidInput {
            reason: "revision is empty".into(),
        });
    }
    if artifact_name.trim().is_empty() {
        return Err(CommandError::InvalidInput {
            reason: "artifact_name is empty".into(),
        });
    }
    if artifact_reference.trim().is_empty() {
        return Err(CommandError::InvalidInput {
            reason: "artifact_reference is empty".into(),
        });
    }

    let kernel = ctx.require_kernel()?;

    // Build the spec.
    let mut spec = DeploymentSpec::new(
        service.clone(),
        environment.to_core(),
        revision.clone(),
        provider.to_core(),
    )
    .with_strategy(strategy.to_core())
    .with_artifact(DeploymentArtifact::new(artifact_name, artifact_reference));

    if let Some(prev) = &previous_revision {
        spec = spec.with_previous_revision(prev.clone());
    }
    if let Some(ns) = &namespace {
        spec = spec.with_namespace(ns.clone());
    }
    // In production, require at least one health probe.
    if matches!(environment, EnvironmentArg::Production) {
        spec = spec.with_health_probe(crate::deployment::HealthProbe::http(
            "http://127.0.0.1/health",
        ));
    }

    // Pre-validate.
    if let Err(e) = spec.validate() {
        return Err(CommandError::InvalidInput {
            reason: format!("invalid deployment spec: {e:#}"),
        });
    }

    // Submit.
    let handle = kernel
        .deploy(spec)
        .await
        .map_err(|e| CommandError::SubsystemFailed {
            subsystem: "deployment",
            reason: format!("{e:#}"),
        })?;
    let deployment_id = handle.id().to_string();

    // Wait for terminal, bounded.
    let timeout = Duration::from_secs(DEPLOY_TIMEOUT_SECS);
    let record = tokio::time::timeout(timeout, handle.wait_terminal())
        .await
        .map_err(|_| CommandError::Timeout {
            command: "deploy",
            secs: DEPLOY_TIMEOUT_SECS,
        })?
        .map_err(|e| CommandError::SubsystemFailed {
            subsystem: "deployment",
            reason: format!("{e:#}"),
        })?;

    let succeeded = record.succeeded();
    let state = record.status.label();
    let evidence_hash = if record.evidence.provenance_hash.is_empty() {
        None
    } else {
        Some(record.evidence.provenance_hash.clone())
    };
    let detail = truncate_utf8(&record.render(), 4_096);

    Ok(DeployOutput {
        schema: COMMAND_SCHEMA_VERSION,
        command: "deploy",
        deployment_id,
        service,
        revision,
        environment: environment.label().to_string(),
        provider: provider.label().to_string(),
        succeeded,
        state: state.into(),
        evidence_hash,
        detail,
        elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
    })
}

// ============================================================================
// vm_start
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub async fn vm_start(
    ctx: &CommandContext,
    name: String,
    backend: BackendArg,
    vcpus: u32,
    memory_mib: u32,
    disk_mib: u32,
    ttl_secs: u64,
    container_image: Option<String>,
) -> Result<VmStartOutput, CommandError> {
    let started = Instant::now();

    if name.trim().is_empty() {
        return Err(CommandError::InvalidInput {
            reason: "name is empty".into(),
        });
    }

    let kernel = ctx.require_kernel()?;

    // Build the spec.
    let mut spec = VmSpec::new(name.clone(), backend.to_core())
        .with_vcpus(vcpus)
        .with_memory(memory_mib)
        .with_disk(disk_mib)
        .with_ttl(ttl_secs);
    if let Some(img) = container_image {
        spec = spec.with_container_image(img);
    }

    // The kernel refuses a Mock backend in production posture; we
    // surface that as an explicit error rather than a silent
    // substitution.
    let backend_is_mock = matches!(backend, BackendArg::Mock);
    if backend_is_mock && kernel.config().pool.production {
        return Err(CommandError::InvalidInput {
            reason: "the 'mock' backend is refused in production posture".into(),
        });
    }

    let handle = tokio::time::timeout(
        Duration::from_secs(VM_START_TIMEOUT_SECS),
        kernel.start_vm(spec),
    )
    .await
    .map_err(|_| CommandError::Timeout {
        command: "vm_start",
        secs: VM_START_TIMEOUT_SECS,
    })?
    .map_err(|e| CommandError::SubsystemFailed {
        subsystem: "vm_pool",
        reason: format!("{e:#}"),
    })?;

    let vm_id = handle.id().to_string();
    let info = handle.info().await;
    let state = match &info {
        Some(i) => i.state.label().to_string(),
        None => "unknown".to_string(),
    };
    let pid = info.as_ref().and_then(|i| i.pid);
    let ttl = info
        .as_ref()
        .map(|i| i.ttl_remaining_secs)
        .unwrap_or(ttl_secs);
    let detail = format!(
        "vm started; backend={} vcpus={} memory={}MiB disk={}MiB",
        backend.label(),
        vcpus,
        memory_mib,
        disk_mib,
    );

    Ok(VmStartOutput {
        schema: COMMAND_SCHEMA_VERSION,
        command: "vm_start",
        vm_id,
        backend: backend.label().into(),
        state,
        pid,
        ttl_secs: ttl,
        detail,
        elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
    })
}

// ============================================================================
// sre_tick
// ============================================================================

pub async fn sre_tick(ctx: &CommandContext) -> Result<SreTickOutput, CommandError> {
    let started = Instant::now();
    let sre = ctx.require_sre()?;

    let tick_fut = sre.tick();
    let timeout = Duration::from_secs(SRE_TICK_TIMEOUT_SECS);
    let summary: TickSummary = tokio::time::timeout(timeout, tick_fut)
        .await
        .map_err(|_| CommandError::Timeout {
            command: "sre_tick",
            secs: SRE_TICK_TIMEOUT_SECS,
        })?
        .map_err(|e| CommandError::SubsystemFailed {
            subsystem: "sre",
            reason: format!("{e:#}"),
        })?;

    let snapshot = sre.snapshot().await;
    let active = snapshot.active_incidents;

    Ok(SreTickOutput {
        schema: COMMAND_SCHEMA_VERSION,
        command: "sre_tick",
        signals_ingested: summary.signals_ingested,
        incidents_advanced: summary.incidents_advanced,
        incidents_terminal: summary.incidents_terminal,
        active_incidents: active,
        snapshot,
        detail: format!(
            "tick {}: signals={} advanced={} terminal={} active={}",
            sre.snapshot().await.ticks,
            summary.signals_ingested,
            summary.incidents_advanced,
            summary.incidents_terminal,
            active,
        ),
        elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
    })
}

// ============================================================================
// shutdown
// ============================================================================

pub async fn shutdown(
    ctx: &CommandContext,
    reason: String,
) -> Result<ShutdownOutput, CommandError> {
    let started = Instant::now();
    let Some(kernel) = ctx.kernel() else {
        return Ok(ShutdownOutput {
            schema: COMMAND_SCHEMA_VERSION,
            command: "shutdown",
            reason,
            already_shutdown: true,
            detail: "no kernel in context; nothing to shut down".into(),
            elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
        });
    };

    let already_shutdown = kernel.is_shutdown();
    if !already_shutdown {
        kernel.shutdown(reason.clone()).await;
    }

    Ok(ShutdownOutput {
        schema: COMMAND_SCHEMA_VERSION,
        command: "shutdown",
        reason,
        already_shutdown,
        detail: if already_shutdown {
            "kernel was already shut down".into()
        } else {
            "kernel drained and shut down".into()
        },
        elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
    })
}

// ============================================================================
// Media Generation Commands (/picture, /video)
// ============================================================================

use crate::providers::{MediaRequest, MediaResult, MediaService, reserve_media_credits, settle_media_credits, estimate_media_cost};
use crate::billing::SubscriptionTier;

/// Input for media generation commands
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaGenerateInput {
    /// The prompt for generation
    pub prompt: String,
    /// Optional negative prompt
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negative_prompt: Option<String>,
    /// Image: width in pixels (default 1024)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    /// Image: height in pixels (default 1024)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// Image: quality tier (ultra/pro)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quality: Option<String>,
    /// Video: duration in seconds (5 or 10)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<u8>,
    /// Video: resolution (480p, 720p, 1080p)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution: Option<String>,
    /// Video: aspect ratio (16:9, 9:16, 1:1)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aspect_ratio: Option<String>,
    /// Optional seed for reproducibility
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<i64>,
    /// Idempotency key for retry safety
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

/// Output for media generation commands
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaGenerateOutput {
    pub schema: u32,
    pub command: String,
    pub media_type: String, // "image" or "video"
    pub url: String,
    pub prompt: String,
    pub model: String,
    pub cost_credits: String, // Human-readable credits
    pub cost_micros: u64,
    pub metadata: serde_json::Value,
    pub elapsed_ms: u64,
}

/// Generate image via /picture command
pub async fn picture(
    ctx: &CommandContext,
    input: MediaGenerateInput,
) -> Result<MediaGenerateOutput, CommandError> {
    let started = Instant::now();
    let kernel = ctx.kernel().ok_or(CommandError::SubsystemUnavailable { subsystem: "kernel" })?;
    
    // Get billing directory
    let billing_dir = PathBuf::from(&kernel.config().pool.runtime_dir).join("billing");
    
    // Load user's subscription tier
    let billing_state = crate::billing::load_state(&billing_dir).await;
    let user_tier = SubscriptionTier::parse(&billing_state.subscription_tier).unwrap_or(SubscriptionTier::Free);
    
    // Build request
    let request = MediaRequest::Image(crate::providers::ImageGenerationRequest {
        prompt: input.prompt.clone(),
        negative_prompt: input.negative_prompt,
        width: input.width,
        height: input.height,
        steps: None,
        guidance: None,
        seed: input.seed,
        idempotency_key: input.idempotency_key.clone(),
        quality: match input.quality.as_deref() {
            Some("pro") => crate::providers::ImageQuality::Pro,
            _ => crate::providers::ImageQuality::Ultra,
        },
    });
    
    // Estimate cost
    let estimated_cost = estimate_media_cost(&request);
    
    // Reserve credits
    let run_id = format!("picture-{}", Uuid::new_v4());
    let _reservation_id = reserve_media_credits(&billing_dir, &run_id, &user_tier, estimated_cost).await
        .map_err(|e| CommandError::SubsystemFailed { subsystem: "billing", reason: format!("Credit reservation failed: {e}") })?;
    
    // Initialize media service
    let media_service = MediaService::new()
        .with_bfl(crate::providers::BflClient::new(
            std::env::var("CODE_BFL_API_KEY").map_err(|_| CommandError::SubsystemUnavailable { 
                subsystem: "BFL API key not configured" 
            })?,
            std::env::var("CODE_BFL_BASE_URL").ok(),
        ).map_err(|e| CommandError::SubsystemFailed { subsystem: "bfl", reason: format!("BFL client error: {e}") })?);
    
    // Generate image
    let result = media_service.generate(request).await
        .map_err(|e| CommandError::SubsystemFailed { subsystem: "bfl", reason: format!("Image generation failed: {e}") })?;
    
    // Settle credits
    let (actual_cost, url, metadata) = match result {
        MediaResult::Image(img) => {
            let actual_cost = img.cost_micros;
            let url = img.url.clone();
            settle_media_credits(&billing_dir, &run_id, actual_cost, &format!("image:{}", img.idempotency_key)).await
                .map_err(|e| CommandError::SubsystemFailed { subsystem: "billing", reason: format!("Credit settlement failed: {e}") })?;
            (actual_cost, url, serde_json::to_value(&img).unwrap_or_default())
        }
        MediaResult::Video(_) => unreachable!(),
    };
    
    #[allow(clippy::cast_possible_truncation)]
    let elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    
    Ok(MediaGenerateOutput {
        schema: COMMAND_SCHEMA_VERSION,
        command: "picture".into(),
        media_type: "image".into(),
        url,
        prompt: input.prompt,
        model: "flux-1.1-pro-ultra".into(),
        cost_credits: format!("{:.2}", actual_cost as f64 / 100_000.0),
        cost_micros: actual_cost,
        metadata,
        elapsed_ms,
    })
}

/// Generate video via /video command
pub async fn video(
    ctx: &CommandContext,
    input: MediaGenerateInput,
) -> Result<MediaGenerateOutput, CommandError> {
    let started = Instant::now();
    let kernel = ctx.kernel().ok_or(CommandError::SubsystemUnavailable { subsystem: "kernel" })?;
    
    let billing_dir = PathBuf::from(&kernel.config().pool.runtime_dir).join("billing");
    
    let billing_state = crate::billing::load_state(&billing_dir).await;
    let user_tier = SubscriptionTier::parse(&billing_state.subscription_tier).unwrap_or(SubscriptionTier::Free);
    
    // Video generation requires Pro tier or above
    if !user_tier.allows_custom_models() {
        return Err(CommandError::InvalidInput { 
            reason: "Video generation requires Pro tier or higher".into() 
        });
    }
    
    let request = MediaRequest::Video(crate::providers::VideoGenerationRequest {
        prompt: input.prompt.clone(),
        negative_prompt: input.negative_prompt,
        duration_seconds: input.duration_seconds,
        resolution: input.resolution,
        aspect_ratio: input.aspect_ratio,
        seed: input.seed,
        idempotency_key: input.idempotency_key.clone(),
    });
    
    let estimated_cost = estimate_media_cost(&request);
    
    let run_id = format!("video-{}", Uuid::new_v4());
    let _reservation_id = reserve_media_credits(&billing_dir, &run_id, &user_tier, estimated_cost).await
        .map_err(|e| CommandError::SubsystemFailed { subsystem: "billing", reason: format!("Credit reservation failed: {e}") })?;
    
    let media_service = MediaService::new()
        .with_beatapi(crate::providers::BytePlusClient::new(
            std::env::var("CODE_BEAT_API_KEY").map_err(|_| CommandError::SubsystemUnavailable { 
                subsystem: "BeatAPI API key not configured" 
            })?,
            std::env::var("CODE_BEAT_API_BASE_URL").ok(),
        ).map_err(|e| CommandError::SubsystemFailed { subsystem: "beatapi", reason: format!("BeatAPI client error: {e}") })?);
    
    let result = media_service.generate(request).await
        .map_err(|e| CommandError::SubsystemFailed { subsystem: "byteplus", reason: format!("Video generation failed: {e}") })?;
    
    let (actual_cost, url, metadata) = match result {
        MediaResult::Video(vid) => {
            let actual_cost = vid.cost_micros;
            let url = vid.url.clone();
            settle_media_credits(&billing_dir, &run_id, actual_cost, &format!("video:{}", vid.idempotency_key)).await
                .map_err(|e| CommandError::SubsystemFailed { subsystem: "billing", reason: format!("Credit settlement failed: {e}") })?;
            (actual_cost, url, serde_json::to_value(&vid).unwrap_or_default())
        }
        MediaResult::Image(_) => unreachable!(),
    };
    
    #[allow(clippy::cast_possible_truncation)]
    let elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    
    Ok(MediaGenerateOutput {
        schema: COMMAND_SCHEMA_VERSION,
        command: "video".into(),
        media_type: "video".into(),
        url,
        prompt: input.prompt,
        model: "seedance-2.5".into(),
        cost_credits: format!("{:.2}", actual_cost as f64 / 100_000.0),
        cost_micros: actual_cost,
        metadata,
        elapsed_ms,
    })
}

/// Simple wrapper for /picture command - callable from Tauri without CommandContext
/// Usage: /picture [aspect_ratio] <prompt>
///   aspect_ratio: "16:9", "4:3", "1:1", "3:2", "21:9", etc. (default: 16:9)
///   All images generated at 4K resolution based on aspect ratio
pub async fn picture_simple(billing_dir: PathBuf, input: String) -> Result<String, String> {
    let billing_state = crate::billing::load_state(&billing_dir).await;
    let user_tier = SubscriptionTier::parse(&billing_state.subscription_tier).unwrap_or(SubscriptionTier::Free);

    // Check tier
    if !user_tier.allows_custom_models() {
        return Err("Image generation requires Pro tier or higher".into());
    }

    // Parse input: [aspect_ratio] <prompt>
    let (aspect_ratio, prompt) = parse_picture_input(&input);
    
    // Calculate 4K resolution from aspect ratio
    let (width, height) = calculate_4k_resolution(&aspect_ratio);

    let request = MediaRequest::Image(crate::providers::ImageGenerationRequest {
        prompt: prompt.clone(),
        negative_prompt: None,
        width: Some(width),
        height: Some(height),
        steps: None,
        guidance: None,
        seed: None,
        idempotency_key: Some(format!("picture-{}", Uuid::new_v4())),
        quality: crate::providers::ImageQuality::Ultra,
    });

    let estimated_cost = estimate_media_cost(&request);
    let run_id = format!("picture-{}", Uuid::new_v4());
    reserve_media_credits(&billing_dir, &run_id, &user_tier, estimated_cost).await
        .map_err(|e| format!("Credit reservation failed: {e}"))?;
  
    let media_service = MediaService::new()
        .with_bfl(crate::providers::BflClient::new(
            std::env::var("CODE_BFL_API_KEY").map_err(|_| "BFL API key not configured".to_string())?,
            std::env::var("CODE_BFL_BASE_URL").ok(),
        ).map_err(|e| format!("BFL client error: {e}"))?);
  
    let result = media_service.generate(request).await
        .map_err(|e| format!("Image generation failed: {e}"))?;

    let (actual_cost, url, metadata) = match result {
        MediaResult::Image(img) => {
            let actual_cost = img.cost_micros;
            let url = img.url.clone();
            settle_media_credits(&billing_dir, &run_id, actual_cost, &format!("image:{}", img.idempotency_key)).await
                .map_err(|e| format!("Credit settlement failed: {e}"))?;
            (actual_cost, url, serde_json::to_value(&img).unwrap_or_default())
        }
        MediaResult::Video(_) => unreachable!(),
    };

    Ok(serde_json::to_string(&serde_json::json!({
        "ok": true,
        "url": url,
        "prompt": prompt,
        "model": "flux-1.1-pro-ultra",
        "aspect_ratio": aspect_ratio,
        "resolution": format!("{}x{}", width, height),
        "cost_credits": format!("{:.2}", actual_cost as f64 / 100_000.0),
        "cost_micros": actual_cost,
        "metadata": metadata,
    })).unwrap_or_default())
}

/// Parse picture input: [aspect_ratio] <prompt>
/// Returns (aspect_ratio, prompt)
fn parse_picture_input(input: &str) -> (String, String) {
    let trimmed = input.trim();
    let parts: Vec<&str> = trimmed.splitn(2, ' ').collect();
    
    if parts.len() == 2 && is_valid_aspect_ratio(parts[0]) {
        (parts[0].to_string(), parts[1].to_string())
    } else {
        ("16:9".to_string(), trimmed.to_string())
    }
}

/// Check if string is a valid aspect ratio format (e.g., "16:9", "4:3")
fn is_valid_aspect_ratio(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 { return false; }
    parts[0].parse::<u32>().is_ok() && parts[1].parse::<u32>().is_ok()
}

/// Calculate 4K resolution from aspect ratio
/// 4K = ~8.3 megapixels (3840x2160 for 16:9)
/// We scale to maintain aspect ratio at ~8.3 MP
fn calculate_4k_resolution(aspect_ratio: &str) -> (u32, u32) {
    const TARGET_MEGAPIXELS: f64 = 8.3;
    
    let parts: Vec<&str> = aspect_ratio.split(':').collect();
    if parts.len() != 2 {
        return (3840, 2160); // Default 16:9 4K
    }
    let w_ratio = parts[0].parse::<f64>().unwrap_or(16.0);
    let h_ratio = parts[1].parse::<f64>().unwrap_or(9.0);
    
    let total_pixels = TARGET_MEGAPIXELS * 1_000_000.0;
    
    // width * height = total_pixels
    // width / height = w_ratio / h_ratio
    // width = height * (w_ratio / h_ratio)
    // height^2 * (w_ratio / h_ratio) = total_pixels
    // height = sqrt(total_pixels * h_ratio / w_ratio)
    let height_f = (total_pixels * h_ratio / w_ratio).sqrt();
    let width_f = height_f * (w_ratio / h_ratio);
    
    // Round to nearest multiple of 64 (better for video codecs)
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let width = ((width_f / 64.0).round() * 64.0) as u32;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let height = ((height_f / 64.0).round() * 64.0) as u32;
    
    // Clamp to reasonable bounds (max 4096 for Flux Ultra)
    (width.min(4096), height.min(4096))
}

/// Simple wrapper for /video command - callable from Tauri without CommandContext
/// Usage: /video [aspect_ratio] [duration] <prompt>
///   aspect_ratio: "16:9", "9:16", "4:3", "1:1", "21:9", etc. (default: 16:9)
///   duration: seconds (5-30, default: 20)
///   Default: 1080p, 20 seconds, 16:9
pub async fn video_simple(billing_dir: PathBuf, input: String) -> Result<String, String> {
    let billing_state = crate::billing::load_state(&billing_dir).await;
    let user_tier = SubscriptionTier::parse(&billing_state.subscription_tier).unwrap_or(SubscriptionTier::Free);

    // Check tier
    if !user_tier.allows_custom_models() {
        return Err("Video generation requires Pro tier or higher".into());
    }

    // Parse input: [aspect_ratio] [duration] <prompt>
    let (aspect_ratio, duration_seconds, prompt) = parse_video_input(&input);
    
    // Default: 1080p
    let resolution = "1080p".to_string();

    let request = MediaRequest::Video(crate::providers::VideoGenerationRequest {
        prompt: prompt.clone(),
        negative_prompt: None,
        duration_seconds: Some(duration_seconds),
        resolution: Some(resolution.clone()),
        aspect_ratio: Some(aspect_ratio.clone()),
        seed: None,
        idempotency_key: Some(format!("video-{}", Uuid::new_v4())),
    });

    let estimated_cost = estimate_media_cost(&request);
    let run_id = format!("video-{}", Uuid::new_v4());
    reserve_media_credits(&billing_dir, &run_id, &user_tier, estimated_cost).await
        .map_err(|e| format!("Credit reservation failed: {e}"))?;
  
    let media_service = MediaService::new()
        .with_beatapi(crate::providers::BytePlusClient::new(
            std::env::var("CODE_BEAT_API_KEY").map_err(|_| "BeatAPI API key not configured".to_string())?,
            std::env::var("CODE_BEAT_API_BASE_URL").ok(),
        ).map_err(|e| format!("BeatAPI client error: {e}"))?);
  
    let result = media_service.generate(request).await
        .map_err(|e| format!("Video generation failed: {e}"))?;
  
    let (actual_cost, url, metadata) = match result {
        MediaResult::Video(vid) => {
            let actual_cost = vid.cost_micros;
            let url = vid.url.clone();
            settle_media_credits(&billing_dir, &run_id, actual_cost, &format!("video:{}", vid.idempotency_key)).await
                .map_err(|e| format!("Credit settlement failed: {e}"))?;
            (actual_cost, url, serde_json::to_value(&vid).unwrap_or_default())
        }
        MediaResult::Image(_) => unreachable!(),
    };

    Ok(serde_json::to_string(&serde_json::json!({
        "ok": true,
        "url": url,
        "prompt": prompt,
        "model": "seedance-2.5",
        "aspect_ratio": aspect_ratio,
        "resolution": resolution,
        "duration_seconds": duration_seconds,
        "cost_credits": format!("{:.2}", actual_cost as f64 / 100_000.0),
        "cost_micros": actual_cost,
        "metadata": metadata,
    })).unwrap_or_default())
}

/// Parse video input: [aspect_ratio] [duration] <prompt>
/// Returns (aspect_ratio, duration_seconds, prompt)
fn parse_video_input(input: &str) -> (String, u8, String) {
    let trimmed = input.trim();
    let parts: Vec<&str> = trimmed.splitn(3, ' ').collect();
    
    if parts.len() >= 2 && is_valid_aspect_ratio(parts[0]) {
        let aspect_ratio = parts[0].to_string();
        let rest = parts[1..].join(" ");
        
        // Check if second part is a duration number
        let rest_parts: Vec<&str> = rest.splitn(2, ' ').collect();
        if rest_parts.len() >= 2 {
            if let Ok(duration) = rest_parts[0].parse::<u8>() {
                if (5..=30).contains(&duration) {
                    return (aspect_ratio, duration.clamp(5, 30), rest_parts[1].to_string());
                }
            }
        }
        // No valid duration, use default 20s
        (aspect_ratio, 20, rest)
    } else {
        // No aspect ratio, use defaults
        ("16:9".to_string(), 20, trimmed.to_string())
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn hash_string(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"milo-command-output-v1\x00");
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.get(..cut).unwrap_or_default().to_string()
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
    use crate::deployment::DeploymentConfig;
    use crate::microvm_orchestrator::VmPool;

    fn mk_kernel(session: &str) -> Arc<MiloKernel> {
        let scratch =
            std::env::temp_dir().join(format!("milo-cmd-test-{}-{}", session, std::process::id()));
        let _ = std::fs::create_dir_all(&scratch);
        let pool = VmPool::with_mock().unwrap();
        let dep = crate::deployment::DeploymentEngine::with_default_providers(DeploymentConfig {
            scratch_dir: scratch.clone(),
            ..Default::default()
        })
        .unwrap();
        let cfg = crate::kernel::KernelConfig::local(scratch).with_session_id(session);
        MiloKernel::boot_with_components(cfg, pool, dep).unwrap()
    }

    fn mk_ctx_empty() -> CommandContext {
        CommandContext::empty()
    }

    fn mk_ctx_with_kernel(session: &str) -> CommandContext {
        CommandContext::empty().with_kernel(mk_kernel(session))
    }

    // ---------------------------------------------------------------
    // Error rendering
    // ---------------------------------------------------------------

    #[test]
    fn error_display_subsystem_unavailable() {
        let e = CommandError::SubsystemUnavailable { subsystem: "sre" };
        assert!(format!("{e}").contains("sre"));
        assert!(format!("{e}").contains("not configured"));
    }

    #[test]
    fn error_display_kernel_shutdown() {
        let e = CommandError::KernelShutdown {
            reason: "test".into(),
        };
        assert!(format!("{e}").contains("shut down"));
    }

    #[test]
    fn error_display_timeout() {
        let e = CommandError::Timeout {
            command: "doctor",
            secs: 600,
        };
        assert!(format!("{e}").contains("doctor"));
        assert!(format!("{e}").contains("600"));
    }

    // ---------------------------------------------------------------
    // Context accessors
    // ---------------------------------------------------------------

    #[test]
    fn empty_context_has_no_subsystems() {
        let c = mk_ctx_empty();
        assert!(c.kernel().is_none());
        assert!(c.sre().is_none());
        assert!(c.real_pipeline().is_none());
        assert!(c.require_kernel().is_err());
        assert!(c.require_sre().is_err());
        assert!(c.require_real_pipeline().is_err());
    }

    #[test]
    fn context_builders_work() {
        let k = mk_kernel("ctxbuild");
        let c = CommandContext::empty().with_kernel(k.clone());
        assert!(c.kernel().is_some());
        assert!(c.require_kernel().is_ok());
    }

    // ---------------------------------------------------------------
    // shutdown command
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn shutdown_without_kernel_succeeds() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_empty();
        let out = shutdown(&ctx, "test".into()).await.unwrap();
        assert!(out.already_shutdown);
    }

    #[tokio::test]
    async fn shutdown_with_kernel_drains() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("shutcmd");
        let out = shutdown(&ctx, "test".into()).await.unwrap();
        assert!(!out.already_shutdown);
        // Second call is idempotent.
        let out2 = shutdown(&ctx, "again".into()).await.unwrap();
        assert!(out2.already_shutdown);
    }

    // ---------------------------------------------------------------
    // run command
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn run_rejects_empty_intent() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_empty();
        let r = run(&ctx, String::new(), false).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn run_rejects_oversized_intent() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_empty();
        let big = "x".repeat(9_000);
        let r = run(&ctx, big, false).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn run_real_without_pipeline_fails() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_empty();
        let r = run(&ctx, "test".into(), true).await;
        match r {
            Err(CommandError::SubsystemUnavailable { subsystem }) => {
                assert_eq!(subsystem, "real_pipeline");
            }
            other => panic!("expected SubsystemUnavailable, got {:?}", other),
        }
    }

    // ---------------------------------------------------------------
    // status command
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn status_without_kernel_returns_minimal() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_empty();
        let out = status(&ctx).await.unwrap();
        assert!(out.is_shutdown);
        assert!(out.detail.contains("not booted"));
    }

    #[tokio::test]
    async fn status_with_kernel_returns_full() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("statusfull");
        let out = status(&ctx).await.unwrap();
        assert!(!out.is_shutdown);
        assert!(!out.session_id.is_empty());
        assert!(out.vm_pool_enabled);
        assert!(out.deployment_enabled);
        assert!(!out.sre_enabled); // no SRE in this context
        assert!(!out.boot_hash.is_empty());
    }

    // ---------------------------------------------------------------
    // doctor command
    // ---------------------------------------------------------------

    // The doctor command runs the full Phase-1 exit gate, which is
    // expensive. It is `#[ignore]`-marked so the fast test suite
    // stays fast; invoke with:
    //
    //     cargo test -p milo-core commands -- --ignored
    #[tokio::test]
    #[ignore = "runs the full phase-1 proof; invoke with --ignored"]
    async fn doctor_runs_full_gate() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("doctorcmd");
        let out = doctor(&ctx).await.unwrap();
        assert_eq!(out.command, "doctor");
        assert!(!out.report_hash.is_empty());
        assert_eq!(out.report_hash.len(), 64);
    }

    // ---------------------------------------------------------------
    // deploy command
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn deploy_rejects_empty_service() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("deployempty");
        let r = deploy(
            &ctx,
            String::new(),
            "v1".into(),
            EnvironmentArg::Dev,
            ProviderArg::Local,
            StrategyArg::Recreate,
            "app".into(),
            "ref:{revision}".into(),
            None,
            None,
        )
        .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn deploy_rejects_empty_revision() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("deployemptyrev");
        let r = deploy(
            &ctx,
            "svc".into(),
            String::new(),
            EnvironmentArg::Dev,
            ProviderArg::Local,
            StrategyArg::Recreate,
            "app".into(),
            "ref:{revision}".into(),
            None,
            None,
        )
        .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn deploy_without_kernel_fails() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_empty();
        let r = deploy(
            &ctx,
            "svc".into(),
            "v1".into(),
            EnvironmentArg::Dev,
            ProviderArg::Local,
            StrategyArg::Recreate,
            "app".into(),
            "ref".into(),
            None,
            None,
        )
        .await;
        match r {
            Err(CommandError::SubsystemUnavailable { subsystem }) => {
                assert_eq!(subsystem, "kernel");
            }
            other => panic!("expected SubsystemUnavailable, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn deploy_with_kernel_succeeds_dev_local() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("deploysvc");
        let out = deploy(
            &ctx,
            "svc".into(),
            "v1".into(),
            EnvironmentArg::Dev,
            ProviderArg::Local,
            StrategyArg::Recreate,
            "app".into(),
            "local/{revision}".into(),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(out.command, "deploy");
        assert!(out.succeeded, "{:?}", out.detail);
        assert_eq!(out.environment, "dev");
        assert_eq!(out.provider, "local");
        assert!(!out.deployment_id.is_empty());
    }

    #[tokio::test]
    async fn deploy_production_requires_local_refused() {
        // Production spec with a Local provider is refused by the
        // spec validator. The command surfaces that as InvalidInput.
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("deployprodlocal");
        let r = deploy(
            &ctx,
            "svc".into(),
            "v1".into(),
            EnvironmentArg::Production,
            ProviderArg::Local,
            StrategyArg::Recreate,
            "app".into(),
            "local/{revision}".into(),
            None,
            None,
        )
        .await;
        match r {
            Err(CommandError::InvalidInput { reason }) => {
                assert!(reason.contains("production") || reason.contains("Local"));
            }
            other => panic!("expected InvalidInput, got {:?}", other),
        }
    }

    // ---------------------------------------------------------------
    // vm_start command
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn vm_start_rejects_empty_name() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("vmstartempty");
        let r = vm_start(&ctx, String::new(), BackendArg::Mock, 1, 512, 128, 60, None).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn vm_start_without_kernel_fails() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_empty();
        let r = vm_start(&ctx, "vm".into(), BackendArg::Mock, 1, 512, 128, 60, None).await;
        match r {
            Err(CommandError::SubsystemUnavailable { subsystem }) => {
                assert_eq!(subsystem, "kernel");
            }
            other => panic!("expected SubsystemUnavailable, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn vm_start_mock_succeeds() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("vmstartok");
        let out = vm_start(&ctx, "vm-1".into(), BackendArg::Mock, 1, 512, 128, 60, None)
            .await
            .unwrap();
        assert_eq!(out.command, "vm_start");
        assert_eq!(out.backend, "mock");
        assert!(!out.vm_id.is_empty());
    }

    // ---------------------------------------------------------------
    // sre_tick command
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn sre_tick_without_sre_fails() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_empty();
        let r = sre_tick(&ctx).await;
        match r {
            Err(CommandError::SubsystemUnavailable { subsystem }) => {
                assert_eq!(subsystem, "sre");
            }
            other => panic!("expected SubsystemUnavailable, got {:?}", other),
        }
    }

    // ---------------------------------------------------------------
    // Dispatcher
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn dispatcher_rejects_shutdown_kernel() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("dispatchshut");
        // Shut the kernel down.
        if let Some(k) = ctx.kernel() {
            k.shutdown("test").await;
        }
        let r = run_command(&ctx, Command::Status).await;
        match r {
            Err(CommandError::KernelShutdown { .. }) => {}
            other => panic!("expected KernelShutdown, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn dispatcher_rejects_kill_switch() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_empty();
        crate::kill_switch::engage_hard("test");
        let r = run_command(&ctx, Command::Status).await;
        match r {
            Err(CommandError::KillSwitch { .. }) => {}
            other => panic!("expected KillSwitch, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn dispatcher_routes_status() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("dispatchstatus");
        let out = run_command(&ctx, Command::Status).await.unwrap();
        assert_eq!(out.command_label(), "status");
        assert!(out.is_success());
    }

    // ---------------------------------------------------------------
    // Output rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn status_output_renders() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("renderstatus");
        let out = run_command(&ctx, Command::Status).await.unwrap();
        let s = out.render();
        assert!(s.contains("[status]"));
        assert!(s.contains("session="));
    }

    #[tokio::test]
    async fn output_serializes_to_json() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("jsonser");
        let out = run_command(&ctx, Command::Status).await.unwrap();
        let json = out.to_json().unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(v.get("kind").is_some());
        assert_eq!(v["kind"], "status");
    }

    #[tokio::test]
    async fn shutdown_output_renders() {
        let _g = crate::kill_switch::test_guard();
        let ctx = mk_ctx_with_kernel("rendershut");
        let out = run_command(
            &ctx,
            Command::Shutdown {
                reason: "test".into(),
            },
        )
        .await
        .unwrap();
        let s = out.render();
        assert!(s.contains("[shutdown]"));
        assert!(s.contains("test"));
    }

    // ---------------------------------------------------------------
    // Argument enum labels
    // ---------------------------------------------------------------

    #[test]
    fn environment_arg_labels() {
        assert_eq!(EnvironmentArg::Dev.label(), "dev");
        assert_eq!(EnvironmentArg::Staging.label(), "staging");
        assert_eq!(EnvironmentArg::Production.label(), "production");
    }

    #[test]
    fn provider_arg_labels() {
        assert_eq!(ProviderArg::Local.label(), "local");
        assert_eq!(ProviderArg::Docker.label(), "docker");
        assert_eq!(ProviderArg::Kubernetes.label(), "kubernetes");
        assert_eq!(ProviderArg::CloudVm.label(), "cloud_vm");
    }

    #[test]
    fn strategy_arg_labels() {
        assert_eq!(StrategyArg::Recreate.label(), "recreate");
        assert_eq!(StrategyArg::Rolling.label(), "rolling");
        assert_eq!(StrategyArg::BlueGreen.label(), "blue_green");
        assert_eq!(StrategyArg::Canary.label(), "canary");
    }

    #[test]
    fn backend_arg_labels() {
        assert_eq!(BackendArg::Firecracker.label(), "firecracker");
        assert_eq!(BackendArg::Qemu.label(), "qemu");
        assert_eq!(BackendArg::Container.label(), "container");
        assert_eq!(BackendArg::Mock.label(), "mock");
    }

    // ---------------------------------------------------------------
    // Helper sanity
    // ---------------------------------------------------------------

    #[test]
    fn hash_string_is_deterministic() {
        let a = hash_string("hello");
        let b = hash_string("hello");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn hash_string_changes_with_input() {
        let a = hash_string("hello");
        let b = hash_string("world");
        assert_ne!(a, b);
    }

    #[test]
    fn truncate_utf8_respects_boundary() {
        let s = "grüß dich";
        let t = truncate_utf8(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    // ---------------------------------------------------------------
    // CommandOutput helpers
    // ---------------------------------------------------------------

    #[test]
    fn command_output_is_success() {
        let o = CommandOutput::Shutdown(ShutdownOutput {
            schema: COMMAND_SCHEMA_VERSION,
            command: "shutdown",
            reason: "test".into(),
            already_shutdown: false,
            detail: String::new(),
            elapsed_ms: 0,
        });
        assert!(o.is_success());
        assert_eq!(o.command_label(), "shutdown");
    }
}

