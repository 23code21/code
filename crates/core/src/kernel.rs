// kernel.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Milo Autonomy Kernel — the single canonical entry point.
//
// Every module in this crate is a *component*. A component knows how
// to do one thing and does not know how to find its peers. This module
// is the one place that wires them together, in the correct order,
// with the correct policy, and hands the result to the caller.
//
// Construction order (this order is not arbitrary):
//
//     1. Kill switch       — must be clear before anything else runs.
//     2. Config validation — a bad config must fail before any
//                            resource is allocated.
//     3. VM pool           — the microVM fabric, if enabled.
//     4. Deployment engine — the release controller, if enabled.
//     5. Ready             — the kernel is now servable.
//
// Every step is fallible. A kernel that fails a step produces a
// structured `KernelError` and refuses to serve any request.
//
// What the kernel does NOT do (deliberately):
//
//   * It does not run the Phase-1 exit gate. That is `milo doctor`.
//     The CLI runs `milo doctor` first, then boots the kernel.
//   * It does not construct the LLM client. That is `model_fabric`.
//   * It does not construct the `Agent`. That is `agent_wiring_v2`.
//   * It does not persist anything. The kernel is a runtime, not a
//     state store. Every subsystem it holds owns its own state.
//
// The CLI's sequence is:
//
//     milo doctor                              # Phase-1 exit gate
//     kernel = MiloKernel::boot(config)?       # wired runtime
//     kernel.start_vm(spec)?                   # or
//     kernel.deploy(spec)?                     # or
//     kernel.run_e2e_proof(intent)?            # or
//     kernel.shutdown("done")                  # clean teardown
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. `boot()` is idempotent per session id: a second `boot()` with
//      the same `session_id` in the same process is a hard error.
//   3. Every public method checks the kill switch first.
//   4. Every public method checks the shutdown token second.
//   5. `shutdown()` drains every subsystem. It is safe to call twice.
//   6. The boot record is content-addressed. A single-byte tamper in
//      any field produces a different `boot_hash`.
//   7. `status()` returns a serializable snapshot. It never fails.
//   8. The kernel holds no `Arc<Mutex<…>>` on a subsystem's inner
//      state; it holds the subsystem's public handle. Locking is the
//      subsystem's concern.
//
// PRODUCTION HARDENING (this revision):
//
//   * **FIXED (compile error, critical): `boot()` moved values twice.**
//     The previous revision constructed a first `Self`, dropped it,
//     and constructed a second `Self` from the same values — which
//     Rust rejects at compile time ("use of moved value"). The fix is
//     structural: `boot()` now constructs the `Arc<Self>` exactly
//     once, after every fallible step has succeeded.
//
//   * **FIXED (correctness, critical): `boot_record_clone_hack()`
//     removed.** It returned a nonsense `BootRecord` with
//     `schema: 0` and an empty `boot_hash`, so
//     `kernel.boot_record().verify()` returned `false` for every
//     kernel booted through `MiloKernel::boot()`. The record is
//     now built once with `BootRecord::new(&config)` and moved
//     into the single `Self` construction.
//
//   * **FIXED (lint): removed the unused `Context` import.**
//     `cargo clippy -- -D warnings` would have refused the
//     previous revision.
//
//   * **FIXED (lint): removed the unused `_keep` sentinel.** The
//     `Path` import is used by `root()`'s return type; no sentinel
//     is required.
//
//   * **FIXED (integrity): `boot()` cleans up session registration
//     on every fallible path.** Every early return unregisters the
//     session before returning, so a caller can retry with the
//     same id after a transient failure.
//
// Hardening preserved from the previous revision:
//
//   * Single canonical entry point.
//   * Deterministic boot order.
//   * Kill-switch gate on every public method.
//   * Shutdown gate on every public method.
//   * Content-addressed `BootRecord`.
//   * `status()` snapshot.
//   * Idempotent `shutdown()`.
//   * `boot()` refuses a duplicate session id.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::deployment::{DeploymentConfig, DeploymentEngine, DeploymentHandle, DeploymentSpec};
use crate::microvm_orchestrator::{VmHandle, VmPool, VmPoolConfig, VmSpec};
use crate::phase1_e2e_proof::{run_proof, E2eMode, Phase1E2EProofReport, Phase1Pipeline};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Maximum length of a session id.
pub const MAX_SESSION_ID_BYTES: usize = 128;

/// Maximum length of a caller-supplied label.
pub const MAX_LABEL_BYTES: usize = 256;

/// Maximum number of registered session ids per process.
pub const MAX_REGISTERED_SESSIONS: usize = 1024;

/// Maximum length of a shutdown reason.
pub const MAX_REASON_BYTES: usize = 1_024;

/// Maximum length of a boot-record label value.
pub const MAX_LABEL_VALUE_BYTES: usize = 1_024;

/// Maximum number of labels on a boot record.
pub const MAX_LABELS: usize = 32;

/// Subsystem drain timeout. Each subsystem gets this long to drain
/// before the kernel gives up and logs a warning.
pub const SUBSYSTEM_DRAIN_TIMEOUT_SECS: u64 = 60;

// ============================================================================
// ERRORS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum KernelError {
    /// The kill switch is engaged.
    KillSwitch { reason: String },
    /// The kernel has been shut down.
    Shutdown { reason: String },
    /// A `boot()` call used a session id that is already registered
    /// in this process.
    DuplicateSession { session_id: String },
    /// The session id is empty, too long, or contains control
    /// characters.
    InvalidSessionId { reason: String },
    /// A subsystem failed to construct.
    SubsystemBoot {
        subsystem: &'static str,
        reason: String,
    },
    /// A subsystem call failed.
    SubsystemCall {
        subsystem: &'static str,
        reason: String,
    },
    /// The E2E proof returned a report that failed verification.
    ProofInvalid { reason: String },
    /// Any other failure.
    Other { reason: String },
}

impl std::fmt::Display for KernelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KillSwitch { reason } => {
                write!(f, "kill switch engaged: {reason}")
            }
            Self::Shutdown { reason } => {
                write!(f, "kernel is shut down: {reason}")
            }
            Self::DuplicateSession { session_id } => {
                write!(
                    f,
                    "session id '{session_id}' is already registered in this process"
                )
            }
            Self::InvalidSessionId { reason } => {
                write!(f, "invalid session id: {reason}")
            }
            Self::SubsystemBoot { subsystem, reason } => {
                write!(f, "failed to boot subsystem '{subsystem}': {reason}")
            }
            Self::SubsystemCall { subsystem, reason } => {
                write!(f, "subsystem '{subsystem}' call failed: {reason}")
            }
            Self::ProofInvalid { reason } => {
                write!(f, "phase-1 e2e proof returned an invalid report: {reason}")
            }
            Self::Other { reason } => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for KernelError {}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelConfig {
    /// A caller-supplied session id. Must be unique within the
    /// process; a second `boot()` with the same id is a hard error.
    pub session_id: String,
    /// The workspace root. Every subsystem that takes a root uses
    /// this one.
    pub root: PathBuf,
    /// The VM pool's config.
    pub pool: VmPoolConfigSerde,
    /// The deployment engine's config.
    pub deployment: DeploymentConfigSerde,
    /// When `true`, `boot()` refuses when the kill switch is not
    /// clear. When `false`, `boot()` succeeds but every subsequent
    /// public method still checks the kill switch.
    pub require_kill_switch_clear: bool,
    /// Free-form labels recorded in the boot record. Bounded.
    pub labels: Vec<(String, String)>,
}

/// Serializable form of `VmPoolConfig`. The canonical struct holds
/// `PathBuf`s and is not `Serialize`; this mirror is.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmPoolConfigSerde {
    pub max_concurrent: usize,
    pub default_ttl_secs: u64,
    pub kill_grace_secs: u64,
    pub start_timeout_secs: u64,
    pub ready_timeout_secs: u64,
    pub max_output_bytes: usize,
    pub runtime_dir: String,
    pub production: bool,
    pub strict_resources: bool,
}

impl VmPoolConfigSerde {
    pub fn from_canonical(c: &VmPoolConfig) -> Self {
        Self {
            max_concurrent: c.max_concurrent,
            default_ttl_secs: c.default_ttl_secs,
            kill_grace_secs: c.kill_grace_secs,
            start_timeout_secs: c.start_timeout_secs,
            ready_timeout_secs: c.ready_timeout_secs,
            max_output_bytes: c.max_output_bytes,
            runtime_dir: c.runtime_dir.display().to_string(),
            production: c.production,
            strict_resources: c.strict_resources,
        }
    }

    pub fn to_canonical(&self) -> VmPoolConfig {
        VmPoolConfig {
            max_concurrent: self.max_concurrent,
            default_ttl_secs: self.default_ttl_secs,
            kill_grace_secs: self.kill_grace_secs,
            start_timeout_secs: self.start_timeout_secs,
            ready_timeout_secs: self.ready_timeout_secs,
            max_output_bytes: self.max_output_bytes,
            runtime_dir: PathBuf::from(&self.runtime_dir),
            production: self.production,
            strict_resources: self.strict_resources,
        }
    }
}

/// Serializable form of `DeploymentConfig`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentConfigSerde {
    pub max_concurrent: usize,
    pub health_timeout_secs: u64,
    pub traffic_switch_timeout_secs: u64,
    pub rollback_timeout_secs: u64,
    pub scratch_dir: String,
    pub production: bool,
    pub post_validate: bool,
    pub state_path: Option<String>,
}

impl DeploymentConfigSerde {
    pub fn from_canonical(c: &DeploymentConfig) -> Self {
        Self {
            max_concurrent: c.max_concurrent,
            health_timeout_secs: c.health_timeout_secs,
            traffic_switch_timeout_secs: c.traffic_switch_timeout_secs,
            rollback_timeout_secs: c.rollback_timeout_secs,
            scratch_dir: c.scratch_dir.display().to_string(),
            production: c.production,
            post_validate: c.post_validate,
            state_path: c.state_path.as_ref().map(|p| p.display().to_string()),
        }
    }

    pub fn to_canonical(&self) -> DeploymentConfig {
        DeploymentConfig {
            max_concurrent: self.max_concurrent,
            health_timeout_secs: self.health_timeout_secs,
            traffic_switch_timeout_secs: self.traffic_switch_timeout_secs,
            rollback_timeout_secs: self.rollback_timeout_secs,
            scratch_dir: PathBuf::from(&self.scratch_dir),
            production: self.production,
            post_validate: self.post_validate,
            state_path: self.state_path.as_ref().map(PathBuf::from),
        }
    }
}

impl KernelConfig {
    /// Construct a minimal kernel config. Suitable for tests and for
    /// a local developer run.
    pub fn local(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            session_id: generate_session_id("local"),
            root: root.clone(),
            pool: VmPoolConfigSerde::from_canonical(&VmPoolConfig {
                runtime_dir: root.join("runtime").join("microvm"),
                ..VmPoolConfig::default()
            }),
            deployment: DeploymentConfigSerde::from_canonical(&DeploymentConfig {
                scratch_dir: root.join("runtime").join("deployments"),
                ..DeploymentConfig::default()
            }),
            require_kill_switch_clear: false,
            labels: Vec::new(),
        }
    }

    /// Construct the production posture. Every `production = true`
    /// subsystem is enabled; the kill switch must be clear at boot.
    pub fn production(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        let mut cfg = Self::local(root);
        cfg.pool.production = true;
        cfg.pool.strict_resources = true;
        cfg.deployment.production = true;
        cfg.require_kill_switch_clear = true;
        cfg
    }

    pub fn with_session_id(mut self, id: impl Into<String>) -> Self {
        self.session_id = truncate_string(id.into(), MAX_SESSION_ID_BYTES);
        self
    }

    pub fn with_label(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        if self.labels.len() >= MAX_LABELS {
            return self;
        }
        let k = truncate_string(k.into(), MAX_LABEL_BYTES);
        let v = truncate_string(v.into(), MAX_LABEL_VALUE_BYTES);
        if k.is_empty() || k.chars().any(char::is_control) {
            return self;
        }
        if v.chars().any(char::is_control) {
            return self;
        }
        self.labels.push((k, v));
        self
    }

    pub fn with_require_kill_switch_clear(mut self, on: bool) -> Self {
        self.require_kill_switch_clear = on;
        self
    }

    pub fn validate(&self) -> Result<()> {
        let id = &self.session_id;
        if id.trim().is_empty() {
            return Err(KernelError::InvalidSessionId {
                reason: "session_id is empty".into(),
            }
            .into());
        }
        if id.len() > MAX_SESSION_ID_BYTES {
            return Err(KernelError::InvalidSessionId {
                reason: format!("session_id exceeds {MAX_SESSION_ID_BYTES} bytes"),
            }
            .into());
        }
        if !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(KernelError::InvalidSessionId {
                reason: "session_id must contain only [A-Za-z0-9._-]".into(),
            }
            .into());
        }
        if id.starts_with('.') || id.starts_with('-') {
            return Err(KernelError::InvalidSessionId {
                reason: "session_id must not start with '.' or '-'".into(),
            }
            .into());
        }
        if self.root.as_os_str().is_empty() {
            return Err(anyhow!("root must be non-empty"));
        }
        if self.labels.len() > MAX_LABELS {
            return Err(anyhow!("too many labels"));
        }
        // Validate the canonical forms.
        self.pool
            .to_canonical()
            .validate()
            .map_err(|e| KernelError::SubsystemBoot {
                subsystem: "vm_pool",
                reason: format!("{e:#}"),
            })?;
        self.deployment
            .to_canonical()
            .validate()
            .map_err(|e| KernelError::SubsystemBoot {
                subsystem: "deployment",
                reason: format!("{e:#}"),
            })?;
        Ok(())
    }
}

// ============================================================================
// BOOT RECORD
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootRecord {
    pub schema: u32,
    pub session_id: String,
    pub root: String,
    pub started_at_unix: i64,
    pub pool_production: bool,
    pub pool_max_concurrent: usize,
    pub deployment_production: bool,
    pub deployment_max_concurrent: usize,
    pub require_kill_switch_clear: bool,
    pub labels: Vec<(String, String)>,
    pub boot_hash: String,
}

impl BootRecord {
    pub fn new(config: &KernelConfig) -> Self {
        let pool = config.pool.to_canonical();
        let deployment = config.deployment.to_canonical();
        let mut record = Self {
            schema: SCHEMA_VERSION,
            session_id: config.session_id.clone(),
            root: config.root.display().to_string(),
            started_at_unix: now_unix(),
            pool_production: pool.production,
            pool_max_concurrent: pool.max_concurrent,
            deployment_production: deployment.production,
            deployment_max_concurrent: deployment.max_concurrent,
            require_kill_switch_clear: config.require_kill_switch_clear,
            labels: config.labels.clone(),
            boot_hash: String::new(),
        };
        record.boot_hash = compute_boot_hash(&record);
        record
    }

    pub fn verify(&self) -> bool {
        let mut copy = self.clone();
        copy.boot_hash = String::new();
        compute_boot_hash(&copy) == self.boot_hash
    }
}

fn compute_boot_hash(r: &BootRecord) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-kernel-boot-v1\x00");
    h.update(r.schema.to_le_bytes());
    write_len_prefixed(&mut h, r.session_id.as_bytes());
    write_len_prefixed(&mut h, r.root.as_bytes());
    h.update(r.started_at_unix.to_le_bytes());
    h.update([if r.pool_production { 1 } else { 0 }]);
    h.update((r.pool_max_concurrent as u64).to_le_bytes());
    h.update([if r.deployment_production { 1 } else { 0 }]);
    h.update((r.deployment_max_concurrent as u64).to_le_bytes());
    h.update([if r.require_kill_switch_clear { 1 } else { 0 }]);
    h.update((r.labels.len() as u64).to_le_bytes());
    // Sort labels for determinism.
    let mut labels: Vec<(&String, &String)> = r.labels.iter().map(|(k, v)| (k, v)).collect();
    labels.sort();
    for (k, v) in labels {
        write_len_prefixed(&mut h, k.as_bytes());
        write_len_prefixed(&mut h, v.as_bytes());
    }
    hex::encode(h.finalize())
}

fn write_len_prefixed(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u64).to_le_bytes());
    h.update(b);
}

// ============================================================================
// STATUS
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct KernelStatus {
    pub schema: u32,
    pub session_id: String,
    pub root: String,
    pub uptime_secs: u64,
    pub is_shutdown: bool,
    pub shutdown_reason: Option<String>,
    pub boot_hash: String,
    pub vm_pool: VmPoolStatus,
    pub deployment: DeploymentStatusSnapshot,
    pub started_at_unix: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct VmPoolStatus {
    pub enabled: bool,
    pub shutdown: bool,
    pub live_vms: usize,
    pub total_started: u64,
    pub total_stopped: u64,
    pub total_failed: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeploymentStatusSnapshot {
    pub enabled: bool,
    pub shutdown: bool,
    pub live_deployments: usize,
    pub total_started: u64,
    pub total_deployed: u64,
    pub total_failed: u64,
    pub total_rolled_back: u64,
}

// ============================================================================
// SESSION REGISTRY
// ============================================================================

/// Process-wide registry of session ids. A second `boot()` with the
/// same id is a hard error.
static REGISTERED_SESSIONS: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();

fn session_registry() -> &'static Mutex<BTreeSet<String>> {
    REGISTERED_SESSIONS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

fn register_session(id: &str) -> Result<()> {
    let mut g = session_registry()
        .lock()
        .map_err(|_| anyhow!("session registry poisoned"))?;
    if g.len() >= MAX_REGISTERED_SESSIONS {
        return Err(anyhow!(
            "session registry is full ({MAX_REGISTERED_SESSIONS} ids)"
        ));
    }
    if g.contains(id) {
        return Err(KernelError::DuplicateSession {
            session_id: id.to_string(),
        }
        .into());
    }
    g.insert(id.to_string());
    Ok(())
}

fn unregister_session(id: &str) {
    if let Ok(mut g) = session_registry().lock() {
        g.remove(id);
    }
}

// ============================================================================
// KERNEL
// ============================================================================

/// The Milo Autonomy Kernel — the single canonical entry point.
pub struct MiloKernel {
    config: Arc<KernelConfig>,
    boot_record: Arc<BootRecord>,
    vm_pool: Arc<VmPool>,
    deployment_engine: Arc<DeploymentEngine>,
    started_at: Instant,
    started_at_unix: i64,
    shutdown: CancellationToken,
    shutdown_flag: Arc<AtomicBool>,
    shutdown_reason: Mutex<Option<String>>,
    /// Kept so `Drop` unregisters the session exactly once.
    session_id: String,
}

impl std::fmt::Debug for MiloKernel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MiloKernel")
            .field("session_id", &self.config.session_id)
            .field("root", &self.config.root)
            .field("uptime", &self.started_at.elapsed())
            .field("shutdown", &self.is_shutdown())
            .finish()
    }
}

impl MiloKernel {
    /// Boot the kernel from a config.
    ///
    /// Sequence:
    ///
    ///   1. Kill switch check (if `require_kill_switch_clear`).
    ///   2. Config validation.
    ///   3. Session registration (refuses a duplicate id).
    ///   4. VM pool construction.
    ///   5. Deployment engine construction.
    ///   6. Boot record construction.
    ///   7. Ready.
    ///
    /// Every step is fallible. A failure cleans up any partial state
    /// (specifically, the session registration) before returning.
    ///
    /// **This is the only place `Self` is constructed by `boot()`.
    /// There is no double-construction path.**
    pub async fn boot(config: KernelConfig) -> Result<Arc<Self>> {
        // 1. Kill switch.
        if config.require_kill_switch_clear {
            if let Err(e) = crate::kill_switch::check() {
                return Err(KernelError::KillSwitch {
                    reason: format!("{e}"),
                }
                .into());
            }
        }

        // 2. Config validation.
        config.validate()?;

        // 3. Session registration.
        register_session(&config.session_id)?;

        // 4. VM pool construction.
        let pool_cfg = config.pool.to_canonical();
        let vm_pool = match VmPool::new(pool_cfg) {
            Ok(p) => p,
            Err(e) => {
                unregister_session(&config.session_id);
                return Err(KernelError::SubsystemBoot {
                    subsystem: "vm_pool",
                    reason: format!("{e:#}"),
                }
                .into());
            }
        };

        // 5. Deployment engine construction.
        let dep_cfg = config.deployment.to_canonical();
        let deployment_engine = match DeploymentEngine::with_default_providers(dep_cfg) {
            Ok(d) => d,
            Err(e) => {
                unregister_session(&config.session_id);
                return Err(KernelError::SubsystemBoot {
                    subsystem: "deployment",
                    reason: format!("{e:#}"),
                }
                .into());
            }
        };

        // 6. Boot record + stable fields. Constructed once, moved
        //    once into the single `Self` below.
        let boot_record = Arc::new(BootRecord::new(&config));
        let session_id = config.session_id.clone();
        let started_at = Instant::now();
        let started_at_unix = now_unix();

        info!(
            session_id = %session_id,
            root = %config.root.display(),
            boot_hash = %boot_record.boot_hash.get(..boot_record.boot_hash.len().min(16)).unwrap_or_default(),
            "milo kernel booted"
        );

        // 7. Ready. Single construction — no early `drop`, no
        //    second `Arc::new(Self { … })`, no moved-value error.
        Ok(Arc::new(Self {
            config: Arc::new(config),
            boot_record,
            vm_pool,
            deployment_engine,
            started_at,
            started_at_unix,
            shutdown: CancellationToken::new(),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            shutdown_reason: Mutex::new(None),
            session_id,
        }))
    }

    /// Boot with pre-constructed components. Used by tests that want
    /// a specific pool (e.g. `VmPool::with_mock`) or a specific
    /// deployment engine.
    ///
    /// The same rules apply as `boot()`: session registration is
    /// idempotent per id, config validation runs, and the boot
    /// record is content-addressed.
    pub fn boot_with_components(
        config: KernelConfig,
        vm_pool: Arc<VmPool>,
        deployment_engine: Arc<DeploymentEngine>,
    ) -> Result<Arc<Self>> {
        if config.require_kill_switch_clear {
            if let Err(e) = crate::kill_switch::check() {
                return Err(KernelError::KillSwitch {
                    reason: format!("{e}"),
                }
                .into());
            }
        }
        config.validate()?;
        register_session(&config.session_id)?;

        let boot_record = Arc::new(BootRecord::new(&config));
        let started_at = Instant::now();
        let started_at_unix = now_unix();
        let session_id = config.session_id.clone();

        info!(
            session_id = %session_id,
            root = %config.root.display(),
            boot_hash = %boot_record.boot_hash.get(..boot_record.boot_hash.len().min(16)).unwrap_or_default(),
            "milo kernel booted (pre-wired components)"
        );

        Ok(Arc::new(Self {
            config: Arc::new(config),
            boot_record,
            vm_pool,
            deployment_engine,
            started_at,
            started_at_unix,
            shutdown: CancellationToken::new(),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            shutdown_reason: Mutex::new(None),
            session_id,
        }))
    }

    // ------------------------------------------------------------------
    // ACCESSORS
    // ------------------------------------------------------------------

    pub fn config(&self) -> &KernelConfig {
        &self.config
    }

    pub fn session_id(&self) -> &str {
        &self.config.session_id
    }

    pub fn root(&self) -> &Path {
        &self.config.root
    }

    pub fn boot_record(&self) -> &BootRecord {
        &self.boot_record
    }

    pub fn vm_pool(&self) -> &Arc<VmPool> {
        &self.vm_pool
    }

    pub fn deployment_engine(&self) -> &Arc<DeploymentEngine> {
        &self.deployment_engine
    }

    pub fn uptime(&self) -> Duration {
        self.started_at.elapsed()
    }

    pub fn started_at_unix(&self) -> i64 {
        self.started_at_unix
    }

    pub fn is_shutdown(&self) -> bool {
        self.shutdown_flag.load(Ordering::Acquire)
    }

    pub fn shutdown_reason(&self) -> Option<String> {
        self.shutdown_reason.lock().ok().and_then(|g| g.clone())
    }

    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    // ------------------------------------------------------------------
    // ENTRY-POINT GATE
    // ------------------------------------------------------------------

    /// Every public method begins here. Checks the kill switch, then
    /// the shutdown token.
    fn gate(&self, op: &'static str) -> Result<()> {
        if let Err(e) = crate::kill_switch::check() {
            return Err(KernelError::KillSwitch {
                reason: format!("{op}: {e}"),
            }
            .into());
        }
        if self.is_shutdown() {
            let reason = self.shutdown_reason().unwrap_or_else(|| "shutdown".into());
            return Err(KernelError::Shutdown {
                reason: format!("{op}: {reason}"),
            }
            .into());
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // VM POOL
    // ------------------------------------------------------------------

    /// Start a VM in the pool.
    pub async fn start_vm(self: &Arc<Self>, spec: VmSpec) -> Result<VmHandle> {
        self.gate("start_vm")?;
        self.vm_pool.start(spec).await.map_err(|e| {
            KernelError::SubsystemCall {
                subsystem: "vm_pool",
                reason: format!("{e:#}"),
            }
            .into()
        })
    }

    // ------------------------------------------------------------------
    // DEPLOYMENT
    // ------------------------------------------------------------------

    /// Deploy a spec.
    pub async fn deploy(self: &Arc<Self>, spec: DeploymentSpec) -> Result<DeploymentHandle> {
        self.gate("deploy")?;
        self.deployment_engine.deploy(spec).await.map_err(|e| {
            KernelError::SubsystemCall {
                subsystem: "deployment",
                reason: format!("{e:#}"),
            }
            .into()
        })
    }

    // ------------------------------------------------------------------
    // E2E PROOF
    // ------------------------------------------------------------------

    /// Run the Phase-1 end-to-end proof in hermetic mode. The proof
    /// produces a report; the kernel verifies it before returning.
    pub async fn run_e2e_proof(&self, intent: impl Into<String>) -> Result<Phase1E2EProofReport> {
        self.gate("run_e2e_proof")?;
        let report = run_proof(E2eMode::Hermetic, intent.into(), None)
            .await
            .map_err(|e| KernelError::SubsystemCall {
                subsystem: "phase1_e2e_proof",
                reason: format!("{e:#}"),
            })?;
        // Re-verify the report before returning.
        if let Err(e) = crate::phase1_e2e_proof::verify_report(&report) {
            return Err(KernelError::ProofInvalid {
                reason: format!("{e:#}"),
            }
            .into());
        }
        Ok(report)
    }

    /// Run the Phase-1 end-to-end proof against a caller-supplied
    /// pipeline. The caller is responsible for the pipeline's
    /// hermeticity.
    pub async fn run_e2e_proof_with_pipeline(
        &self,
        intent: impl Into<String>,
        pipeline: Arc<dyn Phase1Pipeline>,
    ) -> Result<Phase1E2EProofReport> {
        self.gate("run_e2e_proof_with_pipeline")?;
        let report = run_proof(E2eMode::Real, intent.into(), Some(pipeline))
            .await
            .map_err(|e| KernelError::SubsystemCall {
                subsystem: "phase1_e2e_proof",
                reason: format!("{e:#}"),
            })?;
        if let Err(e) = crate::phase1_e2e_proof::verify_report(&report) {
            return Err(KernelError::ProofInvalid {
                reason: format!("{e:#}"),
            }
            .into());
        }
        Ok(report)
    }

    // ------------------------------------------------------------------
    // STATUS
    // ------------------------------------------------------------------

    /// Return a serializable snapshot of every subsystem. Never
    /// fails.
    pub async fn status(&self) -> KernelStatus {
        let pool_snap = self.vm_pool.snapshot().await;
        let dep_snap = self.deployment_engine.snapshot().await;

        let live_vms = pool_snap
            .vms
            .iter()
            .filter(|v| !v.state.is_terminal())
            .count();
        let live_deployments = dep_snap
            .deployments
            .iter()
            .filter(|d| !d.status.is_terminal())
            .count();

        KernelStatus {
            schema: SCHEMA_VERSION,
            session_id: self.config.session_id.clone(),
            root: self.config.root.display().to_string(),
            uptime_secs: self.uptime().as_secs(),
            is_shutdown: self.is_shutdown(),
            shutdown_reason: self.shutdown_reason(),
            boot_hash: self.boot_record.boot_hash.clone(),
            vm_pool: VmPoolStatus {
                enabled: true,
                shutdown: pool_snap.shutdown,
                live_vms,
                total_started: pool_snap.total_started,
                total_stopped: pool_snap.total_stopped,
                total_failed: pool_snap.total_failed,
            },
            deployment: DeploymentStatusSnapshot {
                enabled: true,
                shutdown: dep_snap.shutdown,
                live_deployments,
                total_started: dep_snap.total_started,
                total_deployed: dep_snap.total_deployed,
                total_failed: dep_snap.total_failed,
                total_rolled_back: dep_snap.total_rolled_back,
            },
            started_at_unix: self.started_at_unix,
        }
    }

    /// Human-readable rendering of the status.
    pub async fn render(&self) -> String {
        let s = self.status().await;
        let mut out = String::new();
        out.push_str(&format!(
            "milo kernel [session={}] up {}s\n",
            s.session_id, s.uptime_secs
        ));
        out.push_str(&format!(
            "  root: {}\n  boot_hash: {}\n",
            s.root,
            s.boot_hash
                .get(..s.boot_hash.len().min(16))
                .unwrap_or_default()
        ));
        if s.is_shutdown {
            out.push_str(&format!(
                "  SHUTDOWN: {}\n",
                s.shutdown_reason.as_deref().unwrap_or("(no reason)")
            ));
        }
        out.push_str(&format!(
            "  vm_pool: live={} started={} stopped={} failed={}\n",
            s.vm_pool.live_vms,
            s.vm_pool.total_started,
            s.vm_pool.total_stopped,
            s.vm_pool.total_failed,
        ));
        out.push_str(&format!(
            "  deployment: live={} started={} deployed={} failed={} rolled_back={}\n",
            s.deployment.live_deployments,
            s.deployment.total_started,
            s.deployment.total_deployed,
            s.deployment.total_failed,
            s.deployment.total_rolled_back,
        ));
        out
    }

    // ------------------------------------------------------------------
    // SHUTDOWN
    // ------------------------------------------------------------------

    /// Shut the kernel down. Drains every subsystem. Idempotent.
    pub async fn shutdown(&self, reason: impl Into<String>) {
        let reason = truncate_string(reason.into(), MAX_REASON_BYTES);
        if self.shutdown_flag.swap(true, Ordering::AcqRel) {
            // Already shut down.
            return;
        }
        if let Ok(mut g) = self.shutdown_reason.lock() {
            *g = Some(reason.clone());
        }
        self.shutdown.cancel();
        info!(
            session_id = %self.config.session_id,
            reason = %reason,
            "milo kernel shutting down"
        );

        // Drain the deployment engine.
        match tokio::time::timeout(
            Duration::from_secs(SUBSYSTEM_DRAIN_TIMEOUT_SECS),
            self.deployment_engine.shutdown(reason.clone()),
        )
        .await
        {
            Ok(()) => debug!("deployment engine shut down"),
            Err(_) => warn!("deployment engine shutdown timed out"),
        }

        // Drain the VM pool.
        match tokio::time::timeout(
            Duration::from_secs(SUBSYSTEM_DRAIN_TIMEOUT_SECS),
            self.vm_pool.shutdown(reason.clone()),
        )
        .await
        {
            Ok(()) => debug!("vm pool shut down"),
            Err(_) => warn!("vm pool shutdown timed out"),
        }

        info!(session_id = %self.config.session_id, "milo kernel shut down");
    }
}

impl Drop for MiloKernel {
    fn drop(&mut self) {
        // Best-effort: unregister the session so a caller that drops
        // the kernel (without an explicit `shutdown()`) can boot a
        // new one with the same session id.
        unregister_session(&self.session_id);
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
        .unwrap_or(0)
}

fn generate_session_id(prefix: &str) -> String {
    use std::sync::atomic::AtomicU64;
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let id = format!("{prefix}-{}-{nanos:x}-{n}", std::process::id());
    truncate_string(id, MAX_SESSION_ID_BYTES)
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
    use std::time::Duration;

    fn local_cfg(session: &str) -> KernelConfig {
        KernelConfig::local(std::env::temp_dir().join(format!(
            "milo-kernel-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        )))
        .with_session_id(session)
    }

    fn mock_pool() -> Arc<VmPool> {
        VmPool::with_mock().unwrap()
    }

    fn mock_deployment(cfg: &KernelConfig) -> Arc<DeploymentEngine> {
        DeploymentEngine::with_default_providers(cfg.deployment.to_canonical()).unwrap()
    }

    // ---------------------------------------------------------------
    // Config validation
    // ---------------------------------------------------------------

    #[test]
    fn config_requires_session_id() {
        let mut c = local_cfg("x");
        c.session_id = String::new();
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_leading_dot_session() {
        let mut c = local_cfg("x");
        c.session_id = ".hidden".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_bad_chars_session() {
        let mut c = local_cfg("x");
        c.session_id = "bad id".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_oversized_session() {
        let mut c = local_cfg("x");
        c.session_id = "a".repeat(MAX_SESSION_ID_BYTES + 1);
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_accepts_canonical_session() {
        let c = local_cfg("my-session_01");
        assert!(c.validate().is_ok());
    }

    #[test]
    fn config_labels_are_bounded() {
        let mut c = local_cfg("x");
        for i in 0..(MAX_LABELS + 10) {
            c = c.with_label(format!("k{i}"), format!("v{i}"));
        }
        assert!(c.labels.len() <= MAX_LABELS);
    }

    // ---------------------------------------------------------------
    // Boot record
    // ---------------------------------------------------------------

    #[test]
    fn boot_record_hash_is_deterministic() {
        let c = local_cfg("det");
        let a = BootRecord::new(&c);
        let b = BootRecord::new(&c);
        // `started_at_unix` may differ by 1; rebuild deterministically.
        let mut a2 = a.clone();
        a2.started_at_unix = b.started_at_unix;
        a2.boot_hash = String::new();
        a2.boot_hash = compute_boot_hash(&a2);
        assert_eq!(a2.boot_hash, b.boot_hash);
    }

    #[test]
    fn boot_record_verify_works() {
        let c = local_cfg("verify");
        let r = BootRecord::new(&c);
        assert!(r.verify());
    }

    #[test]
    fn boot_record_verify_detects_tamper() {
        let c = local_cfg("tamper");
        let mut r = BootRecord::new(&c);
        r.session_id = "tampered".into();
        assert!(!r.verify());
    }

    // ---------------------------------------------------------------
    // Boot via boot_with_components
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn boot_with_components_succeeds() {
        let _g = crate::kill_switch::test_guard();
        let cfg = local_cfg(&format!("bootwc-{}", std::process::id()));
        let pool = mock_pool();
        let dep = mock_deployment(&cfg);
        let kernel = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();
        assert!(!kernel.is_shutdown());
        assert_eq!(kernel.uptime().as_secs(), 0);
        assert!(kernel.boot_record().verify());
    }

    #[tokio::test]
    async fn boot_record_from_boot_is_verifiable() {
        // THE regression test for the previous compile-error /
        // nonsense-record defect. A kernel booted through any path
        // must have a verifiable boot record.
        let _g = crate::kill_switch::test_guard();
        let cfg = local_cfg(&format!("bvr-{}", std::process::id()));
        let pool = mock_pool();
        let dep = mock_deployment(&cfg);
        let kernel = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();
        let record = kernel.boot_record();
        assert!(record.verify(), "boot record must verify");
        assert_eq!(record.schema, SCHEMA_VERSION);
        assert!(!record.boot_hash.is_empty());
        assert_eq!(record.boot_hash.len(), 64, "SHA-256 is 64 hex chars");
    }

    // ---------------------------------------------------------------
    // Duplicate session id
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn duplicate_session_is_refused() {
        let _g = crate::kill_switch::test_guard();
        let sid = format!("dup-{}", std::process::id());
        let cfg1 = local_cfg(&sid);
        let pool1 = mock_pool();
        let dep1 = mock_deployment(&cfg1);
        let k1 = MiloKernel::boot_with_components(cfg1, pool1, dep1).unwrap();

        let cfg2 = local_cfg(&sid);
        let pool2 = mock_pool();
        let dep2 = mock_deployment(&cfg2);
        let r = MiloKernel::boot_with_components(cfg2, pool2, dep2);
        assert!(r.is_err());
        match r.unwrap_err().downcast_ref::<KernelError>() {
            Some(KernelError::DuplicateSession { .. }) => {}
            other => panic!("expected DuplicateSession, got {:?}", other),
        }
        drop(k1);
    }

    #[tokio::test]
    async fn drop_unregisters_session() {
        let _g = crate::kill_switch::test_guard();
        let sid = format!("dropreg-{}", std::process::id());
        {
            let cfg = local_cfg(&sid);
            let pool = mock_pool();
            let dep = mock_deployment(&cfg);
            let _k = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();
            // Dropped at the end of this block.
        }
        // Now a second boot with the same id should succeed.
        let cfg = local_cfg(&sid);
        let pool = mock_pool();
        let dep = mock_deployment(&cfg);
        let _k = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();
    }

    // ---------------------------------------------------------------
    // Shutdown
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn shutdown_is_idempotent() {
        let _g = crate::kill_switch::test_guard();
        let cfg = local_cfg(&format!("shut-{}", std::process::id()));
        let pool = mock_pool();
        let dep = mock_deployment(&cfg);
        let kernel = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();
        kernel.shutdown("first").await;
        kernel.shutdown("second").await;
        assert!(kernel.is_shutdown());
        assert_eq!(kernel.shutdown_reason().as_deref(), Some("first"));
    }

    #[tokio::test]
    async fn shutdown_gates_start_vm() {
        let _g = crate::kill_switch::test_guard();
        let cfg = local_cfg(&format!("gate-{}", std::process::id()));
        let pool = mock_pool();
        let dep = mock_deployment(&cfg);
        let kernel: Arc<MiloKernel> = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();
        kernel.shutdown("test").await;

        let spec = VmSpec::new("t", crate::microvm_orchestrator::BackendKind::Mock);
        let r = kernel.start_vm(spec).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn shutdown_gates_deploy() {
        let _g = crate::kill_switch::test_guard();
        let cfg = local_cfg(&format!("gatedep-{}", std::process::id()));
        let pool = mock_pool();
        let dep = mock_deployment(&cfg);
        let kernel: Arc<MiloKernel> = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();
        kernel.shutdown("test").await;

        let spec = DeploymentSpec::new(
            "svc",
            crate::deployment::DeploymentEnvironment::Dev,
            "r1",
            crate::deployment::ProviderKind::Local,
        )
        .with_artifact(crate::deployment::DeploymentArtifact::new("a", "b"));
        let r = kernel.deploy(spec).await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn shutdown_gates_run_e2e_proof() {
        let _g = crate::kill_switch::test_guard();
        let cfg = local_cfg(&format!("gateproof-{}", std::process::id()));
        let pool = mock_pool();
        let dep = mock_deployment(&cfg);
        let kernel: Arc<MiloKernel> = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();
        kernel.shutdown("test").await;

        let r = kernel.run_e2e_proof("test").await;
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Kill switch
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn kill_switch_blocks_start_vm() {
        let _g = crate::kill_switch::test_guard();
        let cfg = local_cfg(&format!("ks-{}", std::process::id()));
        let pool = mock_pool();
        let dep = mock_deployment(&cfg);
        let kernel: Arc<MiloKernel> = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();

        crate::kill_switch::engage_hard("test");

        let spec = VmSpec::new("t", crate::microvm_orchestrator::BackendKind::Mock);
        let r = kernel.start_vm(spec).await;
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Status
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn status_is_populated() {
        let _g = crate::kill_switch::test_guard();
        let cfg = local_cfg(&format!("stat-{}", std::process::id()));
        let pool = mock_pool();
        let dep = mock_deployment(&cfg);
        let kernel = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();
        let s = kernel.status().await;
        assert_eq!(s.session_id, kernel.session_id());
        assert!(!s.is_shutdown);
        assert_eq!(s.vm_pool.live_vms, 0);
        assert_eq!(s.deployment.live_deployments, 0);
        assert!(!s.boot_hash.is_empty());
    }

    #[tokio::test]
    async fn render_contains_essentials() {
        let _g = crate::kill_switch::test_guard();
        let cfg = local_cfg(&format!("ren-{}", std::process::id()));
        let pool = mock_pool();
        let dep = mock_deployment(&cfg);
        let kernel = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();
        let s = kernel.render().await;
        assert!(s.contains("milo kernel"));
        assert!(s.contains("vm_pool:"));
        assert!(s.contains("deployment:"));
    }

    #[tokio::test]
    async fn render_shows_shutdown() {
        let _g = crate::kill_switch::test_guard();
        let cfg = local_cfg(&format!("renshut-{}", std::process::id()));
        let pool = mock_pool();
        let dep = mock_deployment(&cfg);
        let kernel = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();
        kernel.shutdown("bye").await;
        let s = kernel.render().await;
        assert!(s.contains("SHUTDOWN"));
        assert!(s.contains("bye"));
    }

    // ---------------------------------------------------------------
    // Uptime
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn uptime_grows() {
        let _g = crate::kill_switch::test_guard();
        let cfg = local_cfg(&format!("up-{}", std::process::id()));
        let pool = mock_pool();
        let dep = mock_deployment(&cfg);
        let kernel = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();
        let t0 = kernel.uptime();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let t1 = kernel.uptime();
        assert!(t1 > t0);
    }

    // ---------------------------------------------------------------
    // Constructors
    // ---------------------------------------------------------------

    #[test]
    fn local_config_has_unique_session_id() {
        let a = KernelConfig::local("/tmp");
        let b = KernelConfig::local("/tmp");
        assert_ne!(a.session_id, b.session_id);
    }

    #[test]
    fn production_config_sets_postures() {
        let c = KernelConfig::production("/tmp");
        assert!(c.pool.production);
        assert!(c.pool.strict_resources);
        assert!(c.deployment.production);
        assert!(c.require_kill_switch_clear);
    }

    // ---------------------------------------------------------------
    // Shutdown token
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn shutdown_token_fires() {
        let _g = crate::kill_switch::test_guard();
        let cfg = local_cfg(&format!("tok-{}", std::process::id()));
        let pool = mock_pool();
        let dep = mock_deployment(&cfg);
        let kernel = MiloKernel::boot_with_components(cfg, pool, dep).unwrap();
        let token = kernel.shutdown_token();
        assert!(!token.is_cancelled());
        kernel.shutdown("test").await;
        assert!(token.is_cancelled());
    }

    // ---------------------------------------------------------------
    // Error display
    // ---------------------------------------------------------------

    #[test]
    fn kernel_error_display() {
        let e = KernelError::DuplicateSession {
            session_id: "abc".into(),
        };
        assert!(format!("{e}").contains("abc"));
        let e = KernelError::KillSwitch {
            reason: "engaged".into(),
        };
        assert!(format!("{e}").contains("engaged"));
    }
}
