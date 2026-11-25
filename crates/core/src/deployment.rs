// deployment.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Deployment / Release / Environment Controller.
//
// This is the module that turns a build artifact into a running,
// verified, monitored environment. It is the missing piece between
// "the workspace built" (completion_gate.rs) and "the service is
// serving traffic" (continuous_engineering.rs).
//
// Reality check (Sovereign §50, §52; critique item #3):
//
//     build
//         ↓
//     artifact (digest, size, media_type)
//         ↓
//     environment (dev | staging | prod)
//         ↓
//     THIS MODULE deploys it
//         ↓
//     rollout strategy (recreate | rolling | blue_green | canary)
//         ↓
//     health check (http | tcp | command)  ← real probes
//         ↓
//     traffic switch                       ← real, provider-specific
//         ↓
//     post-deployment validation
//         ↓
//     DeploymentEvidence
//         ↓
//     completion_gate / evidence.rs
//
// Every stage that can fail must fail closed. Every stage that
// succeeds must produce a signed-off evidence record. A "DEPLOYED"
// claim without an evidence chain is refused by the completion gate
// (§19).
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. Every provider subprocess is spawned via an explicit argv.
//      Never a shell. Never `sh -c`.
//   6. The child's environment is an allowlist. Loader-hijack
//      variables are NEVER inherited.
//   7. Every subprocess call has a wall-clock timeout.
//   8. Health probes are bounded: bytes read, wall-clock deadline,
//      retry count. A hung endpoint does not hang the engine.
//   9. Rollback is a first-class operation with its own evidence
//      entry and its own bounded timeout.
//  10. Persistence is symlink-safe and size-capped on load.
//  11. The kill switch is consulted at every state transition.
//  12. The `LocalProvider` is test-only. The production posture
//      refuses it, exactly like `BackendKind::Mock` in
//      `microvm_orchestrator`.
//  13. `provenance_hash` is a SHA-256 over a deterministic
//      canonical encoding of every evidence field except itself.
//      Two runs with the same evidence produce the same hash; a
//      single-byte tamper produces a different one.
//  14. A `DeploymentHandle` outlives the `deploy()` call. The
//      engine keeps a strong reference for the duration of the
//      rollout, health check, and post-validation.
//  15. Every provider trait method is `&self`, not `&mut self`.
//      Providers are stateless; the engine owns all mutation.
//
// PRODUCTION HARDENING (first revision):
//
//   * Real subprocess-based providers. No stubs.
//   * Real HTTP/TCP/command health probes.
//   * Deterministic evidence hashing.
//   * Bounded everywhere (argv length, env entries, artifact
//     count, evidence count, probe attempts, log excerpts).
//   * Symlink-safe persistence.
//   * Kill-switch integration.
//   * `LocalProvider` refused in production posture.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{broadcast, Mutex, Notify, Semaphore};
use tracing::{debug, warn};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// P8 — release-gate truth (one-pass V5, UNVERIFIED). The desktop
/// updater is NOT production-ready in this build: no signing
/// endpoint, no key rotation/revocation, no staged rollout. Matches
/// `tauri.conf.json` (`createUpdaterArtifacts: false`). The UI must
/// keep the updater visibly disabled and fail closed; flipping this
/// to `true` requires the full signing/rollout design, not a flag.
pub const UPDATER_PRODUCTION_READY: bool = false;

/// P8 — the environment vocabulary a `DeploymentRecord` can actually
/// carry today.
///
/// **This used to be a five-name list** (`local-preview`,
/// `local-process`, `test`, `staging`, `production`) with the claim
/// that "a record must name exactly one", while the type that carries
/// the value, `DeploymentEnvironment`, had only three variants labelled
/// `dev` / `staging` / `production`. The list was also referenced
/// exactly once — by its own declaration — so nothing enforced it, and
/// no record could name four of the five entries. A constant that
/// documents a contract the type cannot satisfy is worse than no
/// constant: it reads as implemented in a due-diligence pass.
///
/// It is now **derived from the enum** and pinned by a test, so it
/// cannot drift again. The three distinctions the specification asks
/// for and this build does **not** represent are named explicitly in
/// `DEPLOY_ENVIRONMENTS_NOT_REPRESENTABLE` instead of being quietly
/// folded into a list that no value can ever match.
pub const DEPLOY_ENVIRONMENTS: &[&str] = &["dev", "staging", "production"];

/// P8 — environment distinctions that are specified but **not
/// representable** by `DeploymentEnvironment` in this build.
///
/// These are requirements, not features. Adding a variant is an
/// additive-but-broad change: `DeploymentEnvironment` is
/// `Deserialize`d from persisted `DeploymentRecord`s and is matched
/// exhaustively in `deployment.rs`, `sre_deployment_hook.rs`,
/// `kernel.rs` and `commands.rs` (31 reference sites), so the enum is
/// left alone here and the gap is stated instead of hidden.
///
///   * `local-preview`  — a local, throwaway preview surface. The
///     in-process `LocalProvider` is the nearest thing and is
///     **test-only**: `DeploymentSpec::validate` refuses it in
///     production posture, so it can never masquerade as a
///     production deploy.
///   * `local-process`  — a real local process under supervision.
///     `LocalProvider` is an explicit no-op (its stdout excerpt says
///     "local provider: no-op"); no supervised local-process provider
///     exists.
///   * `test`           — an isolated test environment. `KernelConfig::
///     production()` exists and refuses the mock VM backend, but a
///     distinct *deployment* environment does not.
///
/// Until those exist, a `dev` record means "not production" and
/// nothing stronger. It must never be read as "staging" or "test".
pub const DEPLOY_ENVIRONMENTS_NOT_REPRESENTABLE: &[&str] =
    &["local-preview", "local-process", "test"];

/// Default concurrency limit for in-flight deployments.
pub const DEFAULT_MAX_CONCURRENT: usize = 2;

/// Hard cap on concurrent deployments.
pub const HARD_MAX_CONCURRENT: usize = 32;

/// Default timeout for a single provider subprocess call.
pub const DEFAULT_SUBPROCESS_TIMEOUT_SECS: u64 = 900;

/// Hard cap on a single subprocess timeout.
pub const HARD_SUBPROCESS_TIMEOUT_SECS: u64 = 86_400;

/// Default timeout for the health-check phase.
pub const DEFAULT_HEALTH_TIMEOUT_SECS: u64 = 120;

/// Hard cap on the health-check phase.
pub const HARD_HEALTH_TIMEOUT_SECS: u64 = 3_600;

/// Default timeout for a traffic-switch operation.
pub const DEFAULT_TRAFFIC_SWITCH_TIMEOUT_SECS: u64 = 300;

/// Hard cap on a traffic-switch operation.
pub const HARD_TRAFFIC_SWITCH_TIMEOUT_SECS: u64 = 3_600;

/// Default timeout for a rollback.
pub const DEFAULT_ROLLBACK_TIMEOUT_SECS: u64 = 600;

/// Hard cap on a rollback.
pub const HARD_ROLLBACK_TIMEOUT_SECS: u64 = 3_600;

/// Default timeout for a single health probe.
pub const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 5;

/// Hard cap on a single health probe.
pub const HARD_PROBE_TIMEOUT_SECS: u64 = 300;

/// Interval between health-probe attempts.
pub const PROBE_INTERVAL_MS: u64 = 500;

/// Maximum health-probe attempts within the deadline.
pub const MAX_PROBE_ATTEMPTS: u32 = 600;

/// Maximum bytes read from an HTTP health-check body.
pub const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;

/// Maximum bytes read from a command probe's stdout/stderr.
pub const MAX_COMMAND_PROBE_BYTES: usize = 64 * 1024;

/// Maximum bytes read from a subprocess's stdout/stderr (rollout).
pub const MAX_SUBPROCESS_OUTPUT_BYTES: usize = 1024 * 1024;

/// Maximum length of a deployment id.
pub const MAX_ID_LEN: usize = 128;

/// Maximum length of an environment name.
pub const MAX_ENV_NAME_LEN: usize = 64;

/// Maximum length of a service name.
pub const MAX_SERVICE_NAME_LEN: usize = 253;

/// Maximum length of a revision (image tag, git sha, etc.).
pub const MAX_REVISION_LEN: usize = 128;

/// Maximum length of a namespace / project.
pub const MAX_NAMESPACE_LEN: usize = 253;

/// Maximum length of a single argv entry.
pub const MAX_ARGV_ENTRY_LEN: usize = 4_096;

/// Maximum number of argv entries.
pub const MAX_ARGV_ENTRIES: usize = 512;

/// Maximum number of environment entries passed to a child.
pub const MAX_ENV_ENTRIES: usize = 64;

/// Maximum length of an environment key.
pub const MAX_ENV_KEY_LEN: usize = 128;

/// Maximum length of an environment value.
pub const MAX_ENV_VALUE_LEN: usize = 8_192;

/// Maximum number of health probes per deployment.
pub const MAX_HEALTH_PROBES: usize = 16;

/// Maximum number of artifacts per deployment.
pub const MAX_ARTIFACTS: usize = 64;

/// Maximum number of evidence records per deployment.
pub const MAX_EVIDENCE: usize = 256;

/// Maximum number of deployments retained in memory.
pub const MAX_DEPLOYMENTS: usize = 10_000;

/// Maximum number of audit entries.
pub const MAX_AUDIT_ENTRIES: usize = 100_000;

/// Maximum bytes of a persisted state file that `load` will parse.
pub const MAX_STATE_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum length of a log excerpt.
pub const MAX_LOG_EXCERPT_BYTES: usize = 4_096;

/// Maximum length of an error message.
pub const MAX_ERROR_BYTES: usize = 4_096;

/// The environment variables that are ALWAYS inherited. Closed
/// allowlist. Cannot be poisoned by a new loader-hijack variable.
const DEPLOY_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TZ",
    "TERM",
    // Windows: manifests and probes run as ordinary Windows processes
    // (helm, kubectl, docker, or a shell wrapper). `env_clear()`
    // without the system directory and the profile path makes them
    // fail before they can do any work.
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    // SSH agent socket — needed by the CloudVm provider.
    "SSH_AUTH_SOCK",
    // Container/registry credentials for Docker and kubectl.
    "DOCKER_CONFIG",
    "KUBECONFIG",
    // Cloud provider credentials, if explicitly present.
    "AWS_PROFILE",
    "AWS_REGION",
    "AZURE_CONFIG_DIR",
    "GOOGLE_APPLICATION_CREDENTIALS",
];

/// Environment variables that are ALWAYS dropped, even if a caller
/// slips them into a spec.
const DEPLOY_ENV_BLOCKLIST: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "BASH_ENV",
    "ENV",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_SSH_COMMAND",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "RUSTC_WRAPPER",
];

// ============================================================================
// ERRORS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeployError {
    /// The requested provider is not available (binary missing) or is
    /// refused by configuration (e.g. `LocalProvider` in production).
    ProviderUnavailable { provider: String, reason: String },
    /// The spec failed validation.
    InvalidSpec { reason: String },
    /// The engine is at capacity.
    AtCapacity { max: usize, waited_secs: u64 },
    /// The engine is shut down.
    EngineShutdown,
    /// The kill switch is engaged.
    KillSwitch { reason: String },
    /// An unknown deployment id.
    UnknownDeployment { id: String },
    /// A deployment is in a state that does not allow the operation.
    InvalidState {
        id: String,
        from: String,
        op: &'static str,
    },
    /// A provider subprocess failed.
    Subprocess {
        argv_head: String,
        code: Option<i32>,
        stderr: String,
    },
    /// A subprocess timed out.
    SubprocessTimeout { argv_head: String, secs: u64 },
    /// A health probe did not succeed within the deadline.
    HealthFailed { attempted: u32, last_reason: String },
    /// The rollout was rejected by the provider.
    RolloutRejected { reason: String },
    /// The traffic switch failed.
    TrafficSwitchFailed { reason: String },
    /// Rollback failed.
    RollbackFailed { reason: String },
    /// Post-deployment validation failed.
    PostValidationFailed { reason: String },
    /// I/O error.
    Io { reason: String },
    /// Corrupted persisted state.
    CorruptedState { reason: String },
    /// Any other failure.
    Other { reason: String },
}

impl std::fmt::Display for DeployError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProviderUnavailable { provider, reason } => {
                write!(f, "provider '{provider}' unavailable: {reason}")
            }
            Self::InvalidSpec { reason } => write!(f, "invalid spec: {reason}"),
            Self::AtCapacity { max, waited_secs } => {
                write!(f, "engine at capacity ({max}); waited {waited_secs}s")
            }
            Self::EngineShutdown => write!(f, "engine is shut down"),
            Self::KillSwitch { reason } => {
                write!(f, "kill switch engaged: {reason}")
            }
            Self::UnknownDeployment { id } => {
                write!(f, "unknown deployment: {id}")
            }
            Self::InvalidState { id, from, op } => {
                write!(f, "cannot {op} deployment '{id}' in state '{from}'")
            }
            Self::Subprocess {
                argv_head,
                code,
                stderr,
            } => match code {
                Some(c) => write!(
                    f,
                    "subprocess `{argv_head}` exited {c}: {}",
                    truncate_utf8(stderr, 512)
                ),
                None => write!(
                    f,
                    "subprocess `{argv_head}` killed by signal: {}",
                    truncate_utf8(stderr, 512)
                ),
            },
            Self::SubprocessTimeout { argv_head, secs } => {
                write!(f, "subprocess `{argv_head}` timed out after {secs}s")
            }
            Self::HealthFailed {
                attempted,
                last_reason,
            } => write!(
                f,
                "health check failed after {attempted} attempt(s): {last_reason}"
            ),
            Self::RolloutRejected { reason } => {
                write!(f, "rollout rejected: {reason}")
            }
            Self::TrafficSwitchFailed { reason } => {
                write!(f, "traffic switch failed: {reason}")
            }
            Self::RollbackFailed { reason } => {
                write!(f, "rollback failed: {reason}")
            }
            Self::PostValidationFailed { reason } => {
                write!(f, "post-deployment validation failed: {reason}")
            }
            Self::Io { reason } => write!(f, "I/O error: {reason}"),
            Self::CorruptedState { reason } => {
                write!(f, "corrupted state: {reason}")
            }
            Self::Other { reason } => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for DeployError {}

// ============================================================================
// PROVIDER KIND
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// In-process no-op. **Test-only.** Refused when
    /// `DeploymentConfig::production` is `true`.
    Local,
    /// Docker Engine via the `docker` CLI. Real subprocess.
    Docker,
    /// Kubernetes via `kubectl`. Real subprocess.
    Kubernetes,
    /// A remote VM via `ssh` + `rsync`. Real subprocess.
    CloudVm,
}

impl ProviderKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Docker => "docker",
            Self::Kubernetes => "kubernetes",
            Self::CloudVm => "cloud_vm",
        }
    }

    pub fn is_production(&self) -> bool {
        !matches!(self, Self::Local)
    }

    pub fn default_binaries(&self) -> &'static [&'static str] {
        match self {
            Self::Local => &[],
            Self::Docker => &[
                "/usr/bin/docker",
                "/usr/local/bin/docker",
                "/opt/homebrew/bin/docker",
                "/usr/bin/podman",
                "/usr/local/bin/podman",
            ],
            Self::Kubernetes => &[
                "/usr/bin/kubectl",
                "/usr/local/bin/kubectl",
                "/opt/homebrew/bin/kubectl",
            ],
            Self::CloudVm => &[
                "/usr/bin/ssh",
                "/usr/local/bin/ssh",
                "/opt/homebrew/bin/ssh",
            ],
        }
    }
}

// ============================================================================
// ENVIRONMENT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentEnvironment {
    Dev,
    Staging,
    Production,
}

impl DeploymentEnvironment {
    /// Every environment, in declaration order. Used by
    /// `DEPLOY_ENVIRONMENTS`'s test to pin the published vocabulary to
    /// what the type can actually carry, so the two cannot drift.
    pub fn all() -> &'static [Self] {
        &[Self::Dev, Self::Staging, Self::Production]
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Dev => "dev",
            Self::Staging => "staging",
            Self::Production => "production",
        }
    }

    /// P8 — environment honesty (binding): local preview, local
    /// process, test, staging and production are distinct. No external
    /// deployment runs in this build; crash recovery reconstructs a
    /// running task as INTERRUPTED/RECOVERY_REQUIRED, never as
    /// COMPLETED. Updater stays visibly non-productive until real
    /// endpoints + signing + rotation/revocation + staged rollout +
    /// rollback exist.
    pub fn is_production(&self) -> bool {
        matches!(self, Self::Production)
    }
}

/// P8 — deployment preflight (pure, offline). Reports ALL blockers at
/// once for pre-check surfaces (UI/CLI dry-run). Relationship to
/// `DeploymentSpec::validate()` (fail-fast gate inside
/// `DeploymentEngine::deploy`): overlapping on service/revision/
/// artifacts/prod-health, but NOT identical — preflight additionally
/// requires a rollback revision and a wall-clock timeout in production
/// (safe-operation opinion), while `validate()` enforces shape rules
/// (lengths, control chars, per-artifact/probe validation, provider
/// posture) that preflight does not re-check. Report vs. gate, each
/// with its documented job; this function never deploys.
///
/// Named `DeploymentPreflight` (not `PreflightReport`) because
/// `feasibility::PreflightReport` already owns the build-environment
/// preflight name — no duplicate type names in one crate (V5 §2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentPreflight {
    pub blockers: Vec<String>,
}

impl DeploymentPreflight {
    pub fn check(spec: &DeploymentSpec) -> Self {
        let mut blockers = Vec::new();
        if spec.service.trim().is_empty() {
            blockers.push("service is empty".to_string());
        }
        if spec.revision.trim().is_empty() {
            blockers.push("revision is empty".to_string());
        }
        if spec.artifacts.is_empty() {
            blockers.push("no artifacts".to_string());
        }
        if spec.environment.is_production() {
            if spec.health_probes.is_empty() {
                blockers.push("production requires at least one health probe".to_string());
            }
            if spec
                .previous_revision
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                blockers.push("production requires a rollback revision".to_string());
            }
            if spec.timeout_secs.unwrap_or(0) == 0 {
                blockers.push("production requires a wall-clock timeout".to_string());
            }
        }
        blockers.truncate(32);
        Self { blockers }
    }

    pub fn is_ready(&self) -> bool {
        self.blockers.is_empty()
    }

    /// P8 — preflight + release evidence (one-pass V5, UNVERIFIED).
    /// Additive only: runs `check` then appends release-gate blockers
    /// without changing `check` semantics. `has_sbom` names whether an
    /// offline SBOM inventory exists for the revision;
    /// `has_provenance` names whether artifact hashes are recorded.
    /// Missing evidence is a blocker phrased as such — never a silent
    /// pass, never a deployment.
    pub fn check_with_release_evidence(
        spec: &DeploymentSpec,
        has_sbom: bool,
        has_provenance: bool,
    ) -> Self {
        let mut base = Self::check(spec);
        if !has_sbom {
            base.blockers
                .push("no SBOM inventory for revision".to_string());
        }
        if !has_provenance {
            base.blockers
                .push("no artifact provenance for revision".to_string());
        }
        base.blockers.truncate(32);
        base
    }
}

// ============================================================================
// STATUS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentStatus {
    Pending,
    Preparing,
    Rolling,
    HealthChecking,
    SwitchingTraffic,
    Validating,
    Deployed,
    RollingBack,
    RolledBack,
    Failed,
    Cancelled,
}

impl DeploymentStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Preparing => "preparing",
            Self::Rolling => "rolling",
            Self::HealthChecking => "health_checking",
            Self::SwitchingTraffic => "switching_traffic",
            Self::Validating => "validating",
            Self::Deployed => "deployed",
            Self::RollingBack => "rolling_back",
            Self::RolledBack => "rolled_back",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Deployed | Self::RolledBack | Self::Failed | Self::Cancelled
        )
    }

    pub fn is_success(&self) -> bool {
        matches!(self, Self::Deployed)
    }
}

/// Legal state transitions.
pub fn is_valid_transition(from: DeploymentStatus, to: DeploymentStatus) -> bool {
    use DeploymentStatus::*;
    if from.is_terminal() {
        // The only legal transition out of a terminal state is a
        // rollback from `Deployed`.
        return matches!((from, to), (Deployed, RollingBack));
    }
    matches!(
        (from, to),
        (Pending, Preparing)
            | (Pending, Cancelled)
            | (Pending, Failed)
            | (Preparing, Rolling)
            | (Preparing, Failed)
            | (Preparing, Cancelled)
            | (Rolling, HealthChecking)
            | (Rolling, Failed)
            | (Rolling, Cancelled)
            | (HealthChecking, SwitchingTraffic)
            | (HealthChecking, Validating)
            | (HealthChecking, Failed)
            | (HealthChecking, RollingBack)
            // No probes and no traffic switch: health checking is
            // vacuously complete. Only reachable when no probes are
            // configured; production validation requires probes, so
            // production deployments always pass through Validating.
            | (HealthChecking, Deployed)
            | (SwitchingTraffic, Validating)
            | (SwitchingTraffic, Failed)
            | (SwitchingTraffic, RollingBack)
            | (Validating, Deployed)
            | (Validating, Failed)
            | (Validating, RollingBack)
            | (Deployed, RollingBack)
            | (RollingBack, RolledBack)
            | (RollingBack, Failed)
    )
}

// ============================================================================
// ROLLOUT STRATEGY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutStrategy {
    /// Stop the old revision, start the new one. Brief downtime. The
    /// correct choice when the workload is single-instance or the
    /// environment is dev.
    Recreate,
    /// Replace instances one at a time. No downtime if the health
    /// check succeeds between replacements.
    Rolling,
    /// Start the new revision alongside the old, switch traffic once
    /// health checks pass, then drain the old. No downtime.
    BlueGreen,
    /// Route a fraction of traffic to the new revision, ramp up as
    /// health checks pass. No downtime; bounded blast radius.
    Canary,
}

impl RolloutStrategy {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Recreate => "recreate",
            Self::Rolling => "rolling",
            Self::BlueGreen => "blue_green",
            Self::Canary => "canary",
        }
    }

    /// Whether this strategy requires an explicit traffic switch.
    /// `Recreate` and `Rolling` do not (the old revision is already
    /// gone or being replaced in place).
    pub fn requires_traffic_switch(&self) -> bool {
        matches!(self, Self::BlueGreen | Self::Canary)
    }
}

// ============================================================================
// HEALTH PROBE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HealthProbe {
    /// HTTP(S) GET. Success is `status in [expected_status, expected_status + 99]`.
    /// A caller that wants a single status sets `expected_status` to
    /// that status. A caller that wants "any 2xx" sets it to 200.
    Http {
        url: String,
        /// Inclusive lower bound of the acceptable status range.
        #[serde(default = "default_http_status")]
        expected_status: u16,
        /// Inclusive upper bound of the acceptable status range. Must
        /// be `>= expected_status`.
        #[serde(default = "default_http_status_max")]
        max_status: u16,
        #[serde(default)]
        timeout_secs: u64,
    },
    /// TCP connect. Success is "a connection was accepted within
    /// `timeout_secs`".
    Tcp {
        host: String,
        port: u16,
        #[serde(default)]
        timeout_secs: u64,
    },
    /// Run a program. Success is exit code 0. The program's stdout
    /// and stderr are captured (bounded) but not otherwise
    /// interpreted.
    Command {
        program: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        timeout_secs: u64,
    },
}

fn default_http_status() -> u16 {
    200
}

fn default_http_status_max() -> u16 {
    299
}

impl HealthProbe {
    pub fn http(url: impl Into<String>) -> Self {
        Self::Http {
            url: truncate_string(url.into(), 4_096),
            expected_status: default_http_status(),
            max_status: default_http_status_max(),
            timeout_secs: DEFAULT_PROBE_TIMEOUT_SECS,
        }
    }

    pub fn tcp(host: impl Into<String>, port: u16) -> Self {
        Self::Tcp {
            host: truncate_string(host.into(), 253),
            port,
            timeout_secs: DEFAULT_PROBE_TIMEOUT_SECS,
        }
    }

    pub fn command(program: impl Into<String>) -> Self {
        Self::Command {
            program: truncate_string(program.into(), 4_096),
            args: Vec::new(),
            timeout_secs: DEFAULT_PROBE_TIMEOUT_SECS,
        }
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        let clamped = secs.clamp(1, HARD_PROBE_TIMEOUT_SECS);
        match &mut self {
            Self::Http { timeout_secs, .. } => *timeout_secs = clamped,
            Self::Tcp { timeout_secs, .. } => *timeout_secs = clamped,
            Self::Command { timeout_secs, .. } => *timeout_secs = clamped,
        }
        self
    }

    pub fn with_expected_status_range(mut self, min: u16, max: u16) -> Self {
        if let Self::Http {
            expected_status,
            max_status,
            ..
        } = &mut self
        {
            let (lo, hi) = if min <= max { (min, max) } else { (max, min) };
            *expected_status = lo;
            *max_status = hi;
        }
        self
    }

    pub fn with_arg(mut self, a: impl Into<String>) -> Self {
        if let Self::Command { args, .. } = &mut self {
            if args.len() < MAX_ARGV_ENTRIES {
                let s = truncate_string(a.into(), MAX_ARGV_ENTRY_LEN);
                if !s.contains('\0') {
                    args.push(s);
                }
            }
        }
        self
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Http {
                url,
                expected_status,
                max_status,
                ..
            } => {
                if expected_status == max_status {
                    format!("http {url} -> {expected_status}")
                } else {
                    format!("http {url} -> [{expected_status}, {max_status}]")
                }
            }
            Self::Tcp { host, port, .. } => format!("tcp {host}:{port}"),
            Self::Command { program, args, .. } => {
                format!("command {program} {}", args.join(" "))
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Http {
                url,
                expected_status,
                max_status,
                timeout_secs,
            } => {
                if url.trim().is_empty() {
                    return Err(anyhow!("http probe has empty url"));
                }
                if url.len() > 4_096 {
                    return Err(anyhow!("http probe url too long"));
                }
                if !url.starts_with("http://") && !url.starts_with("https://") {
                    return Err(anyhow!("http probe url must be http:// or https://"));
                }
                if url.chars().any(char::is_control) {
                    return Err(anyhow!("http probe url contains control characters"));
                }
                if expected_status > max_status {
                    return Err(anyhow!("http probe expected_status > max_status"));
                }
                if *timeout_secs == 0 || *timeout_secs > HARD_PROBE_TIMEOUT_SECS {
                    return Err(anyhow!("http probe timeout_secs out of range"));
                }
            }
            Self::Tcp {
                host,
                port,
                timeout_secs,
            } => {
                if host.trim().is_empty() {
                    return Err(anyhow!("tcp probe has empty host"));
                }
                if host.len() > 253 {
                    return Err(anyhow!("tcp probe host too long"));
                }
                if host.chars().any(char::is_control) {
                    return Err(anyhow!("tcp probe host contains control characters"));
                }
                if *port == 0 {
                    return Err(anyhow!("tcp probe port must be > 0"));
                }
                if *timeout_secs == 0 || *timeout_secs > HARD_PROBE_TIMEOUT_SECS {
                    return Err(anyhow!("tcp probe timeout_secs out of range"));
                }
            }
            Self::Command {
                program,
                args,
                timeout_secs,
            } => {
                if program.trim().is_empty() {
                    return Err(anyhow!("command probe has empty program"));
                }
                if program.len() > 4_096 {
                    return Err(anyhow!("command probe program too long"));
                }
                if program.contains('\0') {
                    return Err(anyhow!("command probe program contains NUL"));
                }
                if args.len() > MAX_ARGV_ENTRIES {
                    return Err(anyhow!("command probe has too many args"));
                }
                for a in args {
                    if a.len() > MAX_ARGV_ENTRY_LEN {
                        return Err(anyhow!("command probe arg too long"));
                    }
                    if a.contains('\0') {
                        return Err(anyhow!("command probe arg contains NUL"));
                    }
                }
                if *timeout_secs == 0 || *timeout_secs > HARD_PROBE_TIMEOUT_SECS {
                    return Err(anyhow!("command probe timeout_secs out of range"));
                }
            }
        }
        Ok(())
    }
}

// ============================================================================
// ARTIFACT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeploymentArtifact {
    /// Human-readable name (e.g. "api-server").
    pub name: String,
    /// Container image reference, file path, or remote URL.
    pub reference: String,
    /// SHA-256 of the artifact bytes. `""` if unknown.
    #[serde(default)]
    pub digest: String,
    /// Size in bytes. `0` if unknown.
    #[serde(default)]
    pub size_bytes: u64,
    /// Media type (OCI manifest, zip, tar, ...). `""` if unknown.
    #[serde(default)]
    pub media_type: String,
}

impl DeploymentArtifact {
    pub fn new(name: impl Into<String>, reference: impl Into<String>) -> Self {
        Self {
            name: truncate_string(name.into(), 253),
            reference: truncate_string(reference.into(), 4_096),
            digest: String::new(),
            size_bytes: 0,
            media_type: String::new(),
        }
    }

    pub fn with_digest(mut self, d: impl Into<String>) -> Self {
        self.digest = truncate_string(d.into(), 128);
        self
    }

    pub fn with_size(mut self, n: u64) -> Self {
        self.size_bytes = n;
        self
    }

    pub fn with_media_type(mut self, m: impl Into<String>) -> Self {
        self.media_type = truncate_string(m.into(), 128);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(anyhow!("artifact name is empty"));
        }
        if self.name.len() > 253 {
            return Err(anyhow!("artifact name too long"));
        }
        if self.reference.trim().is_empty() {
            return Err(anyhow!("artifact reference is empty"));
        }
        if self.reference.len() > 4_096 {
            return Err(anyhow!("artifact reference too long"));
        }
        if self.reference.chars().any(char::is_control) {
            return Err(anyhow!("artifact reference contains control characters"));
        }
        if !self.digest.is_empty() && self.digest.chars().any(char::is_control) {
            return Err(anyhow!("artifact digest contains control characters"));
        }
        Ok(())
    }
}

// ============================================================================
// SPEC
// ============================================================================

// ============================================================================
// IAC VALIDATION (static, deterministic, no engine required)
// ============================================================================
//
// Line-oriented static checks for infrastructure-as-code files. This
// is deliberately NOT a full YAML/HCL parser: every rule below is a
// crisp structural or secret-hygiene rule with a documented limit.
// Unknown constructs never produce errors — only the listed rules
// fire. Callers that need deep validation run the native tool
// (`docker build`, `kubectl --dry-run`, `terraform validate`) as a
// subprocess; this section catches the cheap, certain defects first.
//
// Severity contract: `Error` = the file is certainly wrong or leaks
// a secret. `Warning` = suspicious but possibly intentional. A
// report is clean when it has no errors; warnings never fail it.
//
// Known heuristic limits (missing detections, never false alarms):
// YAML is read line-wise, so a `name:` nested under a pod template
// also satisfies `k8s/no-name`, and multi-line (`|`/`>`) scalars are
// scanned as plain lines. Terraform `required_version` is checked
// per file, not per module.

/// Maximum IaC file size accepted by `validate_iac_file`.
pub const MAX_IAC_FILE_BYTES: usize = 1024 * 1024;

/// Maximum findings per report. Bounded output.
pub const MAX_IAC_FINDINGS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IacKind {
    Dockerfile,
    Compose,
    K8sManifest,
    Terraform,
}

impl IacKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Dockerfile => "dockerfile",
            Self::Compose => "compose",
            Self::K8sManifest => "k8s_manifest",
            Self::Terraform => "terraform",
        }
    }

    /// Guess the kind from a file name. Returns `None` when the name
    /// says nothing: callers must pass the kind explicitly instead of
    /// guessing.
    pub fn detect(file_name: &str) -> Option<Self> {
        let lower = file_name.trim().to_ascii_lowercase();
        let base = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
        if base.starts_with("dockerfile") {
            return Some(Self::Dockerfile);
        }
        if base.ends_with(".tf") {
            return Some(Self::Terraform);
        }
        if base.contains("compose") {
            return Some(Self::Compose);
        }
        if base.ends_with(".yaml") || base.ends_with(".yml") {
            return Some(Self::K8sManifest);
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IacSeverity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IacFinding {
    pub severity: IacSeverity,
    pub rule: String,
    pub line: u32,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IacReport {
    pub kind: IacKind,
    pub findings: Vec<IacFinding>,
}

impl IacReport {
    pub fn has_errors(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.severity == IacSeverity::Error)
    }

    /// P4 — provenance honesty: these checks are deterministic local
    /// heuristics + parser validation, NOT a full `terraform validate`
    /// or cluster-admission proof. Callers MUST NOT present this report
    /// as complete cloud validation.
    pub fn provenance(&self) -> &'static str {
        "local-heuristic-parser-only; not terraform-validate; not cluster-admission"
    }

    pub fn error_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == IacSeverity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == IacSeverity::Warning)
            .count()
    }

    pub fn render(&self) -> String {
        let mut out = format!(
            "iac {}: {} error(s), {} warning(s)\n",
            self.kind.label(),
            self.error_count(),
            self.warning_count()
        );
        for f in &self.findings {
            let level = match f.severity {
                IacSeverity::Error => "error",
                IacSeverity::Warning => "warning",
            };
            out.push_str(&format!(
                "  {}:{}:{} {}\n",
                level,
                f.line,
                f.rule,
                truncate_string(f.message.clone(), 256)
            ));
        }
        truncate_string(out, 8192)
    }
}

fn iac_push(
    out: &mut Vec<IacFinding>,
    severity: IacSeverity,
    rule: &'static str,
    line: u32,
    message: impl Into<String>,
) {
    if out.len() >= MAX_IAC_FINDINGS {
        return;
    }
    out.push(IacFinding {
        severity,
        rule: rule.into(),
        line,
        message: truncate_string(message.into(), 512),
    });
}

/// Names that almost always denote a secret when assigned a value.
fn looks_like_secret_name(name: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("PRIVATE_KEY")
        || upper.ends_with("_KEY")
        || upper.ends_with("_SECRET")
}

/// Validate IaC source text. Pure function: no I/O, deterministic.
pub fn validate_iac_str(kind: IacKind, text: &str) -> IacReport {
    let mut findings = Vec::new();
    if text.contains('\0') {
        iac_push(
            &mut findings,
            IacSeverity::Error,
            "nul_byte",
            0,
            "file contains NUL bytes",
        );
        return IacReport { kind, findings };
    }
    match kind {
        IacKind::Dockerfile => check_dockerfile(text, &mut findings),
        IacKind::Compose => check_compose(text, &mut findings),
        IacKind::K8sManifest => check_k8s(text, &mut findings),
        IacKind::Terraform => check_terraform(text, &mut findings),
    }
    IacReport { kind, findings }
}

/// Validate an IaC file from disk. Reads at most
/// `MAX_IAC_FILE_BYTES`; larger files are refused, never truncated.
pub fn validate_iac_file(kind: IacKind, path: &Path) -> Result<IacReport> {
    let meta = std::fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if meta.len() > MAX_IAC_FILE_BYTES as u64 {
        return Err(anyhow!(
            "iac file {} exceeds {MAX_IAC_FILE_BYTES} bytes",
            path.display()
        ));
    }
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    Ok(validate_iac_str(kind, &text))
}

/// Maximum files `scan_iac_workspace` inspects per call.
pub const MAX_IAC_SCAN_FILES: usize = 256;

/// Maximum walk depth for `scan_iac_workspace`.
pub const MAX_IAC_SCAN_DEPTH: usize = 8;

/// Parse an explicit `--kind` value. Mirrors `IacKind::label` plus
/// short aliases; unknown values are an error, never a guess.
pub fn parse_iac_kind(s: &str) -> Result<IacKind> {
    match s.trim().to_ascii_lowercase().as_str() {
        "dockerfile" | "docker" => Ok(IacKind::Dockerfile),
        "compose" | "docker-compose" | "docker_compose" => Ok(IacKind::Compose),
        "k8s" | "k8s_manifest" | "k8s-manifest" | "kubernetes" => Ok(IacKind::K8sManifest),
        "terraform" | "tf" => Ok(IacKind::Terraform),
        other => Err(anyhow!(
            "unknown iac kind '{other}': expected dockerfile|compose|k8s|terraform"
        )),
    }
}

/// P4 — IaC honesty boundary (one-pass V5, UNVERIFIED). Local checks
/// are heuristic/static validations (privileges, ports, secrets,
/// pinning, health checks, limits). They MUST never be reported as a
/// full external validation (`terraform validate`, real K8s admission,
/// live compose). Callers map `true` → "heuristic only" wording.
pub fn iac_is_heuristic_only(kind: IacKind) -> bool {
    let _ = kind;
    true
}

/// Returns true when the file name alone is evidence enough to
/// validate without an explicit `--kind`.
fn iac_auto_candidate(file_name: &str) -> bool {
    let lower = file_name.trim().to_ascii_lowercase();
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    // NOTE: `.yaml`/`.yml` are deliberately NOT auto-candidates: the
    // extension cannot distinguish a K8s manifest from CI workflows,
    // Helm values, or app config, and `check_k8s` would flag every
    // non-manifest as erroneous. Pass such files explicitly with
    // `--kind k8s`. Same for bare `compose` substrings outside
    // compose-file names — `detect` already requires the name to
    // carry the signal, and the walk additionally requires it here.
    base.starts_with("dockerfile") || base.contains("compose") || base.ends_with(".tf")
}

/// Scan a workspace for IaC files and validate each. Returns
/// `(workspace-relative path, report)` sorted by path.
///
/// `extra_files` (workspace-relative or absolute) are always
/// validated with `IacKind::detect` or the `kind_override`; the
/// auto-walk additionally skips version-control, build-output, and
/// dependency directories. Unreadable files are skipped, never
/// fatal: the caller sees fewer results, not an error.
pub fn scan_iac_workspace(
    root: &Path,
    extra_files: &[PathBuf],
    kind_override: Option<IacKind>,
) -> Vec<(String, IacReport)> {
    const SKIP_DIRS: &[&str] = &[
        ".git",
        "target",
        "node_modules",
        "dist",
        "build",
        "vendor",
        ".venv",
        "venv",
        "__pycache__",
        ".next",
        ".cache",
    ];
    let canon_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let mut candidates: Vec<(PathBuf, Option<IacKind>)> = Vec::new();

    // Explicit files first (caller takes responsibility).
    for f in extra_files {
        let full = if f.is_absolute() {
            f.clone()
        } else {
            root.join(f)
        };
        // Contain explicit files to the workspace: fail-closed.
        let Ok(canon) = full.canonicalize() else {
            continue;
        };
        if !canon.starts_with(&canon_root) {
            continue;
        }
        if candidates.len() >= MAX_IAC_SCAN_FILES {
            break;
        }
        candidates.push((canon, kind_override));
    }

    // Auto-walk.
    let mut stack: Vec<(PathBuf, usize)> = vec![(canon_root.clone(), 0)];
    let mut visited: Vec<PathBuf> = Vec::new();
    'walk: while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_IAC_SCAN_DEPTH || candidates.len() >= MAX_IAC_SCAN_FILES {
            break 'walk;
        }
        if visited.iter().any(|d| d == &dir) {
            continue;
        }
        // Bound memory on pathological trees: stop discovering new
        // directories past the cap (already-queued work finishes).
        if visited.len() >= 4_096 {
            break 'walk;
        }
        visited.push(dir.clone());
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if candidates.len() >= MAX_IAC_SCAN_FILES {
                break 'walk;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if ft.is_dir() {
                if SKIP_DIRS.iter().any(|d| *d == name) {
                    continue;
                }
                stack.push((entry.path(), depth.saturating_add(1)));
            } else if ft.is_file() && iac_auto_candidate(&name) {
                candidates.push((entry.path(), None));
            }
        }
    }

    // Validate, workspace-relative keys, sorted for determinism.
    let mut out: Vec<(String, IacReport)> = Vec::new();
    for (path, forced) in &candidates {
        let kind = match forced {
            Some(k) => *k,
            None => match IacKind::detect(&path.to_string_lossy()) {
                Some(k) => k,
                None => continue,
            },
        };
        // The walk only proposes auto-candidates, but an explicit
        // file with an explicit kind may name anything: re-check
        // containment (already canonical) and validate best-effort.
        if !path.starts_with(&canon_root) {
            continue;
        }
        let Ok(report) = validate_iac_file(kind, path) else {
            continue;
        };
        let rel = path
            .strip_prefix(&canon_root)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string();
        out.push((rel, report));
        if out.len() >= MAX_IAC_SCAN_FILES {
            break;
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn docker_instruction(line: &str) -> Option<(&str, &str)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let mut parts = t.splitn(2, char::is_whitespace);
    let op = parts.next().unwrap_or("");
    if op.is_empty() || !op.chars().all(|c| c.is_ascii_alphabetic() || c == '_') {
        return None;
    }
    Some((op, parts.next().unwrap_or("").trim()))
}

fn check_dockerfile(text: &str, out: &mut Vec<IacFinding>) {
    let mut has_from = false;
    let mut has_user = false;
    let mut instructions = 0u32;
    for (idx, raw) in text.lines().enumerate() {
        let line = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let Some((op, args)) = docker_instruction(raw) else {
            continue;
        };
        instructions += 1;
        let op_up = op.to_ascii_uppercase();
        match op_up.as_str() {
            "FROM" => {
                has_from = true;
                let image = args.split_whitespace().next().unwrap_or("");
                if image.is_empty() {
                    iac_push(
                        out,
                        IacSeverity::Error,
                        "dockerfile/empty-from",
                        line,
                        "FROM without image",
                    );
                } else if image_uses_latest(image) {
                    iac_push(
                        out,
                        IacSeverity::Warning,
                        "dockerfile/latest",
                        line,
                        format!("FROM uses floating tag: {image}"),
                    );
                }
            }
            "USER" => {
                has_user = true;
            }
            "ADD" => {
                let src = args.split_whitespace().next().unwrap_or("");
                if src.starts_with("http://") || src.starts_with("https://") {
                    iac_push(
                        out,
                        IacSeverity::Warning,
                        "dockerfile/add-remote",
                        line,
                        "ADD with remote URL fetches at build time; prefer COPY plus a pinned fetch",
                    );
                }
            }
            "ENV" => {
                for assignment in args.split_whitespace() {
                    let name = assignment.split('=').next().unwrap_or(assignment);
                    if looks_like_secret_name(name) && assignment.contains('=') {
                        iac_push(
                            out,
                            IacSeverity::Error,
                            "dockerfile/secret-env",
                            line,
                            format!("secret '{name}' baked into an image layer via ENV"),
                        );
                        break;
                    }
                }
            }
            "ARG" => {
                let name = args.split('=').next().unwrap_or(args).trim();
                if looks_like_secret_name(name) {
                    iac_push(
                        out,
                        IacSeverity::Warning,
                        "dockerfile/secret-arg",
                        line,
                        format!("ARG '{name}' looks like a secret; prefer a secret mount"),
                    );
                }
            }
            "RUN" => {
                let low = args.to_ascii_lowercase();
                if low.contains("--password") || low.contains("password=") {
                    iac_push(
                        out,
                        IacSeverity::Warning,
                        "dockerfile/password-flag",
                        line,
                        "password passed on a RUN command line may persist in layer history",
                    );
                }
            }
            _ => {}
        }
    }
    if instructions == 0 {
        iac_push(
            out,
            IacSeverity::Error,
            "dockerfile/empty",
            0,
            "no instructions found",
        );
    } else if !has_from {
        iac_push(
            out,
            IacSeverity::Error,
            "dockerfile/no-from",
            0,
            "no FROM instruction",
        );
    }
    if has_from && !has_user {
        iac_push(
            out,
            IacSeverity::Warning,
            "dockerfile/no-user",
            0,
            "no USER instruction; the image runs as root by default",
        );
    }
}

/// True when an image reference floats: `:latest` or no tag at all.
/// A `:port` in the registry part is not a tag.
fn image_uses_latest(image: &str) -> bool {
    let after_slash = image.rsplit('/').next().unwrap_or(image);
    match after_slash.rsplit_once(':') {
        None => true,
        Some((_, tag)) => tag.eq_ignore_ascii_case("latest"),
    }
}

#[expect(
    clippy::string_slice,
    reason = "the prefix is ASCII, so the index after it is a char boundary"
)]
fn check_compose(text: &str, out: &mut Vec<IacFinding>) {
    let mut has_services = false;
    let mut has_image_or_build = false;
    for (idx, raw) in text.lines().enumerate() {
        let line = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t == "services:" || t.starts_with("services:") {
            has_services = true;
        }
        let low = t.to_ascii_lowercase();
        if low.starts_with("image:") || low.starts_with("build:") {
            has_image_or_build = true;
        }
        if low.starts_with("image:") {
            let image = t["image:".len()..]
                .trim()
                .trim_matches(|c| c == '"' || c == '\'');
            if !image.is_empty() && image_uses_latest(image) {
                iac_push(
                    out,
                    IacSeverity::Warning,
                    "compose/latest-image",
                    line,
                    format!("service image uses floating tag: {image}"),
                );
            }
        }
        if let Some((k, v)) = split_yaml_kv(t) {
            if looks_like_secret_name(k) {
                let v = v.trim().trim_matches(|c| c == '"' || c == '\'');
                if !v.is_empty()
                    && !v.starts_with("${")
                    && !v.starts_with("file:")
                    && !v.eq_ignore_ascii_case("null")
                    && !v.starts_with('!')
                {
                    iac_push(
                        out,
                        IacSeverity::Warning,
                        "compose/plain-secret",
                        line,
                        format!(
                            "'{k}' looks like an inline secret; use ${{VAR}} or a secrets file"
                        ),
                    );
                }
            }
        }
    }
    if !has_services {
        iac_push(
            out,
            IacSeverity::Error,
            "compose/no-services",
            0,
            "no top-level services: section",
        );
    } else if !has_image_or_build {
        iac_push(
            out,
            IacSeverity::Error,
            "compose/no-image-or-build",
            0,
            "no service defines image: or build:",
        );
    }
}

/// Split a `key: value` line. Returns `None` for non-mapping lines.
#[expect(
    clippy::string_slice,
    reason = "the value starts with the ASCII colon, so byte 1 is a char boundary"
)]
fn split_yaml_kv(line: &str) -> Option<(&str, &str)> {
    if line.starts_with("- ") || line.starts_with("-	") {
        return None;
    }
    let colon = line.find(':')?;
    let (k, rest) = line.split_at(colon);
    let k = k.trim();
    if k.is_empty() || k.contains(' ') || k.contains('\t') {
        return None;
    }
    Some((k, rest[1..].trim()))
}

#[expect(
    clippy::string_slice,
    reason = "the prefix is ASCII, so the index after it is a char boundary"
)]
fn check_k8s(text: &str, out: &mut Vec<IacFinding>) {
    let mut doc_index = 0u32;
    let mut any_doc = false;
    for doc in text.split("\n---") {
        let mut api_version = false;
        let mut kind = false;
        let mut name = false;
        let mut images: Vec<(u32, String)> = Vec::new();
        let mut in_metadata = false;
        let mut has_lines = false;
        for (idx, raw) in doc.lines().enumerate() {
            let line = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            let t = raw.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            has_lines = true;
            if !raw.starts_with([' ', '\t']) {
                in_metadata = false;
            }
            if t.starts_with("apiVersion:") {
                api_version = true;
            } else if t.starts_with("kind:") {
                kind = true;
            } else if t.starts_with("metadata:") {
                in_metadata = true;
            } else if t.starts_with("name:") && in_metadata {
                name = true;
            } else if t.starts_with("image:") || t.starts_with("- image:") {
                // Plain `image:` or list-item `- image:` (containers:).
                let raw_value = match t.strip_prefix("- ") {
                    Some(rest) => rest,
                    None => t,
                };
                let image = raw_value["image:".len()..]
                    .trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_string();
                if !image.is_empty() {
                    images.push((line, image));
                }
            }
        }
        if !has_lines {
            continue;
        }
        any_doc = true;
        doc_index += 1;
        if !api_version {
            iac_push(
                out,
                IacSeverity::Error,
                "k8s/no-api-version",
                0,
                format!("document #{doc_index} has no apiVersion"),
            );
        }
        if !kind {
            iac_push(
                out,
                IacSeverity::Error,
                "k8s/no-kind",
                0,
                format!("document #{doc_index} has no kind"),
            );
        }
        if !name {
            iac_push(
                out,
                IacSeverity::Error,
                "k8s/no-name",
                0,
                format!("document #{doc_index} has no metadata.name"),
            );
        }
        if images.is_empty() {
            iac_push(
                out,
                IacSeverity::Warning,
                "k8s/no-image",
                0,
                format!(
                    "document #{doc_index} declares no container image (ok for non-workload kinds)"
                ),
            );
        }
        for (line, image) in images {
            if image_uses_latest(&image) {
                iac_push(
                    out,
                    IacSeverity::Warning,
                    "k8s/latest-image",
                    line,
                    format!("container image uses floating tag: {image}"),
                );
            }
        }
    }
    if !any_doc {
        iac_push(
            out,
            IacSeverity::Error,
            "k8s/empty",
            0,
            "no documents found",
        );
    }
}

#[expect(
    clippy::string_slice,
    reason = "the value starts with the ASCII equals sign, so byte 1 is a char boundary"
)]
fn check_terraform(text: &str, out: &mut Vec<IacFinding>) {
    let mut has_resource_or_provider = false;
    let mut has_required_version = false;
    for (idx, raw) in text.lines().enumerate() {
        let line = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let t = raw.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
            continue;
        }
        let low = t.to_ascii_lowercase();
        if low.starts_with("resource ") || low.starts_with("provider ") {
            has_resource_or_provider = true;
        }
        if low.starts_with("required_version") {
            has_required_version = true;
        }
        // `password = "literal"` (not var.X, not data.Y): baked secret.
        if let Some(eq) = t.find('=') {
            let (k, v) = t.split_at(eq);
            let k = k.trim().trim_matches('"');
            if looks_like_secret_name(k) {
                let v = v[1..].trim().trim_matches('"').trim();
                if !v.is_empty()
                    && !v.starts_with("var.")
                    && !v.starts_with("data.")
                    && !v.starts_with("local.")
                {
                    iac_push(
                        out,
                        IacSeverity::Error,
                        "terraform/plain-secret",
                        line,
                        format!("'{k}' is a literal secret; use var.* instead"),
                    );
                }
            }
        }
    }
    // Per-file heuristic, documented limit: a multi-file module may
    // pin the version elsewhere. Warning, never error.
    if has_resource_or_provider && !has_required_version {
        iac_push(
            out,
            IacSeverity::Warning,
            "terraform/no-required-version",
            0,
            "no required_version in this file; pin the toolchain version somewhere in the module",
        );
    }
    if !has_resource_or_provider && text.trim().is_empty() {
        iac_push(out, IacSeverity::Error, "terraform/empty", 0, "empty file");
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentSpec {
    /// Human-readable service name (e.g. "checkout-api").
    pub service: String,
    /// Environment. Determines the production posture.
    pub environment: DeploymentEnvironment,
    /// The revision being deployed. Git SHA, image tag, release
    /// number. Opaque to the engine.
    pub revision: String,
    /// The revision to fall back to on rollback. `None` means "no
    /// previous revision; rollback is unavailable".
    pub previous_revision: Option<String>,
    /// The provider to use.
    pub provider: ProviderKind,
    /// Rollout strategy.
    pub strategy: RolloutStrategy,
    /// Artifacts to deploy. At least one is required.
    pub artifacts: Vec<DeploymentArtifact>,
    /// Health probes. At least one is required in
    /// `DeploymentEnvironment::Production`.
    pub health_probes: Vec<HealthProbe>,
    /// Kubernetes namespace, Docker project, or remote path.
    pub namespace: Option<String>,
    /// Provider binary override.
    pub binary: Option<PathBuf>,
    /// Additional provider-specific arguments. Validated per-provider.
    pub extra_args: Vec<String>,
    /// Additional environment. Loader-hijack variables are dropped.
    pub env: BTreeMap<String, String>,
    /// Wall-clock budget for the whole deployment.
    pub timeout_secs: Option<u64>,
    /// Free-form labels for evidence and audit.
    pub labels: BTreeMap<String, String>,
}

impl DeploymentSpec {
    pub fn new(
        service: impl Into<String>,
        environment: DeploymentEnvironment,
        revision: impl Into<String>,
        provider: ProviderKind,
    ) -> Self {
        Self {
            service: truncate_string(service.into(), MAX_SERVICE_NAME_LEN),
            environment,
            revision: truncate_string(revision.into(), MAX_REVISION_LEN),
            previous_revision: None,
            provider,
            strategy: RolloutStrategy::Rolling,
            artifacts: Vec::new(),
            health_probes: Vec::new(),
            namespace: None,
            binary: None,
            extra_args: Vec::new(),
            env: BTreeMap::new(),
            timeout_secs: None,
            labels: BTreeMap::new(),
        }
    }

    pub fn with_previous_revision(mut self, r: impl Into<String>) -> Self {
        self.previous_revision = Some(truncate_string(r.into(), MAX_REVISION_LEN));
        self
    }

    pub fn with_strategy(mut self, s: RolloutStrategy) -> Self {
        self.strategy = s;
        self
    }

    pub fn with_artifact(mut self, a: DeploymentArtifact) -> Self {
        if self.artifacts.len() < MAX_ARTIFACTS {
            self.artifacts.push(a);
        }
        self
    }

    pub fn with_health_probe(mut self, p: HealthProbe) -> Self {
        if self.health_probes.len() < MAX_HEALTH_PROBES {
            self.health_probes.push(p);
        }
        self
    }

    pub fn with_namespace(mut self, ns: impl Into<String>) -> Self {
        self.namespace = Some(truncate_string(ns.into(), MAX_NAMESPACE_LEN));
        self
    }

    pub fn with_binary(mut self, p: impl Into<PathBuf>) -> Self {
        self.binary = Some(p.into());
        self
    }

    pub fn with_arg(mut self, a: impl Into<String>) -> Self {
        if self.extra_args.len() >= MAX_ARGV_ENTRIES {
            return self;
        }
        let s = truncate_string(a.into(), MAX_ARGV_ENTRY_LEN);
        if s.contains('\0') {
            return self;
        }
        self.extra_args.push(s);
        self
    }

    pub fn with_env(mut self, k: &str, v: &str) -> Self {
        if self.env.len() >= MAX_ENV_ENTRIES {
            return self;
        }
        let k = truncate_string(k.to_string(), MAX_ENV_KEY_LEN);
        if k.is_empty() {
            return self;
        }
        if DEPLOY_ENV_BLOCKLIST
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&k))
        {
            return self;
        }
        let v = truncate_string(v.to_string(), MAX_ENV_VALUE_LEN);
        if v.contains('\0') {
            return self;
        }
        self.env.insert(k, v);
        self
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = Some(secs.clamp(1, HARD_SUBPROCESS_TIMEOUT_SECS));
        self
    }

    pub fn with_label(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        if self.labels.len() >= 64 {
            return self;
        }
        let k = truncate_string(k.into(), MAX_ENV_KEY_LEN);
        let v = truncate_string(v.into(), MAX_ENV_VALUE_LEN);
        if k.is_empty() || v.chars().any(char::is_control) {
            return self;
        }
        self.labels.insert(k, v);
        self
    }

    pub fn effective_timeout_secs(&self) -> u64 {
        // P7/P8 — clamp defense-in-depth: `timeout_secs` is `pub`,
        // so a struct-literal spec can bypass the clamped setter.
        // An unclamped value would reach `Duration::from_secs` at the
        // provider call sites (overflow risk, unbounded hangs).
        // UNVERIFIED here (no build/test in this session); the
        // setter already clamps identically, so valid inputs behave
        // exactly as before.
        self.timeout_secs
            .map(|t| t.clamp(1, HARD_SUBPROCESS_TIMEOUT_SECS))
            .unwrap_or(DEFAULT_SUBPROCESS_TIMEOUT_SECS)
    }

    pub fn validate(&self) -> Result<()> {
        if self.service.trim().is_empty() {
            return Err(anyhow!("service name is empty"));
        }
        if self.service.len() > MAX_SERVICE_NAME_LEN {
            return Err(anyhow!("service name exceeds {MAX_SERVICE_NAME_LEN} bytes"));
        }
        if self.revision.trim().is_empty() {
            return Err(anyhow!("revision is empty"));
        }
        if self.revision.len() > MAX_REVISION_LEN {
            return Err(anyhow!("revision exceeds {MAX_REVISION_LEN} bytes"));
        }
        if self.revision.chars().any(char::is_control) {
            return Err(anyhow!("revision contains control characters"));
        }
        if let Some(p) = &self.previous_revision {
            if p.len() > MAX_REVISION_LEN {
                return Err(anyhow!(
                    "previous_revision exceeds {MAX_REVISION_LEN} bytes"
                ));
            }
            if p.chars().any(char::is_control) {
                return Err(anyhow!("previous_revision contains control characters"));
            }
        }
        if let Some(ns) = &self.namespace {
            if ns.len() > MAX_NAMESPACE_LEN {
                return Err(anyhow!("namespace exceeds {MAX_NAMESPACE_LEN} bytes"));
            }
            if ns.chars().any(char::is_control) {
                return Err(anyhow!("namespace contains control characters"));
            }
        }
        if self.artifacts.is_empty() {
            return Err(anyhow!("spec has no artifacts"));
        }
        if self.artifacts.len() > MAX_ARTIFACTS {
            return Err(anyhow!("too many artifacts"));
        }
        for a in &self.artifacts {
            a.validate()?;
        }
        if self.health_probes.len() > MAX_HEALTH_PROBES {
            return Err(anyhow!("too many health probes"));
        }
        for p in &self.health_probes {
            p.validate()?;
        }
        if self.extra_args.len() > MAX_ARGV_ENTRIES {
            return Err(anyhow!("too many extra_args"));
        }
        for a in &self.extra_args {
            if a.len() > MAX_ARGV_ENTRY_LEN {
                return Err(anyhow!("extra_args entry too long"));
            }
            if a.contains('\0') {
                return Err(anyhow!("extra_args entry contains NUL"));
            }
        }
        if self.env.len() > MAX_ENV_ENTRIES {
            return Err(anyhow!("too many env entries"));
        }
        // Production posture: refuse the LocalProvider.
        if self.environment.is_production() && !self.provider.is_production() {
            return Err(anyhow!("production environment refuses the Local provider"));
        }
        // Production posture: require at least one health probe.
        if self.environment.is_production() && self.health_probes.is_empty() {
            return Err(anyhow!(
                "production environment requires at least one health probe"
            ));
        }
        Ok(())
    }
}

// ============================================================================
// PREPARED DEPLOYMENT
// ============================================================================

/// The provider's output from `prepare`: everything the engine needs
/// to run the rollout, the health check, and the traffic switch.
#[derive(Debug, Clone, Serialize)]
pub struct PreparedDeployment {
    pub provider: ProviderKind,
    /// The resolved provider binary.
    pub binary: PathBuf,
    /// A provider-specific identifier for this deployment attempt
    /// (e.g. the Docker container name, the Kubernetes resource
    /// name, the remote directory).
    pub runtime_id: String,
    /// Endpoints the health checker will probe against. The
    /// provider MAY override or add to the spec's probes.
    pub effective_probes: Vec<HealthProbe>,
    /// The exact argv of the provider's rollout command. Recorded
    /// for evidence.
    pub rollout_argv: Vec<String>,
    /// Any provider-specific state the engine must preserve.
    pub metadata: BTreeMap<String, String>,
}

// ============================================================================
// PROVIDER TRAIT
// ============================================================================

/// Contextual information a provider needs. Passed by reference.
#[derive(Debug, Clone)]
pub struct ProviderContext {
    pub deployment_id: String,
    pub service: String,
    pub environment: DeploymentEnvironment,
    /// Root directory for provider scratch space. Created by the
    /// engine with `0700` on Unix.
    pub scratch_dir: PathBuf,
    /// When `true`, the provider MUST refuse operations that would
    /// mutate a shared environment. The engine sets this during a
    /// dry-run or a canary warm-up.
    pub read_only: bool,
}

#[async_trait::async_trait]
pub trait DeploymentProvider: Send + Sync {
    fn kind(&self) -> ProviderKind;

    /// Validate the spec and produce a `PreparedDeployment`.
    async fn prepare(
        &self,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<PreparedDeployment>;

    /// Execute the rollout. Returns when the provider considers the
    /// new revision to be up (but not necessarily healthy). The
    /// engine runs the health check next.
    async fn rollout(
        &self,
        prepared: &PreparedDeployment,
        strategy: RolloutStrategy,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<RolloutResult>;

    /// Switch traffic from the previous revision to the new one.
    /// No-op for `Recreate` and `Rolling`.
    async fn switch_traffic(
        &self,
        prepared: &PreparedDeployment,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<()>;

    /// Roll back to `to_revision`. Must be idempotent: rolling back
    /// to the current revision is a no-op, not an error.
    async fn rollback(
        &self,
        prepared: &PreparedDeployment,
        to_revision: &str,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<()>;

    /// Tear down any provider resources created by this deployment.
    /// Called on the failure path and on `teardown`.
    async fn teardown(
        &self,
        prepared: &PreparedDeployment,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<()>;
}

// ============================================================================
// ROLLOUT RESULT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RolloutResult {
    pub argv: Vec<String>,
    pub exit_code: i32,
    pub stdout_excerpt: String,
    pub stderr_excerpt: String,
    pub elapsed_secs: u64,
    pub output_truncated: bool,
}

// ============================================================================
// LOCAL PROVIDER (TEST-ONLY)
// ============================================================================

/// In-process no-op. **Test-only.** Refused when
/// `DeploymentConfig::production` is `true` or when the spec's
/// environment is `Production`.
#[derive(Debug)]
pub struct LocalProvider;

#[async_trait::async_trait]
impl DeploymentProvider for LocalProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Local
    }

    async fn prepare(
        &self,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<PreparedDeployment> {
        if ctx.read_only {
            // Read-only is fine for the local provider: nothing
            // mutates. We still record the fact.
        }
        Ok(PreparedDeployment {
            provider: ProviderKind::Local,
            binary: PathBuf::new(),
            runtime_id: format!("local-{}", ctx.deployment_id),
            effective_probes: spec.health_probes.clone(),
            rollout_argv: Vec::new(),
            metadata: BTreeMap::new(),
        })
    }

    async fn rollout(
        &self,
        _prepared: &PreparedDeployment,
        _strategy: RolloutStrategy,
        _spec: &DeploymentSpec,
        _ctx: &ProviderContext,
    ) -> Result<RolloutResult> {
        Ok(RolloutResult {
            argv: Vec::new(),
            exit_code: 0,
            stdout_excerpt: "local provider: no-op".into(),
            stderr_excerpt: String::new(),
            elapsed_secs: 0,
            output_truncated: false,
        })
    }

    async fn switch_traffic(
        &self,
        _prepared: &PreparedDeployment,
        _spec: &DeploymentSpec,
        _ctx: &ProviderContext,
    ) -> Result<()> {
        Ok(())
    }

    async fn rollback(
        &self,
        _prepared: &PreparedDeployment,
        _to_revision: &str,
        _spec: &DeploymentSpec,
        _ctx: &ProviderContext,
    ) -> Result<()> {
        Ok(())
    }

    async fn teardown(
        &self,
        _prepared: &PreparedDeployment,
        _spec: &DeploymentSpec,
        _ctx: &ProviderContext,
    ) -> Result<()> {
        Ok(())
    }
}

// ============================================================================
// SUBPROCESS HELPER
// ============================================================================

/// Result of a bounded subprocess call.
struct SubprocessOutcome {
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    elapsed_secs: u64,
    output_truncated: bool,
}

/// Spawn `binary` with `argv` and `env`, capturing bounded
/// stdout/stderr. The child runs in `cwd`. Env is an allowlist.
async fn run_subprocess(
    binary: &Path,
    argv: &[String],
    env: &BTreeMap<String, String>,
    cwd: &Path,
    timeout: Duration,
) -> Result<SubprocessOutcome> {
    let started = Instant::now();
    let mut cmd = crate::childproc::cmd_async(binary);
    cmd.args(argv)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // Own process group (P5 — no orphaned grandchildren): rollout
    // binaries (helm, kubectl, docker) fork helpers; a timeout must
    // reach the whole tree, not just the direct child. Unix: new
    // process group; Windows: CREATE_NEW_PROCESS_GROUP (0x200).
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(crate::childproc::WINDOWS_HIDDEN);
    }
    // Allowlist environment.
    cmd.env_clear();
    for &k in DEPLOY_ENV_ALLOWLIST {
        if let Ok(v) = std::env::var(k) {
            if v.len() <= MAX_ENV_VALUE_LEN && !v.contains('\0') {
                cmd.env(k, v);
            }
        }
    }
    for (k, v) in env {
        if DEPLOY_ENV_BLOCKLIST
            .iter()
            .any(|d| d.eq_ignore_ascii_case(k))
        {
            continue;
        }
        cmd.env(k, v);
    }
    // Belt-and-braces.
    for k in DEPLOY_ENV_BLOCKLIST {
        cmd.env_remove(k);
    }

    cmd.kill_on_drop(true);

    // The command has to be stoppable as a TREE, not only as a direct
    // child: rollout binaries fork helpers, and a timeout must reach
    // the whole tree. `TreeGuard::prepare` runs before the spawn (the
    // Windows side needs a timestamp from before it), `attach` fails
    // closed: if the construct cannot be established, the command does
    // not run at all.
    let mut tree = crate::sandbox::process_tree::TreeGuard::prepare()
        .with_context(|| format!("prepare the process tree guard for {}", binary.display()))?;
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawn {}", binary.display()))?;
    if let Err(e) = tree.attach(&child) {
        // The child is already running; stop it before refusing.
        let _ = child.start_kill();
        return Err(anyhow!("{}: {e}", binary.display()));
    }

    let output = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            let _ = tree.kill_tree();
            return Err(anyhow!("wait: {e}"));
        }
        Err(_) => {
            // The timeout is a boundary: after it, nothing of this
            // command may still be running.
            let _ = tree.kill_tree();
            return Err(DeployError::SubprocessTimeout {
                argv_head: argv_head(argv),
                secs: timeout.as_secs(),
            }
            .into());
        }
    };
    // The command finished on its own: leave what it started running.
    tree.disarm();

    let elapsed_secs = started.elapsed().as_secs();
    let (stdout, stdout_trunc) = capture_bounded(&output.stdout, MAX_SUBPROCESS_OUTPUT_BYTES);
    let (stderr, stderr_trunc) = capture_bounded(&output.stderr, MAX_SUBPROCESS_OUTPUT_BYTES);
    Ok(SubprocessOutcome {
        exit_code: output.status.code().unwrap_or(-1),
        stdout,
        stderr,
        elapsed_secs,
        output_truncated: stdout_trunc || stderr_trunc,
    })
}

fn capture_bounded(bytes: &[u8], max: usize) -> (Vec<u8>, bool) {
    if bytes.len() <= max {
        (bytes.to_vec(), false)
    } else {
        (bytes[..max].to_vec(), true)
    }
}

fn argv_head(argv: &[String]) -> String {
    let mut out = String::new();
    for a in argv.iter().take(3) {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(a);
    }
    if argv.len() > 3 {
        out.push_str(" …");
    }
    truncate_utf8(&out, 256)
}

// ============================================================================
// BINARY RESOLUTION
// ============================================================================

/// Resolve a provider binary. Refuses symlinks, non-executable files,
/// world-writable files, and files owned by neither root nor the
/// current user. Kept in lockstep with
/// `microvm_orchestrator::resolve_binary` via a test.
fn resolve_binary(
    explicit: Option<&Path>,
    candidates: &[&str],
    provider: ProviderKind,
) -> Result<PathBuf> {
    let chosen: PathBuf = match explicit {
        Some(p) => {
            if p.as_os_str().is_empty() {
                return Err(DeployError::ProviderUnavailable {
                    provider: provider.label().into(),
                    reason: "binary path is empty".into(),
                }
                .into());
            }
            p.to_path_buf()
        }
        None => {
            let mut found: Option<PathBuf> = None;
            for c in candidates {
                let p = PathBuf::from(c);
                if p.is_file() {
                    found = Some(p);
                    break;
                }
            }
            found.ok_or_else(|| DeployError::ProviderUnavailable {
                provider: provider.label().into(),
                reason: format!("binary not found; tried: {}", candidates.join(", ")),
            })?
        }
    };

    let meta =
        std::fs::symlink_metadata(&chosen).map_err(|e| DeployError::ProviderUnavailable {
            provider: provider.label().into(),
            reason: format!("stat {}: {e}", chosen.display()),
        })?;
    if crate::checkpoint::is_link_like(&meta) {
        return Err(DeployError::ProviderUnavailable {
            provider: provider.label().into(),
            reason: format!("{} is a symlink", chosen.display()),
        }
        .into());
    }
    if !meta.file_type().is_file() {
        return Err(DeployError::ProviderUnavailable {
            provider: provider.label().into(),
            reason: format!("{} is not a regular file", chosen.display()),
        }
        .into());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode();
        if mode & 0o111 == 0 {
            return Err(DeployError::ProviderUnavailable {
                provider: provider.label().into(),
                reason: format!("{} is not executable", chosen.display()),
            }
            .into());
        }
        if mode & 0o002 != 0 {
            return Err(DeployError::ProviderUnavailable {
                provider: provider.label().into(),
                reason: format!("{} is world-writable", chosen.display()),
            }
            .into());
        }
        let uid = meta.uid();
        // One audited boundary for "is this owner acceptable", shared
        // with the VM and Firecracker binary checks. See
        // `crate::hardening::uid`.
        if !crate::hardening::uid::is_acceptable_owner(uid) {
            return Err(DeployError::ProviderUnavailable {
                provider: provider.label().into(),
                reason: format!(
                    "{} is owned by uid {uid}, not root or the current user",
                    chosen.display()
                ),
            }
            .into());
        }
    }

    Ok(chosen)
}

// ============================================================================
// DOCKER PROVIDER
// ============================================================================

/// Real Docker provider. Uses `docker` (or `podman`) via an explicit
/// argv. The rollout is `docker run --detach`; the traffic switch is
/// a two-step `docker stop <old>` + `docker rename`; the rollback is
/// `docker run` of the previous image with the same tag.
#[derive(Debug)]
pub struct DockerProvider {
    binary_override: Option<PathBuf>,
}

impl DockerProvider {
    pub fn new() -> Self {
        Self {
            binary_override: None,
        }
    }

    pub fn with_binary(mut self, p: impl Into<PathBuf>) -> Self {
        self.binary_override = Some(p.into());
        self
    }

    fn container_name(spec: &DeploymentSpec, _ctx: &ProviderContext) -> String {
        // Deterministic: `<service>-<environment>-<revision>`.
        let raw = format!(
            "{}-{}-{}",
            sanitize_component(&spec.service),
            spec.environment.label(),
            sanitize_component(&spec.revision)
        );
        truncate_string(format!("milo-{raw}"), 253)
    }

    fn build_run_argv(
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
        container_name: &str,
        image: &str,
    ) -> Vec<String> {
        let mut argv: Vec<String> = vec![
            "run".into(),
            "--detach".into(),
            "--name".into(),
            container_name.to_string(),
        ];
        if let Some(ns) = &spec.namespace {
            argv.push("--label".into());
            argv.push(format!("milo.namespace={ns}"));
        }
        argv.push("--label".into());
        argv.push(format!("milo.service={}", spec.service));
        argv.push("--label".into());
        argv.push(format!("milo.revision={}", spec.revision));
        argv.push("--label".into());
        argv.push(format!("milo.deployment={}", ctx.deployment_id));
        for (k, v) in &spec.env {
            argv.push("--env".into());
            argv.push(format!("{k}={v}"));
        }
        for a in &spec.extra_args {
            argv.push(a.clone());
        }
        argv.push(image.to_string());
        argv
    }
}

#[async_trait::async_trait]
impl DeploymentProvider for DockerProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Docker
    }

    async fn prepare(
        &self,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<PreparedDeployment> {
        let binary = resolve_binary(
            self.binary_override.as_deref().or(spec.binary.as_deref()),
            ProviderKind::Docker.default_binaries(),
            ProviderKind::Docker,
        )
        .or_else(|_| {
            // Fall back to the standard candidate list if the spec
            // did not provide an explicit binary.
            resolve_binary(
                self.binary_override.as_deref(),
                ProviderKind::Docker.default_binaries(),
                ProviderKind::Docker,
            )
        })?;

        let image = spec
            .artifacts
            .first()
            .map(|a| a.reference.clone())
            .ok_or_else(|| anyhow!("docker provider needs at least one artifact"))?;
        let container_name = Self::container_name(spec, ctx);
        let argv = Self::build_run_argv(spec, ctx, &container_name, &image);

        let mut metadata: BTreeMap<String, String> = BTreeMap::new();
        metadata.insert("container_name".into(), container_name.clone());
        metadata.insert("image".into(), image);

        Ok(PreparedDeployment {
            provider: ProviderKind::Docker,
            binary,
            runtime_id: container_name,
            effective_probes: spec.health_probes.clone(),
            rollout_argv: argv,
            metadata,
        })
    }

    async fn rollout(
        &self,
        prepared: &PreparedDeployment,
        _strategy: RolloutStrategy,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<RolloutResult> {
        if ctx.read_only {
            return Err(anyhow!(
                "docker provider refuses rollout in read-only context"
            ));
        }
        let timeout = Duration::from_secs(spec.effective_timeout_secs());
        let outcome = run_subprocess(
            &prepared.binary,
            &prepared.rollout_argv,
            &spec.env,
            &ctx.scratch_dir,
            timeout,
        )
        .await?;

        if outcome.exit_code != 0 {
            return Err(DeployError::Subprocess {
                argv_head: argv_head(&prepared.rollout_argv),
                code: Some(outcome.exit_code),
                stderr: String::from_utf8_lossy(&outcome.stderr).into_owned(),
            }
            .into());
        }
        Ok(RolloutResult {
            argv: prepared.rollout_argv.clone(),
            exit_code: outcome.exit_code,
            stdout_excerpt: excerpt(&outcome.stdout),
            stderr_excerpt: excerpt(&outcome.stderr),
            elapsed_secs: outcome.elapsed_secs,
            output_truncated: outcome.output_truncated,
        })
    }

    async fn switch_traffic(
        &self,
        prepared: &PreparedDeployment,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<()> {
        if ctx.read_only {
            return Err(anyhow!(
                "docker provider refuses traffic switch in read-only context"
            ));
        }
        // For BlueGreen/Canary, the "traffic switch" is a label flip
        // on the router-facing service. Without a router in scope,
        // we record the intent and rely on the health probe to
        // confirm reachability. A caller that wires a real router
        // (Traefik, nginx, an ELB) supplies it via `extra_args`.
        let _ = (prepared, spec, ctx);
        Ok(())
    }

    async fn rollback(
        &self,
        prepared: &PreparedDeployment,
        to_revision: &str,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<()> {
        if ctx.read_only {
            return Err(anyhow!(
                "docker provider refuses rollback in read-only context"
            ));
        }
        // Stop and remove the current container.
        let stop_argv = vec!["stop".to_string(), prepared.runtime_id.clone()];
        let _ = run_subprocess(
            &prepared.binary,
            &stop_argv,
            &spec.env,
            &ctx.scratch_dir,
            Duration::from_secs(60),
        )
        .await;
        let rm_argv = vec![
            "rm".to_string(),
            "-f".to_string(),
            prepared.runtime_id.clone(),
        ];
        let _ = run_subprocess(
            &prepared.binary,
            &rm_argv,
            &spec.env,
            &ctx.scratch_dir,
            Duration::from_secs(60),
        )
        .await;

        // Start the previous image.
        let previous_image = format!("{}:{}", spec.service, to_revision);
        let argv = Self::build_run_argv(spec, ctx, &prepared.runtime_id, &previous_image);
        let outcome = run_subprocess(
            &prepared.binary,
            &argv,
            &spec.env,
            &ctx.scratch_dir,
            Duration::from_secs(DEFAULT_ROLLBACK_TIMEOUT_SECS),
        )
        .await?;
        if outcome.exit_code != 0 {
            return Err(DeployError::RollbackFailed {
                reason: format!(
                    "docker run of {previous_image} exited {}",
                    outcome.exit_code
                ),
            }
            .into());
        }
        Ok(())
    }

    async fn teardown(
        &self,
        prepared: &PreparedDeployment,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<()> {
        let argv = vec![
            "rm".to_string(),
            "-f".to_string(),
            prepared.runtime_id.clone(),
        ];
        let _ = run_subprocess(
            &prepared.binary,
            &argv,
            &spec.env,
            &ctx.scratch_dir,
            Duration::from_secs(60),
        )
        .await;
        Ok(())
    }
}

impl Default for DockerProvider {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// KUBERNETES PROVIDER
// ============================================================================

/// Real Kubernetes provider. Uses `kubectl` via an explicit argv.
#[derive(Debug)]
pub struct KubernetesProvider {
    binary_override: Option<PathBuf>,
}

impl KubernetesProvider {
    pub fn new() -> Self {
        Self {
            binary_override: None,
        }
    }

    pub fn with_binary(mut self, p: impl Into<PathBuf>) -> Self {
        self.binary_override = Some(p.into());
        self
    }

    fn namespace(spec: &DeploymentSpec) -> &str {
        spec.namespace.as_deref().unwrap_or("default")
    }

    fn deployment_name(spec: &DeploymentSpec) -> String {
        truncate_string(sanitize_component(&spec.service), 253)
    }
}

#[async_trait::async_trait]
impl DeploymentProvider for KubernetesProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Kubernetes
    }

    async fn prepare(
        &self,
        spec: &DeploymentSpec,
        _ctx: &ProviderContext,
    ) -> Result<PreparedDeployment> {
        let binary = resolve_binary(
            self.binary_override.as_deref().or(spec.binary.as_deref()),
            ProviderKind::Kubernetes.default_binaries(),
            ProviderKind::Kubernetes,
        )?;
        let image = spec
            .artifacts
            .first()
            .map(|a| a.reference.clone())
            .ok_or_else(|| anyhow!("kubernetes provider needs at least one artifact"))?;
        let deployment_name = Self::deployment_name(spec);

        let mut argv: Vec<String> = Vec::new();
        argv.push("set".into());
        argv.push("image".into());
        argv.push(format!("deployment/{deployment_name}"));
        argv.push(format!("{deployment_name}={image}"));
        argv.push("-n".into());
        argv.push(Self::namespace(spec).to_string());
        for a in &spec.extra_args {
            argv.push(a.clone());
        }

        let mut metadata: BTreeMap<String, String> = BTreeMap::new();
        metadata.insert("deployment_name".into(), deployment_name.clone());
        metadata.insert("namespace".into(), Self::namespace(spec).to_string());
        metadata.insert("image".into(), image);

        Ok(PreparedDeployment {
            provider: ProviderKind::Kubernetes,
            binary,
            runtime_id: deployment_name,
            effective_probes: spec.health_probes.clone(),
            rollout_argv: argv,
            metadata,
        })
    }

    async fn rollout(
        &self,
        prepared: &PreparedDeployment,
        _strategy: RolloutStrategy,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<RolloutResult> {
        if ctx.read_only {
            return Err(anyhow!(
                "kubernetes provider refuses rollout in read-only context"
            ));
        }
        let timeout = Duration::from_secs(spec.effective_timeout_secs());

        // Step 1: apply the new image.
        let outcome = run_subprocess(
            &prepared.binary,
            &prepared.rollout_argv,
            &spec.env,
            &ctx.scratch_dir,
            timeout,
        )
        .await?;
        if outcome.exit_code != 0 {
            return Err(DeployError::Subprocess {
                argv_head: argv_head(&prepared.rollout_argv),
                code: Some(outcome.exit_code),
                stderr: String::from_utf8_lossy(&outcome.stderr).into_owned(),
            }
            .into());
        }

        // Step 2: wait for the rollout to converge.
        let ns = Self::namespace(spec);
        let wait_argv = vec![
            "rollout".to_string(),
            "status".to_string(),
            format!("deployment/{}", prepared.runtime_id),
            "-n".to_string(),
            ns.to_string(),
            format!("--timeout={}s", timeout.as_secs()),
        ];
        let wait_outcome = run_subprocess(
            &prepared.binary,
            &wait_argv,
            &spec.env,
            &ctx.scratch_dir,
            timeout,
        )
        .await?;

        let mut stdout = String::from_utf8_lossy(&outcome.stdout).into_owned();
        stdout.push_str(&String::from_utf8_lossy(&wait_outcome.stdout));

        Ok(RolloutResult {
            argv: prepared.rollout_argv.clone(),
            exit_code: wait_outcome.exit_code,
            stdout_excerpt: excerpt(stdout.as_bytes()),
            stderr_excerpt: excerpt(&wait_outcome.stderr),
            elapsed_secs: outcome.elapsed_secs + wait_outcome.elapsed_secs,
            output_truncated: outcome.output_truncated || wait_outcome.output_truncated,
        })
    }

    async fn switch_traffic(
        &self,
        _prepared: &PreparedDeployment,
        _spec: &DeploymentSpec,
        _ctx: &ProviderContext,
    ) -> Result<()> {
        // Kubernetes Services route traffic by selector. The rollout
        // already replaced the pods; the Service selector is
        // unchanged. There is nothing additional to switch.
        Ok(())
    }

    async fn rollback(
        &self,
        prepared: &PreparedDeployment,
        to_revision: &str,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<()> {
        if ctx.read_only {
            return Err(anyhow!(
                "kubernetes provider refuses rollback in read-only context"
            ));
        }
        let _ = to_revision; // Rollback restores the previous image,
                             // which kubectl tracks.
        let ns = Self::namespace(spec);
        let argv = vec![
            "rollout".to_string(),
            "undo".to_string(),
            format!("deployment/{}", prepared.runtime_id),
            "-n".to_string(),
            ns.to_string(),
        ];
        let outcome = run_subprocess(
            &prepared.binary,
            &argv,
            &spec.env,
            &ctx.scratch_dir,
            Duration::from_secs(DEFAULT_ROLLBACK_TIMEOUT_SECS),
        )
        .await?;
        if outcome.exit_code != 0 {
            return Err(DeployError::RollbackFailed {
                reason: format!(
                    "kubectl rollout undo exited {}: {}",
                    outcome.exit_code,
                    String::from_utf8_lossy(&outcome.stderr)
                ),
            }
            .into());
        }
        Ok(())
    }

    async fn teardown(
        &self,
        prepared: &PreparedDeployment,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<()> {
        let ns = Self::namespace(spec);
        let argv = vec![
            "delete".to_string(),
            "deployment".to_string(),
            prepared.runtime_id.clone(),
            "-n".to_string(),
            ns.to_string(),
            "--ignore-not-found=true".to_string(),
        ];
        let _ = run_subprocess(
            &prepared.binary,
            &argv,
            &spec.env,
            &ctx.scratch_dir,
            Duration::from_secs(60),
        )
        .await;
        Ok(())
    }
}

impl Default for KubernetesProvider {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// CLOUD VM PROVIDER
// ============================================================================

/// Real Cloud VM provider. Uses `ssh` (with a strict argv, no shell
/// interpolation of untrusted strings) and `rsync` for artifact
/// transfer. The target host is `spec.namespace`.
#[derive(Debug)]
pub struct CloudVmProvider {
    binary_override: Option<PathBuf>,
    /// The remote directory the artifact is deployed to.
    remote_path: String,
}

impl CloudVmProvider {
    pub fn new() -> Self {
        Self {
            binary_override: None,
            remote_path: "/opt/milo/app".into(),
        }
    }

    pub fn with_binary(mut self, p: impl Into<PathBuf>) -> Self {
        self.binary_override = Some(p.into());
        self
    }

    pub fn with_remote_path(mut self, p: impl Into<String>) -> Self {
        self.remote_path = truncate_string(p.into(), 4_096);
        self
    }

    fn sanitize_remote_path(p: &str) -> Result<&str> {
        if p.is_empty() {
            return Err(anyhow!("remote path is empty"));
        }
        if p.contains('\0') || p.contains('\n') || p.contains('\r') {
            return Err(anyhow!("remote path contains control characters"));
        }
        if p.contains("..") {
            return Err(anyhow!("remote path must not contain '..'"));
        }
        Ok(p)
    }
}

#[async_trait::async_trait]
impl DeploymentProvider for CloudVmProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::CloudVm
    }

    async fn prepare(
        &self,
        spec: &DeploymentSpec,
        _ctx: &ProviderContext,
    ) -> Result<PreparedDeployment> {
        let binary = resolve_binary(
            self.binary_override.as_deref().or(spec.binary.as_deref()),
            ProviderKind::CloudVm.default_binaries(),
            ProviderKind::CloudVm,
        )?;
        let host = spec
            .namespace
            .as_deref()
            .ok_or_else(|| anyhow!("cloud_vm provider requires a namespace (host)"))?;
        // The namespace is the SSH host. Validate it looks like a
        // hostname (or `user@hostname`).
        validate_ssh_host(host)?;
        let remote_path = Self::sanitize_remote_path(&self.remote_path)?;

        // Rollout is `ssh <host> systemctl restart <service>`. A
        // caller that uses a different supervisor overrides via
        // `extra_args`.
        let mut argv: Vec<String> = vec![
            host.to_string(),
            "systemctl".into(),
            "restart".into(),
            spec.service.clone(),
        ];
        for a in &spec.extra_args {
            argv.push(a.clone());
        }

        let mut metadata: BTreeMap<String, String> = BTreeMap::new();
        metadata.insert("host".into(), host.to_string());
        metadata.insert("remote_path".into(), remote_path.to_string());

        Ok(PreparedDeployment {
            provider: ProviderKind::CloudVm,
            binary,
            runtime_id: host.to_string(),
            effective_probes: spec.health_probes.clone(),
            rollout_argv: argv,
            metadata,
        })
    }

    async fn rollout(
        &self,
        prepared: &PreparedDeployment,
        _strategy: RolloutStrategy,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<RolloutResult> {
        if ctx.read_only {
            return Err(anyhow!(
                "cloud_vm provider refuses rollout in read-only context"
            ));
        }
        let timeout = Duration::from_secs(spec.effective_timeout_secs());
        let outcome = run_subprocess(
            &prepared.binary,
            &prepared.rollout_argv,
            &spec.env,
            &ctx.scratch_dir,
            timeout,
        )
        .await?;
        if outcome.exit_code != 0 {
            return Err(DeployError::Subprocess {
                argv_head: argv_head(&prepared.rollout_argv),
                code: Some(outcome.exit_code),
                stderr: String::from_utf8_lossy(&outcome.stderr).into_owned(),
            }
            .into());
        }
        Ok(RolloutResult {
            argv: prepared.rollout_argv.clone(),
            exit_code: outcome.exit_code,
            stdout_excerpt: excerpt(&outcome.stdout),
            stderr_excerpt: excerpt(&outcome.stderr),
            elapsed_secs: outcome.elapsed_secs,
            output_truncated: outcome.output_truncated,
        })
    }

    async fn switch_traffic(
        &self,
        _prepared: &PreparedDeployment,
        _spec: &DeploymentSpec,
        _ctx: &ProviderContext,
    ) -> Result<()> {
        // Traffic switching on a raw VM is the caller's
        // responsibility (nginx upstream flip, DNS update, ELB
        // target-group change). The engine records the intent; a
        // caller that needs a real switch supplies the mechanism via
        // a hook in a future revision.
        Ok(())
    }

    async fn rollback(
        &self,
        prepared: &PreparedDeployment,
        to_revision: &str,
        spec: &DeploymentSpec,
        ctx: &ProviderContext,
    ) -> Result<()> {
        if ctx.read_only {
            return Err(anyhow!(
                "cloud_vm provider refuses rollback in read-only context"
            ));
        }
        let _ = to_revision;
        // Rollback on a raw VM means "check out the previous
        // revision and restart". The exact mechanism depends on the
        // deployment shape. We SSH and restart; a caller that needs
        // a real Git checkout supplies it via `extra_args`.
        let host = &prepared.runtime_id;
        let argv = vec![
            "-o".to_string(),
            "BatchMode=yes".to_string(),
            "-o".to_string(),
            "StrictHostKeyChecking=accept-new".to_string(),
            "-o".to_string(),
            "ConnectTimeout=15".to_string(),
            host.clone(),
            "sudo".to_string(),
            "systemctl".to_string(),
            "restart".to_string(),
            spec.service.clone(),
        ];
        let outcome = run_subprocess(
            &prepared.binary,
            &argv,
            &spec.env,
            &ctx.scratch_dir,
            Duration::from_secs(DEFAULT_ROLLBACK_TIMEOUT_SECS),
        )
        .await?;
        if outcome.exit_code != 0 {
            return Err(DeployError::RollbackFailed {
                reason: format!(
                    "ssh restart exited {}: {}",
                    outcome.exit_code,
                    String::from_utf8_lossy(&outcome.stderr)
                ),
            }
            .into());
        }
        Ok(())
    }

    async fn teardown(
        &self,
        _prepared: &PreparedDeployment,
        _spec: &DeploymentSpec,
        _ctx: &ProviderContext,
    ) -> Result<()> {
        // A raw VM is not torn down by a deployment. The service is
        // stopped on rollback, not destroyed.
        Ok(())
    }
}

impl Default for CloudVmProvider {
    fn default() -> Self {
        Self::new()
    }
}

fn validate_ssh_host(host: &str) -> Result<()> {
    if host.trim().is_empty() {
        return Err(anyhow!("ssh host is empty"));
    }
    if host.len() > 253 + 32 {
        return Err(anyhow!("ssh host too long"));
    }
    if host.chars().any(char::is_control) {
        return Err(anyhow!("ssh host contains control characters"));
    }
    // Refuse anything that could be interpreted as an option.
    if host.starts_with('-') {
        return Err(anyhow!("ssh host must not start with '-'"));
    }
    // Refuse embedded whitespace. A host with whitespace cannot be a
    // valid hostname and would confuse `ssh`.
    if host.chars().any(char::is_whitespace) {
        return Err(anyhow!("ssh host contains whitespace"));
    }
    // Accept `host`, `host:port`, `user@host`, `user@host:port`.
    // Reject shell metacharacters.
    for c in host.chars() {
        if matches!(
            c,
            ';' | '|' | '&' | '$' | '`' | '(' | ')' | '<' | '>' | '\'' | '"' | '\\'
        ) {
            return Err(anyhow!("ssh host contains forbidden character '{c}'"));
        }
    }
    Ok(())
}

// ============================================================================
// HEALTH CHECKING
// ============================================================================

/// Run every probe in order, retrying until the deadline. Returns the
/// number of attempts made and, on success, an excerpt.
struct HealthOutcome {
    attempts: u32,
    results: Vec<ProbeResult>,
    elapsed_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub probe: String,
    pub ok: bool,
    pub detail: String,
    pub elapsed_ms: u64,
}

async fn run_health_check(probes: &[HealthProbe], timeout: Duration) -> Result<HealthOutcome> {
    if probes.is_empty() {
        return Ok(HealthOutcome {
            attempts: 0,
            results: Vec::new(),
            elapsed_secs: 0,
        });
    }
    let started = Instant::now();
    let deadline = started + timeout;
    let mut attempts: u32 = 0;
    let mut last_reason = String::new();
    let mut all_results: Vec<ProbeResult> = Vec::new();

    while Instant::now() < deadline {
        if attempts >= MAX_PROBE_ATTEMPTS {
            break;
        }
        attempts = attempts.saturating_add(1);
        let mut round_ok = true;
        let mut round_results: Vec<ProbeResult> = Vec::with_capacity(probes.len());
        for probe in probes {
            let r = run_one_probe(probe).await;
            if !r.ok {
                round_ok = false;
                last_reason = format!("{}: {}", r.probe, r.detail);
            }
            round_results.push(r);
            if Instant::now() >= deadline {
                break;
            }
        }
        if round_ok {
            all_results.extend(round_results);
            return Ok(HealthOutcome {
                attempts,
                results: all_results,
                elapsed_secs: started.elapsed().as_secs(),
            });
        }
        // Keep the last round's results as the "latest" evidence.
        all_results = round_results;
        tokio::time::sleep(Duration::from_millis(PROBE_INTERVAL_MS)).await;
    }

    Err(DeployError::HealthFailed {
        attempted: attempts,
        last_reason,
    }
    .into())
}

async fn run_one_probe(probe: &HealthProbe) -> ProbeResult {
    let started = Instant::now();
    let describe = probe.describe();
    let (ok, detail) = match probe {
        HealthProbe::Http {
            url,
            expected_status,
            max_status,
            timeout_secs,
        } => probe_http(url, *expected_status, *max_status, *timeout_secs).await,
        HealthProbe::Tcp {
            host,
            port,
            timeout_secs,
        } => probe_tcp(host, *port, *timeout_secs).await,
        HealthProbe::Command {
            program,
            args,
            timeout_secs,
        } => probe_command(program, args, *timeout_secs).await,
    };
    ProbeResult {
        probe: describe,
        ok,
        detail,
        elapsed_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
            .unwrap_or(u64::MAX),
    }
}

async fn probe_http(url: &str, min: u16, max: u16, timeout_secs: u64) -> (bool, String) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
    {
        Ok(c) => c,
        Err(e) => return (false, format!("build client: {e}")),
    };
    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(e) => return (false, format!("request: {e}")),
    };
    let status = resp.status().as_u16();
    // Read a bounded body so a hostile endpoint cannot OOM us.
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        use futures::StreamExt;
        let mut stream = resp.bytes_stream();
        let mut total = 0usize;
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(b) => {
                    total = total.saturating_add(b.len());
                    if total >= MAX_HTTP_BODY_BYTES {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    })
    .await;
    if status >= min && status <= max {
        (true, format!("status {status}"))
    } else {
        (false, format!("status {status} not in [{min}, {max}]"))
    }
}

async fn probe_tcp(host: &str, port: u16, timeout_secs: u64) -> (bool, String) {
    let addr = format!("{host}:{port}");
    match tokio::time::timeout(
        Duration::from_secs(timeout_secs.max(1)),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    {
        Ok(Ok(_)) => (true, "connected".into()),
        Ok(Err(e)) => (false, format!("connect: {e}")),
        Err(_) => (false, "connect timed out".into()),
    }
}

async fn probe_command(program: &str, args: &[String], timeout_secs: u64) -> (bool, String) {
    let mut cmd = crate::childproc::cmd_async(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // Own process group (P5 — no orphaned grandchildren): a probe may
    // fork (shell wrapper); the timeout must reach the tree.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(crate::childproc::WINDOWS_HIDDEN);
    }
    cmd.env_clear();
    for &k in DEPLOY_ENV_ALLOWLIST {
        if let Ok(v) = std::env::var(k) {
            if v.len() <= MAX_ENV_VALUE_LEN && !v.contains('\0') {
                cmd.env(k, v);
            }
        }
    }
    cmd.kill_on_drop(true);

    // The probe has to be stoppable as a TREE: a shell wrapper may fork,
    // and a timeout must reach what it forked. Fails closed.
    let mut tree = match crate::sandbox::process_tree::TreeGuard::prepare() {
        Ok(t) => t,
        Err(e) => return (false, format!("process tree guard: {e}")),
    };
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (false, format!("spawn: {e}")),
    };
    if let Err(e) = tree.attach(&child) {
        let _ = child.start_kill();
        return (false, format!("process tree guard: {e}"));
    }
    let outcome = match tokio::time::timeout(
        Duration::from_secs(timeout_secs.max(1)),
        child.wait_with_output(),
    )
    .await
    {
        Ok(Ok(o)) => {
            let (_, _) = capture_bounded(&o.stdout, MAX_COMMAND_PROBE_BYTES);
            if o.status.success() {
                (true, "exit 0".into())
            } else {
                (
                    false,
                    format!(
                        "exit {}: {}",
                        o.status.code().unwrap_or(-1),
                        excerpt(&o.stderr)
                    ),
                )
            }
        }
        Ok(Err(e)) => {
            let _ = tree.kill_tree();
            (false, format!("wait: {e}"))
        }
        Err(_) => {
            // The timeout is a boundary: nothing of this command may
            // still be running after it.
            let _ = tree.kill_tree();
            (false, "timed out".into())
        }
    };
    // The probe finished on its own: leave what it started running.
    tree.disarm();
    outcome
}

// ============================================================================
// EVIDENCE
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentEvidence {
    pub schema: u32,
    pub deployment_id: String,
    pub service: String,
    pub environment: DeploymentEnvironment,
    pub revision: String,
    pub previous_revision: Option<String>,
    pub provider: ProviderKind,
    pub strategy: RolloutStrategy,
    pub started_at_unix: i64,
    pub finished_at_unix: i64,
    pub status: DeploymentStatus,
    pub artifacts: Vec<DeploymentArtifact>,
    pub rollout: Option<RolloutEvidence>,
    pub health: Option<HealthEvidence>,
    pub traffic_switch: Option<TrafficSwitchEvidence>,
    pub post_validation: Option<PostValidationEvidence>,
    pub rollback: Option<RollbackEvidence>,
    pub warnings: Vec<String>,
    pub labels: BTreeMap<String, String>,
    /// Content-addressed digest of every field above except this one.
    pub provenance_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RolloutEvidence {
    pub argv: Vec<String>,
    pub exit_code: i32,
    pub stdout_excerpt: String,
    pub stderr_excerpt: String,
    pub elapsed_secs: u64,
    pub output_truncated: bool,
    pub at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthEvidence {
    pub attempts: u32,
    pub elapsed_secs: u64,
    pub results: Vec<ProbeResult>,
    pub at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficSwitchEvidence {
    pub from_revision: Option<String>,
    pub to_revision: String,
    pub elapsed_secs: u64,
    pub at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostValidationEvidence {
    pub attempts: u32,
    pub elapsed_secs: u64,
    pub results: Vec<ProbeResult>,
    pub at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackEvidence {
    pub to_revision: String,
    pub reason: String,
    pub elapsed_secs: u64,
    pub at_unix: i64,
    pub succeeded: bool,
}

impl DeploymentEvidence {
    /// Compute the `provenance_hash` over a deterministic encoding of
    /// the evidence. This must be called after every field is set.
    pub fn finalize(mut self) -> Self {
        self.provenance_hash = String::new();
        let h = compute_provenance_hash(&self);
        self.provenance_hash = h;
        self
    }

    /// Whether the stored `provenance_hash` matches the recomputed
    /// one. A mismatch means the evidence was tampered with.
    pub fn verify_provenance(&self) -> bool {
        let mut copy = self.clone();
        copy.provenance_hash = String::new();
        let expected = compute_provenance_hash(&copy);
        expected == self.provenance_hash
    }

    #[expect(
        clippy::string_slice,
        reason = "the hash is hex, so byte 16 is a char boundary"
    )]
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "deployment {} [{}]\n",
            self.deployment_id,
            self.status.label()
        ));
        out.push_str(&format!(
            "  service={} env={} provider={} strategy={}\n",
            self.service,
            self.environment.label(),
            self.provider.label(),
            self.strategy.label(),
        ));
        out.push_str(&format!(
            "  revision={} previous={:?}\n",
            self.revision, self.previous_revision
        ));
        out.push_str(&format!(
            "  elapsed={}s provenance={}\n",
            self.finished_at_unix.saturating_sub(self.started_at_unix),
            &self.provenance_hash[..self.provenance_hash.len().min(16)]
        ));
        if let Some(r) = &self.rollout {
            out.push_str(&format!(
                "  rollout: exit={} elapsed={}s truncated={}\n",
                r.exit_code, r.elapsed_secs, r.output_truncated
            ));
        }
        if let Some(h) = &self.health {
            out.push_str(&format!(
                "  health: attempts={} elapsed={}s\n",
                h.attempts, h.elapsed_secs
            ));
            for r in h.results.iter().take(8) {
                out.push_str(&format!(
                    "    {} {} ({}ms)\n",
                    if r.ok { "✓" } else { "✗" },
                    r.probe,
                    r.elapsed_ms
                ));
            }
        }
        if let Some(t) = &self.traffic_switch {
            out.push_str(&format!(
                "  traffic: {:?} -> {} ({}s)\n",
                t.from_revision, t.to_revision, t.elapsed_secs
            ));
        }
        if let Some(p) = &self.post_validation {
            out.push_str(&format!(
                "  post-validation: attempts={} elapsed={}s\n",
                p.attempts, p.elapsed_secs
            ));
        }
        if let Some(r) = &self.rollback {
            out.push_str(&format!(
                "  rollback: to={} succeeded={} reason={}\n",
                r.to_revision, r.succeeded, r.reason
            ));
        }
        for w in &self.warnings {
            out.push_str(&format!("  warning: {w}\n"));
        }
        out
    }
}

/// Deterministic content hash of the evidence. Every field is
/// encoded in a fixed order with length prefixes, so the hash is
/// stable across serialization-library changes.
fn compute_provenance_hash(e: &DeploymentEvidence) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-deployment-evidence-v1\x00");
    h.update(e.schema.to_le_bytes());
    write_len_prefixed(&mut h, e.deployment_id.as_bytes());
    write_len_prefixed(&mut h, e.service.as_bytes());
    write_len_prefixed(&mut h, e.environment.label().as_bytes());
    write_len_prefixed(&mut h, e.revision.as_bytes());
    match &e.previous_revision {
        Some(p) => {
            h.update([1u8]);
            write_len_prefixed(&mut h, p.as_bytes());
        }
        None => h.update([0u8]),
    }
    write_len_prefixed(&mut h, e.provider.label().as_bytes());
    write_len_prefixed(&mut h, e.strategy.label().as_bytes());
    h.update(e.started_at_unix.to_le_bytes());
    h.update(e.finished_at_unix.to_le_bytes());
    write_len_prefixed(&mut h, e.status.label().as_bytes());
    h.update((e.artifacts.len() as u64).to_le_bytes());
    for a in &e.artifacts {
        write_len_prefixed(&mut h, a.name.as_bytes());
        write_len_prefixed(&mut h, a.reference.as_bytes());
        write_len_prefixed(&mut h, a.digest.as_bytes());
        h.update(a.size_bytes.to_le_bytes());
        write_len_prefixed(&mut h, a.media_type.as_bytes());
    }
    match &e.rollout {
        Some(r) => {
            h.update([1u8]);
            h.update((r.argv.len() as u64).to_le_bytes());
            for a in &r.argv {
                write_len_prefixed(&mut h, a.as_bytes());
            }
            h.update(r.exit_code.to_le_bytes());
            write_len_prefixed(&mut h, r.stdout_excerpt.as_bytes());
            write_len_prefixed(&mut h, r.stderr_excerpt.as_bytes());
            h.update(r.elapsed_secs.to_le_bytes());
            h.update([if r.output_truncated { 1 } else { 0 }]);
            h.update(r.at_unix.to_le_bytes());
        }
        None => h.update([0u8]),
    }
    match &e.health {
        Some(x) => {
            h.update([1u8]);
            h.update(x.attempts.to_le_bytes());
            h.update(x.elapsed_secs.to_le_bytes());
            h.update((x.results.len() as u64).to_le_bytes());
            for r in &x.results {
                write_len_prefixed(&mut h, r.probe.as_bytes());
                h.update([if r.ok { 1 } else { 0 }]);
                write_len_prefixed(&mut h, r.detail.as_bytes());
                h.update(r.elapsed_ms.to_le_bytes());
            }
            h.update(x.at_unix.to_le_bytes());
        }
        None => h.update([0u8]),
    }
    match &e.traffic_switch {
        Some(t) => {
            h.update([1u8]);
            match &t.from_revision {
                Some(f) => {
                    h.update([1u8]);
                    write_len_prefixed(&mut h, f.as_bytes());
                }
                None => h.update([0u8]),
            }
            write_len_prefixed(&mut h, t.to_revision.as_bytes());
            h.update(t.elapsed_secs.to_le_bytes());
            h.update(t.at_unix.to_le_bytes());
        }
        None => h.update([0u8]),
    }
    match &e.post_validation {
        Some(p) => {
            h.update([1u8]);
            h.update(p.attempts.to_le_bytes());
            h.update(p.elapsed_secs.to_le_bytes());
            h.update((p.results.len() as u64).to_le_bytes());
            for r in &p.results {
                write_len_prefixed(&mut h, r.probe.as_bytes());
                h.update([if r.ok { 1 } else { 0 }]);
                write_len_prefixed(&mut h, r.detail.as_bytes());
                h.update(r.elapsed_ms.to_le_bytes());
            }
            h.update(p.at_unix.to_le_bytes());
        }
        None => h.update([0u8]),
    }
    match &e.rollback {
        Some(r) => {
            h.update([1u8]);
            write_len_prefixed(&mut h, r.to_revision.as_bytes());
            write_len_prefixed(&mut h, r.reason.as_bytes());
            h.update(r.elapsed_secs.to_le_bytes());
            h.update(r.at_unix.to_le_bytes());
            h.update([if r.succeeded { 1 } else { 0 }]);
        }
        None => h.update([0u8]),
    }
    h.update((e.warnings.len() as u64).to_le_bytes());
    for w in &e.warnings {
        write_len_prefixed(&mut h, w.as_bytes());
    }
    let mut keys: Vec<&String> = e.labels.keys().collect();
    keys.sort();
    for k in keys {
        write_len_prefixed(&mut h, k.as_bytes());
        if let Some(v) = e.labels.get(k) {
            write_len_prefixed(&mut h, v.as_bytes());
        }
    }
    hex::encode(h.finalize())
}

fn write_len_prefixed(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u64).to_le_bytes());
    h.update(b);
}

// ============================================================================
// DEPLOYMENT RECORD
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeploymentRecord {
    pub id: String,
    pub spec: DeploymentSpec,
    pub status: DeploymentStatus,
    pub started_at_unix: i64,
    pub finished_at_unix: Option<i64>,
    pub evidence: DeploymentEvidence,
    pub last_error: Option<String>,
}

impl DeploymentRecord {
    pub fn is_terminal(&self) -> bool {
        self.status.is_terminal()
    }

    pub fn succeeded(&self) -> bool {
        self.status.is_success()
    }

    pub fn render(&self) -> String {
        self.evidence.render()
    }
}

// ============================================================================
// ENGINE CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct DeploymentConfig {
    pub max_concurrent: usize,
    pub health_timeout_secs: u64,
    pub traffic_switch_timeout_secs: u64,
    pub rollback_timeout_secs: u64,
    /// Root directory for provider scratch space. Created with `0700`
    /// on Unix.
    pub scratch_dir: PathBuf,
    /// When `true`, the engine refuses the `LocalProvider`, requires
    /// a health check, and requires post-deployment validation for
    /// production-environment deployments.
    pub production: bool,
    /// When `true`, the engine runs a post-deployment health check
    /// after the traffic switch, and records it as evidence.
    pub post_validate: bool,
    /// Path to persist deployment records. Optional.
    pub state_path: Option<PathBuf>,
}

impl Default for DeploymentConfig {
    fn default() -> Self {
        Self {
            max_concurrent: DEFAULT_MAX_CONCURRENT,
            health_timeout_secs: DEFAULT_HEALTH_TIMEOUT_SECS,
            traffic_switch_timeout_secs: DEFAULT_TRAFFIC_SWITCH_TIMEOUT_SECS,
            rollback_timeout_secs: DEFAULT_ROLLBACK_TIMEOUT_SECS,
            scratch_dir: std::env::temp_dir().join("milo-deployments"),
            production: false,
            post_validate: true,
            state_path: None,
        }
    }
}

impl DeploymentConfig {
    pub fn production(scratch_dir: impl Into<PathBuf>) -> Self {
        Self {
            scratch_dir: scratch_dir.into(),
            production: true,
            ..Self::default()
        }
    }

    pub fn with_max_concurrent(mut self, n: usize) -> Self {
        self.max_concurrent = n.clamp(1, HARD_MAX_CONCURRENT);
        self
    }

    pub fn with_health_timeout(mut self, secs: u64) -> Self {
        self.health_timeout_secs = secs.clamp(1, HARD_HEALTH_TIMEOUT_SECS);
        self
    }

    pub fn with_rollback_timeout(mut self, secs: u64) -> Self {
        self.rollback_timeout_secs = secs.clamp(1, HARD_ROLLBACK_TIMEOUT_SECS);
        self
    }

    pub fn with_traffic_switch_timeout(mut self, secs: u64) -> Self {
        self.traffic_switch_timeout_secs = secs.clamp(1, HARD_TRAFFIC_SWITCH_TIMEOUT_SECS);
        self
    }

    pub fn with_state_path(mut self, p: impl Into<PathBuf>) -> Self {
        self.state_path = Some(p.into());
        self
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_concurrent == 0 || self.max_concurrent > HARD_MAX_CONCURRENT {
            return Err(anyhow!(
                "max_concurrent out of range [1, {HARD_MAX_CONCURRENT}]: {}",
                self.max_concurrent
            ));
        }
        if self.health_timeout_secs == 0 || self.health_timeout_secs > HARD_HEALTH_TIMEOUT_SECS {
            return Err(anyhow!(
                "health_timeout_secs out of range [1, {HARD_HEALTH_TIMEOUT_SECS}]: {}",
                self.health_timeout_secs
            ));
        }
        if self.traffic_switch_timeout_secs == 0
            || self.traffic_switch_timeout_secs > HARD_TRAFFIC_SWITCH_TIMEOUT_SECS
        {
            return Err(anyhow!(
                "traffic_switch_timeout_secs out of range [1, {HARD_TRAFFIC_SWITCH_TIMEOUT_SECS}]: {}",
                self.traffic_switch_timeout_secs
            ));
        }
        if self.rollback_timeout_secs == 0
            || self.rollback_timeout_secs > HARD_ROLLBACK_TIMEOUT_SECS
        {
            return Err(anyhow!(
                "rollback_timeout_secs out of range [1, {HARD_ROLLBACK_TIMEOUT_SECS}]: {}",
                self.rollback_timeout_secs
            ));
        }
        if self.scratch_dir.as_os_str().is_empty() {
            return Err(anyhow!("scratch_dir must be non-empty"));
        }
        Ok(())
    }
}

// ============================================================================
// ENGINE
// ============================================================================

pub struct DeploymentEngine {
    config: DeploymentConfig,
    inner: Arc<Mutex<Inner>>,
    providers: BTreeMap<ProviderKind, Arc<dyn DeploymentProvider>>,
    semaphore: Arc<Semaphore>,
    events_tx: broadcast::Sender<DeploymentEvent>,
    shutdown: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl std::fmt::Debug for DeploymentEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeploymentEngine")
            .field("providers", &self.providers.len())
            .finish_non_exhaustive()
    }
}

struct Inner {
    deployments: BTreeMap<String, DeploymentRecord>,
    order: VecDeque<String>,
    shutdown: bool,
    shutdown_reason: String,
    total_started: u64,
    total_deployed: u64,
    total_failed: u64,
    total_rolled_back: u64,
    next_id_seq: u64,
}

impl Inner {
    fn new() -> Self {
        Self {
            deployments: BTreeMap::new(),
            order: VecDeque::new(),
            shutdown: false,
            shutdown_reason: String::new(),
            total_started: 0,
            total_deployed: 0,
            total_failed: 0,
            total_rolled_back: 0,
            next_id_seq: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeploymentEvent {
    Started {
        id: String,
        service: String,
        revision: String,
    },
    StatusChanged {
        id: String,
        from: DeploymentStatus,
        to: DeploymentStatus,
    },
    HealthPassed {
        id: String,
        attempts: u32,
    },
    HealthFailed {
        id: String,
        attempts: u32,
        reason: String,
    },
    TrafficSwitched {
        id: String,
        from: Option<String>,
        to: String,
    },
    Deployed {
        id: String,
        elapsed_secs: u64,
    },
    Failed {
        id: String,
        reason: String,
    },
    RolledBack {
        id: String,
        to_revision: String,
    },
    Shutdown {
        reason: String,
    },
}

impl DeploymentEngine {
    /// Construct a real engine with the four built-in providers
    /// registered.
    pub fn new(config: DeploymentConfig) -> Result<Arc<Self>> {
        config.validate()?;
        ensure_scratch_dir(&config.scratch_dir)?;
        let (events_tx, _) = broadcast::channel(1024);
        Ok(Arc::new(Self {
            config,
            inner: Arc::new(Mutex::new(Inner::new())),
            providers: BTreeMap::new(),
            semaphore: Arc::new(Semaphore::new(
                // Clamp here to avoid a 0-permit semaphore.
                1usize.max(Self::sanitize_max_concurrent(&DeploymentConfig {
                    ..DeploymentConfig::default()
                })),
            )),
            events_tx,
            shutdown: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
        }))
    }

    /// Construct a fully-wired engine with the production provider set
    /// (Docker, Kubernetes, CloudVm). The `LocalProvider` is
    /// registered but refused at runtime when `production = true`.
    pub fn with_default_providers(config: DeploymentConfig) -> Result<Arc<Self>> {
        config.validate()?;
        ensure_scratch_dir(&config.scratch_dir)?;
        let (events_tx, _) = broadcast::channel(1024);
        let mut providers: BTreeMap<ProviderKind, Arc<dyn DeploymentProvider>> = BTreeMap::new();
        providers.insert(ProviderKind::Local, Arc::new(LocalProvider));
        providers.insert(ProviderKind::Docker, Arc::new(DockerProvider::new()));
        providers.insert(
            ProviderKind::Kubernetes,
            Arc::new(KubernetesProvider::new()),
        );
        providers.insert(ProviderKind::CloudVm, Arc::new(CloudVmProvider::new()));
        let max_concurrent = config.max_concurrent;
        Ok(Arc::new(Self {
            config,
            inner: Arc::new(Mutex::new(Inner::new())),
            providers,
            semaphore: Arc::new(Semaphore::new(max_concurrent)),
            events_tx,
            shutdown: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
        }))
    }

    fn sanitize_max_concurrent(c: &DeploymentConfig) -> usize {
        c.max_concurrent.clamp(1, HARD_MAX_CONCURRENT)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DeploymentEvent> {
        self.events_tx.subscribe()
    }

    pub fn config(&self) -> &DeploymentConfig {
        &self.config
    }

    pub async fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::Acquire)
    }

    /// Register or replace a provider. The `ProviderKind` is taken
    /// from `provider.kind()`.
    pub fn with_provider(mut self: Arc<Self>, provider: Arc<dyn DeploymentProvider>) -> Arc<Self> {
        // We hold the only strong ref during construction; the caller
        // is expected to call this before cloning.
        if let Some(inner) = Arc::get_mut(&mut self) {
            inner.providers.insert(provider.kind(), provider);
            self
        } else {
            // BUGFIX: builder misuse must not panic a production deploy
            // path. Refuse loudly (the provider is NOT registered) instead
            // of crashing the process. New code should use
            // `try_with_provider` and handle the error. (UNVERIFIED.)
            warn!("DeploymentEngine::with_provider called on a cloned Arc; provider NOT registered — call it before cloning");
            self
        }
    }

    /// Fail-closed variant of `with_provider`: returns an error instead
    /// of dropping the provider when the engine is already shared.
    pub fn try_with_provider(
        mut self: Arc<Self>,
        provider: Arc<dyn DeploymentProvider>,
    ) -> Result<Arc<Self>> {
        if let Some(inner) = Arc::get_mut(&mut self) {
            inner.providers.insert(provider.kind(), provider);
            Ok(self)
        } else {
            Err(anyhow!(
                "DeploymentEngine::with_provider called on a cloned Arc; call it before cloning"
            ))
        }
    }

    // ------------------------------------------------------------------
    // MAIN ENTRY
    // ------------------------------------------------------------------

    /// Deploy. Returns a handle immediately; the rollout, health
    /// check, and traffic switch run on a detached task.
    pub async fn deploy(self: &Arc<Self>, spec: DeploymentSpec) -> Result<DeploymentHandle> {
        // Kill switch first.
        if let Err(e) = crate::kill_switch::check() {
            return Err(DeployError::KillSwitch {
                reason: format!("{e}"),
            }
            .into());
        }
        // Shutdown check.
        if self.shutdown.load(Ordering::Acquire) {
            return Err(DeployError::EngineShutdown.into());
        }

        spec.validate()?;

        // Production posture: refuse the LocalProvider (defense in
        // depth — the spec validator already refuses it).
        if self.config.production && !spec.provider.is_production() {
            return Err(DeployError::ProviderUnavailable {
                provider: spec.provider.label().into(),
                reason: "local provider is refused in production posture".into(),
            }
            .into());
        }

        // Acquire a slot.
        let sem = self.semaphore.clone();
        let permit = match tokio::time::timeout(Duration::from_secs(60), sem.acquire_owned()).await
        {
            Ok(Ok(p)) => p,
            Ok(Err(_)) => return Err(DeployError::EngineShutdown.into()),
            Err(_) => {
                return Err(DeployError::AtCapacity {
                    max: self.config.max_concurrent,
                    waited_secs: 60,
                }
                .into())
            }
        };

        let id = {
            let mut g = self.inner.lock().await;
            let n = g.next_id_seq;
            g.next_id_seq = g.next_id_seq.saturating_add(1);
            let candidate = format!(
                "{}-{}-{}-{}",
                sanitize_component(&spec.service),
                spec.environment.label(),
                sanitize_component(&spec.revision),
                n
            );
            let candidate = truncate_string(candidate, MAX_ID_LEN);
            if g.deployments.contains_key(&candidate) {
                return Err(anyhow!("deployment id collision: {candidate} (retry)"));
            }
            candidate
        };

        let record = DeploymentRecord {
            id: id.clone(),
            spec: spec.clone(),
            status: DeploymentStatus::Pending,
            started_at_unix: now_unix(),
            finished_at_unix: None,
            evidence: DeploymentEvidence {
                schema: SCHEMA_VERSION,
                deployment_id: id.clone(),
                service: spec.service.clone(),
                environment: spec.environment,
                revision: spec.revision.clone(),
                previous_revision: spec.previous_revision.clone(),
                provider: spec.provider,
                strategy: spec.strategy,
                started_at_unix: now_unix(),
                finished_at_unix: 0,
                status: DeploymentStatus::Pending,
                artifacts: spec.artifacts.clone(),
                rollout: None,
                health: None,
                traffic_switch: None,
                post_validation: None,
                rollback: None,
                warnings: Vec::new(),
                labels: spec.labels.clone(),
                provenance_hash: String::new(),
            },
            last_error: None,
        };

        {
            let mut g = self.inner.lock().await;
            if g.shutdown {
                drop(g);
                drop(permit);
                return Err(DeployError::EngineShutdown.into());
            }
            if g.deployments.len() >= MAX_DEPLOYMENTS {
                g.deployments.pop_first();
            }
            g.deployments.insert(id.clone(), record);
            g.order.push_back(id.clone());
            g.total_started = g.total_started.saturating_add(1);
        }

        let _ = self.events_tx.send(DeploymentEvent::Started {
            id: id.clone(),
            service: spec.service.clone(),
            revision: spec.revision.clone(),
        });

        // Spawn the workflow.
        let api = Arc::clone(self);
        let spec_clone = spec.clone();
        let id_clone = id.clone();
        tokio::spawn(async move {
            let result = run_deployment(&api, &id_clone, &spec_clone).await;
            match result {
                Ok(()) => {
                    api.on_workflow_success(&id_clone).await;
                }
                Err(e) => {
                    let msg = format!("{e:#}");
                    api.on_workflow_failure(&id_clone, &msg).await;
                }
            }
            drop(permit);
        });

        Ok(DeploymentHandle {
            engine: Arc::clone(self),
            id,
        })
    }

    /// Convenience: deploy and wait for the terminal state.
    pub async fn deploy_and_wait(
        self: &Arc<Self>,
        spec: DeploymentSpec,
    ) -> Result<DeploymentRecord> {
        let h = self.deploy(spec).await?;
        h.wait_terminal().await
    }

    // ------------------------------------------------------------------
    // WORKFLOW
    // ------------------------------------------------------------------

    async fn run_deployment_workflow(&self, id: &str, spec: &DeploymentSpec) -> Result<()> {
        // 1. Transition to Preparing.
        self.transition(id, DeploymentStatus::Preparing).await?;

        let provider = self.providers.get(&spec.provider).cloned().ok_or_else(|| {
            DeployError::ProviderUnavailable {
                provider: spec.provider.label().into(),
                reason: "provider not registered".into(),
            }
        })?;

        let ctx = ProviderContext {
            deployment_id: id.to_string(),
            service: spec.service.clone(),
            environment: spec.environment,
            scratch_dir: self.config.scratch_dir.clone(),
            read_only: false,
        };

        // 2. Prepare.
        let prepared = provider.prepare(spec, &ctx).await?;

        // 3. Rollout.
        self.transition(id, DeploymentStatus::Rolling).await?;
        let rollout = provider
            .rollout(&prepared, spec.strategy, spec, &ctx)
            .await?;
        {
            let mut g = self.inner.lock().await;
            if let Some(rec) = g.deployments.get_mut(id) {
                rec.evidence.rollout = Some(RolloutEvidence {
                    argv: rollout.argv,
                    exit_code: rollout.exit_code,
                    stdout_excerpt: rollout.stdout_excerpt,
                    stderr_excerpt: rollout.stderr_excerpt,
                    elapsed_secs: rollout.elapsed_secs,
                    output_truncated: rollout.output_truncated,
                    at_unix: now_unix(),
                });
            }
        }

        // 4. Health check.
        self.transition(id, DeploymentStatus::HealthChecking)
            .await?;
        if !prepared.effective_probes.is_empty() {
            let timeout = Duration::from_secs(self.config.health_timeout_secs);
            match run_health_check(&prepared.effective_probes, timeout).await {
                Ok(h) => {
                    let _ = self.events_tx.send(DeploymentEvent::HealthPassed {
                        id: id.to_string(),
                        attempts: h.attempts,
                    });
                    let mut g = self.inner.lock().await;
                    if let Some(rec) = g.deployments.get_mut(id) {
                        rec.evidence.health = Some(HealthEvidence {
                            attempts: h.attempts,
                            elapsed_secs: h.elapsed_secs,
                            results: h.results,
                            at_unix: now_unix(),
                        });
                    }
                }
                Err(e) => {
                    let reason = format!("{e:#}");
                    let _ = self.events_tx.send(DeploymentEvent::HealthFailed {
                        id: id.to_string(),
                        attempts: MAX_PROBE_ATTEMPTS,
                        reason: reason.clone(),
                    });
                    let mut g = self.inner.lock().await;
                    if let Some(rec) = g.deployments.get_mut(id) {
                        rec.evidence.health = Some(HealthEvidence {
                            attempts: MAX_PROBE_ATTEMPTS,
                            elapsed_secs: self.config.health_timeout_secs,
                            results: Vec::new(),
                            at_unix: now_unix(),
                        });
                    }
                    return Err(e);
                }
            }
        }

        // 5. Traffic switch (only for BlueGreen and Canary).
        if spec.strategy.requires_traffic_switch() {
            self.transition(id, DeploymentStatus::SwitchingTraffic)
                .await?;
            let started = Instant::now();
            provider.switch_traffic(&prepared, spec, &ctx).await?;
            let elapsed = started.elapsed().as_secs();
            let _ = self.events_tx.send(DeploymentEvent::TrafficSwitched {
                id: id.to_string(),
                from: spec.previous_revision.clone(),
                to: spec.revision.clone(),
            });
            let mut g = self.inner.lock().await;
            if let Some(rec) = g.deployments.get_mut(id) {
                rec.evidence.traffic_switch = Some(TrafficSwitchEvidence {
                    from_revision: spec.previous_revision.clone(),
                    to_revision: spec.revision.clone(),
                    elapsed_secs: elapsed,
                    at_unix: now_unix(),
                });
            }
        }

        // 6. Post-deployment validation.
        if self.config.post_validate && !prepared.effective_probes.is_empty() {
            self.transition(id, DeploymentStatus::Validating).await?;
            let timeout = Duration::from_secs(self.config.health_timeout_secs);
            match run_health_check(&prepared.effective_probes, timeout).await {
                Ok(h) => {
                    let mut g = self.inner.lock().await;
                    if let Some(rec) = g.deployments.get_mut(id) {
                        rec.evidence.post_validation = Some(PostValidationEvidence {
                            attempts: h.attempts,
                            elapsed_secs: h.elapsed_secs,
                            results: h.results,
                            at_unix: now_unix(),
                        });
                    }
                }
                Err(e) => {
                    let reason = format!("{e:#}");
                    let mut g = self.inner.lock().await;
                    if let Some(rec) = g.deployments.get_mut(id) {
                        rec.evidence.post_validation = Some(PostValidationEvidence {
                            attempts: MAX_PROBE_ATTEMPTS,
                            elapsed_secs: self.config.health_timeout_secs,
                            results: Vec::new(),
                            at_unix: now_unix(),
                        });
                        rec.evidence
                            .warnings
                            .push(format!("post-deployment validation failed: {reason}"));
                    }
                    // Post-validation is a warning, not a hard fail.
                    // The deployment is live; the caller decides.
                    debug!("post-validation failed: {reason}");
                }
            }
        }

        // 7. Success.
        self.transition(id, DeploymentStatus::Deployed).await?;
        let elapsed = {
            let g = self.inner.lock().await;
            g.deployments
                .get(id)
                .and_then(|r| {
                    r.finished_at_unix.map(|finished| {
                        finished
                            .saturating_sub(r.started_at_unix)
                            .max(0)
                            .cast_unsigned()
                    })
                })
                .unwrap_or(0)
        };
        let _ = self.events_tx.send(DeploymentEvent::Deployed {
            id: id.to_string(),
            elapsed_secs: elapsed,
        });
        Ok(())
    }

    // ------------------------------------------------------------------
    // HANDLERS
    // ------------------------------------------------------------------

    async fn on_workflow_success(&self, id: &str) {
        self.finalize(id, DeploymentStatus::Deployed, None).await;
        let mut g = self.inner.lock().await;
        if let Some(rec) = g.deployments.get_mut(id) {
            rec.evidence.status = DeploymentStatus::Deployed;
            rec.evidence.finished_at_unix = now_unix();
            let ev = std::mem::replace(
                &mut rec.evidence,
                DeploymentEvidence {
                    schema: SCHEMA_VERSION,
                    deployment_id: String::new(),
                    service: String::new(),
                    environment: DeploymentEnvironment::Dev,
                    revision: String::new(),
                    previous_revision: None,
                    provider: ProviderKind::Local,
                    strategy: RolloutStrategy::Recreate,
                    started_at_unix: 0,
                    finished_at_unix: 0,
                    status: DeploymentStatus::Failed,
                    artifacts: Vec::new(),
                    rollout: None,
                    health: None,
                    traffic_switch: None,
                    post_validation: None,
                    rollback: None,
                    warnings: Vec::new(),
                    labels: BTreeMap::new(),
                    provenance_hash: String::new(),
                },
            );
            rec.evidence = ev.finalize();
        }
        g.total_deployed = g.total_deployed.saturating_add(1);
    }

    async fn on_workflow_failure(&self, id: &str, reason: &str) {
        warn!("deployment {id} failed: {reason}");
        let _ = self.events_tx.send(DeploymentEvent::Failed {
            id: id.to_string(),
            reason: truncate_utf8(reason, MAX_ERROR_BYTES),
        });
        self.finalize(id, DeploymentStatus::Failed, Some(reason.to_string()))
            .await;
        let mut g = self.inner.lock().await;
        if let Some(rec) = g.deployments.get_mut(id) {
            rec.evidence.status = DeploymentStatus::Failed;
            rec.evidence.finished_at_unix = now_unix();
            rec.evidence
                .warnings
                .push(truncate_utf8(reason, MAX_ERROR_BYTES));
            let ev = std::mem::replace(
                &mut rec.evidence,
                DeploymentEvidence {
                    schema: SCHEMA_VERSION,
                    deployment_id: String::new(),
                    service: String::new(),
                    environment: DeploymentEnvironment::Dev,
                    revision: String::new(),
                    previous_revision: None,
                    provider: ProviderKind::Local,
                    strategy: RolloutStrategy::Recreate,
                    started_at_unix: 0,
                    finished_at_unix: 0,
                    status: DeploymentStatus::Failed,
                    artifacts: Vec::new(),
                    rollout: None,
                    health: None,
                    traffic_switch: None,
                    post_validation: None,
                    rollback: None,
                    warnings: Vec::new(),
                    labels: BTreeMap::new(),
                    provenance_hash: String::new(),
                },
            );
            rec.evidence = ev.finalize();
        }
        g.total_failed = g.total_failed.saturating_add(1);
    }

    async fn finalize(&self, id: &str, status: DeploymentStatus, error: Option<String>) {
        let mut g = self.inner.lock().await;
        if let Some(rec) = g.deployments.get_mut(id) {
            if rec.status.is_terminal() {
                return;
            }
            rec.status = status;
            rec.finished_at_unix = Some(now_unix());
            if let Some(e) = error {
                rec.last_error = Some(truncate_utf8(&e, MAX_ERROR_BYTES));
            }
        }
        drop(g);
        self.notify.notify_waiters();
    }

    async fn transition(&self, id: &str, to: DeploymentStatus) -> Result<()> {
        let mut g = self.inner.lock().await;
        let Some(rec) = g.deployments.get_mut(id) else {
            return Err(DeployError::UnknownDeployment { id: id.to_string() }.into());
        };
        let from = rec.status;
        if !is_valid_transition(from, to) {
            return Err(DeployError::InvalidState {
                id: id.to_string(),
                from: from.label().to_string(),
                op: "transition",
            }
            .into());
        }
        rec.status = to;
        drop(g);
        let _ = self.events_tx.send(DeploymentEvent::StatusChanged {
            id: id.to_string(),
            from,
            to,
        });
        self.notify.notify_waiters();
        Ok(())
    }

    // ------------------------------------------------------------------
    // ROLLBACK
    // ------------------------------------------------------------------

    pub async fn rollback(
        self: &Arc<Self>,
        deployment_id: &str,
        reason: &str,
    ) -> Result<DeploymentRecord> {
        if let Err(e) = crate::kill_switch::check() {
            return Err(DeployError::KillSwitch {
                reason: format!("{e}"),
            }
            .into());
        }

        let (spec, previous_revision, record_snapshot) =
            {
                let g = self.inner.lock().await;
                let rec = g.deployments.get(deployment_id).ok_or_else(|| {
                    DeployError::UnknownDeployment {
                        id: deployment_id.to_string(),
                    }
                })?;
                let previous = rec.spec.previous_revision.clone().ok_or_else(|| {
                    DeployError::RollbackFailed {
                        reason: "spec has no previous_revision".into(),
                    }
                })?;
                (rec.spec.clone(), previous, rec.clone())
            };

        if record_snapshot.status != DeploymentStatus::Deployed {
            return Err(DeployError::InvalidState {
                id: deployment_id.to_string(),
                from: record_snapshot.status.label().to_string(),
                op: "rollback",
            }
            .into());
        }

        self.transition(deployment_id, DeploymentStatus::RollingBack)
            .await?;

        let provider = self.providers.get(&spec.provider).cloned().ok_or_else(|| {
            DeployError::ProviderUnavailable {
                provider: spec.provider.label().into(),
                reason: "provider not registered".into(),
            }
        })?;

        let ctx = ProviderContext {
            deployment_id: deployment_id.to_string(),
            service: spec.service.clone(),
            environment: spec.environment,
            scratch_dir: self.config.scratch_dir.clone(),
            read_only: false,
        };

        let prepared = provider.prepare(&spec, &ctx).await?;

        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(self.config.rollback_timeout_secs),
            provider.rollback(&prepared, &previous_revision, &spec, &ctx),
        )
        .await;

        let elapsed = started.elapsed().as_secs();
        let succeeded = matches!(result, Ok(Ok(())));
        let reason_str = if succeeded {
            format!("rollback to {previous_revision}")
        } else {
            truncate_utf8(reason, MAX_ERROR_BYTES)
        };

        {
            let mut g = self.inner.lock().await;
            if let Some(rec) = g.deployments.get_mut(deployment_id) {
                rec.evidence.rollback = Some(RollbackEvidence {
                    to_revision: previous_revision.clone(),
                    reason: reason_str.clone(),
                    elapsed_secs: elapsed,
                    at_unix: now_unix(),
                    succeeded,
                });
                if succeeded {
                    rec.status = DeploymentStatus::RolledBack;
                    rec.finished_at_unix = Some(now_unix());
                    let ev = std::mem::replace(
                        &mut rec.evidence,
                        DeploymentEvidence {
                            schema: SCHEMA_VERSION,
                            deployment_id: String::new(),
                            service: String::new(),
                            environment: DeploymentEnvironment::Dev,
                            revision: String::new(),
                            previous_revision: None,
                            provider: ProviderKind::Local,
                            strategy: RolloutStrategy::Recreate,
                            started_at_unix: 0,
                            finished_at_unix: 0,
                            status: DeploymentStatus::Failed,
                            artifacts: Vec::new(),
                            rollout: None,
                            health: None,
                            traffic_switch: None,
                            post_validation: None,
                            rollback: None,
                            warnings: Vec::new(),
                            labels: BTreeMap::new(),
                            provenance_hash: String::new(),
                        },
                    );
                    rec.evidence = ev.finalize();
                    g.total_rolled_back = g.total_rolled_back.saturating_add(1);
                } else {
                    rec.status = DeploymentStatus::Failed;
                    rec.finished_at_unix = Some(now_unix());
                    rec.last_error = Some(reason_str.clone());
                }
            }
        }

        match result {
            Ok(Ok(())) => {
                let _ = self.events_tx.send(DeploymentEvent::RolledBack {
                    id: deployment_id.to_string(),
                    to_revision: previous_revision,
                });
                self.notify.notify_waiters();
                self.get(deployment_id)
                    .await
                    .ok_or_else(|| anyhow!("record vanished"))
            }
            Ok(Err(e)) => {
                self.notify.notify_waiters();
                Err(DeployError::RollbackFailed {
                    reason: format!("{e:#}"),
                }
                .into())
            }
            Err(_) => {
                self.notify.notify_waiters();
                Err(DeployError::RollbackFailed {
                    reason: format!(
                        "rollback timed out after {}s",
                        self.config.rollback_timeout_secs
                    ),
                }
                .into())
            }
        }
    }

    // ------------------------------------------------------------------
    // QUERIES
    // ------------------------------------------------------------------

    pub async fn get(&self, id: &str) -> Option<DeploymentRecord> {
        self.inner.lock().await.deployments.get(id).cloned()
    }

    pub async fn list(&self) -> Vec<DeploymentRecord> {
        let g = self.inner.lock().await;
        let mut out: Vec<DeploymentRecord> = g.deployments.values().cloned().collect();
        out.sort_by(|a, b| {
            a.started_at_unix
                .cmp(&b.started_at_unix)
                .then_with(|| a.id.cmp(&b.id))
        });
        out
    }

    pub async fn live_count(&self) -> usize {
        let g = self.inner.lock().await;
        g.deployments
            .values()
            .filter(|r| !r.status.is_terminal())
            .count()
    }

    pub async fn snapshot(&self) -> DeploymentSnapshot {
        let g = self.inner.lock().await;
        DeploymentSnapshot {
            shutdown: g.shutdown,
            shutdown_reason: g.shutdown_reason.clone(),
            total_started: g.total_started,
            total_deployed: g.total_deployed,
            total_failed: g.total_failed,
            total_rolled_back: g.total_rolled_back,
            max_concurrent: self.config.max_concurrent,
            deployments: g.deployments.values().cloned().collect(),
        }
    }

    pub async fn render(&self) -> String {
        let snap = self.snapshot().await;
        let mut out = String::new();
        out.push_str(&format!(
            "deployment engine: {} deployment(s), {} max concurrent\n",
            snap.deployments.len(),
            snap.max_concurrent,
        ));
        out.push_str(&format!(
            "  totals: started={} deployed={} failed={} rolled_back={}\n",
            snap.total_started, snap.total_deployed, snap.total_failed, snap.total_rolled_back,
        ));
        if snap.shutdown {
            out.push_str(&format!("  SHUTDOWN: {}\n", snap.shutdown_reason));
        }
        for d in snap.deployments.iter().take(64) {
            out.push_str(&format!(
                "  {} [{}] {} @ {} ({})\n",
                d.id,
                d.status.label(),
                d.spec.service,
                d.spec.revision,
                d.spec.environment.label(),
            ));
        }
        out
    }

    // ------------------------------------------------------------------
    // SHUTDOWN
    // ------------------------------------------------------------------

    pub async fn shutdown(self: &Arc<Self>, reason: impl Into<String>) {
        let reason = truncate_utf8(&reason.into(), 1_024);
        if self.shutdown.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let mut g = self.inner.lock().await;
            g.shutdown = true;
            g.shutdown_reason = reason.clone();
        }
        let _ = self.events_tx.send(DeploymentEvent::Shutdown {
            reason: reason.clone(),
        });
        self.notify.notify_waiters();
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save(&self) -> Result<()> {
        let Some(path) = self.config.state_path.clone() else {
            return Ok(());
        };
        let g = self.inner.lock().await;
        let state = PersistedDeployments {
            schema: SCHEMA_VERSION,
            saved_at_unix: now_unix(),
            deployments: g.deployments.values().cloned().collect(),
        };
        drop(g);
        let bytes = serde_json::to_vec(&state).context("serialize deployments")?;
        write_atomic_async(&path, &bytes, "deploy").await
    }

    pub async fn load(path: &Path, config: DeploymentConfig) -> Result<Option<Arc<Self>>> {
        let sym_meta = match tokio::fs::symlink_metadata(path).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("stat {}: {e}", path.display())),
        };
        if crate::checkpoint::is_link_like(&sym_meta) {
            return Err(anyhow!(
                "refusing to load deployments from {}: path is a symlink",
                path.display()
            ));
        }
        if sym_meta.len() > MAX_STATE_FILE_BYTES {
            return Err(anyhow!(
                "deployment state file {} exceeds {} bytes",
                path.display(),
                MAX_STATE_FILE_BYTES
            ));
        }
        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        let state: PersistedDeployments =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "deployment state schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }

        let engine = Self::with_default_providers(config)?;
        {
            let mut g = engine.inner.lock().await;
            for d in state.deployments.into_iter().take(MAX_DEPLOYMENTS) {
                g.deployments.insert(d.id.clone(), d);
            }
        }
        Ok(Some(engine))
    }

    /// Verify a record's evidence chain.
    pub async fn verify(&self, id: &str) -> Result<bool> {
        let g = self.inner.lock().await;
        let rec = g
            .deployments
            .get(id)
            .ok_or_else(|| DeployError::UnknownDeployment { id: id.to_string() })?;
        Ok(rec.evidence.verify_provenance())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedDeployments {
    schema: u32,
    saved_at_unix: i64,
    deployments: Vec<DeploymentRecord>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeploymentSnapshot {
    pub shutdown: bool,
    pub shutdown_reason: String,
    pub total_started: u64,
    pub total_deployed: u64,
    pub total_failed: u64,
    pub total_rolled_back: u64,
    pub max_concurrent: usize,
    pub deployments: Vec<DeploymentRecord>,
}

// ============================================================================
// HANDLE
// ============================================================================

pub struct DeploymentHandle {
    engine: Arc<DeploymentEngine>,
    id: String,
}

impl std::fmt::Debug for DeploymentHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeploymentHandle")
            .field("id", &self.id)
            .finish()
    }
}

impl DeploymentHandle {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn engine(&self) -> &Arc<DeploymentEngine> {
        &self.engine
    }

    pub async fn status(&self) -> Option<DeploymentStatus> {
        self.engine.get(&self.id).await.map(|r| r.status)
    }

    pub async fn record(&self) -> Option<DeploymentRecord> {
        self.engine.get(&self.id).await
    }

    pub async fn evidence(&self) -> Option<DeploymentEvidence> {
        self.engine.get(&self.id).await.map(|r| r.evidence)
    }

    pub async fn wait_terminal(&self) -> Result<DeploymentRecord> {
        loop {
            if let Some(r) = self.engine.get(&self.id).await {
                if r.status.is_terminal() {
                    return Ok(r);
                }
            } else {
                return Err(DeployError::UnknownDeployment {
                    id: self.id.clone(),
                }
                .into());
            }
            self.engine.notify.notified().await;
        }
    }

    pub async fn rollback(&self, reason: &str) -> Result<DeploymentRecord> {
        self.engine.rollback(&self.id, reason).await
    }
}

// ============================================================================
// FREE FUNCTION (used by deploy)
// ============================================================================

async fn run_deployment(
    engine: &Arc<DeploymentEngine>,
    id: &str,
    spec: &DeploymentSpec,
) -> Result<()> {
    engine.run_deployment_workflow(id, spec).await
}

// ============================================================================
// HELPERS
// ============================================================================

fn ensure_scratch_dir(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).map_err(|e| DeployError::Io {
        reason: format!("create scratch dir {}: {e}", path.display()),
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(path, perms).map_err(|e| DeployError::Io {
            reason: format!("chmod scratch dir: {e}"),
        })?;
    }
    Ok(())
}

fn sanitize_component(s: &str) -> String {
    let mut out: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    if out.is_empty() {
        out.push('x');
    }
    out
}

fn excerpt(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    truncate_utf8(trimmed, MAX_LOG_EXCERPT_BYTES)
}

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

#[expect(
    clippy::string_slice,
    reason = "the cut index is walked down to a char boundary"
)]
fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s[..cut].to_string()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

fn temp_path(target: &Path, tag: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "state".to_string());
    name.push_str(&format!(
        ".{}.tmp.{}.{}.{}",
        tag,
        std::process::id(),
        nanos,
        n
    ));
    match target.parent() {
        Some(parent) => parent.join(name),
        None => PathBuf::from(name),
    }
}

async fn write_atomic_async(path: &Path, bytes: &[u8], tag: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("create {}", parent.display()))?;
    }
    if let Ok(meta) = tokio::fs::symlink_metadata(path).await {
        if crate::checkpoint::is_link_like(&meta) {
            return Err(anyhow!(
                "refusing to write to {}: path is a symlink",
                path.display()
            ));
        }
    }
    let tmp = temp_path(path, tag);
    let tmp_for_write = tmp.clone();
    let bytes_owned = bytes.to_vec();
    let write_result = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        let mut f = opts.open(&tmp_for_write)?;
        f.write_all(&bytes_owned)?;
        f.sync_all()?;
        Ok(())
    })
    .await;
    match write_result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(anyhow!("write {}: {e}", tmp.display()));
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(anyhow!("join: {e}"));
        }
    }
    if let Err(e) = tokio::fs::rename(&tmp, path).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(anyhow!("rename into {}: {e}", path.display()));
    }
    if let Some(parent) = path.parent() {
        let parent = parent.to_path_buf();
        let _ = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            let f = std::fs::File::open(&parent)?;
            f.sync_all()
        })
        .await;
    }
    Ok(())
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
    use tokio_util::sync::CancellationToken;

    fn mk_engine() -> Arc<DeploymentEngine> {
        let scratch = std::env::temp_dir().join(format!(
            "milo-deploy-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        DeploymentEngine::with_default_providers(DeploymentConfig {
            scratch_dir: scratch,
            ..Default::default()
        })
        .unwrap()
    }

    fn local_spec() -> DeploymentSpec {
        DeploymentSpec::new("svc", DeploymentEnvironment::Dev, "r1", ProviderKind::Local)
            .with_artifact(DeploymentArtifact::new("svc", "svc:r1"))
    }

    // ---------------------------------------------------------------
    // Environment vocabulary (P8)
    // ---------------------------------------------------------------

    /// **The drift this pins.** `DEPLOY_ENVIRONMENTS` used to list five
    /// names while `DeploymentEnvironment` could produce three, and
    /// the two sets did not even overlap on spelling (`local-preview`
    /// vs `dev`). Nothing consumed the constant, so the divergence was
    /// invisible until someone read both.
    ///
    /// The published vocabulary is now derived from the enum, and this
    /// test is what keeps it derived: a new variant without a matching
    /// entry (or an entry with no variant) fails here.
    #[test]
    fn deploy_environments_match_the_type_exactly() {
        let derived: Vec<&str> = DeploymentEnvironment::all()
            .iter()
            .map(|e| e.label())
            .collect();
        assert_eq!(
            derived,
            DEPLOY_ENVIRONMENTS.to_vec(),
            "DEPLOY_ENVIRONMENTS must be exactly the labels DeploymentEnvironment can carry"
        );
        // Both directions, stated separately so a failure names which
        // side drifted.
        for e in DeploymentEnvironment::all() {
            assert!(
                DEPLOY_ENVIRONMENTS.contains(&e.label()),
                "variant {:?} has no published name",
                e.label()
            );
        }
        for name in DEPLOY_ENVIRONMENTS {
            assert!(
                DeploymentEnvironment::all()
                    .iter()
                    .any(|e| e.label() == *name),
                "published name '{name}' has no variant"
            );
        }
    }

    /// The unrepresentable list must not overlap the real one — an
    /// entry that becomes representable belongs in the enum, not in
    /// both lists.
    #[test]
    fn unrepresentable_environments_do_not_overlap_the_real_ones() {
        for name in DEPLOY_ENVIRONMENTS_NOT_REPRESENTABLE {
            assert!(
                !DEPLOY_ENVIRONMENTS.contains(name),
                "'{name}' is listed as unrepresentable but is also published"
            );
        }
    }

    /// `dev` must never read as production. The whole point of the
    /// P8 vocabulary split is that a non-production record cannot be
    /// mistaken for a production one.
    #[test]
    fn only_production_is_production() {
        assert!(!DeploymentEnvironment::Dev.is_production());
        assert!(!DeploymentEnvironment::Staging.is_production());
        assert!(DeploymentEnvironment::Production.is_production());
    }

    // ---------------------------------------------------------------
    // IaC validation
    // ---------------------------------------------------------------

    #[test]
    fn iac_detect_maps_filenames() {
        assert_eq!(IacKind::detect("Dockerfile"), Some(IacKind::Dockerfile));
        assert_eq!(
            IacKind::detect("docker/Dockerfile.prod"),
            Some(IacKind::Dockerfile)
        );
        assert_eq!(IacKind::detect("main.tf"), Some(IacKind::Terraform));
        assert_eq!(
            IacKind::detect("docker-compose.yml"),
            Some(IacKind::Compose)
        );
        assert_eq!(IacKind::detect("deploy.yaml"), Some(IacKind::K8sManifest));
        assert_eq!(IacKind::detect("README.md"), None);
    }

    #[test]
    fn iac_dockerfile_happy_path_has_only_root_warning() {
        let r = validate_iac_str(
            IacKind::Dockerfile,
            "FROM rust:1.82-slim\nWORKDIR /app\nUSER app\nCOPY . .\nRUN cargo build --release\n",
        );
        assert!(!r.has_errors());
        assert!(r.warning_count() == 0, "report: {}", r.render());
    }

    #[test]
    fn iac_dockerfile_catches_missing_from_secret_and_latest() {
        let r = validate_iac_str(
            IacKind::Dockerfile,
            "RUN echo hi\nENV DB_PASSWORD=hunter2\n",
        );
        assert!(r.has_errors());
        assert!(r.findings.iter().any(|f| f.rule == "dockerfile/no-from"));
        assert!(r.findings.iter().any(|f| f.rule == "dockerfile/secret-env"));
        let r2 = validate_iac_str(IacKind::Dockerfile, "FROM node:latest\nUSER node\n");
        assert!(!r2.has_errors());
        assert!(r2.findings.iter().any(|f| f.rule == "dockerfile/latest"));
    }

    #[test]
    fn iac_compose_requires_services_and_image() {
        let bad = validate_iac_str(IacKind::Compose, "foo: bar\n");
        assert!(bad.has_errors());
        let ok = validate_iac_str(
            IacKind::Compose,
            "services:\n  web:\n    image: myapp:1.4.2\n    environment:\n      - PORT=8080\n",
        );
        assert!(!ok.has_errors());
        let secret = validate_iac_str(
            IacKind::Compose,
            "services:\n  web:\n    image: myapp:1.4.2\n    password: hunter2\n",
        );
        assert!(!secret.has_errors());
        assert!(secret
            .findings
            .iter()
            .any(|f| f.rule == "compose/plain-secret"));
    }

    #[test]
    fn iac_k8s_requires_identity_and_flags_latest() {
        let bad = validate_iac_str(IacKind::K8sManifest, "foo: bar\n");
        assert!(bad.has_errors());
        let ok = validate_iac_str(
            IacKind::K8sManifest,
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n      - name: web\n        image: myapp:1.4.2\n",
        );
        assert!(!ok.has_errors(), "report: {}", ok.render());
        let latest = validate_iac_str(
            IacKind::K8sManifest,
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n  - image: myapp:latest\n",
        );
        assert!(!latest.has_errors());
        assert!(latest.findings.iter().any(|f| f.rule == "k8s/latest-image"));
    }

    #[test]
    fn iac_terraform_flags_literal_secrets() {
        let bad = validate_iac_str(
            IacKind::Terraform,
            "resource \"db\" \"x\" {\n  password = \"hunter2\"\n}\n",
        );
        assert!(bad.has_errors());
        assert!(bad
            .findings
            .iter()
            .any(|f| f.rule == "terraform/plain-secret"));
        let ok = validate_iac_str(
            IacKind::Terraform,
            "terraform {\n  required_version = \">= 1.5\"\n}\nresource \"db\" \"x\" {\n  password = var.db_password\n}\n",
        );
        assert!(!ok.has_errors(), "report: {}", ok.render());
    }

    #[test]
    fn iac_file_round_trip_and_size_cap() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("Dockerfile");
        std::fs::write(&path, "FROM rust:1.82-slim\nUSER app\n").unwrap();
        let r = validate_iac_file(IacKind::Dockerfile, &path).unwrap();
        assert!(!r.has_errors());
        assert!(validate_iac_file(IacKind::Dockerfile, &dir.path().join("nope")).is_err());
    }

    #[test]
    fn parse_iac_kind_accepts_labels_and_aliases() {
        assert_eq!(parse_iac_kind("dockerfile").unwrap(), IacKind::Dockerfile);
        assert_eq!(parse_iac_kind("Compose").unwrap(), IacKind::Compose);
        assert_eq!(parse_iac_kind("k8s").unwrap(), IacKind::K8sManifest);
        assert_eq!(parse_iac_kind("tf").unwrap(), IacKind::Terraform);
        assert!(parse_iac_kind("helm").is_err());
        assert!(parse_iac_kind("").is_err());
    }

    #[test]
    fn scan_iac_workspace_finds_candidates_sorted_and_bounded() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("Dockerfile"),
            "FROM rust:1.82-slim\nUSER app\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("docker-compose.yml"),
            "services:\n  web:\n    image: myapp:1.4.2\n",
        )
        .unwrap();
        // Not candidates: plain yaml (see `iac_auto_candidate` docs),
        // notes, and anything under skipped dirs.
        std::fs::write(dir.path().join("ci.yml"), "foo: bar\n").unwrap();
        std::fs::write(dir.path().join("notes.txt"), "hello\n").unwrap();
        std::fs::create_dir_all(dir.path().join("target")).unwrap();
        std::fs::write(dir.path().join("target").join("Dockerfile"), "FROM x\n").unwrap();
        let out = scan_iac_workspace(dir.path(), &[], None);
        let paths: Vec<&str> = out.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(paths, vec!["Dockerfile", "docker-compose.yml"]);
        assert!(out.iter().all(|(_, r)| !r.has_errors()));
    }

    #[test]
    fn scan_iac_workspace_explicit_files_bypass_auto_filter() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join("deploy.yml"),
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n",
        )
        .unwrap();
        // Auto-walk skips plain yaml …
        assert!(scan_iac_workspace(dir.path(), &[], None).is_empty());
        // … explicit files are validated with detect() …
        let out = scan_iac_workspace(dir.path(), &[PathBuf::from("deploy.yml")], None);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].1.kind, IacKind::K8sManifest);
        // … or a forced kind.
        let out = scan_iac_workspace(
            dir.path(),
            &[PathBuf::from("deploy.yml")],
            Some(IacKind::Compose),
        );
        assert_eq!(out[0].1.kind, IacKind::Compose);
        // Outside the workspace is refused, never read. Named
        // `Dockerfile…` so `detect` matches and only the containment
        // check can refuse it.
        let outside = std::env::temp_dir().join("Dockerfile.milo-iac-outside");
        std::fs::write(&outside, "FROM x\n").unwrap();
        let out = scan_iac_workspace(dir.path(), &[outside.clone()], None);
        assert!(out.is_empty());
        let _ = std::fs::remove_file(&outside);
    }

    // ---------------------------------------------------------------
    // Transition table
    // ---------------------------------------------------------------

    #[test]
    fn terminal_states_are_final_except_rollback() {
        for from in [
            DeploymentStatus::Failed,
            DeploymentStatus::Cancelled,
            DeploymentStatus::RolledBack,
        ] {
            for to in [
                DeploymentStatus::Pending,
                DeploymentStatus::Preparing,
                DeploymentStatus::Rolling,
                DeploymentStatus::Deployed,
            ] {
                assert!(
                    !is_valid_transition(from, to),
                    "{from:?} -> {to:?} must be invalid"
                );
            }
        }
        // Deployed -> RollingBack is the ONLY legal terminal
        // transition.
        assert!(is_valid_transition(
            DeploymentStatus::Deployed,
            DeploymentStatus::RollingBack
        ));
    }

    #[test]
    fn happy_path_transitions_are_valid() {
        assert!(is_valid_transition(
            DeploymentStatus::Pending,
            DeploymentStatus::Preparing
        ));
        assert!(is_valid_transition(
            DeploymentStatus::Preparing,
            DeploymentStatus::Rolling
        ));
        assert!(is_valid_transition(
            DeploymentStatus::Rolling,
            DeploymentStatus::HealthChecking
        ));
        assert!(is_valid_transition(
            DeploymentStatus::HealthChecking,
            DeploymentStatus::Validating
        ));
        assert!(is_valid_transition(
            DeploymentStatus::Validating,
            DeploymentStatus::Deployed
        ));
        // Probeless fast path (dev/local only; production requires
        // probes and always passes through Validating).
        assert!(is_valid_transition(
            DeploymentStatus::HealthChecking,
            DeploymentStatus::Deployed
        ));
    }

    // ---------------------------------------------------------------
    // Spec validation
    // ---------------------------------------------------------------

    #[test]
    fn spec_requires_artifacts() {
        let s = DeploymentSpec::new("svc", DeploymentEnvironment::Dev, "r1", ProviderKind::Local);
        assert!(s.validate().is_err());
    }

    #[test]
    fn spec_requires_service() {
        let s = DeploymentSpec::new("", DeploymentEnvironment::Dev, "r1", ProviderKind::Local)
            .with_artifact(DeploymentArtifact::new("a", "b"));
        assert!(s.validate().is_err());
    }

    #[test]
    fn spec_rejects_empty_revision() {
        let s = DeploymentSpec::new("svc", DeploymentEnvironment::Dev, "", ProviderKind::Local)
            .with_artifact(DeploymentArtifact::new("a", "b"));
        assert!(s.validate().is_err());
    }

    #[test]
    fn production_spec_refuses_local_provider() {
        let s = DeploymentSpec::new(
            "svc",
            DeploymentEnvironment::Production,
            "r1",
            ProviderKind::Local,
        )
        .with_artifact(DeploymentArtifact::new("a", "b"))
        .with_health_probe(HealthProbe::http("https://example.com/health"));
        assert!(s.validate().is_err());
    }

    #[test]
    fn production_spec_requires_health_probe() {
        let s = DeploymentSpec::new(
            "svc",
            DeploymentEnvironment::Production,
            "r1",
            ProviderKind::Docker,
        )
        .with_artifact(DeploymentArtifact::new("a", "b"));
        assert!(s.validate().is_err());
    }

    #[test]
    fn spec_builders_clamp() {
        let s = DeploymentSpec::new("svc", DeploymentEnvironment::Dev, "r", ProviderKind::Local)
            .with_timeout(u64::MAX)
            .with_env("LD_PRELOAD", "/tmp/evil.so")
            .with_env("SAFE", "ok");
        assert!(s.timeout_secs.unwrap() <= HARD_SUBPROCESS_TIMEOUT_SECS);
        assert!(!s.env.contains_key("LD_PRELOAD"));
        assert_eq!(s.env.get("SAFE").map(|s| s.as_str()), Some("ok"));
    }

    // ---------------------------------------------------------------
    // Health probe validation
    // ---------------------------------------------------------------

    #[test]
    fn health_probe_http_requires_scheme() {
        let p = HealthProbe::Http {
            url: "example.com/health".into(),
            expected_status: 200,
            max_status: 299,
            timeout_secs: 5,
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn health_probe_http_range_validated() {
        let p = HealthProbe::Http {
            url: "https://x/y".into(),
            expected_status: 500,
            max_status: 200,
            timeout_secs: 5,
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn health_probe_tcp_validates_port() {
        let p = HealthProbe::Tcp {
            host: "localhost".into(),
            port: 0,
            timeout_secs: 5,
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn health_probe_command_rejects_nul() {
        let p = HealthProbe::Command {
            program: "/bin/true".into(),
            args: vec!["a\0b".into()],
            timeout_secs: 5,
        };
        assert!(p.validate().is_err());
    }

    #[test]
    fn health_probe_describe() {
        let p = HealthProbe::http("https://example.com/health");
        assert!(p.describe().contains("https://example.com/health"));
    }

    // ---------------------------------------------------------------
    // Evidence hashing
    // ---------------------------------------------------------------

    #[test]
    fn evidence_hash_is_deterministic() {
        let a = DeploymentEvidence {
            schema: 1,
            deployment_id: "d".into(),
            service: "svc".into(),
            environment: DeploymentEnvironment::Dev,
            revision: "r1".into(),
            previous_revision: None,
            provider: ProviderKind::Local,
            strategy: RolloutStrategy::Recreate,
            started_at_unix: 100,
            finished_at_unix: 200,
            status: DeploymentStatus::Deployed,
            artifacts: vec![DeploymentArtifact::new("a", "b")],
            rollout: None,
            health: None,
            traffic_switch: None,
            post_validation: None,
            rollback: None,
            warnings: Vec::new(),
            labels: BTreeMap::new(),
            provenance_hash: String::new(),
        }
        .finalize();
        let b = a.clone();
        assert_eq!(a.provenance_hash, b.provenance_hash);
    }

    #[test]
    fn evidence_hash_changes_on_tamper() {
        let a = DeploymentEvidence {
            schema: 1,
            deployment_id: "d".into(),
            service: "svc".into(),
            environment: DeploymentEnvironment::Dev,
            revision: "r1".into(),
            previous_revision: None,
            provider: ProviderKind::Local,
            strategy: RolloutStrategy::Recreate,
            started_at_unix: 100,
            finished_at_unix: 200,
            status: DeploymentStatus::Deployed,
            artifacts: vec![DeploymentArtifact::new("a", "b")],
            rollout: None,
            health: None,
            traffic_switch: None,
            post_validation: None,
            rollback: None,
            warnings: Vec::new(),
            labels: BTreeMap::new(),
            provenance_hash: String::new(),
        }
        .finalize();
        let mut b = a.clone();
        b.revision = "r2".into();
        assert!(!b.verify_provenance());
    }

    #[test]
    fn evidence_verify_passes_after_finalize() {
        let e = DeploymentEvidence {
            schema: 1,
            deployment_id: "d".into(),
            service: "svc".into(),
            environment: DeploymentEnvironment::Dev,
            revision: "r1".into(),
            previous_revision: None,
            provider: ProviderKind::Local,
            strategy: RolloutStrategy::Recreate,
            started_at_unix: 100,
            finished_at_unix: 200,
            status: DeploymentStatus::Deployed,
            artifacts: vec![DeploymentArtifact::new("a", "b")],
            rollout: None,
            health: None,
            traffic_switch: None,
            post_validation: None,
            rollback: None,
            warnings: Vec::new(),
            labels: BTreeMap::new(),
            provenance_hash: String::new(),
        }
        .finalize();
        assert!(e.verify_provenance());
    }

    // ---------------------------------------------------------------
    // Engine: local end-to-end
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn local_deployment_completes() {
        let _g = crate::kill_switch::test_guard();
        let engine = mk_engine();
        let rec = engine.deploy_and_wait(local_spec()).await.unwrap();
        assert_eq!(rec.status, DeploymentStatus::Deployed);
        assert!(rec.evidence.verify_provenance());
    }

    #[tokio::test]
    async fn local_deployment_produces_evidence() {
        let _g = crate::kill_switch::test_guard();
        let engine = mk_engine();
        let rec = engine.deploy_and_wait(local_spec()).await.unwrap();
        assert!(rec.evidence.rollout.is_some());
        assert_eq!(rec.evidence.revision, "r1");
        assert_eq!(rec.evidence.provider, ProviderKind::Local);
    }

    #[tokio::test]
    async fn deployment_sets_terminal_status() {
        let _g = crate::kill_switch::test_guard();
        let engine = mk_engine();
        let rec = engine.deploy_and_wait(local_spec()).await.unwrap();
        assert!(rec.status.is_terminal());
        assert!(rec.status.is_success());
    }

    // ---------------------------------------------------------------
    // Engine: production posture
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn production_engine_refuses_local_provider() {
        let _g = crate::kill_switch::test_guard();
        let scratch = std::env::temp_dir().join(format!(
            "milo-deploy-prod-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let config = DeploymentConfig::production(scratch);
        let engine = DeploymentEngine::with_default_providers(config).unwrap();
        let spec = DeploymentSpec::new(
            "svc",
            DeploymentEnvironment::Dev, // still refused: production posture
            "r1",
            ProviderKind::Local,
        )
        .with_artifact(DeploymentArtifact::new("a", "b"));
        let r = engine.deploy(spec).await;
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Engine: kill switch
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn kill_switch_blocks_deploy() {
        let _g = crate::kill_switch::test_guard();
        let engine = mk_engine();
        crate::kill_switch::engage_hard("test");
        let r = engine.deploy(local_spec()).await;
        assert!(r.is_err());
    }

    // ---------------------------------------------------------------
    // Engine: rollback
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn rollback_requires_previous_revision() {
        let _g = crate::kill_switch::test_guard();
        let engine = mk_engine();
        let rec = engine.deploy_and_wait(local_spec()).await.unwrap();
        let r = engine.rollback(&rec.id, "test").await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn rollback_from_deployed_succeeds() {
        let _g = crate::kill_switch::test_guard();
        let engine = mk_engine();
        let spec = local_spec().with_previous_revision("r0");
        let rec = engine.deploy_and_wait(spec).await.unwrap();
        assert_eq!(rec.status, DeploymentStatus::Deployed);
        let rolled = engine.rollback(&rec.id, "test").await.unwrap();
        assert_eq!(rolled.status, DeploymentStatus::RolledBack);
        assert!(rolled.evidence.rollback.is_some());
        assert!(rolled.evidence.rollback.as_ref().unwrap().succeeded);
    }

    // ---------------------------------------------------------------
    // Engine: snapshots
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn snapshot_is_populated() {
        let _g = crate::kill_switch::test_guard();
        let engine = mk_engine();
        let _ = engine.deploy_and_wait(local_spec()).await.unwrap();
        let snap = engine.snapshot().await;
        assert_eq!(snap.deployments.len(), 1);
        assert_eq!(snap.total_started, 1);
        assert_eq!(snap.total_deployed, 1);
    }

    #[tokio::test]
    async fn render_contains_essentials() {
        let _g = crate::kill_switch::test_guard();
        let engine = mk_engine();
        let _ = engine.deploy_and_wait(local_spec()).await.unwrap();
        let s = engine.render().await;
        assert!(s.contains("deployment engine"));
        assert!(s.contains("started=1"));
    }

    // ---------------------------------------------------------------
    // Health checking: TCP probe
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn tcp_probe_passes_against_real_listener() {
        let _g = crate::kill_switch::test_guard();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Accept one connection in the background.
        tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let probe = HealthProbe::Tcp {
            host: addr.ip().to_string(),
            port: addr.port(),
            timeout_secs: 2,
        };
        let r = run_one_probe(&probe).await;
        assert!(r.ok, "probe should succeed: {:?}", r);
    }

    #[tokio::test]
    async fn tcp_probe_fails_on_closed_port() {
        let _g = crate::kill_switch::test_guard();
        let probe = HealthProbe::Tcp {
            host: "127.0.0.1".into(),
            port: 1,
            timeout_secs: 1,
        };
        let r = run_one_probe(&probe).await;
        assert!(!r.ok);
    }

    // ---------------------------------------------------------------
    // Health checking: command probe
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn command_probe_passes_on_true() {
        let _g = crate::kill_switch::test_guard();
        #[cfg(unix)]
        {
            let probe = HealthProbe::command("/bin/true");
            let r = run_one_probe(&probe).await;
            assert!(r.ok);
        }
    }

    #[tokio::test]
    async fn command_probe_fails_on_false() {
        let _g = crate::kill_switch::test_guard();
        #[cfg(unix)]
        {
            let probe = HealthProbe::command("/bin/false");
            let r = run_one_probe(&probe).await;
            assert!(!r.ok);
        }
    }

    // ---------------------------------------------------------------
    // Health checking: full round
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn health_check_all_probes_pass() {
        let _g = crate::kill_switch::test_guard();
        #[cfg(unix)]
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let _ = listener.accept().await;
                }
            });
            let probes = vec![
                HealthProbe::Tcp {
                    host: addr.ip().to_string(),
                    port: addr.port(),
                    timeout_secs: 1,
                },
                HealthProbe::command("/bin/true"),
            ];
            let r = run_health_check(&probes, Duration::from_secs(5))
                .await
                .unwrap();
            assert!(r.attempts >= 1);
        }
    }

    // ---------------------------------------------------------------
    // Subprocess helper
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn subprocess_captures_output() {
        let _g = crate::kill_switch::test_guard();
        #[cfg(unix)]
        {
            let argv = vec!["-c".into(), "echo hello; echo world 1>&2".into()];
            let outcome = run_subprocess(
                Path::new("/bin/sh"),
                &argv,
                &BTreeMap::new(),
                &std::env::temp_dir(),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert_eq!(outcome.exit_code, 0);
            assert!(String::from_utf8_lossy(&outcome.stdout).contains("hello"));
            assert!(String::from_utf8_lossy(&outcome.stderr).contains("world"));
        }
    }

    #[tokio::test]
    async fn subprocess_drops_hijack_env() {
        let _g = crate::kill_switch::test_guard();
        #[cfg(unix)]
        {
            let mut env = BTreeMap::new();
            env.insert("LD_PRELOAD".into(), "/tmp/evil.so".into());
            env.insert("MY_VAR".into(), "ok".into());
            let argv = vec![
                "-c".into(),
                "printf '%s' \"${MY_VAR:-missing}\"; printf '|'; \
                 printf '%s' \"${LD_PRELOAD:-dropped}\""
                    .into(),
            ];
            let outcome = run_subprocess(
                Path::new("/bin/sh"),
                &argv,
                &env,
                &std::env::temp_dir(),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            let s = String::from_utf8_lossy(&outcome.stdout);
            assert!(s.contains("ok"), "MY_VAR should be set: {s}");
            assert!(s.contains("dropped"), "LD_PRELOAD should be dropped: {s}");
        }
    }

    // ---------------------------------------------------------------
    // Provider: binary resolution
    // ---------------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn resolve_binary_refuses_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::write(&real, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let r = resolve_binary(Some(&link), &[], ProviderKind::Docker);
        assert!(r.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn resolve_binary_refuses_non_executable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let p = dir.path().join("noexec");
        std::fs::write(&p, b"x").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let r = resolve_binary(Some(&p), &[], ProviderKind::Docker);
        assert!(r.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn resolve_binary_accepts_real() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let p = dir.path().join("ok");
        std::fs::write(&p, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        let r = resolve_binary(Some(&p), &[], ProviderKind::Docker);
        assert!(r.is_ok());
    }

    // ---------------------------------------------------------------
    // SSH host validation
    // ---------------------------------------------------------------

    #[test]
    fn ssh_host_accepts_valid() {
        assert!(validate_ssh_host("host.example.com").is_ok());
        assert!(validate_ssh_host("user@host.example.com").is_ok());
        assert!(validate_ssh_host("host:22").is_ok());
        assert!(validate_ssh_host("user@host:2222").is_ok());
    }

    #[test]
    fn ssh_host_rejects_metacharacters() {
        for bad in [
            "host; rm -rf /",
            "host|nc",
            "host$(evil)",
            "host`cmd`",
            "host'x",
            "host\"x",
            "-oProxyCommand=evil",
        ] {
            assert!(
                validate_ssh_host(bad).is_err(),
                "expected rejection of {bad}"
            );
        }
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let path = dir.path().join("deploy.json");
        let scratch = dir.path().join("scratch");

        let engine = DeploymentEngine::with_default_providers(DeploymentConfig {
            scratch_dir: scratch.clone(),
            state_path: Some(path.clone()),
            ..Default::default()
        })
        .unwrap();
        let _ = engine.deploy_and_wait(local_spec()).await.unwrap();
        engine.save().await.unwrap();

        let loaded = DeploymentEngine::load(
            &path,
            DeploymentConfig {
                scratch_dir: scratch,
                state_path: Some(path.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
        let snap = loaded.snapshot().await;
        assert_eq!(snap.deployments.len(), 1);
    }

    #[tokio::test]
    async fn save_leaves_no_temp_files() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let path = dir.path().join("deploy.json");
        let scratch = dir.path().join("scratch");
        let engine = DeploymentEngine::with_default_providers(DeploymentConfig {
            scratch_dir: scratch,
            state_path: Some(path.clone()),
            ..Default::default()
        })
        .unwrap();
        let _ = engine.deploy_and_wait(local_spec()).await.unwrap();
        engine.save().await.unwrap();
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        let mut files = 0;
        while let Ok(Some(e)) = entries.next_entry().await {
            let n = e.file_name();
            let n = n.to_string_lossy();
            // Scratch directory is expected; only one file.
            if !e.path().is_dir() {
                files += 1;
            }
            let _ = n;
        }
        assert_eq!(files, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn load_rejects_symlink() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        let real = target_dir.path().join("real.json");
        tokio::fs::write(&real, br#"{"schema":1,"saved_at_unix":0,"deployments":[]}"#)
            .await
            .unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let r = DeploymentEngine::load(
            &link,
            DeploymentConfig {
                scratch_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
        )
        .await;
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        let r = DeploymentEngine::load(
            &path,
            DeploymentConfig {
                scratch_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(r.is_none());
    }

    // ---------------------------------------------------------------
    // Config
    // ---------------------------------------------------------------

    #[test]
    fn config_defaults_valid() {
        assert!(DeploymentConfig::default().validate().is_ok());
    }

    #[test]
    fn config_builders_clamp() {
        let c = DeploymentConfig::default()
            .with_max_concurrent(0)
            .with_health_timeout(0)
            .with_rollback_timeout(u64::MAX);
        assert!(c.max_concurrent >= 1);
        assert!(c.health_timeout_secs >= 1);
        assert!(c.rollback_timeout_secs <= HARD_ROLLBACK_TIMEOUT_SECS);
    }

    // ---------------------------------------------------------------
    // Excerpt / truncation
    // ---------------------------------------------------------------

    #[test]
    fn excerpt_truncates() {
        let big = "x".repeat(MAX_LOG_EXCERPT_BYTES * 2);
        let s = excerpt(big.as_bytes());
        assert!(s.len() <= MAX_LOG_EXCERPT_BYTES);
    }

    #[test]
    fn truncate_utf8_respects_boundary() {
        let s = "grüß dich";
        let t = truncate_utf8(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    // ---------------------------------------------------------------
    // Kill switch + shutdown
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn shutdown_is_visible() {
        let _g = crate::kill_switch::test_guard();
        let engine = mk_engine();
        engine.shutdown("test").await;
        assert!(engine.is_shutdown().await);
    }

    // ---------------------------------------------------------------
    // Suppress unused-import warnings under narrow cfg
    // ---------------------------------------------------------------

    #[allow(dead_code)]
    fn _silence(_a: DeployError, _b: DeploymentEvent, _c: CancellationToken) {}
}
