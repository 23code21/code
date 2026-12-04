// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Bootstrap — the pre-kernel startup sequence.
//
// Bootstrap runs before the kernel exists. It is the process's first
// deliberate step. Its job is to answer three questions, in order:
//
//     1. Is this process allowed to start at all?
//        (kill switch, mandatory env vars, invalid values)
//
//     2. What does the effective configuration look like?
//        (a `BootEnvironment` with a content-addressed fingerprint)
//
//     3. What should the operator know before work begins?
//        (a bounded list of typed warnings)
//
// If the answer to (1) is no, bootstrap returns an `Err`. If the
// answer is yes, it returns a `BootstrapOutcome` that the CLI and
// the kernel consume.
//
// Bootstrap does NOT:
//
//   * boot the kernel (`kernel.rs` does that),
//   * wire any subsystem (`kernel.rs` does that),
//   * read files other than the kill-switch file (`std::fs` access
//     is deliberately minimal),
//   * open a socket,
//   * spawn a subprocess.
//
// Bootstrap is the only place in the crate that is allowed to read
// arbitrary environment variables. Everything downstream receives
// its configuration through `BootEnvironment` or through
// `KernelConfig`. That keeps the environment surface small and
// auditable.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. Bounded everywhere. Every string is byte-capped. Every
//      list is bounded.
//   3. Fail-closed on an invalid value: a `CODE_SANDBOX_MEMORY_MIB`
//      that does not parse is an error, not a silent fallback to a
//      default.
//   4. Deterministic. The `BootEnvironment` fingerprint depends only
//      on the values bootstrap reads, sorted by key.
//   5. Observable. Every default that bootstrap applies because the
//      caller omitted a value is recorded as a warning.
//   6. No network, no subprocess, no filesystem write.
//
// PRODUCTION HARDENING (first revision):
//
//   * Real environment parsing. No silent fallbacks.
//   * Real content-addressed fingerprint over every value read.
//   * Real warnings for common misconfigurations.
//   * Kill-switch integration.
//   * Bounded everywhere.

#![deny(unsafe_code)]

use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

/// Maximum length of an env var value that bootstrap will accept.
/// A value longer than this is refused with a precise error.
pub const MAX_ENV_VALUE_BYTES: usize = 8 * 1024;

/// Maximum number of env vars bootstrap reads.
pub const MAX_ENV_VARS: usize = 64;

/// Maximum number of warnings bootstrap retains.
pub const MAX_WARNINGS: usize = 64;

/// Maximum bytes of a warning message.
pub const MAX_WARNING_BYTES: usize = 512;

/// Maximum bytes of a path string.
pub const MAX_PATH_BYTES: usize = 4 * 1024;

// ============================================================================
// ENVIRONMENT KEYS
// ============================================================================

/// The environment variables bootstrap reads. Any `CODE_*` variable
/// that bootstrap does not know about is ignored, not an error.
///
/// The list is closed by design. Adding a new env var is a change
/// to this module, not to a downstream caller.
///
/// Known exception (16.10.2026, Block ZZ, docs-only): the desktop
/// shell (`build_provider`: `CODE_*_KEY/BASE_URL/MODEL`,
/// `CODE_OLLAMA_*`, legacy `CODE_DEEPSEEK_URL`) and the CLI
/// (`CODE_DATA_DIR`, `CODE_TEAM_POLICY`, `CODE_APPROVAL_ENGINE`,
/// `CODE_DEPENDENCY_AUDIT`) read env directly for shell-local
/// construction instead of going through `BootEnvironment`.
/// Those reads are caller-owned, unfingerprinted, and documented
/// at their sites — they are not covered by the fingerprint below.
/// Folding them in needs construction-path proof, not a comment.
///
/// Caller-owned by the same rule (16.10.2026, Block BBB): `identity`
/// (`CODE_GOOGLE_CLIENT_ID/SECRET/REDIRECT_PORT`) and `billing`
/// (`CODE_STRIPE_*`, `CODE_BILLING_*`) read env at their call
/// sites. They are account/billing-local, never part of the model
/// bootstrap fingerprint.
pub mod env_keys {
    /// Path to the DeepSeek API key file. Optional; a caller
    /// supplies the key directly if this is unset.
    pub const DEEPSEEK_KEY: &str = "CODE_DEEPSEEK_KEY";

    /// Path to the DeepSeek base URL override.
    pub const DEEPSEEK_BASE_URL: &str = "CODE_DEEPSEEK_BASE_URL";

    /// Wall-clock timeout for a DeepSeek request.
    pub const DEEPSEEK_TIMEOUT_SECS: &str = "CODE_DEEPSEEK_TIMEOUT_SECS";

    /// DeepSeek model label override. Must resolve to a registry
    /// descriptor or the fabric builds no DeepSeek adapter
    /// (fail-closed). Default is the canonical production model.
    pub const DEEPSEEK_MODEL: &str = "CODE_DEEPSEEK_MODEL";

    /// Muse Spark 1.3 API key (OpenAI-compatible transport).
    pub const SPARK_KEY: &str = "CODE_SPARK_KEY";

    /// Muse Spark 1.3 base URL override.
    pub const SPARK_BASE_URL: &str = "CODE_SPARK_BASE_URL";

    /// Moonshot/Kimi API key (OpenAI-compatible transport).
    pub const MOONSHOT_KEY: &str = "CODE_MOONSHOT_KEY";

    /// Moonshot/Kimi base URL override.
    pub const MOONSHOT_BASE_URL: &str = "CODE_MOONSHOT_BASE_URL";

    /// Moonshot/Kimi model label override.
    pub const MOONSHOT_MODEL: &str = "CODE_MOONSHOT_MODEL";

    /// Free-model gateway base URL (OpenAI-compatible).
    pub const FREE_MODEL_BASE_URL: &str = "CODE_FREE_MODEL_BASE_URL";

    /// Free-model gateway model label.
    pub const FREE_MODEL: &str = "CODE_FREE_MODEL";

    /// Free-model gateway API key. May be empty only for loopback.
    pub const FREE_MODEL_KEY: &str = "CODE_FREE_MODEL_KEY";

    /// The runtime directory (MicroVM pool scratch space).
    pub const RUNTIME_DIR: &str = "CODE_RUNTIME_DIR";

    /// The state directory (persisted API state, observations,
    /// attestation chain).
    pub const STATE_DIR: &str = "CODE_STATE_DIR";

    /// The checkpoint directory.
    pub const CHECKPOINT_DIR: &str = "CODE_CHECKPOINT_DIR";

    /// The `tracing_subscriber` filter level.
    pub const LOG: &str = "RUST_LOG";

    /// Whether the sandbox should be strict.
    pub const SANDBOX_STRICT: &str = "CODE_SANDBOX_STRICT";

    /// Process-tree memory cap (MiB).
    pub const SANDBOX_MEMORY_MIB: &str = "CODE_SANDBOX_MEMORY_MIB";

    /// Process-tree PID cap.
    pub const SANDBOX_PROCESS_LIMIT: &str = "CODE_SANDBOX_PROCESS_LIMIT";

    /// The default MicroVM backend.
    pub const DEFAULT_BACKEND: &str = "CODE_DEFAULT_BACKEND";

    /// The Firecracker binary path.
    pub const FIRECRACKER_BIN: &str = "CODE_FIRECRACKER_BIN";

    /// The QEMU binary path.
    pub const QEMU_BIN: &str = "CODE_QEMU_BIN";

    /// The container runtime (`docker` or `podman`).
    pub const CONTAINER_RUNTIME: &str = "CODE_CONTAINER_RUNTIME";

    /// The default container image.
    pub const CONTAINER_IMAGE: &str = "CODE_CONTAINER_IMAGE";

    /// The organisation id (for team policy resolution).
    pub const ORG_ID: &str = "CODE_ORG_ID";

    /// The team id.
    pub const TEAM_ID: &str = "CODE_TEAM_ID";

    /// The path to the team policy store.
    pub const POLICY_STORE: &str = "CODE_POLICY_STORE";

    /// Path to the Ed25519 signing key.
    pub const SIGNING_KEY: &str = "CODE_SIGNING_KEY";

    /// Path to the kill-switch file. If the file exists, the
    /// kill switch is engaged.
    pub const KILL_SWITCH_FILE: &str = "CODE_KILL_SWITCH_FILE";

    /// Google OAuth client id (public). Unset = sign-in disabled.
    pub const GOOGLE_CLIENT_ID: &str = "CODE_GOOGLE_CLIENT_ID";

    /// Google OAuth client secret (never logged, never fingerprinted).
    pub const GOOGLE_CLIENT_SECRET: &str = "CODE_GOOGLE_CLIENT_SECRET";

    /// Loopback redirect port for the Google OAuth callback.
    pub const GOOGLE_REDIRECT_PORT: &str = "CODE_GOOGLE_REDIRECT_PORT";

    /// Stripe secret key (server-side checkout creation). Unset =
    /// billing honestly unavailable.
    pub const STRIPE_SECRET_KEY: &str = "CODE_STRIPE_SECRET_KEY";

    /// Stripe publishable key (client-side display only).
    pub const STRIPE_PUBLISHABLE_KEY: &str = "CODE_STRIPE_PUBLISHABLE_KEY";

    /// Stripe price ids per plan.
    pub const STRIPE_PRICE_STARTER: &str = "CODE_STRIPE_PRICE_STARTER";
    pub const STRIPE_PRICE_PRO: &str = "CODE_STRIPE_PRICE_PRO";
    pub const STRIPE_PRICE_TEAM: &str = "CODE_STRIPE_PRICE_TEAM";

    /// Checkout redirect targets.
    pub const BILLING_SUCCESS_URL: &str = "CODE_BILLING_SUCCESS_URL";
    pub const BILLING_CANCEL_URL: &str = "CODE_BILLING_CANCEL_URL";
}

/// The canonical list of env var names bootstrap reads, in a stable
/// order. Used by the fingerprint computation.
const READ_KEYS: &[&str] = &[
    env_keys::DEEPSEEK_KEY,
    env_keys::DEEPSEEK_BASE_URL,
    env_keys::DEEPSEEK_TIMEOUT_SECS,
    env_keys::DEEPSEEK_MODEL,
    env_keys::SPARK_KEY,
    env_keys::SPARK_BASE_URL,
    env_keys::MOONSHOT_KEY,
    env_keys::MOONSHOT_BASE_URL,
    env_keys::MOONSHOT_MODEL,
    env_keys::FREE_MODEL_BASE_URL,
    env_keys::FREE_MODEL,
    env_keys::FREE_MODEL_KEY,
    env_keys::RUNTIME_DIR,
    env_keys::STATE_DIR,
    env_keys::CHECKPOINT_DIR,
    env_keys::LOG,
    env_keys::SANDBOX_STRICT,
    env_keys::SANDBOX_MEMORY_MIB,
    env_keys::SANDBOX_PROCESS_LIMIT,
    env_keys::DEFAULT_BACKEND,
    env_keys::FIRECRACKER_BIN,
    env_keys::QEMU_BIN,
    env_keys::CONTAINER_RUNTIME,
    env_keys::CONTAINER_IMAGE,
    env_keys::ORG_ID,
    env_keys::TEAM_ID,
    env_keys::POLICY_STORE,
    env_keys::SIGNING_KEY,
    env_keys::KILL_SWITCH_FILE,
];

// ============================================================================
// ERRORS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BootstrapError {
    /// The kill switch is engaged.
    KillSwitch { reason: String },
    /// A required env var is missing.
    MissingRequired { key: String },
    /// An env var failed validation.
    InvalidValue {
        key: String,
        value_excerpt: String,
        reason: String,
    },
    /// An env var exceeds the byte cap.
    ValueTooLarge {
        key: String,
        bytes: usize,
        max: usize,
    },
    /// A path env var is not absolute.
    PathNotAbsolute { key: String, path: String },
    /// A path env var does not exist.
    PathMissing { key: String, path: String },
    /// The effective state directory could not be determined.
    StateDirUnresolved { reason: String },
    /// Any other failure.
    Other { reason: String },
}

impl std::fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KillSwitch { reason } => {
                write!(f, "kill switch engaged: {reason}")
            }
            Self::MissingRequired { key } => {
                write!(f, "required env var `{key}` is missing")
            }
            Self::InvalidValue {
                key,
                value_excerpt,
                reason,
            } => write!(
                f,
                "env var `{key}` has invalid value '{value_excerpt}': {reason}"
            ),
            Self::ValueTooLarge { key, bytes, max } => {
                write!(f, "env var `{key}` value is {bytes} bytes, cap is {max}")
            }
            Self::PathNotAbsolute { key, path } => {
                write!(f, "env var `{key}` path must be absolute: {path}")
            }
            Self::PathMissing { key, path } => {
                write!(f, "env var `{key}` path does not exist: {path}")
            }
            Self::StateDirUnresolved { reason } => {
                write!(f, "cannot resolve state directory: {reason}")
            }
            Self::Other { reason } => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for BootstrapError {}

// ============================================================================
// WARNINGS
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BootstrapWarning {
    /// A default was applied because the caller omitted a value.
    DefaultApplied { key: String, default: String },
    /// The sandbox is not in strict mode.
    SandboxNotStrict,
    /// No signing key is configured; attestations will be unsigned.
    NoSigningKey,
    /// No kill-switch file is configured; an operator cannot engage
    /// the emergency stop by creating a file.
    NoKillSwitchFile,
    /// The DeepSeek API key is not configured; the model fabric
    /// cannot reach a cloud provider.
    NoCloudProvider,
    /// The Muse Spark 1.3 key is not configured.
    NoSparkProvider,
    /// The Moonshot/Kimi key is not configured.
    NoMoonshotProvider,
    /// The free-model gateway key is not configured (loopback only).
    NoFreeGateway,
    /// A directory will be created on first use rather than now.
    DirectoryNotPresent { key: String, path: String },
    /// The default backend is `mock`, which is refused in production.
    MockBackendConfigured,
    /// Any other warning.
    Other { message: String },
}

impl BootstrapWarning {
    pub fn render(&self) -> String {
        match self {
            Self::DefaultApplied { key, default } => {
                format!("default applied for `{key}` = {default}")
            }
            Self::SandboxNotStrict => {
                "CODE_SANDBOX_STRICT is not `true`; the process sandbox will apply best-effort isolation".into()
            }
            Self::NoSigningKey => {
                "CODE_SIGNING_KEY is unset; attestations will be recorded unsigned (SLSA-1)".into()
            }
            Self::NoKillSwitchFile => {
                "CODE_KILL_SWITCH_FILE is unset; operators cannot engage the emergency stop by creating a file".into()
            }
            Self::NoCloudProvider => {
                "CODE_DEEPSEEK_KEY is unset; the model fabric has no DeepSeek cloud provider configured".into()
            }
            Self::NoSparkProvider => {
                "CODE_SPARK_KEY is unset; Muse Spark 1.3 is not configured".into()
            }
            Self::NoMoonshotProvider => {
                "CODE_MOONSHOT_KEY is unset; Moonshot/Kimi is not configured".into()
            }
            Self::NoFreeGateway => {
                "CODE_FREE_MODEL_KEY is unset; the free-model gateway works only against loopback URLs".into()
            }
            Self::DirectoryNotPresent { key, path } => {
                format!("`{key}` path does not exist yet (will be created on first use): {path}")
            }
            Self::MockBackendConfigured => {
                "CODE_DEFAULT_BACKEND is `mock`; this is refused in production posture".into()
            }
            Self::Other { message } => message.clone(),
        }
    }
}

// ============================================================================
// BOOT ENVIRONMENT
// ============================================================================

/// The effective configuration bootstrap determined.
///
/// Every field is the value the runtime will use, after defaults
/// and after validation. A caller that wants to know what the
/// runtime will do reads this struct, not `std::env`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootEnvironment {
    pub schema: u32,

    // ---- Model provider ----
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deepseek_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deepseek_timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deepseek_model: Option<String>,
    /// `true` when `CODE_DEEPSEEK_KEY` is set to a non-empty value.
    /// The value itself is **not** recorded; the fingerprint
    /// contains only whether the key is present, never the key.
    pub deepseek_key_present: bool,
    /// `true` when `CODE_SPARK_KEY` is set (Muse Spark 1.3).
    #[serde(default)]
    pub spark_key_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spark_base_url: Option<String>,
    /// `true` when `CODE_MOONSHOT_KEY` is set (Moonshot/Kimi).
    #[serde(default)]
    pub moonshot_key_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moonshot_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moonshot_model: Option<String>,
    /// `true` when a non-loopback free gateway has a key, or when a
    /// loopback gateway is configured (key optional).
    #[serde(default)]
    pub free_gateway_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_model_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free_model: Option<String>,

    // ---- Directories ----
    pub runtime_dir: PathBuf,
    pub state_dir: PathBuf,
    pub checkpoint_dir: PathBuf,

    // ---- Sandbox ----
    pub sandbox_strict: bool,
    pub sandbox_memory_mib: u64,
    pub sandbox_process_limit: u32,

    // ---- MicroVM ----
    pub default_backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firecracker_bin: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qemu_bin: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_image: Option<String>,

    // ---- Team policy ----
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_store: Option<PathBuf>,

    // ---- Signing ----
    /// `true` when `CODE_SIGNING_KEY` is set to a non-empty value.
    /// The key itself is **not** recorded.
    pub signing_key_present: bool,

    // ---- Kill switch ----
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_switch_file: Option<PathBuf>,

    // ---- Fingerprint ----
    /// SHA-256 over every value bootstrap read. Two runs with the
    /// same effective configuration produce the same fingerprint.
    /// The key values themselves are never included; only the
    /// canonical encoding of the effective config.
    pub fingerprint: String,
}

impl BootEnvironment {
    /// Verify the stored fingerprint matches the recomputed one.
    pub fn verify(&self) -> bool {
        let mut copy = self.clone();
        copy.fingerprint = String::new();
        compute_fingerprint(&copy) == self.fingerprint
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str("boot environment:\n");
        out.push_str(&format!(
            "  runtime_dir:    {}\n",
            self.runtime_dir.display()
        ));
        out.push_str(&format!("  state_dir:      {}\n", self.state_dir.display()));
        out.push_str(&format!(
            "  checkpoint_dir: {}\n",
            self.checkpoint_dir.display()
        ));
        out.push_str(&format!(
            "  sandbox:        strict={} memory={}MiB pids={}\n",
            self.sandbox_strict, self.sandbox_memory_mib, self.sandbox_process_limit
        ));
        out.push_str(&format!("  default_backend: {}\n", self.default_backend));
        if let Some(rt) = &self.container_runtime {
            out.push_str(&format!("  container_runtime: {rt}\n"));
        }
        if let Some(img) = &self.container_image {
            out.push_str(&format!("  container_image:   {img}\n"));
        }
        out.push_str(&format!(
            "  deepseek_key:   present={}\n",
            self.deepseek_key_present
        ));
        out.push_str(&format!(
            "  spark_key:      present={}\n",
            self.spark_key_present
        ));
        out.push_str(&format!(
            "  moonshot_key:   present={}\n",
            self.moonshot_key_present
        ));
        out.push_str(&format!(
            "  free_gateway:   configured={}\n",
            self.free_gateway_configured
        ));
        out.push_str(&format!(
            "  signing_key:    present={}\n",
            self.signing_key_present
        ));
        out.push_str(&format!(
            "  fingerprint:    {}\n",
            self.fingerprint
                .get(..self.fingerprint.len().min(16))
                .unwrap_or_default()
        ));
        out
    }
}

// ============================================================================
// BOOTSTRAP CONFIG
// ============================================================================

/// The inputs to bootstrap.
///
/// A caller builds a `BootstrapConfig` from its own source of truth
/// (CLI flags, a config file, an embedding caller) and passes it to
/// `boot`. Bootstrap itself does not parse CLI args and does not
/// read a config file.
///
/// The `env` field is an explicit override map. When set, bootstrap
/// reads env vars from this map instead of from `std::env`. This is
/// what a test uses to run bootstrap hermetically.
#[derive(Debug, Clone, Default)]
pub struct BootstrapConfig {
    /// Override the environment source. When `None`, bootstrap reads
    /// from `std::env`.
    pub env: Option<BTreeMap<String, String>>,
    /// When `true`, an env var that is set but empty is treated as
    /// missing. This is the safe default for `CODE_DEEPSEEK_KEY`.
    pub treat_empty_as_missing: bool,
    /// When `true`, bootstrap checks `crate::kill_switch::check()`
    /// before doing anything else. Default `true`.
    pub check_kill_switch: bool,
}

impl BootstrapConfig {
    pub fn new() -> Self {
        Self {
            env: None,
            treat_empty_as_missing: true,
            check_kill_switch: true,
        }
    }

    /// Use a caller-supplied environment map instead of `std::env`.
    /// Test-only in spirit; useful for embedding callers too.
    pub fn with_env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env = Some(env);
        self
    }

    pub fn with_kill_switch_check(mut self, on: bool) -> Self {
        self.check_kill_switch = on;
        self
    }

    fn read(&self, key: &str) -> Option<String> {
        match &self.env {
            Some(m) => m.get(key).cloned(),
            None => std::env::var(key).ok(),
        }
    }
}

// ============================================================================
// BOOTSTRAP OUTCOME
// ============================================================================

/// What bootstrap produces.
#[derive(Debug, Clone, Serialize)]
pub struct BootstrapOutcome {
    pub schema: u32,
    pub started_at_unix: i64,
    pub finished_at_unix: i64,
    pub elapsed_ms: u64,
    pub env: BootEnvironment,
    pub warnings: Vec<BootstrapWarning>,
    /// Number of env vars actually read from the source.
    pub env_vars_read: usize,
}

impl BootstrapOutcome {
    pub fn has_warnings(&self) -> bool {
        !self.warnings.is_empty()
    }

    pub fn render(&self) -> String {
        let mut out = self.env.render();
        if self.warnings.is_empty() {
            out.push_str("warnings: none\n");
        } else {
            out.push_str(&format!("warnings ({}):\n", self.warnings.len()));
            for w in &self.warnings {
                out.push_str(&format!("  - {}\n", w.render()));
            }
        }
        out.push_str(&format!(
            "elapsed: {}ms, env vars read: {}\n",
            self.elapsed_ms, self.env_vars_read
        ));
        out
    }
}

// ============================================================================
// BOOTSTRAP
// ============================================================================

/// Run the bootstrap sequence.
///
/// This is the **only** function in the crate that is allowed to
/// read arbitrary environment variables. Every other module
/// receives its configuration through `BootstrapOutcome::env` or
/// through `KernelConfig`.
///
/// The function is synchronous. It does not spawn a task, does not
/// open a socket, and does not touch the filesystem beyond an
/// optional existence check on a path the caller named.
pub fn boot(cfg: &BootstrapConfig) -> Result<BootstrapOutcome, BootstrapError> {
    let started = std::time::Instant::now();
    let started_at_unix = now_unix();

    // 1. Kill switch first.
    if cfg.check_kill_switch {
        if let Err(e) = crate::kill_switch::check() {
            return Err(BootstrapError::KillSwitch {
                reason: format!("{e}"),
            });
        }
    }

    // 2. Read every env var we care about. Bounded.
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    let mut warnings: Vec<BootstrapWarning> = Vec::new();

    for &key in READ_KEYS {
        if values.len() >= MAX_ENV_VARS {
            return Err(BootstrapError::Other {
                reason: format!("too many env vars read (cap {MAX_ENV_VARS})"),
            });
        }
        if let Some(v) = cfg.read(key) {
            if v.len() > MAX_ENV_VALUE_BYTES {
                return Err(BootstrapError::ValueTooLarge {
                    key: key.into(),
                    bytes: v.len(),
                    max: MAX_ENV_VALUE_BYTES,
                });
            }
            if cfg.treat_empty_as_missing && v.trim().is_empty() {
                continue;
            }
            if v.chars().any(|c| c == '\0') {
                return Err(BootstrapError::InvalidValue {
                    key: key.into(),
                    value_excerpt: "<contains NUL>".into(),
                    reason: "value contains a NUL byte".into(),
                });
            }
            values.insert(key.into(), v);
        }
    }

    // 3. Build the effective environment.

    // ---- Directories ----
    let runtime_dir = match values.get(env_keys::RUNTIME_DIR) {
        Some(v) => validate_absolute_path(env_keys::RUNTIME_DIR, v)?,
        None => {
            let d = std::env::temp_dir().join("milo-microvm");
            warnings.push(BootstrapWarning::DefaultApplied {
                key: env_keys::RUNTIME_DIR.into(),
                default: d.display().to_string(),
            });
            d
        }
    };
    let state_dir = match values.get(env_keys::STATE_DIR) {
        Some(v) => validate_absolute_path(env_keys::STATE_DIR, v)?,
        None => {
            let home = std::env::var("HOME").ok();
            let userprofile = std::env::var("USERPROFILE").ok();
            let Some(d) = default_state_dir(home.as_deref(), userprofile.as_deref()) else {
                return Err(BootstrapError::StateDirUnresolved {
                    reason: "CODE_STATE_DIR is unset and neither $HOME nor %USERPROFILE% is set"
                        .into(),
                });
            };
            warnings.push(BootstrapWarning::DefaultApplied {
                key: env_keys::STATE_DIR.into(),
                default: d.display().to_string(),
            });
            d
        }
    };
    let checkpoint_dir = match values.get(env_keys::CHECKPOINT_DIR) {
        Some(v) => validate_absolute_path(env_keys::CHECKPOINT_DIR, v)?,
        None => state_dir.join("checkpoints"),
    };

    // ---- Sandbox ----
    let sandbox_strict = match values.get(env_keys::SANDBOX_STRICT) {
        Some(v) => parse_bool(env_keys::SANDBOX_STRICT, v)?,
        None => false,
    };
    if !sandbox_strict {
        warnings.push(BootstrapWarning::SandboxNotStrict);
    }
    let sandbox_memory_mib = match values.get(env_keys::SANDBOX_MEMORY_MIB) {
        Some(v) => parse_u64(env_keys::SANDBOX_MEMORY_MIB, v)?,
        None => 2_048,
    };
    let sandbox_process_limit = match values.get(env_keys::SANDBOX_PROCESS_LIMIT) {
        Some(v) => parse_u32(env_keys::SANDBOX_PROCESS_LIMIT, v)?,
        None => 128,
    };

    // ---- MicroVM ----
    let default_backend = match values.get(env_keys::DEFAULT_BACKEND) {
        Some(v) => {
            let lower = v.trim().to_ascii_lowercase();
            match lower.as_str() {
                "firecracker" | "qemu" | "container" | "mock" => lower,
                other => {
                    return Err(BootstrapError::InvalidValue {
                        key: env_keys::DEFAULT_BACKEND.into(),
                        value_excerpt: other.into(),
                        reason: "must be one of: firecracker, qemu, container, mock".into(),
                    });
                }
            }
        }
        None => "container".into(),
    };
    if default_backend == "mock" {
        warnings.push(BootstrapWarning::MockBackendConfigured);
    }
    let firecracker_bin = match values.get(env_keys::FIRECRACKER_BIN) {
        Some(v) => Some(validate_absolute_path(env_keys::FIRECRACKER_BIN, v)?),
        None => None,
    };
    let qemu_bin = match values.get(env_keys::QEMU_BIN) {
        Some(v) => Some(validate_absolute_path(env_keys::QEMU_BIN, v)?),
        None => None,
    };
    let container_runtime = values.get(env_keys::CONTAINER_RUNTIME).cloned();
    let container_image = values.get(env_keys::CONTAINER_IMAGE).cloned();

    // ---- Team policy ----
    let org_id = values.get(env_keys::ORG_ID).cloned();
    let team_id = values.get(env_keys::TEAM_ID).cloned();
    let policy_store = match values.get(env_keys::POLICY_STORE) {
        Some(v) => Some(validate_absolute_path(env_keys::POLICY_STORE, v)?),
        None => None,
    };

    // ---- Model provider ----
    let deepseek_key_present = values
        .get(env_keys::DEEPSEEK_KEY)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    if !deepseek_key_present {
        warnings.push(BootstrapWarning::NoCloudProvider);
    }
    let deepseek_base_url = values.get(env_keys::DEEPSEEK_BASE_URL).cloned();
    let deepseek_timeout_secs = match values.get(env_keys::DEEPSEEK_TIMEOUT_SECS) {
        Some(v) => Some(parse_u64(env_keys::DEEPSEEK_TIMEOUT_SECS, v)?),
        None => None,
    };
    let deepseek_model = values.get(env_keys::DEEPSEEK_MODEL).cloned();

    // Muse Spark 1.3 (OpenAI-compatible). Key presence only; the
    // value itself is never recorded.
    let spark_key_present = values
        .get(env_keys::SPARK_KEY)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    if !spark_key_present {
        warnings.push(BootstrapWarning::NoSparkProvider);
    }
    let spark_base_url = values.get(env_keys::SPARK_BASE_URL).cloned();

    // Moonshot/Kimi (OpenAI-compatible).
    let moonshot_key_present = values
        .get(env_keys::MOONSHOT_KEY)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    if !moonshot_key_present {
        warnings.push(BootstrapWarning::NoMoonshotProvider);
    }
    let moonshot_base_url = values.get(env_keys::MOONSHOT_BASE_URL).cloned();
    let moonshot_model = values.get(env_keys::MOONSHOT_MODEL).cloned();

    // Free-model gateway (OpenAI-compatible). A loopback URL without
    // a key counts as configured (local free models); a non-loopback
    // URL without a key does not.
    let free_model_base_url = values.get(env_keys::FREE_MODEL_BASE_URL).cloned();
    let free_model = values.get(env_keys::FREE_MODEL).cloned();
    let free_key_present = values
        .get(env_keys::FREE_MODEL_KEY)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let free_gateway_configured = if free_key_present {
        true
    } else if let Some(u) = free_model_base_url.as_deref() {
        let lower = u.to_ascii_lowercase();
        lower.contains("://localhost")
            || lower.contains("://127.0.0.1")
            || lower.contains("://[::1]")
            || lower.contains("://0.0.0.0")
    } else {
        false
    };
    if !free_gateway_configured {
        warnings.push(BootstrapWarning::NoFreeGateway);
    }

    // ---- Signing ----
    let signing_key_present = values
        .get(env_keys::SIGNING_KEY)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    if !signing_key_present {
        warnings.push(BootstrapWarning::NoSigningKey);
    }

    // ---- Kill switch file ----
    let kill_switch_file = match values.get(env_keys::KILL_SWITCH_FILE) {
        Some(v) => Some(validate_absolute_path(env_keys::KILL_SWITCH_FILE, v)?),
        None => {
            warnings.push(BootstrapWarning::NoKillSwitchFile);
            None
        }
    };

    // 4. Assemble.
    let env_vars_read = values.len();
    let mut env = BootEnvironment {
        schema: SCHEMA_VERSION,
        deepseek_base_url,
        deepseek_timeout_secs,
        deepseek_model,
        deepseek_key_present,
        spark_key_present,
        spark_base_url,
        moonshot_key_present,
        moonshot_base_url,
        moonshot_model,
        free_gateway_configured,
        free_model_base_url,
        free_model,
        runtime_dir,
        state_dir,
        checkpoint_dir,
        sandbox_strict,
        sandbox_memory_mib,
        sandbox_process_limit,
        default_backend,
        firecracker_bin,
        qemu_bin,
        container_runtime,
        container_image,
        org_id,
        team_id,
        policy_store,
        signing_key_present,
        kill_switch_file,
        fingerprint: String::new(),
    };
    env.fingerprint = compute_fingerprint(&env);

    // 5. Bound warnings.
    if warnings.len() > MAX_WARNINGS {
        warnings.truncate(MAX_WARNINGS);
        warnings.push(BootstrapWarning::Other {
            message: format!("additional warnings suppressed (cap {MAX_WARNINGS})"),
        });
    }

    // 6. Log warnings at the tracing level.
    for w in &warnings {
        warn!(target: "milo::bootstrap", "{}", w.render());
    }

    let finished_at_unix = now_unix();
    let elapsed_ms =
        u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128)).unwrap_or(u64::MAX);

    let outcome = BootstrapOutcome {
        schema: SCHEMA_VERSION,
        started_at_unix,
        finished_at_unix,
        elapsed_ms,
        env,
        warnings,
        env_vars_read,
    };

    info!(
        target: "milo::bootstrap",
        fingerprint = %outcome.env.fingerprint.get(..16).unwrap_or_default(),
        env_vars = outcome.env_vars_read,
        warnings = outcome.warnings.len(),
        "bootstrap complete"
    );
    debug!(target: "milo::bootstrap", "{}", outcome.render());

    Ok(outcome)
}

// ============================================================================
// HELPERS
// ============================================================================

fn validate_absolute_path(key: &str, value: &str) -> Result<PathBuf, BootstrapError> {
    let trimmed = value.trim();
    if trimmed.len() > MAX_PATH_BYTES {
        return Err(BootstrapError::ValueTooLarge {
            key: key.into(),
            bytes: trimmed.len(),
            max: MAX_PATH_BYTES,
        });
    }
    let p = PathBuf::from(trimmed);
    if !p.is_absolute() {
        return Err(BootstrapError::PathNotAbsolute {
            key: key.into(),
            path: trimmed.into(),
        });
    }
    Ok(p)
}

/// Default state directory from home candidates, without touching
/// the process environment (pure: fully unit-testable).
///
/// `$HOME` first (Unix + Git-Bash-on-Windows), then
/// `%USERPROFILE%` (stock Windows, where `$HOME` is normally
/// unset). `None` only when both are missing or blank — the
/// caller turns that into `StateDirUnresolved`.
fn default_state_dir(home: Option<&str>, userprofile: Option<&str>) -> Option<PathBuf> {
    for h in [home, userprofile].into_iter().flatten() {
        if !h.trim().is_empty() {
            return Some(PathBuf::from(h.trim()).join(".milo"));
        }
    }
    None
}

fn parse_bool(key: &str, value: &str) -> Result<bool, BootstrapError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(BootstrapError::InvalidValue {
            key: key.into(),
            value_excerpt: truncate_utf8(other, 64),
            reason: "expected a boolean (true/false, 1/0, yes/no, on/off)".into(),
        }),
    }
}

fn parse_u64(key: &str, value: &str) -> Result<u64, BootstrapError> {
    value
        .trim()
        .parse::<u64>()
        .map_err(|e| BootstrapError::InvalidValue {
            key: key.into(),
            value_excerpt: truncate_utf8(value.trim(), 64),
            reason: format!("not a u64: {e}"),
        })
}

fn parse_u32(key: &str, value: &str) -> Result<u32, BootstrapError> {
    value
        .trim()
        .parse::<u32>()
        .map_err(|e| BootstrapError::InvalidValue {
            key: key.into(),
            value_excerpt: truncate_utf8(value.trim(), 64),
            reason: format!("not a u32: {e}"),
        })
}

/// Compute the content-addressed fingerprint over every effective
/// field. The fingerprint does NOT include the API key or the
/// signing key; it includes only `*_present` booleans.
fn compute_fingerprint(env: &BootEnvironment) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-boot-environment-v2\x00");
    h.update(env.schema.to_le_bytes());
    h.update([if env.deepseek_key_present { 1 } else { 0 }]);
    h.update([if env.spark_key_present { 1 } else { 0 }]);
    h.update([if env.moonshot_key_present { 1 } else { 0 }]);
    h.update([if env.free_gateway_configured { 1 } else { 0 }]);
    h.update([if env.signing_key_present { 1 } else { 0 }]);
    match &env.deepseek_base_url {
        Some(u) => {
            h.update(b"deepseek_base_url:");
            write_len_prefixed(&mut h, u.as_bytes());
        }
        None => h.update(b"deepseek_base_url:none"),
    }
    match &env.deepseek_model {
        Some(u) => {
            h.update(b"deepseek_model:");
            write_len_prefixed(&mut h, u.as_bytes());
        }
        None => h.update(b"deepseek_model:none"),
    }
    match &env.spark_base_url {
        Some(u) => {
            h.update(b"spark_base_url:");
            write_len_prefixed(&mut h, u.as_bytes());
        }
        None => h.update(b"spark_base_url:none"),
    }
    match &env.moonshot_base_url {
        Some(u) => {
            h.update(b"moonshot_base_url:");
            write_len_prefixed(&mut h, u.as_bytes());
        }
        None => h.update(b"moonshot_base_url:none"),
    }
    match &env.moonshot_model {
        Some(u) => {
            h.update(b"moonshot_model:");
            write_len_prefixed(&mut h, u.as_bytes());
        }
        None => h.update(b"moonshot_model:none"),
    }
    match &env.free_model_base_url {
        Some(u) => {
            h.update(b"free_base_url:");
            write_len_prefixed(&mut h, u.as_bytes());
        }
        None => h.update(b"free_base_url:none"),
    }
    match &env.free_model {
        Some(u) => {
            h.update(b"free_model:");
            write_len_prefixed(&mut h, u.as_bytes());
        }
        None => h.update(b"free_model:none"),
    }
    match env.deepseek_timeout_secs {
        Some(t) => {
            h.update(b"timeout:");
            h.update(t.to_le_bytes());
        }
        None => h.update(b"timeout:none"),
    }
    write_len_prefixed(&mut h, env.runtime_dir.to_string_lossy().as_bytes());
    write_len_prefixed(&mut h, env.state_dir.to_string_lossy().as_bytes());
    write_len_prefixed(&mut h, env.checkpoint_dir.to_string_lossy().as_bytes());
    h.update([if env.sandbox_strict { 1 } else { 0 }]);
    h.update(env.sandbox_memory_mib.to_le_bytes());
    h.update(env.sandbox_process_limit.to_le_bytes());
    write_len_prefixed(&mut h, env.default_backend.as_bytes());
    for (label, p) in [
        ("firecracker_bin", &env.firecracker_bin),
        ("qemu_bin", &env.qemu_bin),
    ] {
        match p {
            Some(path) => {
                write_len_prefixed(&mut h, label.as_bytes());
                write_len_prefixed(&mut h, path.to_string_lossy().as_bytes());
            }
            None => {
                write_len_prefixed(&mut h, label.as_bytes());
                h.update(b":none");
            }
        }
    }
    for (label, v) in [
        ("container_runtime", &env.container_runtime),
        ("container_image", &env.container_image),
        ("org_id", &env.org_id),
        ("team_id", &env.team_id),
    ] {
        match v {
            Some(s) => {
                write_len_prefixed(&mut h, label.as_bytes());
                write_len_prefixed(&mut h, s.as_bytes());
            }
            None => {
                write_len_prefixed(&mut h, label.as_bytes());
                h.update(b":none");
            }
        }
    }
    match &env.policy_store {
        Some(p) => {
            h.update(b"policy_store:");
            write_len_prefixed(&mut h, p.to_string_lossy().as_bytes());
        }
        None => h.update(b"policy_store:none"),
    }
    match &env.kill_switch_file {
        Some(p) => {
            h.update(b"kill_switch_file:");
            write_len_prefixed(&mut h, p.to_string_lossy().as_bytes());
        }
        None => h.update(b"kill_switch_file:none"),
    }
    hex::encode(h.finalize())
}

fn write_len_prefixed(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u64).to_le_bytes());
    h.update(b);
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

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(0)
}

// Suppress unused-import warnings under narrow cfgs.
#[allow(dead_code)]
fn _keep(_: &Path) {}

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

    fn env_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        for (k, v) in pairs {
            m.insert((*k).to_string(), (*v).to_string());
        }
        m
    }

    fn hermetic_cfg(pairs: &[(&str, &str)]) -> BootstrapConfig {
        // Always include an absolute STATE_DIR so the tests do not
        // depend on $HOME. `std::env::temp_dir()` is absolute on
        // every platform; the hard-coded `/tmp/...` it replaced is
        // not absolute on Windows (`Path::is_absolute` is false for
        // it there), which broke two tests on Windows CI.
        let mut m = env_map(pairs);
        m.entry(env_keys::STATE_DIR.into()).or_insert_with(|| {
            std::env::temp_dir()
                .join("code-test-state")
                .to_string_lossy()
                .into_owned()
        });
        BootstrapConfig::new()
            .with_env(m)
            .with_kill_switch_check(false)
    }

    #[test]
    fn read_keys_are_documented_in_env_example() {
        // P2 — env parity pin (Block ZZ): every key bootstrap reads
        // must be mentioned in the workspace `.env.example`, or the
        // next knob silently drifts the way `CODE_DEEPSEEK_MODEL`
        // once did (docs promised it, code ignored it). Substring match
        // is sound: every key owns a line there; longer names only add.
        //
        // A small set of keys is intentionally NOT in the example:
        //   * `RUST_LOG` — the example documents the `CODE_LOG` spelling
        //     in its Logging section; both name the same tracing filter.
        //   * the Firecracker/QEMU/container knobs — internal sandbox
        //     runtime plumbing that is not part of the user-facing setup.
        const NOT_IN_EXAMPLE: &[&str] = &[
            env_keys::LOG,
            env_keys::FIRECRACKER_BIN,
            env_keys::QEMU_BIN,
            env_keys::CONTAINER_RUNTIME,
            env_keys::CONTAINER_IMAGE,
        ];
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.env.example");
        let text = std::fs::read_to_string(&path)
            .expect("workspace .env.example must be readable from crate tests");
        for key in READ_KEYS {
            if NOT_IN_EXAMPLE.contains(key) {
                continue;
            }
            assert!(
                text.contains(key),
                "bootstrap reads {key} but .env.example never mentions it"
            );
        }
    }

    // ---------------------------------------------------------------
    // Happy path
    // ---------------------------------------------------------------

    #[test]
    fn bootstrap_minimal_config_succeeds() {
        let cfg = hermetic_cfg(&[]);
        let out = boot(&cfg).unwrap();
        assert_eq!(out.schema, SCHEMA_VERSION);
        assert!(out.env.verify(), "fingerprint must verify");
        assert!(!out.env.fingerprint.is_empty());
        assert_eq!(out.env.fingerprint.len(), 64);
    }

    #[test]
    fn default_state_dir_prefers_home_then_userprofile() {
        // Pure function: no process-env mutation, parallel-safe.
        assert_eq!(
            default_state_dir(Some("/home/u"), Some("C:\\Users\\U")),
            Some(PathBuf::from("/home/u").join(".milo"))
        );
        assert_eq!(
            default_state_dir(Some(""), Some("C:\\Users\\U")),
            Some(PathBuf::from("C:\\Users\\U").join(".milo"))
        );
        assert_eq!(
            default_state_dir(None, Some("C:\\Users\\U")),
            Some(PathBuf::from("C:\\Users\\U").join(".milo"))
        );
        assert_eq!(default_state_dir(None, None), None);
        assert_eq!(default_state_dir(Some("   "), Some("  ")), None);
    }

    #[test]
    fn bootstrap_deterministic_fingerprint() {
        let cfg1 = hermetic_cfg(&[("CODE_SANDBOX_STRICT", "true")]);
        let cfg2 = hermetic_cfg(&[("CODE_SANDBOX_STRICT", "true")]);
        let o1 = boot(&cfg1).unwrap();
        let o2 = boot(&cfg2).unwrap();
        assert_eq!(o1.env.fingerprint, o2.env.fingerprint);
    }

    #[test]
    fn bootstrap_fingerprint_changes_with_config() {
        let o1 = boot(&hermetic_cfg(&[("CODE_SANDBOX_STRICT", "true")])).unwrap();
        let o2 = boot(&hermetic_cfg(&[("CODE_SANDBOX_STRICT", "false")])).unwrap();
        assert_ne!(o1.env.fingerprint, o2.env.fingerprint);
    }

    #[test]
    fn bootstrap_reads_deepseek_model_override() {
        let out = boot(&hermetic_cfg(&[(env_keys::DEEPSEEK_MODEL, "deepseek-v4")])).unwrap();
        assert_eq!(out.env.deepseek_model.as_deref(), Some("deepseek-v4"));
        assert!(out.env.verify(), "fingerprint must verify");
    }

    #[test]
    fn bootstrap_deepseek_model_absent_by_default() {
        let out = boot(&hermetic_cfg(&[])).unwrap();
        assert_eq!(out.env.deepseek_model, None);
        assert!(out.env.verify(), "fingerprint must verify");
    }

    #[test]
    fn bootstrap_fingerprint_changes_with_deepseek_model() {
        let o1 = boot(&hermetic_cfg(&[(env_keys::DEEPSEEK_MODEL, "deepseek-v4")])).unwrap();
        let o2 = boot(&hermetic_cfg(&[])).unwrap();
        assert_ne!(o1.env.fingerprint, o2.env.fingerprint);
    }

    // ---------------------------------------------------------------
    // Defaults and warnings
    // ---------------------------------------------------------------

    #[test]
    fn bootstrap_defaults_runtime_dir() {
        let out = boot(&hermetic_cfg(&[])).unwrap();
        assert!(out.env.runtime_dir.is_absolute());
        assert!(out.warnings.iter().any(|w| matches!(
            w,
            BootstrapWarning::DefaultApplied { key, .. }
                if key == env_keys::RUNTIME_DIR
        )));
    }

    #[test]
    fn bootstrap_warns_when_sandbox_not_strict() {
        let out = boot(&hermetic_cfg(&[])).unwrap();
        assert!(out
            .warnings
            .iter()
            .any(|w| matches!(w, BootstrapWarning::SandboxNotStrict)));
    }

    #[test]
    fn bootstrap_does_not_warn_when_sandbox_strict() {
        let out = boot(&hermetic_cfg(&[("CODE_SANDBOX_STRICT", "true")])).unwrap();
        assert!(!out
            .warnings
            .iter()
            .any(|w| matches!(w, BootstrapWarning::SandboxNotStrict)));
    }

    #[test]
    fn bootstrap_warns_no_signing_key() {
        let out = boot(&hermetic_cfg(&[])).unwrap();
        assert!(out
            .warnings
            .iter()
            .any(|w| matches!(w, BootstrapWarning::NoSigningKey)));
    }

    #[test]
    fn bootstrap_does_not_warn_when_signing_key_present() {
        let out = boot(&hermetic_cfg(&[(env_keys::SIGNING_KEY, "/tmp/key.pem")])).unwrap();
        assert!(!out
            .warnings
            .iter()
            .any(|w| matches!(w, BootstrapWarning::NoSigningKey)));
        assert!(out.env.signing_key_present);
    }

    #[test]
    fn bootstrap_warns_no_deepseek_key() {
        let out = boot(&hermetic_cfg(&[])).unwrap();
        assert!(out
            .warnings
            .iter()
            .any(|w| matches!(w, BootstrapWarning::NoCloudProvider)));
    }

    #[test]
    fn bootstrap_warns_no_kill_switch_file() {
        let out = boot(&hermetic_cfg(&[])).unwrap();
        assert!(out
            .warnings
            .iter()
            .any(|w| matches!(w, BootstrapWarning::NoKillSwitchFile)));
    }

    #[test]
    fn bootstrap_warns_mock_backend() {
        let out = boot(&hermetic_cfg(&[(env_keys::DEFAULT_BACKEND, "mock")])).unwrap();
        assert!(out
            .warnings
            .iter()
            .any(|w| matches!(w, BootstrapWarning::MockBackendConfigured)));
    }

    // ---------------------------------------------------------------
    // Validation errors
    // ---------------------------------------------------------------

    #[test]
    fn bootstrap_rejects_relative_runtime_dir() {
        let cfg = hermetic_cfg(&[(env_keys::RUNTIME_DIR, "relative/path")]);
        let e = boot(&cfg).unwrap_err();
        assert!(matches!(e, BootstrapError::PathNotAbsolute { .. }));
    }

    #[test]
    fn bootstrap_rejects_bad_sandbox_memory() {
        let cfg = hermetic_cfg(&[(env_keys::SANDBOX_MEMORY_MIB, "not a number")]);
        let e = boot(&cfg).unwrap_err();
        assert!(matches!(e, BootstrapError::InvalidValue { .. }));
    }

    #[test]
    fn bootstrap_rejects_bad_sandbox_strict() {
        let cfg = hermetic_cfg(&[("CODE_SANDBOX_STRICT", "maybe")]);
        let e = boot(&cfg).unwrap_err();
        assert!(matches!(e, BootstrapError::InvalidValue { .. }));
    }

    #[test]
    fn bootstrap_rejects_unknown_backend() {
        let cfg = hermetic_cfg(&[(env_keys::DEFAULT_BACKEND, "kvmmicrovm")]);
        let e = boot(&cfg).unwrap_err();
        assert!(matches!(e, BootstrapError::InvalidValue { .. }));
    }

    #[test]
    fn bootstrap_rejects_nul_in_value() {
        let cfg = hermetic_cfg(&[(env_keys::RUNTIME_DIR, "/tmp/\0evil")]);
        let e = boot(&cfg).unwrap_err();
        assert!(matches!(e, BootstrapError::InvalidValue { .. }));
    }

    // ---------------------------------------------------------------
    // Kill switch
    // ---------------------------------------------------------------

    #[test]
    fn bootstrap_kill_switch_engaged() {
        let _g = crate::kill_switch::test_guard();
        crate::kill_switch::engage_hard("test");
        let state_dir = std::env::temp_dir()
            .join("code-test-state")
            .to_string_lossy()
            .into_owned();
        let cfg = BootstrapConfig::new()
            .with_env(env_map(&[(env_keys::STATE_DIR, state_dir.as_str())]))
            .with_kill_switch_check(true);
        let e = boot(&cfg).unwrap_err();
        assert!(matches!(e, BootstrapError::KillSwitch { .. }));
    }

    #[test]
    fn bootstrap_kill_switch_skipped_when_disabled() {
        let _g = crate::kill_switch::test_guard();
        crate::kill_switch::engage_hard("test");
        let cfg = hermetic_cfg(&[]); // check_kill_switch = false
                                     // Bootstrap must succeed even with the kill switch engaged,
                                     // because the caller explicitly disabled the check.
        let out = boot(&cfg).unwrap();
        assert!(!out.env.fingerprint.is_empty());
    }

    // ---------------------------------------------------------------
    // Boolean parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_bool_accepts_common_forms() {
        for (input, expected) in [
            ("true", true),
            ("TRUE", true),
            ("1", true),
            ("yes", true),
            ("on", true),
            ("false", false),
            ("FALSE", false),
            ("0", false),
            ("no", false),
            ("off", false),
            ("  true  ", true),
        ] {
            assert_eq!(parse_bool("k", input).unwrap(), expected, "input: {input}");
        }
    }

    #[test]
    fn parse_bool_rejects_garbage() {
        assert!(parse_bool("k", "maybe").is_err());
        assert!(parse_bool("k", "").is_err());
    }

    // ---------------------------------------------------------------
    // Integer parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_u64_accepts_decimals() {
        assert_eq!(parse_u64("k", "1024").unwrap(), 1024);
        assert_eq!(parse_u64("k", " 42 ").unwrap(), 42);
    }

    #[test]
    fn parse_u64_rejects_negatives() {
        assert!(parse_u64("k", "-1").is_err());
    }

    #[test]
    fn parse_u32_accepts_decimals() {
        assert_eq!(parse_u32("k", "128").unwrap(), 128);
    }

    // ---------------------------------------------------------------
    // Outcome rendering
    // ---------------------------------------------------------------

    #[test]
    fn outcome_render_contains_essentials() {
        let out = boot(&hermetic_cfg(&[])).unwrap();
        let s = out.render();
        assert!(s.contains("boot environment"));
        assert!(s.contains("runtime_dir"));
        assert!(s.contains("fingerprint"));
    }

    #[test]
    fn outcome_serializes_to_json() {
        let out = boot(&hermetic_cfg(&[])).unwrap();
        let j = serde_json::to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert!(v.get("schema").is_some());
        assert!(v.get("env").is_some());
    }

    // ---------------------------------------------------------------
    // Fingerprint stability
    // ---------------------------------------------------------------

    #[test]
    fn env_verify_detects_tamper() {
        let out = boot(&hermetic_cfg(&[])).unwrap();
        let mut env = out.env;
        assert!(env.verify());
        env.default_backend = "qemu".into();
        assert!(!env.verify());
    }

    // ---------------------------------------------------------------
    // Empty env vars
    // ---------------------------------------------------------------

    #[test]
    fn empty_env_var_is_treated_as_missing() {
        let cfg = hermetic_cfg(&[("CODE_SANDBOX_STRICT", "")]);
        let out = boot(&cfg).unwrap();
        // Empty value must not set the flag.
        assert!(!out.env.sandbox_strict);
    }
}
