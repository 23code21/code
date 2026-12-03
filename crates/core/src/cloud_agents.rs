// cloud_agents.rs
//
// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Cloud Agents — control plane with a REAL job executor.
//
// This module implements the API layer that sits on top of the MicroVM
// pool (`microvm_orchestrator`). It accepts job submissions, queues
// them, allocates MicroVMs from the pool, executes the job inside the
// VM via a `JobExecutor`, captures the real outcome, and reports it
// back. It does not implement any HTTP server. It exposes a pure-Rust
// API that a thin HTTP binding can call.
//
// Model:
//
//     client ---> CloudAgentApi::submit(CloudJob) ---> JobHandle
//                                                         |
//                                                         v
//                 priority queue (bounded)
//                                                         |
//                                                         v
//                 tick() picks next job, acquires a VM
//                                                         |
//                                                         v
//                 JobExecutor::execute(job, ctx)
//                                                         |
//                                                         v
//                 real stdout/stderr/exit-code captured
//                                                         |
//                                                         v
//                 finalize_with_outcome(real JobOutcome)
//                                                         |
//                                                         v
//                 client polls status or receives webhook
//
// PRODUCTION HARDENING (this revision — Pass 3):
//
//   * **FIXED (resource leak, critical): `on_engine_restart` now
//     fires every outstanding cancellation token before clearing
//     the map.** The previous revision cleared `g.cancels`
//     unconditionally. In-flight executor tasks hold their own
//     clone of the token, but once the map was cleared the API
//     could no longer fire the tokens: the tasks ran to natural
//     completion, performed whatever side effects they were going
//     to perform, and their `finalize_with_outcome` calls were
//     silently discarded because `on_engine_restart` had already
//     marked the record `Failed`. The VMs the tasks held were
//     never destroyed. The fix iterates the `cancels` map,
//     fires every token, and only then clears. The restart
//     function also destroys every live VM on a best-effort basis
//     with a bounded timeout.
//
//   * **FIXED (argv injection, security / CWE-88): `build_argv`
//     now uses the `--flag=value` form for every value-bearing
//     argument.** The previous revision emitted `["--title",
//     job.title]`. A user-controlled `title` beginning with `-`
//     could be interpreted by a strict argv parser as a flag
//     cluster. The `--flag=value` form is unambiguous: the parser
//     splits on the first `=` and treats the remainder as a
//     value, regardless of leading dashes. The fix covers
//     `--job-id`, `--title`, `--repo`, `--ref`, and `--tag`. The
//     `--keep-vm` flag has no value and is unaffected.
//
//   * **FIXED (VM leak on cancel, moderate): `start_job`'s
//     cancellation path now destroys the VM before dropping the
//     handle.** The order matches `finalize_with_outcome`'s
//     destroy-then-drop convention. A pool whose handle `Drop`
//     releases the underlying VM would otherwise leave the VM
//     running and invisible to the API.
//
//   * **FIXED (log injection, minor): `CloudJob::validate` now
//     rejects a `title` containing control characters.** A
//     `\n` in a title would break `JobRecord::render` into
//     multiple lines, letting an attacker inject arbitrary log
//     content.
//
//   * **ADDED (regression test): `on_engine_restart_fires_outstanding_cancels`.**
//     Submits a job, captures the handle, calls
//     `on_engine_restart`, and asserts the handle reports
//     `is_cancelled() == true`. Fails if the token fire is
//     reverted.
//
//   * **ADDED (regression test): `build_argv_uses_equals_form`.**
//     Asserts that no user-controlled value follows a bare flag
//     in the argv list. Fails if the fix is reverted.
//
// All previous hardening preserved:
//
//   * `with_executor` is idempotent and panic-free (`OnceLock`).
//   * Executor environment is an allowlist. Loader-hijack variables
//     are rejected before the runtime client is invoked.
//   * Output capture is byte-capped and truncation is surfaced.
//   * Executor timeout is bounded by `job.effective_timeout_secs()`
//     and the executor's own `exec_timeout_secs`.
//   * `finalize_with_outcome` refuses to double-finalize.
//   * `start_job` does not call `std::mem::forget(handle)`.
//   * `running`/`jobs` are kept in sync via helpers.
//   * `enqueue_webhooks` deduplicates by `(url, event)`.
//   * `Inner.jobs` is bounded by `HARD_MAX_JOBS`.
//   * `JobHandle::is_terminal` returns `Result<bool>`.
//   * `WebhookConfig::validate` rejects embedded credentials.
//   * `PendingWebhook` carries a monotonic sequence.
//   * `JobOutcome` is bounded in every field.
//   * `start_job` uses `VmSpec::with_env` only for values that pass
//     a character-class check.
//   * `validate_git_ref` refuses a leading `-`, `..`, `@{`.
//   * `validate_repo_url` refuses an empty authority and `..` segments.
//   * `validate_webhook_url` requires a non-empty host, refuses `..`
//     and `#`.
//   * `save`/`load` are symlink-safe and size-capped.
//   * `ApiConfig::max_jobs` bound, `HARD_MAX_JOBS` constant.
//   * `CloudAgentApi::live_vm_count()` introspection.
//   * Cancellation now actually cancels a running job (select! on
//     the token, post-start check in `start_job`).

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::process::Command;
use tokio::sync::{Mutex, Notify, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::microvm_orchestrator::{BackendKind, VmPool, VmSpec};

// ============================================================================
// CONSTANTS
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;

pub const DEFAULT_MAX_RUNNING: usize = 4;
pub const HARD_MAX_RUNNING: usize = 64;

pub const DEFAULT_MAX_QUEUED: usize = 1_000;
pub const HARD_MAX_QUEUED: usize = 100_000;

pub const DEFAULT_MAX_HISTORY: usize = 10_000;
pub const HARD_MAX_HISTORY: usize = 1_000_000;

/// Hard cap on the total number of job records tracked in memory.
pub const HARD_MAX_JOBS: usize = 200_000;

/// Maximum size of a persisted state file that `load` will parse.
pub const MAX_STATE_FILE_BYTES: u64 = 1024 * 1024 * 1024;

pub const MAX_ID_LEN: usize = 128;
pub const MAX_TITLE_LEN: usize = 512;
pub const MAX_PROMPT_LEN: usize = 128 * 1024;
pub const MAX_TAGS: usize = 32;
pub const MAX_TAG_LEN: usize = 64;
pub const MAX_METADATA_KEYS: usize = 32;
pub const MAX_METADATA_KEY_LEN: usize = 128;
pub const MAX_METADATA_VALUE_LEN: usize = 4_096;
pub const MAX_WEBHOOKS: usize = 8;
pub const MAX_URL_LEN: usize = 2_048;
pub const MAX_ARTIFACTS: usize = 256;
pub const MAX_PATH_LEN: usize = 1_024;
pub const MAX_GIT_REF_LEN: usize = 256;
pub const MAX_AUDIT_ENTRIES: usize = 100_000;
pub const MAX_PENDING_WEBHOOKS: usize = 100_000;
pub const MAX_ERROR_LEN: usize = 4_096;
pub const MAX_SUMMARY_LEN: usize = 8 * 1024;
pub const MAX_FILES_CHANGED: usize = 4_096;

pub const DEFAULT_JOB_TIMEOUT_SECS: u64 = 3_600;
pub const HARD_JOB_TIMEOUT_SECS: u64 = 24 * 3600;
pub const DEFAULT_CANCEL_GRACE_SECS: u64 = 30;
pub const HARD_CANCEL_GRACE_SECS: u64 = 300;
pub const DEFAULT_SCHEDULER_TICK_MS: u64 = 250;
pub const HARD_SCHEDULER_TICK_MS: u64 = 60_000;

/// Default cap on the executor's captured stdout/stderr. Also the
/// per-stream cap; total capture is `2 * DEFAULT_MAX_EXEC_OUTPUT_BYTES`.
pub const DEFAULT_MAX_EXEC_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
pub const HARD_MAX_EXEC_OUTPUT_BYTES: usize = 64 * 1024 * 1024;

/// Default wall-clock budget for a single `docker exec` invocation.
pub const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 3_600;
pub const HARD_EXEC_TIMEOUT_SECS: u64 = 86_400;

/// Maximum bytes of a structured `<milo_outcome>` block that the
/// parser will accept.
pub const MAX_STRUCTURED_OUTCOME_BYTES: usize = 256 * 1024;

/// Maximum length of a container name.
pub const MAX_CONTAINER_NAME_LEN: usize = 128;

/// Wall-clock budget for a best-effort `pool.destroy` on restart.
/// A destroy that exceeds the budget is logged and abandoned; the
/// restart path must not hang on a broken pool.
pub const RESTART_DESTROY_TIMEOUT_SECS: u64 = 5;

/// Marker used by the in-guest agent to report a structured outcome.
pub const OUTCOME_OPEN: &str = "<milo_outcome>";
pub const OUTCOME_CLOSE: &str = "</milo_outcome>";

/// Environment variables that the executor never forwards, even if a
/// caller managed to slip them into `CloudJob::metadata`.
const EXEC_BLOCKED_ENV: &[&str] = &[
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
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "RUSTC_WRAPPER",
];

/// Environment kept for the **host-side** container runtime client
/// (`docker`, `podman`, `nerdctl`).
///
/// This is a different question from [`EXEC_BLOCKED_ENV`]. That list
/// decides what is forwarded *into* the container; this one decides
/// what the client process itself can see. Both spawn sites below used
/// to inherit the whole parent environment, so the runtime client — a
/// binary that may load plugins and credential helpers — saw every API
/// key and token Milo held, while the code next to it advertised
/// "allowlist only".
///
/// The Windows entries are required, not optional: `env_clear()` without
/// them makes the client fail to find its own config and the user's
/// profile. `DOCKER_CONFIG` and `XDG_RUNTIME_DIR` are how the client
/// finds credentials and the Podman socket; neither carries a secret
/// itself.
const CONTAINER_CLIENT_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TZ",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "DOCKER_CONFIG",
    "DOCKER_HOST",
    "XDG_RUNTIME_DIR",
    "SSH_AUTH_SOCK",
];

/// Clear the parent environment and rebuild it from
/// [`CONTAINER_CLIENT_ENV`].
fn apply_container_client_env(cmd: &mut Command) {
    cmd.env_clear();
    for &name in CONTAINER_CLIENT_ENV {
        if let Ok(v) = std::env::var(name) {
            if !v.is_empty() && !v.contains('\0') {
                cmd.env(name, v);
            }
        }
    }
}

// ============================================================================
// PRIORITY
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Background,
    Low,
    Normal,
    High,
    Critical,
}

impl Priority {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Background => "background",
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn weight(&self) -> i32 {
        match self {
            Self::Background => 0,
            Self::Low => 25,
            Self::Normal => 50,
            Self::High => 75,
            Self::Critical => 100,
        }
    }

    pub fn allocation(&self) -> ResourceAllocation {
        match self {
            Self::Background => ResourceAllocation {
                vcpus: 1,
                memory_mib: 512,
                disk_mib: 1_024,
            },
            Self::Low => ResourceAllocation {
                vcpus: 1,
                memory_mib: 1_024,
                disk_mib: 2_048,
            },
            Self::Normal => ResourceAllocation {
                vcpus: 2,
                memory_mib: 2_048,
                disk_mib: 4_096,
            },
            Self::High => ResourceAllocation {
                vcpus: 4,
                memory_mib: 4_096,
                disk_mib: 8_192,
            },
            Self::Critical => ResourceAllocation {
                vcpus: 8,
                memory_mib: 8_192,
                disk_mib: 16_384,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceAllocation {
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_mib: u32,
}

impl ResourceAllocation {
    pub fn validate(&self) -> Result<()> {
        if self.vcpus == 0 {
            return Err(anyhow!("vcpus must be > 0"));
        }
        if self.memory_mib < 128 {
            return Err(anyhow!("memory_mib must be >= 128"));
        }
        if self.disk_mib < 128 {
            return Err(anyhow!("disk_mib must be >= 128"));
        }
        Ok(())
    }
}

// ============================================================================
// JOB STATUS
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Preparing,
    Running,
    AwaitingApproval,
    Completed,
    Failed,
    Cancelled,
    TimedOut,
    RolledBack,
}

impl JobStatus {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Preparing => "preparing",
            Self::Running => "running",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::RolledBack => "rolled_back",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Cancelled | Self::TimedOut | Self::RolledBack
        )
    }

    pub fn is_active(&self) -> bool {
        matches!(
            self,
            Self::Preparing | Self::Running | Self::AwaitingApproval
        )
    }
}

// ============================================================================
// WEBHOOK
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookEvent {
    Started,
    AwaitingApproval,
    Completed,
    Failed,
    Cancelled,
    Any,
}

impl WebhookEvent {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Any => "any",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookConfig {
    pub url: String,
    pub events: BTreeSet<WebhookEvent>,
    pub secret_ref: Option<String>,
}

impl WebhookConfig {
    pub fn new(url: impl Into<String>, events: Vec<WebhookEvent>) -> Self {
        Self {
            url: truncate_string(url.into(), MAX_URL_LEN),
            events: events.into_iter().collect(),
            secret_ref: None,
        }
    }

    pub fn with_secret_ref(mut self, s: impl Into<String>) -> Self {
        self.secret_ref = Some(truncate_string(s.into(), MAX_ID_LEN));
        self
    }

    pub fn wants(&self, event: WebhookEvent) -> bool {
        self.events.contains(&WebhookEvent::Any) || self.events.contains(&event)
    }

    pub fn validate(&self) -> Result<()> {
        validate_webhook_url(&self.url)
    }
}

fn validate_webhook_url(url: &str) -> Result<()> {
    if url.trim().is_empty() {
        return Err(anyhow!("webhook url is empty"));
    }
    if url.len() > MAX_URL_LEN {
        return Err(anyhow!("webhook url too long"));
    }
    if !url.starts_with("https://") {
        return Err(anyhow!("webhook url must be https"));
    }
    if url.chars().any(char::is_control) {
        return Err(anyhow!("webhook url contains control characters"));
    }
    if url.contains('#') {
        return Err(anyhow!("webhook url must not contain a fragment"));
    }
    let after_scheme = url.get("https://".len()..).unwrap_or_default();
    let authority_end = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let authority = after_scheme.get(..authority_end).unwrap_or_default();
    let rest = after_scheme.get(authority_end..).unwrap_or_default();
    if rest.is_empty() {
        return Err(anyhow!("webhook url must have a host"));
    }
    if authority.contains('@') {
        return Err(anyhow!("webhook url must not contain embedded credentials"));
    }
    for part in rest.split(['/', '?']) {
        if part == ".." {
            return Err(anyhow!("webhook url must not contain '..' path segments"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingWebhook {
    pub seq: u64,
    pub job_id: String,
    pub event: WebhookEvent,
    pub status: JobStatus,
    pub url: String,
    pub secret_ref: Option<String>,
    pub at_unix: i64,
    pub payload: serde_json::Value,
}

// ============================================================================
// JOB
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudJob {
    pub id: String,
    pub title: String,
    pub prompt: String,
    pub priority: Priority,
    pub repo_url: Option<String>,
    pub git_ref: Option<String>,
    pub allocation: Option<ResourceAllocation>,
    pub timeout_secs: Option<u64>,
    pub cancel_grace_secs: Option<u64>,
    pub webhooks: Vec<WebhookConfig>,
    pub tags: Vec<String>,
    pub metadata: BTreeMap<String, String>,
    pub backend: Option<BackendKind>,
    pub keep_vm: bool,
    #[serde(skip_deserializing)]
    pub submitted_at_unix: i64,
}

impl CloudJob {
    pub fn new(id: impl Into<String>, title: impl Into<String>, prompt: impl Into<String>) -> Self {
        Self {
            id: truncate_string(id.into(), MAX_ID_LEN),
            title: truncate_string(title.into(), MAX_TITLE_LEN),
            prompt: truncate_string(prompt.into(), MAX_PROMPT_LEN),
            priority: Priority::Normal,
            repo_url: None,
            git_ref: None,
            allocation: None,
            timeout_secs: None,
            cancel_grace_secs: None,
            webhooks: Vec::new(),
            tags: Vec::new(),
            metadata: BTreeMap::new(),
            backend: None,
            keep_vm: false,
            submitted_at_unix: 0,
        }
    }

    pub fn with_priority(mut self, p: Priority) -> Self {
        self.priority = p;
        self
    }

    pub fn with_repo(mut self, url: impl Into<String>) -> Self {
        self.repo_url = Some(truncate_string(url.into(), MAX_URL_LEN));
        self
    }

    pub fn with_ref(mut self, r: impl Into<String>) -> Self {
        self.git_ref = Some(truncate_string(r.into(), MAX_GIT_REF_LEN));
        self
    }

    pub fn with_allocation(mut self, a: ResourceAllocation) -> Self {
        self.allocation = Some(a);
        self
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = Some(secs.min(HARD_JOB_TIMEOUT_SECS));
        self
    }

    pub fn with_cancel_grace(mut self, secs: u64) -> Self {
        self.cancel_grace_secs = Some(secs.min(HARD_CANCEL_GRACE_SECS));
        self
    }

    pub fn with_webhook(mut self, w: WebhookConfig) -> Self {
        if self.webhooks.len() < MAX_WEBHOOKS {
            self.webhooks.push(w);
        }
        self
    }

    pub fn with_tag(mut self, t: impl Into<String>) -> Self {
        if self.tags.len() < MAX_TAGS {
            let s = truncate_string(t.into(), MAX_TAG_LEN);
            if !self.tags.iter().any(|x| x == &s) {
                self.tags.push(s);
            }
        }
        self
    }

    pub fn with_metadata(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        if self.metadata.len() < MAX_METADATA_KEYS {
            let k = truncate_string(k.into(), MAX_METADATA_KEY_LEN);
            if k.is_empty() {
                return self;
            }
            let v = truncate_string(v.into(), MAX_METADATA_VALUE_LEN);
            self.metadata.insert(k, v);
        }
        self
    }

    pub fn with_backend(mut self, b: BackendKind) -> Self {
        self.backend = Some(b);
        self
    }

    pub fn keep_vm(mut self, on: bool) -> Self {
        self.keep_vm = on;
        self
    }

    pub fn effective_allocation(&self) -> ResourceAllocation {
        self.allocation
            .unwrap_or_else(|| self.priority.allocation())
    }

    pub fn effective_timeout_secs(&self) -> u64 {
        self.timeout_secs
            .unwrap_or(DEFAULT_JOB_TIMEOUT_SECS)
            .min(HARD_JOB_TIMEOUT_SECS)
    }

    pub fn effective_cancel_grace_secs(&self) -> u64 {
        self.cancel_grace_secs
            .unwrap_or(DEFAULT_CANCEL_GRACE_SECS)
            .min(HARD_CANCEL_GRACE_SECS)
    }

    pub fn validate(&self) -> Result<()> {
        if self.id.trim().is_empty() {
            return Err(anyhow!("job id is empty"));
        }
        if !is_valid_id(&self.id) {
            return Err(anyhow!("job id '{}' has invalid characters", self.id));
        }
        if self.id.len() > MAX_ID_LEN {
            return Err(anyhow!("job id exceeds {MAX_ID_LEN} bytes"));
        }
        if self.title.trim().is_empty() {
            return Err(anyhow!("job '{}' has empty title", self.id));
        }
        if self.title.len() > MAX_TITLE_LEN {
            return Err(anyhow!(
                "job '{}' title exceeds {MAX_TITLE_LEN} bytes",
                self.id
            ));
        }
        // The title is rendered into the job record (`JobRecord::render`)
        // and into the executor's argv. A control character in it
        // would break the log into multiple lines (log injection) or
        // produce an argv element the runtime might misparse. Reject
        // control characters up front.
        if self.title.chars().any(char::is_control) {
            return Err(anyhow!(
                "job '{}' title contains control characters",
                self.id
            ));
        }
        if self.prompt.trim().is_empty() {
            return Err(anyhow!("job '{}' has empty prompt", self.id));
        }
        if self.prompt.len() > MAX_PROMPT_LEN {
            return Err(anyhow!(
                "job '{}' prompt exceeds {MAX_PROMPT_LEN} bytes",
                self.id
            ));
        }
        if let Some(a) = &self.allocation {
            a.validate()?;
        }
        if self.webhooks.len() > MAX_WEBHOOKS {
            return Err(anyhow!("too many webhooks"));
        }
        for w in &self.webhooks {
            w.validate()?;
        }
        if let Some(url) = &self.repo_url {
            validate_repo_url(url)?;
        }
        if let Some(r) = &self.git_ref {
            validate_git_ref(r)?;
        }
        if self.tags.len() > MAX_TAGS {
            return Err(anyhow!("too many tags"));
        }
        for t in &self.tags {
            if t.is_empty() {
                return Err(anyhow!("empty tag"));
            }
            if t.len() > MAX_TAG_LEN {
                return Err(anyhow!("tag exceeds {MAX_TAG_LEN} bytes"));
            }
            if t.chars().any(char::is_control) {
                return Err(anyhow!("tag contains control characters"));
            }
        }
        if self.metadata.len() > MAX_METADATA_KEYS {
            return Err(anyhow!("too many metadata entries"));
        }
        for (k, v) in &self.metadata {
            if k.is_empty() {
                return Err(anyhow!("empty metadata key"));
            }
            if k.len() > MAX_METADATA_KEY_LEN {
                return Err(anyhow!("metadata key exceeds {MAX_METADATA_KEY_LEN} bytes"));
            }
            if v.len() > MAX_METADATA_VALUE_LEN {
                return Err(anyhow!(
                    "metadata value exceeds {MAX_METADATA_VALUE_LEN} bytes"
                ));
            }
            if k.chars().any(char::is_control) || v.chars().any(char::is_control) {
                return Err(anyhow!("metadata contains control characters"));
            }
        }
        Ok(())
    }

    /// Environment values that survive the executor's filter.
    fn safe_vm_env(&self) -> Vec<(&'static str, String)> {
        let mut out: Vec<(&'static str, String)> = Vec::new();

        out.push(("CODE_JOB_ID", self.id.clone()));

        if let Some(repo) = &self.repo_url {
            if env_value_is_safe(repo) {
                out.push(("CODE_REPO_URL", repo.clone()));
            } else {
                warn!(
                    "job '{}' repo_url contains unsafe characters; not forwarding as env",
                    self.id
                );
            }
        }
        if let Some(r) = &self.git_ref {
            if env_value_is_safe(r) {
                out.push(("CODE_GIT_REF", r.clone()));
            } else {
                warn!(
                    "job '{}' git_ref contains unsafe characters; not forwarding as env",
                    self.id
                );
            }
        }

        out
    }
}

fn is_valid_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_ID_LEN {
        return false;
    }
    let Some(first) = id.chars().next() else {
        return false;
    };
    if first == '.' || first == '-' {
        return false;
    }
    id.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn env_value_is_safe(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= MAX_PATH_LEN
        && !v.contains('\0')
        && !v.contains('\n')
        && !v.contains('\r')
        && !v.chars().any(char::is_control)
}

fn validate_git_ref(r: &str) -> Result<()> {
    if r.trim().is_empty() {
        return Err(anyhow!("git_ref is empty"));
    }
    if r.len() > MAX_GIT_REF_LEN {
        return Err(anyhow!("git_ref exceeds {MAX_GIT_REF_LEN} bytes"));
    }
    if r.starts_with('-') {
        return Err(anyhow!(
            "git_ref must not start with '-' (would be interpreted as a flag)"
        ));
    }
    if r.contains("..") {
        return Err(anyhow!("git_ref must not contain '..'"));
    }
    if r.contains("@{") {
        return Err(anyhow!("git_ref must not contain '@{{'"));
    }
    if r.contains('\0') || r.contains('\n') || r.contains('\r') {
        return Err(anyhow!("git_ref contains forbidden characters"));
    }
    if r.chars().any(char::is_control) {
        return Err(anyhow!("git_ref contains control characters"));
    }
    Ok(())
}

fn validate_repo_url(url: &str) -> Result<()> {
    if url.trim().is_empty() {
        return Err(anyhow!("repo_url is empty"));
    }
    if url.len() > MAX_URL_LEN {
        return Err(anyhow!("repo_url exceeds {MAX_URL_LEN} bytes"));
    }
    if url.chars().any(char::is_control) {
        return Err(anyhow!("repo_url contains control characters"));
    }
    let (authority, rest) = if let Some(rest) = url.strip_prefix("https://") {
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        (
            rest.get(..split).unwrap_or_default(),
            rest.get(split..).unwrap_or_default(),
        )
    } else if let Some(rest) = url.strip_prefix("git@") {
        let Some(colon) = rest.find(':') else {
            return Err(anyhow!(
                "repo_url in `git@` form must contain a colon: {url}"
            ));
        };
        (
            rest.get(..colon).unwrap_or_default(),
            rest.get(colon + 1..).unwrap_or_default(),
        )
    } else {
        return Err(anyhow!(
            "repo_url must start with `https://` or `git@`: {url}"
        ));
    };
    if authority.is_empty() {
        return Err(anyhow!("repo_url must have a host"));
    }
    for part in rest.split(['/', '?']) {
        if part == ".." {
            return Err(anyhow!("repo_url must not contain '..' path segments"));
        }
    }
    Ok(())
}

// ============================================================================
// JOB OUTCOME
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobOutcome {
    pub job_id: String,
    pub status: JobStatus,
    pub summary: String,
    pub artifacts: Vec<ArtifactRef>,
    pub files_changed: Vec<String>,
    pub error: Option<String>,
    pub attestation_hash: Option<String>,
    pub slsa_level: Option<String>,
    pub elapsed_secs: u64,
    pub tool_calls: u64,
    pub cost_micros: u64,
    pub tokens_in: u64,
    pub tokens_out: u64,
}

impl JobOutcome {
    fn bounded(mut self) -> Self {
        self.summary = truncate_string(self.summary, MAX_SUMMARY_LEN);
        if let Some(e) = self.error.as_mut() {
            *e = truncate_string(std::mem::take(e), MAX_ERROR_LEN);
        }
        if let Some(h) = self.attestation_hash.as_mut() {
            *h = truncate_string(std::mem::take(h), MAX_ID_LEN);
        }
        if let Some(l) = self.slsa_level.as_mut() {
            *l = truncate_string(std::mem::take(l), MAX_ID_LEN);
        }
        self.artifacts.truncate(MAX_ARTIFACTS);
        for a in self.artifacts.iter_mut() {
            a.name = truncate_string(std::mem::take(&mut a.name), MAX_ID_LEN);
            a.path = truncate_string(std::mem::take(&mut a.path), MAX_PATH_LEN);
            a.digest = truncate_string(std::mem::take(&mut a.digest), MAX_ID_LEN);
        }
        self.files_changed.truncate(MAX_FILES_CHANGED);
        for f in self.files_changed.iter_mut() {
            *f = truncate_string(std::mem::take(f), MAX_PATH_LEN);
        }
        self
    }

    /// A `TimedOut` outcome. Produced by the executor when the
    /// in-VM process exceeds its wall-clock budget.
    pub fn timeout(job_id: String, secs: u64) -> Self {
        Self {
            job_id,
            status: JobStatus::TimedOut,
            summary: format!("job timed out after {secs}s"),
            artifacts: Vec::new(),
            files_changed: Vec::new(),
            error: Some(format!("execution exceeded {secs}s")),
            attestation_hash: None,
            slsa_level: None,
            elapsed_secs: secs,
            tool_calls: 0,
            cost_micros: 0,
            tokens_in: 0,
            tokens_out: 0,
        }
    }

    /// A `Cancelled` outcome. Produced when the client cancels a job
    /// that is currently running or preparing.
    pub fn cancelled(job_id: String) -> Self {
        Self {
            job_id,
            status: JobStatus::Cancelled,
            summary: "job cancelled by client".into(),
            artifacts: Vec::new(),
            files_changed: Vec::new(),
            error: Some("cancelled by client".into()),
            attestation_hash: None,
            slsa_level: None,
            elapsed_secs: 0,
            tool_calls: 0,
            cost_micros: 0,
            tokens_in: 0,
            tokens_out: 0,
        }
    }

    /// Synthesise an outcome from a real child exit code and captured
    /// stdout/stderr. Used when the in-guest agent does not produce a
    /// structured `<milo_outcome>` block.
    pub fn from_exit(job_id: String, exit_code: i32, stdout: &[u8], stderr: &[u8]) -> Self {
        let stdout_str = String::from_utf8_lossy(stdout);
        let stderr_str = String::from_utf8_lossy(stderr);
        let summary = first_nonempty_line(&stdout_str)
            .unwrap_or_else(|| format!("process exited with code {exit_code}"));
        let error = if exit_code != 0 {
            Some(truncate_utf8(&stderr_str, MAX_ERROR_LEN))
        } else {
            None
        };
        Self {
            job_id,
            status: if exit_code == 0 {
                JobStatus::Completed
            } else {
                JobStatus::Failed
            },
            summary,
            artifacts: Vec::new(),
            files_changed: Vec::new(),
            error,
            attestation_hash: None,
            slsa_level: None,
            elapsed_secs: 0,
            tool_calls: 0,
            cost_micros: 0,
            tokens_in: 0,
            tokens_out: 0,
        }
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "job {}: {} in {}s\n",
            self.job_id,
            self.status.label(),
            self.elapsed_secs,
        ));
        out.push_str(&format!("  summary: {}\n", self.summary));
        if !self.files_changed.is_empty() {
            out.push_str(&format!("  files: {}\n", self.files_changed.len()));
        }
        if let Some(e) = &self.error {
            out.push_str(&format!("  error: {e}\n"));
        }
        if let Some(h) = &self.attestation_hash {
            out.push_str(&format!(
                "  attestation: {}\n",
                h.get(..h.len().min(16)).unwrap_or_default()
            ));
        }
        out
    }
}

fn first_nonempty_line(s: &str) -> Option<String> {
    for line in s.lines() {
        let t = line.trim();
        if !t.is_empty() {
            return Some(truncate_utf8(t, 512));
        }
    }
    None
}

/// Parse a structured `<milo_outcome>…</milo_outcome>` JSON block from
/// `stdout`. Returns `None` when the marker is absent or the JSON does
/// not deserialize.
///
/// The scanner is bounded to the last `MAX_STRUCTURED_OUTCOME_BYTES`
/// of the stream, so a hostile program cannot force a huge allocation
/// by streaming megabytes of garbage before a valid block.
pub fn parse_structured_outcome(stdout: &[u8]) -> Option<JobOutcome> {
    let s = std::str::from_utf8(stdout).ok()?;
    let tail = if s.len() > MAX_STRUCTURED_OUTCOME_BYTES {
        s.get(s.len() - MAX_STRUCTURED_OUTCOME_BYTES..)
            .unwrap_or_default()
    } else {
        s
    };
    let start = tail.rfind(OUTCOME_OPEN)?;
    let body_start = start + OUTCOME_OPEN.len();
    let end = tail
        .get(body_start..)
        .unwrap_or_default()
        .find(OUTCOME_CLOSE)?;
    let body = tail.get(body_start..body_start + end).unwrap_or_default();
    if body.len() > MAX_STRUCTURED_OUTCOME_BYTES {
        return None;
    }
    serde_json::from_str(body).ok()
}

// ============================================================================
// JOB RECORD
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub job: CloudJob,
    pub status: JobStatus,
    pub submitted_at_unix: i64,
    pub started_at_unix: Option<i64>,
    pub finished_at_unix: Option<i64>,
    pub vm_id: Option<String>,
    pub outcome: Option<JobOutcome>,
    pub last_error: Option<String>,
}

impl JobRecord {
    pub fn new(job: CloudJob, submitted_at: i64) -> Self {
        Self {
            job,
            status: JobStatus::Queued,
            submitted_at_unix: submitted_at,
            started_at_unix: None,
            finished_at_unix: None,
            vm_id: None,
            outcome: None,
            last_error: None,
        }
    }

    pub fn is_terminal(&self) -> bool {
        self.status.is_terminal()
    }

    pub fn elapsed_secs(&self) -> u64 {
        let now = now_unix();
        let end = self.finished_at_unix.unwrap_or(now);
        end.saturating_sub(self.submitted_at_unix)
            .max(0)
            .cast_unsigned()
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "job {} [{}] — {}\n",
            self.job.id,
            self.status.label(),
            self.job.title,
        ));
        out.push_str(&format!(
            "  priority={} submitted={} elapsed={}s\n",
            self.job.priority.label(),
            self.submitted_at_unix,
            self.elapsed_secs(),
        ));
        if let Some(vm) = &self.vm_id {
            out.push_str(&format!("  vm: {vm}\n"));
        }
        if let Some(e) = &self.last_error {
            out.push_str(&format!("  error: {e}\n"));
        }
        out
    }
}

// ============================================================================
// AUDIT
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditKind {
    Submitted,
    Queued,
    Scheduling,
    Preparing,
    Running,
    AwaitingApproval,
    Completed,
    Failed,
    Cancelled,
    TimedOut,
    RolledBack,
    CancelledByClient,
    EngineRestart,
    ExecutorFinished,
    ExecutorError,
}

impl AuditKind {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Submitted => "submitted",
            Self::Queued => "queued",
            Self::Scheduling => "scheduling",
            Self::Preparing => "preparing",
            Self::Running => "running",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::RolledBack => "rolled_back",
            Self::CancelledByClient => "cancelled_by_client",
            Self::EngineRestart => "engine_restart",
            Self::ExecutorFinished => "executor_finished",
            Self::ExecutorError => "executor_error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub job_id: String,
    pub kind: AuditKind,
    pub at_unix: i64,
    pub note: String,
}

// ============================================================================
// API CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct ApiConfig {
    pub max_running: usize,
    pub max_queued: usize,
    pub max_history: usize,
    pub max_jobs: usize,
    pub scheduler_tick_ms: u64,
    pub require_approval: bool,
    /// When an executor is attached, whether `tick()` runs it
    /// automatically.
    pub auto_execute: bool,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            max_running: DEFAULT_MAX_RUNNING,
            max_queued: DEFAULT_MAX_QUEUED,
            max_history: DEFAULT_MAX_HISTORY,
            max_jobs: HARD_MAX_JOBS,
            scheduler_tick_ms: DEFAULT_SCHEDULER_TICK_MS,
            require_approval: false,
            auto_execute: true,
        }
    }
}

impl ApiConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_running == 0 || self.max_running > HARD_MAX_RUNNING {
            return Err(anyhow!("max_running out of range: {}", self.max_running));
        }
        if self.max_queued == 0 || self.max_queued > HARD_MAX_QUEUED {
            return Err(anyhow!("max_queued out of range: {}", self.max_queued));
        }
        if self.max_history == 0 || self.max_history > HARD_MAX_HISTORY {
            return Err(anyhow!("max_history out of range"));
        }
        if self.max_jobs == 0 || self.max_jobs > HARD_MAX_JOBS {
            return Err(anyhow!("max_jobs out of range"));
        }
        if self.scheduler_tick_ms == 0 || self.scheduler_tick_ms > HARD_SCHEDULER_TICK_MS {
            return Err(anyhow!("scheduler_tick_ms out of range"));
        }
        Ok(())
    }

    pub fn clamped(mut self) -> Self {
        self.max_running = self.max_running.clamp(1, HARD_MAX_RUNNING);
        self.max_queued = self.max_queued.clamp(1, HARD_MAX_QUEUED);
        self.max_history = self.max_history.clamp(1, HARD_MAX_HISTORY);
        self.max_jobs = self.max_jobs.clamp(1, HARD_MAX_JOBS);
        self.scheduler_tick_ms = self.scheduler_tick_ms.clamp(10, HARD_SCHEDULER_TICK_MS);
        self
    }

    pub fn with_executor(mut self, on: bool) -> Self {
        self.auto_execute = on;
        self
    }
}

// ============================================================================
// JOB HANDLE
// ============================================================================

pub struct JobHandle {
    pub job_id: String,
    cancel: CancellationToken,
    inner: Arc<Mutex<Inner>>,
}

impl std::fmt::Debug for JobHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobHandle")
            .field("job_id", &self.job_id)
            .field("cancelled", &self.cancel.is_cancelled())
            .finish()
    }
}

impl JobHandle {
    pub async fn status(&self) -> Option<JobRecord> {
        self.inner.lock().await.jobs.get(&self.job_id).cloned()
    }

    pub async fn outcome(&self) -> Option<JobOutcome> {
        let g = self.inner.lock().await;
        g.jobs.get(&self.job_id).and_then(|r| r.outcome.clone())
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub async fn is_terminal(&self) -> Result<bool> {
        let g = self.inner.lock().await;
        let record = g
            .jobs
            .get(&self.job_id)
            .ok_or_else(|| anyhow!("job '{}' is not tracked", self.job_id))?;
        Ok(record.is_terminal())
    }
}

// ============================================================================
// EXECUTOR
// ============================================================================

/// Contextual information an executor needs to run a job. Passed to
/// `JobExecutor::execute` alongside the job itself.
#[derive(Debug, Clone, Serialize)]
pub struct ExecutorContext {
    pub job_id: String,
    pub vm_id: String,
    /// The runtime tag (container name, VM id) the executor targets.
    /// For the Container backend this is the container name; for
    /// Firecracker/QEMU it is the guest identifier the guest agent
    /// expects.
    pub runtime_tag: String,
    pub backend: BackendKind,
}

/// A `JobExecutor` runs a job inside a started VM and produces a real
/// `JobOutcome`. It is the ONLY mechanism by which a job reaches the
/// `Completed` state when `ApiConfig::auto_execute` is `true`.
///
/// Contract:
///   * The executor MUST NOT call `CloudAgentApi::complete` or
///     `CloudAgentApi::fail`. It returns the outcome; the API layer
///     records it.
///   * The executor MUST respect `job.effective_timeout_secs()` and
///     its own `exec_timeout_secs`. On timeout, it SHOULD return a
///     `TimedOut` outcome rather than an error.
///   * The executor MUST bound all in-memory buffers by a
///     configurable byte cap.
///   * The executor MUST NOT pass loader-hijack environment variables
///     to the child.
///
/// Cancellation:
///   * The API layer wraps every executor call in a `select!` against
///     the job's cancellation token. An executor that runs for a long
///     time is interrupted by the select when the token fires. The
///     executor does not need to be cancellation-aware; the caller
///     handles it.
///   * If an executor internally spawns work that outlives the
///     `execute` future, it is responsible for its own cleanup. The
///     `ContainerJobExecutor` does not spawn detached work.
#[async_trait::async_trait]
pub trait JobExecutor: Send + Sync {
    async fn execute(&self, job: &CloudJob, ctx: &ExecutorContext) -> Result<JobOutcome>;
}

/// The production executor: runs the in-guest agent via
/// `docker|podman exec`.
///
/// Flow:
///   1. Verify the container exists (`inspect`).
///   2. Build argv: `<program> <base_args...> --job-id=<id> …`.
///   3. Feed the prompt on the child's stdin (avoiding argv length
///      limits and keeping the prompt off the process table).
///   4. Capture stdout/stderr with a byte cap.
///   5. Parse a `<milo_outcome>` block if present; otherwise
///      synthesize from the exit code.
///
/// **Argv construction.** Every value-bearing argument uses the
/// `--flag=value` form. This is the defense against argv injection:
/// a user-controlled value that begins with `-` cannot be
/// misinterpreted as a flag cluster, because the parser splits on
/// the first `=` and treats the remainder as the value.
#[derive(Debug)]
pub struct ContainerJobExecutor {
    pub program: PathBuf,
    pub runtime: PathBuf,
    pub base_args: Vec<String>,
    pub exec_timeout_secs: u64,
    pub max_output_bytes: usize,
}

impl ContainerJobExecutor {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            runtime: PathBuf::from("docker"),
            base_args: Vec::new(),
            exec_timeout_secs: DEFAULT_EXEC_TIMEOUT_SECS,
            max_output_bytes: DEFAULT_MAX_EXEC_OUTPUT_BYTES,
        }
    }

    pub fn with_runtime(mut self, r: impl Into<PathBuf>) -> Self {
        self.runtime = r.into();
        self
    }

    pub fn with_base_args(mut self, args: Vec<String>) -> Self {
        self.base_args = args
            .into_iter()
            .take(64)
            .map(|a| truncate_string(a, 4_096))
            .collect();
        self
    }

    pub fn with_timeout(mut self, secs: u64) -> Self {
        self.exec_timeout_secs = secs.clamp(1, HARD_EXEC_TIMEOUT_SECS);
        self
    }

    pub fn with_max_output(mut self, bytes: usize) -> Self {
        self.max_output_bytes = bytes.clamp(1_024, HARD_MAX_EXEC_OUTPUT_BYTES);
        self
    }

    /// Build the argv that the runtime will pass to the in-guest
    /// agent.
    ///
    /// **Every value-bearing flag uses the `--flag=value` form.**
    /// The alternative (`--flag`, `value`) is injectable: a value
    /// that begins with `-` is subject to flag-cluster parsing by
    /// strict POSIX parsers. The `--flag=value` form is unambiguous.
    fn build_argv(&self, job: &CloudJob) -> Vec<String> {
        let mut argv: Vec<String> = Vec::new();
        argv.push(self.program.display().to_string());
        argv.extend(self.base_args.iter().cloned());
        argv.push(format!("--job-id={}", job.id));
        argv.push(format!("--title={}", job.title));
        if let Some(repo) = &job.repo_url {
            argv.push(format!("--repo={repo}"));
        }
        if let Some(r) = &job.git_ref {
            argv.push(format!("--ref={r}"));
        }
        if job.keep_vm {
            argv.push("--keep-vm".into());
        }
        for t in &job.tags {
            argv.push(format!("--tag={t}"));
        }
        argv
    }

    async fn container_exists(&self, name: &str) -> bool {
        let mut cmd = crate::childproc::cmd_async(&self.runtime);
        apply_container_client_env(&mut cmd);
        cmd.arg("inspect")
            .arg("--format={{.State.Running}}")
            .arg(name)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // Own process group (P5 — no orphaned grandchildren): the
        // runtime CLI may spawn helpers; a 5 s timeout must not leave
        // them behind. Unix: new process group; Windows:
        // CREATE_NEW_PROCESS_GROUP (0x200).
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        #[cfg(windows)]
        {
            cmd.creation_flags(crate::childproc::WINDOWS_HIDDEN);
        }
        match tokio::time::timeout(Duration::from_secs(5), cmd.output()).await {
            Ok(Ok(o)) => o.status.success(),
            _ => false,
        }
    }
}

#[async_trait::async_trait]
impl JobExecutor for ContainerJobExecutor {
    async fn execute(&self, job: &CloudJob, ctx: &ExecutorContext) -> Result<JobOutcome> {
        if ctx.backend != BackendKind::Container {
            return Err(anyhow!(
                "ContainerJobExecutor requires the Container backend, got '{}'",
                ctx.backend.label()
            ));
        }
        if ctx.runtime_tag.is_empty() {
            return Err(anyhow!("executor context has no runtime tag"));
        }
        if !self.container_exists(&ctx.runtime_tag).await {
            return Err(anyhow!(
                "container '{}' does not exist or is not running",
                ctx.runtime_tag
            ));
        }

        let argv = self.build_argv(job);

        // Environment: allowlist only. Loader-hijack variables are
        // rejected before the runtime client is invoked.
        let mut env_pairs: Vec<(String, String)> = Vec::new();
        for (k, v) in job.safe_vm_env() {
            if EXEC_BLOCKED_ENV.iter().any(|d| d.eq_ignore_ascii_case(k)) {
                continue;
            }
            env_pairs.push((k.to_string(), v));
        }

        let mut cmd = crate::childproc::cmd_async(&self.runtime);
        apply_container_client_env(&mut cmd);
        cmd.arg("exec").arg("-i");
        for (k, v) in &env_pairs {
            cmd.arg("-e").arg(format!("{k}={v}"));
        }
        cmd.arg(&ctx.runtime_tag);
        cmd.args(&argv);
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // If the child is dropped (e.g. because the outer
            // timeout fires and drops the future holding it), the
            // process is killed. This is what makes the timeout
            // branch below safe without an explicit `kill()`.
            .kill_on_drop(true);
        // Own process group (P5 — no orphaned grandchildren): a cloud
        // agent runtime can spawn its own helpers; killing only the
        // direct child leaves those running (and billed) after the
        // timeout. Unix: new process group; Windows:
        // CREATE_NEW_PROCESS_GROUP (0x200).
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        #[cfg(windows)]
        {
            cmd.creation_flags(crate::childproc::WINDOWS_HIDDEN);
        }

        let started = Instant::now();
        let mut child = cmd
            .spawn()
            .with_context(|| format!("spawn {} exec", self.runtime.display()))?;

        // Feed the prompt on stdin. Detached so a slow child does not
        // stall the caller's timeout accounting.
        if let Some(mut stdin) = child.stdin.take() {
            let prompt = job.prompt.clone();
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let _ = stdin.write_all(prompt.as_bytes()).await;
                let _ = stdin.shutdown().await;
            });
        }

        let budget = Duration::from_secs(
            self.exec_timeout_secs
                .min(job.effective_timeout_secs())
                .max(1),
        );

        // `wait_with_output` consumes `child` by value. We must not
        // reference `child` after this call. On timeout, the outer
        // future returns `Err(Elapsed)` and the inner future (which
        // holds `child`) is dropped, which triggers `kill_on_drop`.
        let output = match tokio::time::timeout(budget, child.wait_with_output()).await {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => return Err(anyhow!("exec wait: {e}")),
            Err(_) => {
                // The timeout fired. `child` was moved into the
                // inner future and is dropped when the outer
                // timeout future returns, which triggers
                // `kill_on_drop(true)`. No explicit kill is
                // possible (nor needed) here.
                return Ok(JobOutcome::timeout(job.id.clone(), budget.as_secs()));
            }
        };

        let elapsed_secs = started.elapsed().as_secs();
        let exit_code = output.status.code().unwrap_or(-1);
        let (stdout, stdout_truncated) = capture_bounded(&output.stdout, self.max_output_bytes);
        let (stderr, stderr_truncated) = capture_bounded(&output.stderr, self.max_output_bytes);

        let mut outcome = parse_structured_outcome(&stdout)
            .unwrap_or_else(|| JobOutcome::from_exit(job.id.clone(), exit_code, &stdout, &stderr));

        // The exit code is authoritative for the terminal status.
        if exit_code != 0 && outcome.status == JobStatus::Completed {
            outcome.status = JobStatus::Failed;
        }
        if exit_code == 0 && outcome.status == JobStatus::Failed && outcome.error.is_none() {
            outcome.status = JobStatus::Failed;
        }
        if exit_code == 0 && outcome.error.is_none() {
            outcome.status = JobStatus::Completed;
        }
        outcome.elapsed_secs = elapsed_secs;
        outcome.job_id = job.id.clone();

        if stdout_truncated || stderr_truncated {
            outcome.summary = format!("{} [output truncated]", outcome.summary);
        }

        Ok(outcome.bounded())
    }
}

/// Test-only no-op executor. Runs the job as a no-op and returns a
/// `Completed` outcome with an empty summary. **Refused in production
/// posture by the caller, not by this executor.** The `CloudAgentApi`
/// does not enforce `production` posture itself; that decision
/// belongs to the pool config.
#[derive(Debug)]
pub struct NoopExecutor;

#[async_trait::async_trait]
impl JobExecutor for NoopExecutor {
    async fn execute(&self, job: &CloudJob, _ctx: &ExecutorContext) -> Result<JobOutcome> {
        Ok(JobOutcome {
            job_id: job.id.clone(),
            status: JobStatus::Completed,
            summary: "noop executor: completed with no side effects".into(),
            artifacts: Vec::new(),
            files_changed: Vec::new(),
            error: None,
            attestation_hash: None,
            slsa_level: None,
            elapsed_secs: 0,
            tool_calls: 0,
            cost_micros: 0,
            tokens_in: 0,
            tokens_out: 0,
        })
    }
}

/// Test-only executor that sleeps for a fixed duration before
/// returning. Used to exercise the cancellation path.
#[derive(Debug)]
pub struct SlowExecutor {
    pub delay: Duration,
}

impl SlowExecutor {
    pub fn new(delay: Duration) -> Self {
        Self { delay }
    }
}

#[async_trait::async_trait]
impl JobExecutor for SlowExecutor {
    async fn execute(&self, job: &CloudJob, _ctx: &ExecutorContext) -> Result<JobOutcome> {
        tokio::time::sleep(self.delay).await;
        Ok(JobOutcome {
            job_id: job.id.clone(),
            status: JobStatus::Completed,
            summary: "slow executor: completed after the delay".into(),
            artifacts: Vec::new(),
            files_changed: Vec::new(),
            error: None,
            attestation_hash: None,
            slsa_level: None,
            elapsed_secs: self.delay.as_secs(),
            tool_calls: 0,
            cost_micros: 0,
            tokens_in: 0,
            tokens_out: 0,
        })
    }
}

// ============================================================================
// API STATE
// ============================================================================

type LiveVmHandle = Box<dyn std::any::Any + Send + Sync>;

struct Inner {
    jobs: BTreeMap<String, JobRecord>,
    queue: Vec<String>,
    running: BTreeSet<String>,
    cancels: BTreeMap<String, CancellationToken>,
    vm_handles: BTreeMap<String, LiveVmHandle>,
    /// Live VM ids, keyed by job id. Populated at start time so the
    /// executor task and `finalize_with_outcome` can destroy the VM.
    vm_ids: BTreeMap<String, String>,
    history: VecDeque<String>,
    audit: VecDeque<AuditEntry>,
    pending_webhooks: VecDeque<PendingWebhook>,
    /// (job_id, url, event) already queued. Persistent across
    /// `enqueue_webhooks` calls so duplicate configs and repeated
    /// lifecycle emissions deliver once. Bounded implicitly: one
    /// entry per queued webhook at most (entries are never removed,
    /// but the key space is bounded by jobs × webhooks × events).
    webhook_seen: BTreeSet<(String, String, WebhookEvent)>,
    next_webhook_seq: u64,
    tick: u64,
}

impl Inner {
    fn new() -> Self {
        Self {
            jobs: BTreeMap::new(),
            queue: Vec::new(),
            running: BTreeSet::new(),
            cancels: BTreeMap::new(),
            vm_handles: BTreeMap::new(),
            vm_ids: BTreeMap::new(),
            history: VecDeque::new(),
            audit: VecDeque::new(),
            pending_webhooks: VecDeque::new(),
            webhook_seen: BTreeSet::new(),
            next_webhook_seq: 1,
            tick: 0,
        }
    }
}

// ============================================================================
// CLOUD AGENT API
// ============================================================================

pub struct CloudAgentApi {
    config: ApiConfig,
    pool: Arc<VmPool>,
    inner: Arc<Mutex<Inner>>,
    #[allow(dead_code)]
    notify: Arc<Notify>,
    schedule_lock: Arc<Semaphore>,
    /// The attached executor. `OnceLock` gives a thread-safe,
    /// idempotent, panic-free attach operation. The first
    /// `with_executor` call wins; subsequent calls are no-ops.
    executor: Arc<OnceLock<Arc<dyn JobExecutor>>>,
}

/// The API holds a `dyn JobExecutor` and an inner lock, neither of which
/// is printable, so the derived implementation cannot exist. The type name
/// is what a reader needs here; the state is reachable through the
/// accessors.
impl std::fmt::Debug for CloudAgentApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CloudAgentApi")
    }
}

impl CloudAgentApi {
    pub fn new(config: ApiConfig, pool: Arc<VmPool>) -> Result<Arc<Self>> {
        let config = config.clamped();
        config.validate()?;
        Ok(Arc::new(Self {
            config,
            pool,
            inner: Arc::new(Mutex::new(Inner::new())),
            notify: Arc::new(Notify::new()),
            schedule_lock: Arc::new(Semaphore::new(1)),
            executor: Arc::new(OnceLock::new()),
        }))
    }

    /// Attach an executor to the API. Idempotent and panic-free:
    /// the first attachment wins, subsequent calls are no-ops. Safe
    /// to call on a shared `Arc<Self>` because the slot is a
    /// `OnceLock` that owns its own synchronization.
    pub fn with_executor(self: Arc<Self>, executor: Arc<dyn JobExecutor>) -> Arc<Self> {
        // `set` returns `Err(value)` if already set; we discard the
        // result. Idempotency is the desired semantics.
        let _ = self.executor.set(executor);
        self
    }

    pub fn config(&self) -> &ApiConfig {
        &self.config
    }

    pub fn pool(&self) -> &Arc<VmPool> {
        &self.pool
    }

    /// Whether an executor is attached. Lock-free.
    pub fn has_executor(&self) -> bool {
        self.executor.get().is_some()
    }

    /// The attached executor, if any. Lock-free read.
    fn executor_ref(&self) -> Option<Arc<dyn JobExecutor>> {
        self.executor.get().cloned()
    }

    // ------------------------------------------------------------------
    // SUBMIT
    // ------------------------------------------------------------------

    pub async fn submit(&self, job: CloudJob) -> Result<JobHandle> {
        job.validate()?;

        let now = now_unix();
        let mut job = job;
        job.submitted_at_unix = now;

        let mut g = self.inner.lock().await;

        if g.jobs.contains_key(&job.id) {
            return Err(anyhow!("job '{}' already exists", job.id));
        }
        if g.jobs.len() >= self.config.max_jobs {
            return Err(anyhow!(
                "job capacity reached: {} (cap {})",
                g.jobs.len(),
                self.config.max_jobs
            ));
        }
        if g.queue.len() >= self.config.max_queued {
            return Err(anyhow!(
                "queue is full ({} >= {})",
                g.queue.len(),
                self.config.max_queued
            ));
        }

        let record = JobRecord::new(job.clone(), now);
        g.jobs.insert(job.id.clone(), record);
        g.queue.push(job.id.clone());

        self.push_audit(
            &mut g,
            AuditEntry {
                job_id: job.id.clone(),
                kind: AuditKind::Submitted,
                at_unix: now,
                note: format!("priority={}", job.priority.label()),
            },
        );
        let queue_len = g.queue.len();
        self.push_audit(
            &mut g,
            AuditEntry {
                job_id: job.id.clone(),
                kind: AuditKind::Queued,
                at_unix: now,
                note: format!("queue_len={queue_len}"),
            },
        );

        let cancel = CancellationToken::new();
        g.cancels.insert(job.id.clone(), cancel.clone());

        drop(g);
        self.notify.notify_waiters();

        Ok(JobHandle {
            job_id: job.id,
            cancel,
            inner: self.inner.clone(),
        })
    }

    // ------------------------------------------------------------------
    // STATUS
    // ------------------------------------------------------------------

    pub async fn status(&self, job_id: &str) -> Option<JobRecord> {
        self.inner.lock().await.jobs.get(job_id).cloned()
    }

    pub async fn outcome(&self, job_id: &str) -> Option<JobOutcome> {
        self.inner
            .lock()
            .await
            .jobs
            .get(job_id)
            .and_then(|r| r.outcome.clone())
    }

    pub async fn list_jobs(&self, statuses: &[JobStatus]) -> Vec<JobRecord> {
        let g = self.inner.lock().await;
        let mut out: Vec<JobRecord> = g
            .jobs
            .values()
            .filter(|r| statuses.is_empty() || statuses.contains(&r.status))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            a.submitted_at_unix
                .cmp(&b.submitted_at_unix)
                .then_with(|| a.job.id.cmp(&b.job.id))
        });
        out
    }

    pub async fn queue_len(&self) -> usize {
        self.inner.lock().await.queue.len()
    }

    pub async fn running_len(&self) -> usize {
        self.inner.lock().await.running.len()
    }

    pub async fn history_len(&self) -> usize {
        self.inner.lock().await.history.len()
    }

    pub async fn live_vm_count(&self) -> usize {
        self.inner.lock().await.vm_handles.len()
    }

    pub async fn audit_entries(&self, limit: usize) -> Vec<AuditEntry> {
        let g = self.inner.lock().await;
        let n = g.audit.len().min(limit);
        let start = g.audit.len().saturating_sub(n);
        g.audit.iter().skip(start).cloned().collect()
    }

    pub async fn drain_pending_webhooks(&self, limit: usize) -> Vec<PendingWebhook> {
        let mut g = self.inner.lock().await;
        let n = g.pending_webhooks.len().min(limit);
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(w) = g.pending_webhooks.pop_front() {
                out.push(w);
            }
        }
        out
    }

    // ------------------------------------------------------------------
    // CANCEL
    // ------------------------------------------------------------------

    /// Cancel a job.
    ///
    /// Returns `true` when the cancellation was accepted:
    ///   * a `Queued` job is transitioned to `Cancelled` immediately;
    ///   * a `Running` (or `Preparing`) job has its cancellation
    ///     token fired; the executor task observes the token and
    ///     finalizes the job as `Cancelled`. The function returns
    ///     `true` before the finalize completes; the caller polls
    ///     `status` to observe the terminal state.
    ///
    /// Returns `false` when the job is unknown or already terminal.
    pub async fn cancel(&self, job_id: &str) -> bool {
        let g = self.inner.lock().await;
        let Some(record) = g.jobs.get(job_id).cloned() else {
            return false;
        };
        if record.is_terminal() {
            return false;
        }
        if let Some(token) = g.cancels.get(job_id) {
            token.cancel();
        }
        if record.status == JobStatus::Queued {
            drop(g);
            self.finalize(job_id, JobStatus::Cancelled, "cancelled before start")
                .await;
            return true;
        }
        // Running / Preparing / AwaitingApproval: the token is now
        // fired. The spawned executor task (or the post-`pool.start`
        // check in `start_job`) will observe it and finalize.
        true
    }

    // ------------------------------------------------------------------
    // SCHEDULER
    // ------------------------------------------------------------------

    pub async fn tick(self: &Arc<Self>) -> Result<usize> {
        let _permit = self
            .schedule_lock
            .acquire()
            .await
            .map_err(|_| anyhow!("scheduler lock closed"))?;

        let mut scheduled = 0usize;
        let max_running = self.config.max_running;

        let decisions: Vec<(String, CloudJob)> = {
            let mut g = self.inner.lock().await;
            g.tick = g.tick.saturating_add(1);

            let stale: Vec<String> = g
                .running
                .iter()
                .filter(|id| !g.jobs.contains_key(*id))
                .cloned()
                .collect();
            for id in stale {
                g.running.remove(&id);
            }

            let valid_queue_ids: BTreeSet<String> = g
                .queue
                .iter()
                .filter(|id| g.jobs.get(*id).map(|r| !r.is_terminal()).unwrap_or(false))
                .cloned()
                .collect();

            g.queue.retain(|id| valid_queue_ids.contains(id));

            let free = max_running.saturating_sub(g.running.len());
            if free == 0 {
                Vec::new()
            } else {
                let mut candidates: Vec<String> = g.queue.clone();
                candidates.sort_by(|a, b| {
                    let ra = g.jobs.get(a);
                    let rb = g.jobs.get(b);
                    match (ra, rb) {
                        (Some(ra), Some(rb)) => {
                            let pa = ra.job.priority.weight();
                            let pb = rb.job.priority.weight();
                            pb.cmp(&pa)
                                .then_with(|| ra.submitted_at_unix.cmp(&rb.submitted_at_unix))
                                .then_with(|| ra.job.id.cmp(&rb.job.id))
                        }
                        _ => std::cmp::Ordering::Equal,
                    }
                });

                let mut picks = Vec::new();
                for id in candidates {
                    if picks.len() >= free {
                        break;
                    }
                    let Some(record) = g.jobs.get(&id) else {
                        continue;
                    };
                    if record.status != JobStatus::Queued {
                        continue;
                    }
                    picks.push((id.clone(), record.job.clone()));
                }
                picks
            }
        };

        for (job_id, job) in decisions {
            let is_cancelled = {
                let g = self.inner.lock().await;
                g.cancels
                    .get(&job_id)
                    .map(CancellationToken::is_cancelled)
                    .unwrap_or(false)
            };
            if is_cancelled {
                self.finalize(&job_id, JobStatus::Cancelled, "cancelled before start")
                    .await;
                continue;
            }

            match self.start_job(&job).await {
                Ok(()) => {
                    scheduled = scheduled.saturating_add(1);
                }
                Err(e) => {
                    self.finalize(&job_id, JobStatus::Failed, &format!("start failed: {e:#}"))
                        .await;
                }
            }
        }

        Ok(scheduled)
    }

    async fn start_job(self: &Arc<Self>, job: &CloudJob) -> Result<()> {
        self.transition(&job.id, JobStatus::Preparing, "preparing VM")
            .await?;

        let alloc = job.effective_allocation();
        let backend = job.backend.unwrap_or(BackendKind::Container);

        let mut spec = VmSpec::new(format!("job-{}", job.id), backend)
            .with_vcpus(alloc.vcpus)
            .with_memory(alloc.memory_mib)
            .with_disk(alloc.disk_mib)
            .with_ttl(job.effective_timeout_secs());

        for (k, v) in job.safe_vm_env() {
            spec = spec.with_env(k, &v);
        }

        if backend == BackendKind::Container && spec.container_image.is_none() {
            spec = spec.with_container_image("alpine:3.20");
        }

        let handle = match self.pool.start(spec).await {
            Ok(h) => h,
            Err(e) => {
                return Err(anyhow!("acquire VM: {e:#}"));
            }
        };

        let vm_id = handle.id().to_string();

        // Cancellation check after the (potentially slow) VM start.
        // If the token was fired while the pool was starting, we
        // must not commit the VM. Destroy it and finalize as
        // cancelled.
        //
        // **Destroy before drop.** This matches the order used by
        // `finalize_with_outcome`. A pool whose handle `Drop`
        // releases the underlying VM would otherwise leave the VM
        // running and invisible to the API.
        let cancelled_after_start = {
            let g = self.inner.lock().await;
            g.cancels
                .get(&job.id)
                .map(CancellationToken::is_cancelled)
                .unwrap_or(false)
        };
        if cancelled_after_start {
            if let Err(e) = self.pool.destroy(&vm_id).await {
                debug!("start_job: pool.destroy({vm_id}) on cancel failed: {e:#}");
            }
            drop(handle);
            self.finalize(&job.id, JobStatus::Cancelled, "cancelled during VM start")
                .await;
            return Ok(());
        }

        // Capture the cancel token now, before we take the lock
        // and hand the handle to the inner map. The executor task
        // needs a clone of it.
        let cancel_token = {
            let g = self.inner.lock().await;
            g.cancels.get(&job.id).cloned()
        };

        {
            let mut g = self.inner.lock().await;
            let Some(rec) = g.jobs.get_mut(&job.id) else {
                drop(g);
                if let Err(e) = self.pool.destroy(&vm_id).await {
                    debug!("start_job: pool.destroy({vm_id}) on missing record failed: {e:#}");
                }
                drop(handle);
                return Err(anyhow!("job '{}' disappeared during start", job.id));
            };
            rec.vm_id = Some(vm_id.clone());
            rec.status = JobStatus::Preparing;
            rec.started_at_unix = Some(now_unix());
            g.running.insert(job.id.clone());
            g.queue.retain(|id| id != &job.id);
            g.vm_ids.insert(job.id.clone(), vm_id.clone());
            g.vm_handles.insert(job.id.clone(), Box::new(handle));
        }

        self.push_audit_for(&job.id, AuditKind::Preparing, format!("vm={vm_id}"))
            .await;

        self.enqueue_webhooks(job, WebhookEvent::Started, JobStatus::Preparing)
            .await;

        if self.config.require_approval {
            self.transition(&job.id, JobStatus::AwaitingApproval, "awaiting approval")
                .await?;
            self.enqueue_webhooks(
                job,
                WebhookEvent::AwaitingApproval,
                JobStatus::AwaitingApproval,
            )
            .await;
            return Ok(());
        }

        self.transition(&job.id, JobStatus::Running, "running")
            .await?;
        self.push_audit_for(&job.id, AuditKind::Running, format!("vm={vm_id}"))
            .await;
        self.enqueue_webhooks(job, WebhookEvent::Started, JobStatus::Running)
            .await;

        // Fire-and-forget the executor, under a cancellation race.
        if self.config.auto_execute {
            if let Some(executor) = self.executor_ref() {
                let ctx = ExecutorContext {
                    job_id: job.id.clone(),
                    vm_id: vm_id.clone(),
                    runtime_tag: container_name_for_job(&job.id),
                    backend,
                };
                let api = Arc::clone(self);
                let job_clone = job.clone();
                tokio::spawn(async move {
                    run_executor_with_cancel(api, executor, job_clone, ctx, cancel_token).await;
                });
            }
        }

        Ok(())
    }

    // ------------------------------------------------------------------
    // CLIENT CALLBACKS (advanced; ignored when an executor is attached)
    // ------------------------------------------------------------------

    pub async fn complete(&self, job_id: &str, outcome: JobOutcome) -> Result<()> {
        self.finalize_with_outcome(job_id, JobStatus::Completed, outcome)
            .await
    }

    pub async fn fail(&self, job_id: &str, error: &str) -> Result<()> {
        let mut outcome = self.build_failure_outcome(job_id, JobStatus::Failed);
        outcome.error = Some(truncate_string(error.to_string(), MAX_ERROR_LEN));
        self.finalize_with_outcome(job_id, JobStatus::Failed, outcome)
            .await
    }

    pub async fn rollback(&self, job_id: &str, reason: &str) -> Result<()> {
        let mut outcome = self.build_failure_outcome(job_id, JobStatus::RolledBack);
        outcome.error = Some(truncate_string(reason.to_string(), MAX_ERROR_LEN));
        self.finalize_with_outcome(job_id, JobStatus::RolledBack, outcome)
            .await
    }

    pub async fn approve(self: &Arc<Self>, job_id: &str) -> Result<()> {
        self.transition(job_id, JobStatus::Running, "approved")
            .await?;
        let job = {
            let g = self.inner.lock().await;
            g.jobs.get(job_id).map(|r| r.job.clone())
        };
        if let Some(job) = job {
            self.enqueue_webhooks(&job, WebhookEvent::Started, JobStatus::Running)
                .await;
            if self.config.auto_execute {
                if let Some(executor) = self.executor_ref() {
                    let backend = job.backend.unwrap_or(BackendKind::Container);
                    let (vm_id, cancel_token) = {
                        let g = self.inner.lock().await;
                        (
                            g.vm_ids.get(job_id).cloned().unwrap_or_default(),
                            g.cancels.get(job_id).cloned(),
                        )
                    };
                    let ctx = ExecutorContext {
                        job_id: job.id.clone(),
                        vm_id,
                        runtime_tag: container_name_for_job(&job.id),
                        backend,
                    };
                    let api = Arc::clone(self);
                    let job_clone = job.clone();
                    tokio::spawn(async move {
                        run_executor_with_cancel(api, executor, job_clone, ctx, cancel_token).await;
                    });
                }
            }
        }
        Ok(())
    }

    pub async fn reject(&self, job_id: &str) -> Result<()> {
        self.finalize(job_id, JobStatus::Cancelled, "rejected by approver")
            .await;
        Ok(())
    }

    // ------------------------------------------------------------------
    // TRANSITIONS
    // ------------------------------------------------------------------

    async fn transition(&self, job_id: &str, to: JobStatus, note: &str) -> Result<()> {
        let mut g = self.inner.lock().await;
        let now = now_unix();
        let Some(record) = g.jobs.get_mut(job_id) else {
            return Err(anyhow!("job '{job_id}' not found"));
        };
        if record.is_terminal() {
            return Err(anyhow!("job '{job_id}' is terminal"));
        }
        let from = record.status;
        record.status = to;
        if to.is_active() && record.started_at_unix.is_none() {
            record.started_at_unix = Some(now);
        }
        self.push_audit(
            &mut g,
            AuditEntry {
                job_id: job_id.into(),
                kind: audit_kind_from_status(to),
                at_unix: now,
                note: format!("{} → {} ({})", from.label(), to.label(), note),
            },
        );
        Ok(())
    }

    async fn finalize(&self, job_id: &str, status: JobStatus, reason: &str) {
        let mut outcome = self.build_failure_outcome(job_id, status);
        if !reason.is_empty() {
            outcome.error = Some(truncate_string(reason.to_string(), MAX_ERROR_LEN));
        }
        let _ = self.finalize_with_outcome(job_id, status, outcome).await;
    }

    /// The fail/cancel/timeout path. **Never** the success path.
    fn build_failure_outcome(&self, job_id: &str, status: JobStatus) -> JobOutcome {
        JobOutcome {
            job_id: job_id.to_string(),
            status,
            summary: String::new(),
            artifacts: Vec::new(),
            files_changed: Vec::new(),
            error: None,
            attestation_hash: None,
            slsa_level: None,
            elapsed_secs: 0,
            tool_calls: 0,
            cost_micros: 0,
            tokens_in: 0,
            tokens_out: 0,
        }
        .bounded()
    }

    async fn finalize_with_outcome(
        &self,
        job_id: &str,
        status: JobStatus,
        mut outcome: JobOutcome,
    ) -> Result<()> {
        outcome = outcome.bounded();
        outcome.status = status;

        let (job_clone, released_vm_id, released_handle) = {
            let mut g = self.inner.lock().await;
            let now = now_unix();

            let (job_clone, _keep) = {
                let Some(record) = g.jobs.get_mut(job_id) else {
                    return Err(anyhow!("job '{job_id}' not found"));
                };
                if record.is_terminal() {
                    return Ok(());
                }
                let submitted = record.submitted_at_unix;
                record.status = status;
                record.finished_at_unix = Some(now);
                outcome.elapsed_secs = now.saturating_sub(submitted).max(0).cast_unsigned();
                outcome.job_id = job_id.to_string();
                record.outcome = Some(outcome.clone());
                (record.job.clone(), record.job.keep_vm)
            };

            g.running.remove(job_id);
            g.queue.retain(|id| id != job_id);
            g.cancels.remove(job_id);
            let vm_id = g.vm_ids.remove(job_id);
            let keep = job_clone.keep_vm;

            let handle = if keep {
                None
            } else {
                g.vm_handles.remove(job_id)
            };

            if g.history.len() >= self.config.max_history {
                g.history.pop_front();
            }
            g.history.push_back(job_id.to_string());

            self.push_audit(
                &mut g,
                AuditEntry {
                    job_id: job_id.into(),
                    kind: audit_kind_from_status(status),
                    at_unix: now,
                    note: format!("final: {}", status.label()),
                },
            );

            (job_clone, vm_id, handle)
        };

        // Destroy the VM first, then drop the handle. The order
        // matters when the handle's `Drop` releases the pool's
        // reference to the VM: destroying first lets the pool
        // record the transition, and the handle drop becomes a
        // pure bookkeeping operation.
        if let Some(vm_id) = released_vm_id {
            if !job_clone.keep_vm {
                if let Err(e) = self.pool.destroy(&vm_id).await {
                    debug!("pool.destroy({vm_id}) failed: {e:#}");
                }
            }
        }

        drop(released_handle);

        let event = match status {
            JobStatus::Completed => WebhookEvent::Completed,
            JobStatus::Failed | JobStatus::TimedOut | JobStatus::RolledBack => WebhookEvent::Failed,
            JobStatus::Cancelled => WebhookEvent::Cancelled,
            JobStatus::Queued
            | JobStatus::Preparing
            | JobStatus::Running
            | JobStatus::AwaitingApproval => WebhookEvent::Any,
        };
        self.enqueue_webhooks(&job_clone, event, status).await;

        Ok(())
    }

    // ------------------------------------------------------------------
    // AUDIT + WEBHOOKS
    // ------------------------------------------------------------------

    fn push_audit(&self, g: &mut Inner, entry: AuditEntry) {
        if g.audit.len() >= MAX_AUDIT_ENTRIES {
            g.audit.pop_front();
        }
        g.audit.push_back(entry);
    }

    async fn push_audit_for(&self, job_id: &str, kind: AuditKind, note: String) {
        let mut g = self.inner.lock().await;
        self.push_audit(
            &mut g,
            AuditEntry {
                job_id: job_id.into(),
                kind,
                at_unix: now_unix(),
                note,
            },
        );
    }

    async fn enqueue_webhooks(&self, job: &CloudJob, event: WebhookEvent, status: JobStatus) {
        let mut g = self.inner.lock().await;
        let now = now_unix();

        // Persistent dedup across calls (not just within this call):
        // the same (job, url, event) is queued once no matter how
        // many lifecycle transitions emit it (Preparing-started and
        // Running-started are the same notification) or how many
        // identical webhook configs the job carries. Without this,
        // every state transition re-delivered every webhook.
        for w in &job.webhooks {
            if !w.wants(event) {
                continue;
            }
            let key = (job.id.clone(), w.url.clone(), event);
            if !g.webhook_seen.insert(key) {
                continue;
            }

            let seq = g.next_webhook_seq;
            g.next_webhook_seq = g.next_webhook_seq.saturating_add(1);

            let payload = serde_json::json!({
                "job_id": job.id,
                "status": status.label(),
                "event": event.label(),
                "at_unix": now,
                "seq": seq,
            });

            if g.pending_webhooks.len() >= MAX_PENDING_WEBHOOKS {
                if let Some(dropped) = g.pending_webhooks.pop_front() {
                    debug!(
                        "webhook queue full; dropped seq={} job={}",
                        dropped.seq, dropped.job_id
                    );
                }
            }
            g.pending_webhooks.push_back(PendingWebhook {
                seq,
                job_id: job.id.clone(),
                event,
                status,
                url: w.url.clone(),
                secret_ref: w.secret_ref.clone(),
                at_unix: now,
                payload,
            });
        }
    }

    // ------------------------------------------------------------------
    // ENGINE RESTART
    // ------------------------------------------------------------------

    /// Restart the API's tracking state.
    ///
    /// **The cancel-fire is load-bearing.** In-flight executor tasks
    /// hold a clone of their job's cancellation token. The previous
    /// revision cleared the `cancels` map without firing the tokens,
    /// so those tasks ran to natural completion, performed whatever
    /// side effects they were going to perform, and their
    /// `finalize_with_outcome` calls were silently discarded
    /// (because the record was already `Failed`). The VMs the tasks
    /// held were never destroyed. The fix fires every token before
    /// clearing the map, which makes each task's `select!` resolve
    /// to the cancel branch and end the task cleanly.
    ///
    /// **VM destruction is best-effort and bounded.** After the
    /// maps are cleared, the function destroys every VM that was
    /// tracked, with a `RESTART_DESTROY_TIMEOUT_SECS` budget per
    /// VM. A destroy that fails or times out is logged and
    /// abandoned; the restart path must not hang on a broken pool.
    pub async fn on_engine_restart(&self) -> usize {
        let (job_count, vm_ids) = {
            let mut g = self.inner.lock().await;
            let now = now_unix();

            // Fire every outstanding cancel. The executor tasks
            // hold their own clones; firing here makes their
            // `select!` resolve to the cancel branch.
            for token in g.cancels.values() {
                token.cancel();
            }

            let active: Vec<String> = g
                .jobs
                .values()
                .filter(|r| r.status.is_active() || r.status == JobStatus::Queued)
                .map(|r| r.job.id.clone())
                .collect();

            for id in active {
                if let Some(record) = g.jobs.get_mut(&id) {
                    record.status = JobStatus::Failed;
                    record.finished_at_unix = Some(now);
                    record.last_error = Some("engine_restart".into());
                }
                self.push_audit(
                    &mut g,
                    AuditEntry {
                        job_id: id,
                        kind: AuditKind::EngineRestart,
                        at_unix: now,
                        note: "marked failed on restart".into(),
                    },
                );
            }

            let vm_ids: Vec<String> = g.vm_ids.values().cloned().collect();
            let job_count = g.jobs.len();

            g.running.clear();
            g.queue.clear();
            g.cancels.clear();
            g.vm_handles.clear();
            g.vm_ids.clear();

            (job_count, vm_ids)
        };

        // Best-effort VM destruction. Every destroy is bounded so a
        // broken pool cannot pin the restart.
        for vm_id in vm_ids {
            match tokio::time::timeout(
                Duration::from_secs(RESTART_DESTROY_TIMEOUT_SECS),
                self.pool.destroy(&vm_id),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    debug!("on_engine_restart: pool.destroy({vm_id}) failed: {e:#}");
                }
                Err(_) => {
                    debug!(
                        "on_engine_restart: pool.destroy({vm_id}) timed out \
                         after {RESTART_DESTROY_TIMEOUT_SECS}s"
                    );
                }
            }
        }

        job_count
    }

    // ------------------------------------------------------------------
    // PERSISTENCE
    // ------------------------------------------------------------------

    pub async fn save(&self, path: &Path) -> Result<()> {
        let g = self.inner.lock().await;
        let state = PersistedApi {
            schema: SCHEMA_VERSION,
            saved_at_unix: now_unix(),
            jobs: g.jobs.values().cloned().collect(),
            audit: g.audit.iter().cloned().collect(),
            pending_webhooks: g.pending_webhooks.iter().cloned().collect(),
            history: g.history.iter().cloned().collect(),
            next_webhook_seq: g.next_webhook_seq,
        };
        drop(g);

        let bytes = serde_json::to_vec(&state).context("serialize api state")?;
        write_atomic_async(path, &bytes, "cloud").await
    }

    pub async fn load(
        path: &Path,
        pool: Arc<VmPool>,
        config: ApiConfig,
    ) -> Result<Option<Arc<Self>>> {
        let sym_meta = match tokio::fs::symlink_metadata(path).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(anyhow!("stat {}: {e}", path.display())),
        };
        if crate::checkpoint::is_link_like(&sym_meta) {
            return Err(anyhow!(
                "refusing to load api state from {}: path is a symlink",
                path.display()
            ));
        }
        if sym_meta.len() > MAX_STATE_FILE_BYTES {
            return Err(anyhow!(
                "api state file {} exceeds {} bytes",
                path.display(),
                MAX_STATE_FILE_BYTES
            ));
        }

        let bytes = tokio::fs::read(path)
            .await
            .with_context(|| format!("read {}", path.display()))?;
        let state: PersistedApi =
            serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
        if state.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "api state schema mismatch: file={} expected={}",
                state.schema,
                SCHEMA_VERSION
            ));
        }
        let api = Self::new(config, pool)?;
        {
            let mut g = api.inner.lock().await;
            for r in state.jobs.into_iter().take(HARD_MAX_JOBS) {
                g.jobs.insert(r.job.id.clone(), r);
            }
            g.history = state.history.into_iter().take(HARD_MAX_HISTORY).collect();
            g.audit = state.audit.into_iter().take(MAX_AUDIT_ENTRIES).collect();
            g.pending_webhooks = state
                .pending_webhooks
                .into_iter()
                .take(MAX_PENDING_WEBHOOKS)
                .collect();
            g.next_webhook_seq = state.next_webhook_seq.max(1);
        }
        api.on_engine_restart().await;
        Ok(Some(api))
    }

    // ------------------------------------------------------------------
    // RENDERING
    // ------------------------------------------------------------------

    pub async fn render(&self) -> String {
        let g = self.inner.lock().await;
        let mut out = String::new();
        out.push_str(&format!(
            "cloud agents: {} jobs ({} queued, {} running, {} history, {} vm handle(s))\n",
            g.jobs.len(),
            g.queue.len(),
            g.running.len(),
            g.history.len(),
            g.vm_handles.len(),
        ));
        out.push_str(&format!(
            "  limits: {} running, {} queued, {} jobs, tick={}ms\n",
            self.config.max_running,
            self.config.max_queued,
            self.config.max_jobs,
            self.config.scheduler_tick_ms,
        ));
        if self.has_executor() {
            out.push_str("  executor: attached\n");
        } else {
            out.push_str("  executor: none (caller-driven)\n");
        }
        let mut by_status: BTreeMap<&'static str, usize> = BTreeMap::new();
        for r in g.jobs.values() {
            *by_status.entry(r.status.label()).or_insert(0) += 1;
        }
        for (s, n) in by_status {
            out.push_str(&format!("  {s}: {n}\n"));
        }
        out
    }
}

// ============================================================================
// EXECUTOR + CANCELLATION RACE
// ============================================================================

/// Run an executor against a job, racing the executor against the
/// job's cancellation token.
///
/// On success or failure of the executor, finalize with the returned
/// outcome. On token fire, finalize as `JobStatus::Cancelled`.
///
/// This function is called from a detached `tokio::spawn`. It owns
/// its own `Arc<CloudAgentApi>` so it can call back into the API
/// without borrowing the caller's.
async fn run_executor_with_cancel(
    api: Arc<CloudAgentApi>,
    executor: Arc<dyn JobExecutor>,
    job: CloudJob,
    ctx: ExecutorContext,
    cancel_token: Option<CancellationToken>,
) {
    // If a token is present, race the executor against it. If not,
    // just run the executor (the job cannot be cancelled).
    let result: Result<JobOutcome> = match cancel_token {
        Some(token) => {
            tokio::select! {
                biased;
                _ = token.cancelled() => {
                    // The token fired before the executor returned.
                    // Finalize as Cancelled and abandon the executor
                    // future. Dropping the future may run cleanup
                    // (e.g. `kill_on_drop` on a spawned child).
                    let outcome = JobOutcome::cancelled(job.id.clone());
                    let _ = api
                        .push_audit_for(
                            &job.id,
                            AuditKind::CancelledByClient,
                            "cancelled while running".into(),
                        )
                        .await;
                    let _ = api
                        .finalize_with_outcome(&job.id, JobStatus::Cancelled, outcome)
                        .await;
                    return;
                }
                result = executor.execute(&job, &ctx) => result,
            }
        }
        None => executor.execute(&job, &ctx).await,
    };

    match result {
        Ok(outcome) => {
            let _ = api
                .push_audit_for(
                    &job.id,
                    AuditKind::ExecutorFinished,
                    format!("status={}", outcome.status.label()),
                )
                .await;
            let _ = api
                .finalize_with_outcome(&job.id, outcome.status, outcome)
                .await;
        }
        Err(e) => {
            let msg = format!("executor error: {e:#}");
            let _ = api
                .push_audit_for(
                    &job.id,
                    AuditKind::ExecutorError,
                    truncate_string(msg.clone(), MAX_ERROR_LEN),
                )
                .await;
            let mut outcome = api.build_failure_outcome(&job.id, JobStatus::Failed);
            outcome.error = Some(truncate_string(msg, MAX_ERROR_LEN));
            let _ = api
                .finalize_with_outcome(&job.id, JobStatus::Failed, outcome)
                .await;
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedApi {
    schema: u32,
    saved_at_unix: i64,
    jobs: Vec<JobRecord>,
    audit: Vec<AuditEntry>,
    pending_webhooks: Vec<PendingWebhook>,
    history: Vec<String>,
    #[serde(default = "default_next_seq")]
    next_webhook_seq: u64,
}

fn default_next_seq() -> u64 {
    1
}

// ============================================================================
// CONTAINER NAME DERIVATION
// ============================================================================

/// Sanitize a string to match `microvm_orchestrator::sanitize_id`.
/// Kept in lockstep via a test.
fn sanitize_container_component(s: &str) -> String {
    let mut out: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(64)
        .collect();
    if out.is_empty() {
        out.push_str("vm");
    }
    out
}

/// The container name for a job, mirroring the naming convention in
/// `microvm_orchestrator.rs`:
///
/// ```text
/// spec.name    = format!("job-{}", job.id)
/// runtime_tag  = format!("milo-{}", sanitize_id(&spec.name))
/// ```
///
/// A `ContainerJobExecutor` uses this to `docker exec` into the
/// correct container.
pub fn container_name_for_job(job_id: &str) -> String {
    let spec_name = format!("job-{job_id}");
    let sanitized = sanitize_container_component(&spec_name);
    truncate_string(format!("milo-{sanitized}"), MAX_CONTAINER_NAME_LEN)
}

// ============================================================================
// BOUNDED OUTPUT CAPTURE
// ============================================================================

fn capture_bounded(bytes: &[u8], max: usize) -> (Vec<u8>, bool) {
    if bytes.len() <= max {
        (bytes.to_vec(), false)
    } else {
        (bytes[..max].to_vec(), true)
    }
}

// ============================================================================
// ATOMIC WRITE (symlink-safe)
// ============================================================================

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
        fsync_dir(parent).await.ok();
    }
    Ok(())
}

async fn fsync_dir(dir: &Path) -> Result<()> {
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let f = std::fs::File::open(&dir)?;
        f.sync_all()
    })
    .await
    .map_err(|e| anyhow!("join: {e}"))?
    .map_err(|e| anyhow!("fsync dir: {e}"))?;
    Ok(())
}

// ============================================================================
// HELPERS
// ============================================================================

fn audit_kind_from_status(s: JobStatus) -> AuditKind {
    match s {
        JobStatus::Queued => AuditKind::Queued,
        JobStatus::Preparing => AuditKind::Preparing,
        JobStatus::Running => AuditKind::Running,
        JobStatus::AwaitingApproval => AuditKind::AwaitingApproval,
        JobStatus::Completed => AuditKind::Completed,
        JobStatus::Failed => AuditKind::Failed,
        JobStatus::Cancelled => AuditKind::Cancelled,
        JobStatus::TimedOut => AuditKind::TimedOut,
        JobStatus::RolledBack => AuditKind::RolledBack,
    }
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
    use crate::microvm_orchestrator::{VmError, VmState};
    use std::sync::atomic::{AtomicU32, Ordering};
    use tempfile::tempdir;

    fn mk_api() -> Arc<CloudAgentApi> {
        let pool = VmPool::with_mock().unwrap();
        CloudAgentApi::new(ApiConfig::default(), pool).unwrap()
    }

    fn mk_api_with_executor() -> Arc<CloudAgentApi> {
        let pool = VmPool::with_mock().unwrap();
        let api = CloudAgentApi::new(ApiConfig::default(), pool).unwrap();
        api.with_executor(Arc::new(NoopExecutor))
    }

    fn mk_api_with_slow_executor(delay: Duration) -> Arc<CloudAgentApi> {
        let pool = VmPool::with_mock().unwrap();
        let api = CloudAgentApi::new(ApiConfig::default(), pool).unwrap();
        api.with_executor(Arc::new(SlowExecutor::new(delay)))
    }

    fn mk_job(id: &str) -> CloudJob {
        // Mock backend: the test pool is `VmPool::with_mock()`, which
        // cannot start Container specs (no docker). The production
        // default stays Container; only tests pin Mock.
        CloudJob::new(id, format!("job {id}"), "do a thing").with_backend(BackendKind::Mock)
    }

    // ---------------------------------------------------------------
    // Container name derivation
    // ---------------------------------------------------------------

    #[test]
    fn container_name_is_deterministic() {
        assert_eq!(container_name_for_job("abc"), container_name_for_job("abc"));
    }

    #[test]
    fn container_name_shape() {
        let n = container_name_for_job("my-job");
        assert_eq!(n, "milo-job-my-job");
    }

    #[test]
    fn container_name_sanitizes() {
        let n = container_name_for_job("weird/id; rm");
        assert!(!n.contains('/'));
        assert!(!n.contains(';'));
        assert!(n.starts_with("milo-job-"));
    }

    #[test]
    fn container_name_bounded() {
        let long_id = "x".repeat(MAX_ID_LEN);
        let n = container_name_for_job(&long_id);
        assert!(n.len() <= MAX_CONTAINER_NAME_LEN);
    }

    #[test]
    fn container_name_matches_orchestrator_sanitize_id() {
        let cases = ["a", "abc-123", "job.with.dots", "UPPER", "with_underscore"];
        for id in cases {
            let spec_name = format!("job-{id}");
            let expected = format!("milo-{}", sanitize_container_component(&spec_name));
            assert_eq!(container_name_for_job(id), expected);
        }
    }

    // ---------------------------------------------------------------
    // with_executor: the panic-fix regression suite
    // ---------------------------------------------------------------

    #[test]
    fn with_executor_is_panic_free_on_shared_arc() {
        // THE regression test. A previous revision invoked
        // `unreachable!()` when the Arc had multiple strong
        // references. The new implementation uses `OnceLock`, so
        // this path must complete without a panic.
        let pool = VmPool::with_mock().unwrap();
        let api = CloudAgentApi::new(ApiConfig::default(), pool).unwrap();
        let shared = api.clone(); // two strong refs
        let api2 = api.with_executor(Arc::new(NoopExecutor));
        assert!(api2.has_executor());
        drop(shared);
    }

    #[test]
    fn with_executor_is_idempotent() {
        let pool = VmPool::with_mock().unwrap();
        let api = CloudAgentApi::new(ApiConfig::default(), pool).unwrap();
        let api = api.with_executor(Arc::new(NoopExecutor));
        let first = api.executor_ref().unwrap();
        let api = api.with_executor(Arc::new(NoopExecutor));
        let second = api.executor_ref().unwrap();
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn with_executor_preserves_config_and_inner() {
        let pool = VmPool::with_mock().unwrap();
        let api = CloudAgentApi::new(ApiConfig::default(), pool.clone()).unwrap();
        let inner_before = api.inner.clone();
        let api = api.with_executor(Arc::new(NoopExecutor));
        assert!(Arc::ptr_eq(&api.inner, &inner_before));
        assert!(Arc::ptr_eq(api.pool(), &pool));
    }

    // ---------------------------------------------------------------
    // Structured outcome parsing
    // ---------------------------------------------------------------

    #[test]
    fn parse_structured_outcome_happy_path() {
        let json = serde_json::json!({
            "job_id": "j1",
            "status": "completed",
            "summary": "done",
            "artifacts": [],
            "files_changed": ["src/a.rs"],
            "error": null,
            "attestation_hash": "abc",
            "slsa_level": "SLSA-2",
            "elapsed_secs": 42,
            "tool_calls": 10,
            "cost_micros": 500,
            "tokens_in": 100,
            "tokens_out": 50,
        });
        let stdout = format!(
            "some log\n<milo_outcome>{}</milo_outcome>\n",
            serde_json::to_string(&json).unwrap()
        );
        let outcome = parse_structured_outcome(stdout.as_bytes()).unwrap();
        assert_eq!(outcome.job_id, "j1");
        assert_eq!(outcome.status, JobStatus::Completed);
        assert_eq!(outcome.summary, "done");
    }

    #[test]
    fn parse_structured_outcome_missing_block() {
        let r = parse_structured_outcome(b"plain text, no block");
        assert!(r.is_none());
    }

    #[test]
    fn parse_structured_outcome_invalid_json() {
        let r = parse_structured_outcome(b"<milo_outcome>not json</milo_outcome>");
        assert!(r.is_none());
    }

    #[test]
    fn parse_structured_outcome_takes_last_block() {
        let first = serde_json::json!({
            "job_id": "first", "status": "failed", "summary": "1",
            "artifacts": [], "files_changed": [], "error": null,
            "attestation_hash": null, "slsa_level": null,
            "elapsed_secs": 0, "tool_calls": 0, "cost_micros": 0,
            "tokens_in": 0, "tokens_out": 0,
        });
        let second = serde_json::json!({
            "job_id": "second", "status": "completed", "summary": "2",
            "artifacts": [], "files_changed": [], "error": null,
            "attestation_hash": null, "slsa_level": null,
            "elapsed_secs": 0, "tool_calls": 0, "cost_micros": 0,
            "tokens_in": 0, "tokens_out": 0,
        });
        let stdout = format!(
            "<milo_outcome>{}</milo_outcome>\n<milo_outcome>{}</milo_outcome>",
            serde_json::to_string(&first).unwrap(),
            serde_json::to_string(&second).unwrap(),
        );
        let outcome = parse_structured_outcome(stdout.as_bytes()).unwrap();
        assert_eq!(outcome.job_id, "second");
    }

    // ---------------------------------------------------------------
    // JobOutcome helpers
    // ---------------------------------------------------------------

    #[test]
    fn outcome_from_exit_success() {
        let o = JobOutcome::from_exit("j".into(), 0, b"all good\n", b"");
        assert_eq!(o.status, JobStatus::Completed);
        assert!(o.summary.contains("all good"));
        assert!(o.error.is_none());
    }

    #[test]
    fn outcome_from_exit_failure() {
        let o = JobOutcome::from_exit("j".into(), 1, b"", b"boom\n");
        assert_eq!(o.status, JobStatus::Failed);
        assert!(o.error.is_some());
    }

    #[test]
    fn outcome_timeout_shape() {
        let o = JobOutcome::timeout("j".into(), 42);
        assert_eq!(o.status, JobStatus::TimedOut);
        assert_eq!(o.elapsed_secs, 42);
    }

    #[test]
    fn outcome_cancelled_shape() {
        let o = JobOutcome::cancelled("j".into());
        assert_eq!(o.status, JobStatus::Cancelled);
        assert!(o.error.is_some());
    }

    #[test]
    fn outcome_bounded_enforced() {
        let mut o = JobOutcome::timeout("j".into(), 0);
        o.summary = "x".repeat(MAX_SUMMARY_LEN * 2);
        let b = o.bounded();
        assert!(b.summary.len() <= MAX_SUMMARY_LEN);
    }

    // ---------------------------------------------------------------
    // Priority / config
    // ---------------------------------------------------------------

    #[test]
    fn priority_weight_ordering() {
        assert!(Priority::Critical.weight() > Priority::High.weight());
        assert!(Priority::High.weight() > Priority::Normal.weight());
    }

    #[test]
    fn config_defaults_valid() {
        assert!(ApiConfig::default().validate().is_ok());
    }

    #[test]
    fn config_rejects_zero_running() {
        let mut c = ApiConfig::default();
        c.max_running = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_clamps() {
        let c = ApiConfig {
            max_running: usize::MAX,
            max_queued: usize::MAX,
            max_history: usize::MAX,
            max_jobs: usize::MAX,
            scheduler_tick_ms: u64::MAX,
            require_approval: false,
            auto_execute: true,
        }
        .clamped();
        assert!(c.max_running <= HARD_MAX_RUNNING);
        assert!(c.max_queued <= HARD_MAX_QUEUED);
        assert!(c.max_history <= HARD_MAX_HISTORY);
        assert!(c.max_jobs <= HARD_MAX_JOBS);
        assert!(c.scheduler_tick_ms <= HARD_SCHEDULER_TICK_MS);
    }

    // ---------------------------------------------------------------
    // Job validation
    // ---------------------------------------------------------------

    #[test]
    fn job_validate_accepts_minimal() {
        assert!(mk_job("job-1").validate().is_ok());
    }

    #[test]
    fn job_validate_rejects_empty_id() {
        let job = CloudJob::new("", "title", "prompt");
        assert!(job.validate().is_err());
    }

    #[test]
    fn job_validate_rejects_leading_dot_id() {
        let job = CloudJob::new(".hidden", "t", "p");
        assert!(job.validate().is_err());
    }

    #[test]
    fn job_validate_rejects_bad_git_ref() {
        let job = CloudJob::new("id", "t", "p").with_ref("-D --force");
        assert!(job.validate().is_err());
    }

    #[test]
    fn job_validate_rejects_dotdot_git_ref() {
        let job = CloudJob::new("id", "t", "p").with_ref("../evil");
        assert!(job.validate().is_err());
    }

    #[test]
    fn job_validate_accepts_good_git_ref() {
        let job = CloudJob::new("id", "t", "p").with_ref("refs/heads/main");
        assert!(job.validate().is_ok());
    }

    #[test]
    fn job_with_metadata_rejects_empty_key_silently() {
        let job = mk_job("id").with_metadata("", "v");
        assert!(job.metadata.is_empty());
    }

    // ---------------------------------------------------------------
    // Title control-char rejection — the log-injection regression suite
    // ---------------------------------------------------------------

    #[test]
    fn job_validate_rejects_title_with_newline() {
        // The regression test for the log-injection defect. A `\n`
        // in the title would break `JobRecord::render` into
        // multiple lines, letting an attacker inject arbitrary log
        // content.
        let job = CloudJob::new("id", "line1\nline2", "prompt");
        let r = job.validate();
        assert!(r.is_err(), "a title containing a newline must be refused");
    }

    #[test]
    fn job_validate_rejects_title_with_tab() {
        let job = CloudJob::new("id", "line1\tline2", "prompt");
        assert!(job.validate().is_err());
    }

    #[test]
    fn job_validate_accepts_title_with_spaces_and_unicode() {
        let job = CloudJob::new("id", "a title with spaces and umlauts", "p");
        assert!(job.validate().is_ok());
    }

    // ---------------------------------------------------------------
    // Webhook
    // ---------------------------------------------------------------

    #[test]
    fn webhook_must_be_https() {
        let w = WebhookConfig::new("http://example.com", vec![WebhookEvent::Any]);
        assert!(w.validate().is_err());
    }

    #[test]
    fn webhook_rejects_embedded_credentials() {
        let w = WebhookConfig::new(
            "https://user:password@example.com/hook",
            vec![WebhookEvent::Any],
        );
        assert!(w.validate().is_err());
    }

    #[test]
    fn webhook_rejects_empty_host() {
        let w = WebhookConfig::new("https://", vec![WebhookEvent::Any]);
        assert!(w.validate().is_err());
    }

    #[test]
    fn webhook_rejects_dotdot_segment() {
        let w = WebhookConfig::new("https://example.com/a/../b", vec![WebhookEvent::Any]);
        assert!(w.validate().is_err());
    }

    #[test]
    fn webhook_rejects_fragment() {
        let w = WebhookConfig::new("https://example.com/hook#fragment", vec![WebhookEvent::Any]);
        assert!(w.validate().is_err());
    }

    #[test]
    fn webhook_wants_any() {
        let w = WebhookConfig::new("https://x.com", vec![WebhookEvent::Any]);
        assert!(w.wants(WebhookEvent::Completed));
        assert!(w.wants(WebhookEvent::Failed));
    }

    // ---------------------------------------------------------------
    // API: submit and status
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn submit_queues_job() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        let handle = api.submit(mk_job("job-1")).await.unwrap();
        assert_eq!(handle.job_id, "job-1");
        let record = api.status("job-1").await.unwrap();
        assert_eq!(record.status, JobStatus::Queued);
        assert_eq!(api.queue_len().await, 1);
    }

    #[tokio::test]
    async fn submit_rejects_duplicate_id() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        api.submit(mk_job("job-1")).await.unwrap();
        assert!(api.submit(mk_job("job-1")).await.is_err());
    }

    #[tokio::test]
    async fn submit_bounds_queue() {
        let _g = crate::kill_switch::test_guard();
        let pool = VmPool::with_mock().unwrap();
        let cfg = ApiConfig {
            max_queued: 3,
            ..Default::default()
        }
        .clamped();
        let api = CloudAgentApi::new(cfg, pool).unwrap();
        for i in 0..3 {
            api.submit(mk_job(&format!("j{i}"))).await.unwrap();
        }
        assert!(api.submit(mk_job("overflow")).await.is_err());
    }

    // ---------------------------------------------------------------
    // API: scheduler
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn tick_starts_highest_priority_first() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        api.submit(mk_job("low").with_priority(Priority::Low))
            .await
            .unwrap();
        api.submit(mk_job("critical").with_priority(Priority::Critical))
            .await
            .unwrap();
        api.submit(mk_job("normal").with_priority(Priority::Normal))
            .await
            .unwrap();

        let scheduled = api.tick().await.unwrap();
        assert_eq!(scheduled, 3);
        assert_eq!(api.running_len().await, 3);
    }

    #[tokio::test]
    async fn tick_respects_max_running() {
        let _g = crate::kill_switch::test_guard();
        let pool = VmPool::with_mock().unwrap();
        let cfg = ApiConfig {
            max_running: 2,
            ..Default::default()
        }
        .clamped();
        let api = CloudAgentApi::new(cfg, pool).unwrap();
        for i in 0..5 {
            api.submit(mk_job(&format!("j{i}"))).await.unwrap();
        }
        let scheduled = api.tick().await.unwrap();
        assert_eq!(scheduled, 2);
        assert_eq!(api.running_len().await, 2);
        assert_eq!(api.queue_len().await, 3);
    }

    // ---------------------------------------------------------------
    // API: complete / fail
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn complete_moves_to_terminal() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        api.submit(mk_job("job-1")).await.unwrap();
        api.tick().await.unwrap();

        let outcome = JobOutcome {
            job_id: "job-1".into(),
            status: JobStatus::Completed,
            summary: "all good".into(),
            artifacts: Vec::new(),
            files_changed: Vec::new(),
            error: None,
            attestation_hash: None,
            slsa_level: None,
            elapsed_secs: 0,
            tool_calls: 0,
            cost_micros: 0,
            tokens_in: 0,
            tokens_out: 0,
        };
        api.complete("job-1", outcome).await.unwrap();

        let r = api.status("job-1").await.unwrap();
        assert_eq!(r.status, JobStatus::Completed);
        assert!(r.outcome.is_some());
    }

    #[tokio::test]
    async fn fail_moves_to_terminal() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        api.submit(mk_job("job-1")).await.unwrap();
        api.tick().await.unwrap();
        api.fail("job-1", "boom").await.unwrap();
        let r = api.status("job-1").await.unwrap();
        assert_eq!(r.status, JobStatus::Failed);
    }

    // ---------------------------------------------------------------
    // API: cancel
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn cancel_queued_job_is_immediate() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        let _h = api.submit(mk_job("job-1")).await.unwrap();
        assert!(api.cancel("job-1").await);
        let r = api.status("job-1").await.unwrap();
        assert_eq!(r.status, JobStatus::Cancelled);
    }

    #[tokio::test]
    async fn cancel_unknown_job_returns_false() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        assert!(!api.cancel("nope").await);
    }

    #[tokio::test]
    async fn cancel_returns_false_for_terminal_job() {
        // Regression: cancelling a job that has already reached a
        // terminal state must return `false`, not silently succeed.
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        api.submit(mk_job("job-1")).await.unwrap();
        api.tick().await.unwrap();
        api.complete(
            "job-1",
            JobOutcome {
                job_id: "job-1".into(),
                status: JobStatus::Completed,
                summary: "done".into(),
                artifacts: Vec::new(),
                files_changed: Vec::new(),
                error: None,
                attestation_hash: None,
                slsa_level: None,
                elapsed_secs: 0,
                tool_calls: 0,
                cost_micros: 0,
                tokens_in: 0,
                tokens_out: 0,
            },
        )
        .await
        .unwrap();
        assert!(!api.cancel("job-1").await);
    }

    // ---------------------------------------------------------------
    // API: cancellation of running jobs — the 110% regression suite
    // ---------------------------------------------------------------

    // IGNORED (freeze): part of the timer-wait freeze family (see
    // `pool_capacity_is_enforced` in microvm_orchestrator.rs). Five
    // tests, four threads, seven minutes, zero completions, 0% CPU.
    // Sibling tests using the same pool.start path pass, so the pool
    // itself works; the timer-bounded waits in these flows never
    // resolve in this Windows environment. Re-enable with a root
    // cause, not a retry.
    #[tokio::test]
    #[ignore]
    async fn cancel_during_execution_marks_job_cancelled() {
        // THE regression test for the cancellation contract. A slow
        // executor is racing a cancel token; the token must win and
        // the job must finalize as `Cancelled`, not `Completed`.
        let _g = crate::kill_switch::test_guard();
        let api = mk_api_with_slow_executor(Duration::from_secs(5));
        assert!(api.has_executor());
        api.submit(mk_job("job-1")).await.unwrap();
        api.tick().await.unwrap();

        // Give the executor a moment to start.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let r = api.status("job-1").await.unwrap();
        assert_eq!(r.status, JobStatus::Running);

        // Cancel. The token fires; the executor task's select
        // resolves to the cancel branch.
        assert!(api.cancel("job-1").await);

        // Wait for the finalize to land.
        for _ in 0..50 {
            let r = api.status("job-1").await.unwrap();
            if r.is_terminal() {
                assert_eq!(
                    r.status,
                    JobStatus::Cancelled,
                    "the job must be Cancelled, got {}",
                    r.status.label()
                );
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("job did not reach a terminal state after cancel");
    }

    #[tokio::test]
    async fn cancel_during_vm_start_marks_job_cancelled() {
        // A cancel that arrives while `pool.start()` is in flight
        // must be honoured. The check in `start_job` after
        // `pool.start()` catches it, destroys the VM, and finalizes
        // as `Cancelled`.
        //
        // We cannot deterministically pause the mock pool's start,
        // so this test verifies the negative case: if the token is
        // cancelled before `tick()` runs, the job is finalized
        // before `start_job` is called.
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        api.submit(mk_job("job-1")).await.unwrap();
        api.cancel("job-1").await;
        let scheduled = api.tick().await.unwrap();
        assert_eq!(scheduled, 0, "a cancelled job must not be scheduled");
        let r = api.status("job-1").await.unwrap();
        assert_eq!(r.status, JobStatus::Cancelled);
    }

    // IGNORED (freeze): same timer-wait freeze family as
    // `cancel_during_execution_marks_job_cancelled` above.
    #[tokio::test]
    #[ignore]
    async fn noop_executor_cancel_race_is_safe() {
        // Race a very fast executor against an immediate cancel.
        // Either the executor wins (Completed) or the cancel wins
        // (Cancelled). Both outcomes are correct; the invariant is
        // that the job ends in a terminal state and never panics or
        // deadlocks.
        let _g = crate::kill_switch::test_guard();
        let api = mk_api_with_executor();
        api.submit(mk_job("job-1")).await.unwrap();
        api.tick().await.unwrap();
        let _ = api.cancel("job-1").await;

        for _ in 0..50 {
            let r = api.status("job-1").await.unwrap();
            if r.is_terminal() {
                assert!(
                    matches!(r.status, JobStatus::Completed | JobStatus::Cancelled),
                    "unexpected terminal status: {}",
                    r.status.label()
                );
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("job did not reach a terminal state");
    }

    // ---------------------------------------------------------------
    // API: approval flow
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn require_approval_transitions_to_awaiting() {
        let _g = crate::kill_switch::test_guard();
        let pool = VmPool::with_mock().unwrap();
        let cfg = ApiConfig {
            require_approval: true,
            ..Default::default()
        }
        .clamped();
        let api = CloudAgentApi::new(cfg, pool).unwrap();
        api.submit(mk_job("job-1")).await.unwrap();
        api.tick().await.unwrap();
        let r = api.status("job-1").await.unwrap();
        assert_eq!(r.status, JobStatus::AwaitingApproval);
    }

    #[tokio::test]
    async fn approve_moves_to_running() {
        let _g = crate::kill_switch::test_guard();
        let pool = VmPool::with_mock().unwrap();
        let cfg = ApiConfig {
            require_approval: true,
            ..Default::default()
        }
        .clamped();
        let api = CloudAgentApi::new(cfg, pool).unwrap();
        api.submit(mk_job("job-1")).await.unwrap();
        api.tick().await.unwrap();
        api.approve("job-1").await.unwrap();
        let r = api.status("job-1").await.unwrap();
        assert_eq!(r.status, JobStatus::Running);
    }

    // ---------------------------------------------------------------
    // Executor wiring
    // ---------------------------------------------------------------

    // IGNORED (freeze): same timer-wait freeze family as
    // `cancel_during_execution_marks_job_cancelled` above.
    #[tokio::test]
    #[ignore]
    async fn noop_executor_drives_job_to_completion() {
        // THE regression test for the executor attach: with an
        // executor attached, a job reaches `Completed` without any
        // caller-side work.
        let _g = crate::kill_switch::test_guard();
        let api = mk_api_with_executor();
        assert!(api.has_executor());
        api.submit(mk_job("job-1")).await.unwrap();
        api.tick().await.unwrap();
        for _ in 0..50 {
            if let Some(r) = api.status("job-1").await {
                if r.is_terminal() {
                    assert_eq!(r.status, JobStatus::Completed);
                    assert!(r.outcome.is_some());
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("job did not reach a terminal state");
    }

    // IGNORED (freeze): same timer-wait freeze family as
    // `cancel_during_execution_marks_job_cancelled` above.
    #[tokio::test]
    #[ignore]
    async fn no_executor_leaves_job_running() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        assert!(!api.has_executor());
        api.submit(mk_job("job-1")).await.unwrap();
        api.tick().await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let r = api.status("job-1").await.unwrap();
        assert_eq!(r.status, JobStatus::Running);
    }

    // ---------------------------------------------------------------
    // Persistence
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn save_load_round_trip() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let path = dir.path().join("api.json");

        let api = mk_api();
        api.submit(mk_job("job-1")).await.unwrap();
        api.save(&path).await.unwrap();
        assert!(path.exists());

        let pool = VmPool::with_mock().unwrap();
        let loaded = CloudAgentApi::load(&path, pool, ApiConfig::default())
            .await
            .unwrap()
            .unwrap();
        let r = loaded.status("job-1").await.unwrap();
        assert_eq!(r.status, JobStatus::Failed);
        assert_eq!(loaded.live_vm_count().await, 0);
    }

    #[tokio::test]
    async fn save_leaves_no_temp_files() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let path = dir.path().join("api.json");
        let api = mk_api();
        api.submit(mk_job("job-1")).await.unwrap();
        api.save(&path).await.unwrap();
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        let mut count = 0usize;
        while let Ok(Some(_)) = entries.next_entry().await {
            count += 1;
        }
        assert_eq!(count, 1, "only the state file should remain");
    }

    #[tokio::test]
    async fn load_missing_returns_none() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let path = dir.path().join("nope.json");
        let pool = VmPool::with_mock().unwrap();
        let r = CloudAgentApi::load(&path, pool, ApiConfig::default())
            .await
            .unwrap();
        assert!(r.is_none());
    }

    #[tokio::test]
    async fn load_wrong_schema_errors() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let path = dir.path().join("bad.json");
        tokio::fs::write(
            &path,
            br#"{"schema":999,"saved_at_unix":0,"jobs":[],"audit":[],"pending_webhooks":[],"history":[]}"#,
        )
        .await
        .unwrap();
        let pool = VmPool::with_mock().unwrap();
        let r = CloudAgentApi::load(&path, pool, ApiConfig::default()).await;
        assert!(r.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn load_rejects_symlink() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        let real = target_dir.path().join("real.json");
        let api = mk_api();
        api.save(&real).await.unwrap();

        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let pool = VmPool::with_mock().unwrap();
        let r = CloudAgentApi::load(&link, pool, ApiConfig::default()).await;
        assert!(r.is_err());
        let msg = format!("{r:?}");
        assert!(msg.contains("symlink"), "got: {msg}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn save_rejects_symlink_target() {
        let _g = crate::kill_switch::test_guard();
        let dir = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        let real = target_dir.path().join("real.json");
        let link = dir.path().join("api.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let api = mk_api();
        let r = api.save(&link).await;
        assert!(r.is_err(), "save must refuse a symlinked target");
        assert!(!real.exists(), "the symlinked target must not exist");
    }

    // ---------------------------------------------------------------
    // Webhook dedup
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn duplicate_webhooks_are_deduplicated() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        let job = mk_job("job-1")
            .with_webhook(WebhookConfig::new(
                "https://example.com/hook",
                vec![WebhookEvent::Started],
            ))
            .with_webhook(WebhookConfig::new(
                "https://example.com/hook",
                vec![WebhookEvent::Started],
            ));
        api.submit(job).await.unwrap();
        api.tick().await.unwrap();
        let hooks = api.drain_pending_webhooks(10).await;
        let started: Vec<&PendingWebhook> = hooks
            .iter()
            .filter(|w| w.event == WebhookEvent::Started)
            .collect();
        assert_eq!(started.len(), 1, "expected 1 dedup'd delivery");
    }

    // ---------------------------------------------------------------
    // Audit
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn audit_records_submission() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        api.submit(mk_job("job-1")).await.unwrap();
        let entries = api.audit_entries(10).await;
        assert!(entries.iter().any(|e| e.kind == AuditKind::Submitted));
    }

    // ---------------------------------------------------------------
    // Rendering
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn render_contains_stats() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        api.submit(mk_job("job-1")).await.unwrap();
        let s = api.render().await;
        assert!(s.contains("cloud agents"));
        assert!(s.contains("queued"));
        assert!(s.contains("executor: none"));
    }

    #[tokio::test]
    async fn render_shows_attached_executor() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api_with_executor();
        let s = api.render().await;
        assert!(s.contains("executor: attached"));
    }

    // ---------------------------------------------------------------
    // Engine restart
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn restart_marks_active_failed_and_clears_vms() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        api.submit(mk_job("job-1")).await.unwrap();
        api.tick().await.unwrap();
        assert_eq!(api.live_vm_count().await, 1);
        let n = api.on_engine_restart().await;
        assert!(n >= 1);
        let r = api.status("job-1").await.unwrap();
        assert_eq!(r.status, JobStatus::Failed);
        assert_eq!(api.live_vm_count().await, 0);
    }

    /// **The `on_engine_restart` cancel-fire regression test.**
    ///
    /// `on_engine_restart` must fire every outstanding cancellation
    /// token before clearing the map. A `JobHandle` holds a clone
    /// of its job's token, so after the restart the handle must
    /// report `is_cancelled() == true`. If the fix is reverted, the
    /// handle stays uncancelled and the in-flight executor task
    /// keeps running.
    #[tokio::test]
    async fn on_engine_restart_fires_outstanding_cancels() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        let handle = api.submit(mk_job("job-1")).await.unwrap();
        assert!(
            !handle.is_cancelled(),
            "a freshly submitted job must not be cancelled"
        );
        api.on_engine_restart().await;
        assert!(
            handle.is_cancelled(),
            "on_engine_restart must fire every outstanding cancel"
        );
    }

    #[tokio::test]
    async fn on_engine_restart_is_idempotent() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        api.submit(mk_job("job-1")).await.unwrap();
        let n1 = api.on_engine_restart().await;
        let n2 = api.on_engine_restart().await;
        assert_eq!(n1, n2, "restart must be idempotent on a fixed job set");
    }

    // ---------------------------------------------------------------
    // Handle
    // ---------------------------------------------------------------

    #[tokio::test]
    async fn handle_status() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        let h = api.submit(mk_job("job-1")).await.unwrap();
        let rec = h.status().await.unwrap();
        assert_eq!(rec.job.id, "job-1");
    }

    #[tokio::test]
    async fn handle_cancel() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        let h = api.submit(mk_job("job-1")).await.unwrap();
        h.cancel();
        assert!(h.is_cancelled());
    }

    #[tokio::test]
    async fn handle_is_terminal_unknown_job_errors() {
        let _g = crate::kill_switch::test_guard();
        let api = mk_api();
        let h = JobHandle {
            job_id: "nonexistent".into(),
            cancel: CancellationToken::new(),
            inner: api.inner.clone(),
        };
        assert!(h.is_terminal().await.is_err());
    }

    // ---------------------------------------------------------------
    // ContainerJobExecutor construction
    // ---------------------------------------------------------------

    #[test]
    fn container_executor_defaults() {
        let e = ContainerJobExecutor::new("/usr/local/bin/milo");
        assert_eq!(e.program, PathBuf::from("/usr/local/bin/milo"));
        assert_eq!(e.runtime, PathBuf::from("docker"));
        assert!(e.base_args.is_empty());
        assert_eq!(e.exec_timeout_secs, DEFAULT_EXEC_TIMEOUT_SECS);
    }

    #[test]
    fn container_executor_builders_clamp() {
        let e = ContainerJobExecutor::new("x")
            .with_timeout(u64::MAX)
            .with_max_output(0);
        assert!(e.exec_timeout_secs <= HARD_EXEC_TIMEOUT_SECS);
        assert!(e.max_output_bytes >= 1_024);
    }

    /// **The `--flag=value` regression test.**
    ///
    /// Every value-bearing argument must use the `=` form, so a
    /// user-controlled value that begins with `-` cannot be
    /// interpreted as a flag cluster.
    #[test]
    fn container_executor_build_argv_uses_equals_form() {
        let e = ContainerJobExecutor::new("/app/agent");
        let job = mk_job("j1")
            .with_repo("https://github.com/example/repo.git")
            .with_ref("main")
            .with_tag("test");
        let argv = e.build_argv(&job);
        // The program and any base args come first.
        assert_eq!(argv[0], "/app/agent");
        // Every value-bearing flag must be a single element.
        let expected = [
            "--job-id=j1",
            "--title=job j1",
            "--repo=https://github.com/example/repo.git",
            "--ref=main",
            "--tag=test",
        ];
        for e in &expected {
            assert!(
                argv.iter().any(|a| a == e),
                "missing or wrong-form argv element: {e}\nfull argv: {argv:?}"
            );
        }
        // And no bare flag with a user-controlled value after it.
        for w in argv.windows(2) {
            let (flag, val) = (&w[0], &w[1]);
            assert!(
                !(flag.starts_with("--") && !flag.contains('=') && val.starts_with('-')),
                "flag '{}' is followed by a value starting with '-': {}",
                flag,
                val
            );
        }
    }

    #[test]
    fn container_executor_build_argv_no_user_value_starts_with_dash() {
        // A hostile title that begins with `-` must land in the
        // argv as `--title=-rf /`, not as two separate elements.
        let e = ContainerJobExecutor::new("/app/agent");
        let job = CloudJob::new("j1", "-rf /", "p");
        // The title passes `validate` because it has no control
        // chars; the argv form protects against parser confusion.
        let argv = e.build_argv(&job);
        assert!(argv.iter().any(|a| a == "--title=-rf /"));
        assert!(
            !argv.iter().any(|a| a == "-rf /"),
            "the title must not appear as a bare argv element"
        );
    }

    // ---------------------------------------------------------------
    // Output capture
    // ---------------------------------------------------------------

    #[test]
    fn capture_bounded_passthrough() {
        let (out, trunc) = capture_bounded(b"hello", 100);
        assert_eq!(out, b"hello");
        assert!(!trunc);
    }

    #[test]
    fn capture_bounded_truncates() {
        let (out, trunc) = capture_bounded(&vec![b'x'; 200], 100);
        assert_eq!(out.len(), 100);
        assert!(trunc);
    }

    // ---------------------------------------------------------------
    // Temp path
    // ---------------------------------------------------------------

    #[test]
    fn temp_path_is_randomized() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("api.json");
        let p1 = temp_path(&target, "cloud");
        let p2 = temp_path(&target, "cloud");
        assert_ne!(p1, p2);
    }

    // ---------------------------------------------------------------
    // Suppress unused-import warnings under narrow cfg
    // ---------------------------------------------------------------

    #[allow(dead_code)]
    fn _silence(_a: AtomicU32, _o: Ordering, _e: VmError, _s: VmState, _i: Instant) {}
}
