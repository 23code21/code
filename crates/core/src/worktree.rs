// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Worktrees — Phase 1, Tier C.
//
// A worktree is an isolated working directory backed by the same
// `.git` repository. Two worktrees can be checked out on different
// branches simultaneously without interfering with each other. This
// is what makes Milo's speculative execution and isolated repair
// possible.
//
// The manager is the boundary around `git worktree add/remove`. It
// enforces:
//
//   * **Path confinement.** A worktree always lives under
//     `config.parent_dir`. A path that escapes is refused before any
//     subprocess runs.
//
//   * **Parent-directory safety.** The parent directory must not be
//     inside the repository's own worktree. A worktree whose parent
//     is inside the repo would be visible to the parent's own
//     status and could be accidentally committed.
//
//   * **Bounded lifetime.** Every worktree has a TTL. The manager
//     can sweep expired entries. The default is 15 minutes; the hard
//     cap is 24 hours.
//
//   * **Bounded count.** `max_active` worktrees per manager. When
//     the limit is reached, `create` refuses rather than evicting
//     the caller's in-progress work.
//
//   * **Atomic manifest.** The manifest is written via tmp + fsync +
//     rename. A crash leaves the on-disk state consistent.
//
//   * **Deterministic naming.** The directory name is derived from a
//     monotone counter, the branch name (sanitized), and a random
//     64-bit suffix. The same logical worktree always produces the
//     same shape.
//
//   * **Best-effort Drop cleanup.** When `cleanup_on_drop` is set,
//     dropping the manager removes every remaining worktree
//     synchronously. This is a safety net; callers should still
//     call `discard_all` explicitly.
//
// The manager never runs a shell. It invokes `git` with an explicit
// argv, an environment allowlist, and a bounded timeout. The
// subprocess cannot inherit loader-hijack variables, and it cannot
// outlive the manager's TTL by more than the operation timeout.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `parent_dir` must be absolute and must not be inside the repo
//      worktree. This is enforced at construction.
//   6. `create` refuses a branch name that is not a valid git ref,
//      a path that escapes `parent_dir`, or a branch that already
//      has an active worktree.
//   7. `remove` is idempotent: removing an unknown id succeeds.
//   8. `cleanup_expired` only removes worktrees whose TTL has
//      elapsed. `cleanup_orphans` only removes directories that
//      match our naming prefix and are not in the manifest.
//   9. Every subprocess call is bounded by `op_timeout_secs`.
//  10. Every subprocess call uses an environment allowlist.
//  11. `Drop` is best-effort and synchronous. It never blocks on an
//      async runtime.
//  12. The manifest is versioned. A schema mismatch is refused at
//      load.
//  13. The manager is `Send + Sync`. It is safe to share via
//      `Arc<WorktreeManager>`.
//  14. Every bound is a named constant. There are no magic numbers.

/// A short, stable tag for a repository, used to name its manifest.
///
/// The repository root is hashed rather than spelled out: a path can be
/// long, can contain characters a filename may not, and on Windows it
/// differs in case for the same directory.
fn repo_manifest_tag(root: &Path) -> String {
    let digest = Sha256::digest(root.to_string_lossy().as_bytes());
    let mut out = String::with_capacity(16);
    for b in digest.iter().take(8) {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tracing::{debug, warn};

use crate::git::{validate_branch_name, GitRepo};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
const WORKTREE_ID_DOMAIN: &[u8] = b"milo-worktree-id-v1\x00";
const WORKTREE_ID_VERSION: u32 = 1;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum number of active worktrees per manager.
pub const DEFAULT_MAX_ACTIVE: usize = 16;

/// Hard cap on the number of active worktrees.
pub const HARD_MAX_ACTIVE: usize = 128;

/// Maximum bytes of a worktree id.
pub const MAX_ID_BYTES: usize = 128;

/// Maximum bytes of a label.
pub const MAX_LABEL_BYTES: usize = 256;

/// Maximum bytes of a branch name.
pub const MAX_BRANCH_BYTES: usize = 512;

/// Maximum bytes of a base ref.
pub const MAX_BASE_REF_BYTES: usize = 512;

/// Maximum bytes of a path stored in the manifest.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum bytes of a manifest file.
pub const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum bytes of a subprocess stdout capture.
pub const MAX_STDOUT_BYTES: usize = 64 * 1024;

/// Maximum bytes of a subprocess stderr capture.
pub const MAX_STDERR_BYTES: usize = 64 * 1024;

/// Minimum TTL for a worktree, in seconds.
pub const MIN_TTL_SECS: u64 = 30;

/// Default TTL, in seconds (15 minutes).
pub const DEFAULT_TTL_SECS: u64 = 900;

/// Hard cap on TTL, in seconds (24 hours).
pub const HARD_TTL_SECS: u64 = 86_400;

/// Default subprocess timeout, in seconds.
pub const DEFAULT_OP_TIMEOUT_SECS: u64 = 120;

/// Hard cap on subprocess timeout.
pub const HARD_OP_TIMEOUT_SECS: u64 = 900;

/// Prefix used for worktree directory names. The manager only
/// removes directories that start with this prefix during orphan
/// cleanup.
pub const DIR_PREFIX: &str = "milo-wt-";

/// Environment variables passed to the `git` subprocess.
/// Everything else is cleared. This mirrors the allowlist used by
/// `issue_to_pr.rs`.
const KEPT_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LANG",
    "LC_ALL",
    "TZ",
    // Windows: `env_clear()` removes the system and profile paths, and
    // git needs them (`USERPROFILE` stands in for an unset `HOME`; the
    // system directory is used by the CRT and by credential helpers).
    // Same set as `tools.rs` and `lsp.rs`.
    "SYSTEMROOT",
    "WINDIR",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "USERPROFILE",
    "GIT_SSH_COMMAND",
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GIT_ASKPASS",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
];

// ============================================================================
// WORKTREE ID
// ============================================================================

/// A stable, opaque identifier for a worktree. Derived from the
/// sequence number, the branch, and a random 64-bit value.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct WorktreeId(String);

impl WorktreeId {
    fn generate(seq: u64, branch: &str) -> Self {
        let mut bytes = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
        let nonce = u64::from_le_bytes(bytes);

        let mut h = Sha256::new();
        h.update(WORKTREE_ID_DOMAIN);
        h.update(WORKTREE_ID_VERSION.to_le_bytes());
        h.update(seq.to_le_bytes());
        h.update(branch.as_bytes());
        h.update(nonce.to_le_bytes());
        let fp = h.finalize();

        // Format: `wt-<seq>-<12 hex chars>`.
        let short = &fp[..6];
        Self(format!("wt-{seq:06}-{}", hex::encode(short)))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.is_empty() {
            return Err(anyhow!("worktree id is empty"));
        }
        if s.len() > MAX_ID_BYTES {
            return Err(anyhow!("worktree id exceeds {MAX_ID_BYTES} bytes"));
        }
        if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(anyhow!("worktree id contains forbidden characters"));
        }
        if !s.starts_with("wt-") {
            return Err(anyhow!("worktree id must start with 'wt-'"));
        }
        Ok(Self(s.to_string()))
    }
}

impl std::fmt::Display for WorktreeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Debug for WorktreeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WorktreeId({})", self.0)
    }
}

// ============================================================================
// WORKTREE RECORD
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Worktree {
    pub id: WorktreeId,
    /// The absolute path to the worktree directory.
    pub path: String,
    /// The branch checked out in this worktree.
    pub branch: String,
    /// The ref the worktree was branched from, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_ref: Option<String>,
    /// True if the branch was created by this call. False if an
    /// existing branch was checked out.
    pub created_branch: bool,
    /// A short human-readable label.
    #[serde(default)]
    pub label: String,
    /// Unix seconds.
    pub created_at_unix: i64,
    /// Unix seconds. `0` means no expiry.
    pub expires_at_unix: i64,
}

impl Worktree {
    /// Whether this worktree has expired as of `now`.
    pub fn is_expired_at(&self, now: i64) -> bool {
        self.expires_at_unix > 0 && now >= self.expires_at_unix
    }

    pub fn is_expired(&self) -> bool {
        self.is_expired_at(now_unix())
    }

    pub fn remaining_secs(&self) -> u64 {
        if self.expires_at_unix == 0 {
            return u64::MAX;
        }
        let now = now_unix();
        if now >= self.expires_at_unix {
            0
        } else {
            (self.expires_at_unix - now).max(0).cast_unsigned()
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.path.is_empty() {
            return Err(anyhow!("worktree path is empty"));
        }
        if self.path.len() > MAX_PATH_BYTES {
            return Err(anyhow!("worktree path exceeds {MAX_PATH_BYTES} bytes"));
        }
        if !Path::new(&self.path).is_absolute() {
            return Err(anyhow!("worktree path must be absolute: {}", self.path));
        }
        if self.branch.is_empty() {
            return Err(anyhow!("worktree branch is empty"));
        }
        if self.branch.len() > MAX_BRANCH_BYTES {
            return Err(anyhow!("worktree branch exceeds {MAX_BRANCH_BYTES} bytes"));
        }
        if let Some(b) = &self.base_ref {
            if b.len() > MAX_BASE_REF_BYTES {
                return Err(anyhow!(
                    "worktree base_ref exceeds {MAX_BASE_REF_BYTES} bytes"
                ));
            }
        }
        if self.label.len() > MAX_LABEL_BYTES {
            return Err(anyhow!("worktree label exceeds {MAX_LABEL_BYTES} bytes"));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let expires = if self.expires_at_unix == 0 {
            "never".into()
        } else {
            format!("{}", self.expires_at_unix)
        };
        format!(
            "  {} branch={} path={} expires={}{}",
            self.id,
            self.branch,
            self.path,
            expires,
            if self.label.is_empty() {
                String::new()
            } else {
                format!(" label='{}'", self.label)
            },
        )
    }
}

// ============================================================================
// CONFIG
// ============================================================================

#[derive(Debug, Clone)]
pub struct WorktreeConfig {
    /// The parent directory under which worktrees are created. Must
    /// be absolute and must not be inside the repo worktree.
    pub parent_dir: PathBuf,
    /// Default TTL for new worktrees, in seconds.
    pub default_ttl_secs: u64,
    /// Maximum TTL a caller may request.
    pub max_ttl_secs: u64,
    /// Maximum number of active worktrees.
    pub max_active: usize,
    /// When true, `Drop` removes every remaining worktree.
    pub cleanup_on_drop: bool,
    /// Subprocess timeout, in seconds.
    pub op_timeout_secs: u64,
}

impl Default for WorktreeConfig {
    fn default() -> Self {
        Self {
            parent_dir: std::env::temp_dir().join("milo-worktrees"),
            default_ttl_secs: DEFAULT_TTL_SECS,
            max_ttl_secs: HARD_TTL_SECS,
            max_active: DEFAULT_MAX_ACTIVE,
            cleanup_on_drop: true,
            op_timeout_secs: DEFAULT_OP_TIMEOUT_SECS,
        }
    }
}

impl WorktreeConfig {
    pub fn new(parent_dir: impl Into<PathBuf>) -> Self {
        Self {
            parent_dir: parent_dir.into(),
            ..Default::default()
        }
    }

    pub fn with_default_ttl(mut self, secs: u64) -> Self {
        self.default_ttl_secs = secs.clamp(MIN_TTL_SECS, HARD_TTL_SECS);
        self
    }

    pub fn with_max_ttl(mut self, secs: u64) -> Self {
        self.max_ttl_secs = secs.clamp(MIN_TTL_SECS, HARD_TTL_SECS);
        self
    }

    pub fn with_max_active(mut self, n: usize) -> Self {
        self.max_active = n.clamp(1, HARD_MAX_ACTIVE);
        self
    }

    pub fn with_cleanup_on_drop(mut self, on: bool) -> Self {
        self.cleanup_on_drop = on;
        self
    }

    pub fn with_op_timeout(mut self, secs: u64) -> Self {
        self.op_timeout_secs = secs.clamp(1, HARD_OP_TIMEOUT_SECS);
        self
    }

    pub fn validate(&self) -> Result<()> {
        if !self.parent_dir.is_absolute() {
            return Err(anyhow!(
                "parent_dir must be absolute: {}",
                self.parent_dir.display()
            ));
        }
        if self.default_ttl_secs < MIN_TTL_SECS || self.default_ttl_secs > HARD_TTL_SECS {
            return Err(anyhow!(
                "default_ttl_secs out of range [{MIN_TTL_SECS}, {HARD_TTL_SECS}]: {}",
                self.default_ttl_secs
            ));
        }
        if self.max_ttl_secs < MIN_TTL_SECS || self.max_ttl_secs > HARD_TTL_SECS {
            return Err(anyhow!(
                "max_ttl_secs out of range [{MIN_TTL_SECS}, {HARD_TTL_SECS}]: {}",
                self.max_ttl_secs
            ));
        }
        if self.default_ttl_secs > self.max_ttl_secs {
            return Err(anyhow!(
                "default_ttl_secs ({}) exceeds max_ttl_secs ({})",
                self.default_ttl_secs,
                self.max_ttl_secs
            ));
        }
        if self.max_active == 0 || self.max_active > HARD_MAX_ACTIVE {
            return Err(anyhow!(
                "max_active out of range [1, {HARD_MAX_ACTIVE}]: {}",
                self.max_active
            ));
        }
        if self.op_timeout_secs == 0 || self.op_timeout_secs > HARD_OP_TIMEOUT_SECS {
            return Err(anyhow!(
                "op_timeout_secs out of range [1, {HARD_OP_TIMEOUT_SECS}]: {}",
                self.op_timeout_secs
            ));
        }
        Ok(())
    }
}

// ============================================================================
// STATS
// ============================================================================

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeStats {
    pub total: usize,
    pub expired: usize,
    pub active: usize,
    pub max_active: usize,
}

// ============================================================================
// MANIFEST
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedManifest {
    schema: u32,
    next_seq: u64,
    saved_at_unix: i64,
    worktrees: Vec<Worktree>,
}

// ============================================================================
// SUBPROCESS HELPER
// ============================================================================

/// The result of a `git` subprocess call.
struct SubprocessOutput {
    ok: bool,
    stderr: String,
}

/// Run `git <args>` with an explicit argv, an environment allowlist,
/// a bounded timeout, and bounded stdout/stderr capture.
async fn run_git(cwd: &Path, args: &[&str], timeout: Duration) -> Result<SubprocessOutput> {
    let mut cmd = crate::childproc::cmd_async("git");
    cmd.current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Environment allowlist.
    cmd.env_clear();
    for &name in KEPT_ENV {
        if let Ok(v) = std::env::var(name) {
            cmd.env(name, v);
        }
    }
    // Force git to not prompt for credentials. A worktree add /
    // remove must never block on a terminal.
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("GIT_OPTIONAL_LOCKS", "0");

    let output = match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(anyhow!("spawn git: {e}")),
        Err(_) => {
            return Err(anyhow!(
                "git {} timed out after {:?}",
                args.join(" "),
                timeout
            ));
        }
    };

    let stderr = String::from_utf8_lossy(&output.stderr);
    let stderr = truncate_string(stderr.to_string(), MAX_STDERR_BYTES);

    Ok(SubprocessOutput {
        ok: output.status.success(),
        stderr,
    })
}

// ============================================================================
// MANAGER INNER
// ============================================================================

#[derive(Debug)]
struct ManagerInner {
    worktrees: Vec<Worktree>,
    next_seq: u64,
}

// ============================================================================
// WORKTREE MANAGER
// ============================================================================

#[derive(Debug)]
pub struct WorktreeManager {
    repo: GitRepo,
    config: WorktreeConfig,
    inner: Arc<Mutex<ManagerInner>>,
    /// A counter used by `cleanup_orphans` to avoid re-scanning the
    /// same directory too often.
    ///
    /// **Not reachable in production.** `cleanup_orphans` itself has only
    /// test callers (the test module opens at L1287; the calls are at
    /// L1644 and L1659), so orphan cleanup never runs. Stated here
    /// because a counter whose only consumer is a dead function reads as
    /// a wired mechanism otherwise.
    orphan_scan_count: Arc<AtomicU64>,
    /// The path to the manifest file.
    manifest_path: PathBuf,
}

impl WorktreeManager {
    // ------------------------------------------------------------------
    // CONSTRUCTION
    // ------------------------------------------------------------------

    /// Build a new manager for a repository.
    pub async fn new(repo: GitRepo, config: WorktreeConfig) -> Result<Self> {
        config.validate()?;

        // The parent directory must not be inside the repo worktree.
        // A worktree whose parent is inside the repo would be
        // visible to the parent's own status and could be committed.
        if let Some(worktree) = repo.worktree() {
            // P3 — fail-closed resolution: an unresolvable worktree or
            // parent path refuses construction instead of comparing
            // raw strings (a failed canonicalize would compare mixed
            // forms and could miss containment). The tempdir-based tests
            // canonicalize fine, so valid input is unchanged; the
            // vanishing-parent path has no test, because it cannot be
            // provoked portably.
            let wt_canon = worktree
                .canonicalize()
                .with_context(|| format!("resolve repo worktree {}", worktree.display()))?;
            // Resolve the parent dir (it may not exist yet).
            let pd = config.parent_dir.clone();
            let pd_canon = if pd.exists() {
                pd.canonicalize()
                    .with_context(|| format!("resolve parent_dir {}", pd.display()))?
            } else {
                // Lexical resolution of the nearest existing parent.
                lexical_resolve(&pd).with_context(|| {
                    format!("resolve parent_dir {} (no existing ancestor)", pd.display())
                })?
            };
            if pd_canon.starts_with(&wt_canon) {
                return Err(anyhow!(
                    "parent_dir {} must not be inside the repo worktree {}",
                    pd_canon.display(),
                    wt_canon.display(),
                ));
            }
        }

        // Ensure the parent dir exists.
        tokio::fs::create_dir_all(&config.parent_dir)
            .await
            .with_context(|| format!("create {}", config.parent_dir.display()))?;

        // The manifest is PER REPOSITORY.
        //
        // It used to be one file for the whole machine, in the shared
        // parent directory, which contradicted this module's own contract
        // in two ways. `max_active` is documented as a limit "per
        // manager", and a branch name is a repo-local thing:
        // `milo/fix/r` in one repository has nothing to do with
        // `milo/fix/r` in another. With a shared manifest, a branch used
        // in one repository refused the same name in every other one,
        // and the worktree budget of a busy repository was spent by all
        // of them.
        //
        // The parent directory stays shared - the worktrees themselves
        // live there, and a machine-wide directory for them is what
        // makes the cleanup sweep possible. Only the INDEX of them is
        // per repository.
        let manifest_path = config
            .parent_dir
            .join(format!("manifest-{}.json", repo_manifest_tag(repo.root())));

        // Load an existing manifest, if any.
        let inner_state = match tokio::fs::read(&manifest_path).await {
            Ok(bytes) => {
                if bytes.len() as u64 > MAX_MANIFEST_BYTES {
                    return Err(anyhow!(
                        "manifest {} exceeds {MAX_MANIFEST_BYTES} bytes",
                        manifest_path.display()
                    ));
                }
                let persisted: PersistedManifest = serde_json::from_slice(&bytes)
                    .with_context(|| format!("parse manifest {}", manifest_path.display()))?;
                if persisted.schema != SCHEMA_VERSION {
                    return Err(anyhow!(
                        "manifest schema mismatch: got {}, expected {}",
                        persisted.schema,
                        SCHEMA_VERSION
                    ));
                }
                for w in &persisted.worktrees {
                    w.validate()?;
                }
                ManagerInner {
                    worktrees: persisted.worktrees,
                    next_seq: persisted.next_seq.max(1),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => ManagerInner {
                worktrees: Vec::new(),
                next_seq: 1,
            },
            Err(e) => {
                return Err(anyhow!("read manifest {}: {e}", manifest_path.display()));
            }
        };

        Ok(Self {
            repo,
            config,
            inner: Arc::new(Mutex::new(inner_state)),
            orphan_scan_count: Arc::new(AtomicU64::new(0)),
            manifest_path,
        })
    }

    /// Open the repository at `root` and build a manager.
    pub async fn open(root: &Path, config: WorktreeConfig) -> Result<Self> {
        let repo = GitRepo::open(root)?
            .ok_or_else(|| anyhow!("no git repository at {}", root.display()))?;
        Self::new(repo, config).await
    }

    // ------------------------------------------------------------------
    // ACCESSORS
    // ------------------------------------------------------------------

    pub fn repo(&self) -> &GitRepo {
        &self.repo
    }

    pub fn config(&self) -> &WorktreeConfig {
        &self.config
    }

    pub fn parent_dir(&self) -> &Path {
        &self.config.parent_dir
    }

    pub async fn len(&self) -> usize {
        self.inner.lock().await.worktrees.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.inner.lock().await.worktrees.is_empty()
    }

    pub async fn list(&self) -> Vec<Worktree> {
        let g = self.inner.lock().await;
        let mut out = g.worktrees.clone();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    pub async fn get(&self, id: &str) -> Option<Worktree> {
        let g = self.inner.lock().await;
        g.worktrees.iter().find(|w| w.id.as_str() == id).cloned()
    }

    pub async fn stats(&self) -> WorktreeStats {
        let now = now_unix();
        let g = self.inner.lock().await;
        let total = g.worktrees.len();
        let expired = g.worktrees.iter().filter(|w| w.is_expired_at(now)).count();
        WorktreeStats {
            total,
            expired,
            active: total.saturating_sub(expired),
            max_active: self.config.max_active,
        }
    }

    // ------------------------------------------------------------------
    // CREATE
    // ------------------------------------------------------------------

    /// Create a new worktree.
    ///
    /// * `branch` — the branch to check out. Must be a valid git ref
    ///   name.
    /// * `base_ref` — the ref to branch from. When `create_branch` is
    ///   true and this is `None`, defaults to `HEAD`.
    /// * `create_branch` — when true, `git worktree add -b` is used.
    ///   When false, the branch must already exist.
    /// * `ttl_secs` — optional TTL. `None` uses the config's default.
    /// * `label` — a short human-readable label.
    pub async fn create(
        &self,
        branch: &str,
        base_ref: Option<&str>,
        create_branch: bool,
        ttl_secs: Option<u64>,
        label: impl Into<String>,
    ) -> Result<Worktree> {
        // Validate inputs.
        validate_branch_name(branch)?;
        if branch.len() > MAX_BRANCH_BYTES {
            return Err(anyhow!("branch exceeds {MAX_BRANCH_BYTES} bytes"));
        }
        if let Some(b) = base_ref {
            if b.len() > MAX_BASE_REF_BYTES {
                return Err(anyhow!("base_ref exceeds {MAX_BASE_REF_BYTES} bytes"));
            }
            if b.chars().any(char::is_control) {
                return Err(anyhow!("base_ref contains control characters"));
            }
        }
        let label = truncate_string(label.into(), MAX_LABEL_BYTES);
        let ttl = ttl_secs
            .unwrap_or(self.config.default_ttl_secs)
            .clamp(MIN_TTL_SECS, self.config.max_ttl_secs);
        let now = now_unix();

        // Reserve the sequence number under the lock.
        let (seq, id) = {
            let mut g = self.inner.lock().await;

            // Capacity check.
            if g.worktrees.len() >= self.config.max_active {
                return Err(anyhow!(
                    "worktree manager is at capacity ({} active)",
                    self.config.max_active
                ));
            }

            // Branch uniqueness.
            if g.worktrees.iter().any(|w| w.branch == branch) {
                return Err(anyhow!(
                    "a worktree is already checked out on branch '{branch}'"
                ));
            }

            let seq = g.next_seq;
            g.next_seq = g.next_seq.saturating_add(1);
            let id = WorktreeId::generate(seq, branch);
            (seq, id)
        };
        let _ = seq;

        // Compute the path.
        let dirname = format!("{DIR_PREFIX}{}", id.as_str());
        let path = self.config.parent_dir.join(&dirname);
        validate_confined_path(&path, &self.config.parent_dir)?;

        // Ensure the path does not already exist.
        if path.exists() {
            return Err(anyhow!("worktree path already exists: {}", path.display()));
        }

        // Determine the base ref.
        let base = if create_branch {
            base_ref.unwrap_or("HEAD").to_string()
        } else {
            // For an existing branch, the base ref is not needed.
            String::new()
        };

        // Build the argv.
        let path_str = path
            .to_str()
            .ok_or_else(|| anyhow!("worktree path is not valid UTF-8"))?;
        let mut args: Vec<&str> = vec!["worktree", "add"];
        if create_branch {
            args.push("-b");
            args.push(branch);
            args.push(path_str);
            args.push(&base);
        } else {
            args.push(path_str);
            args.push(branch);
        }

        debug!("worktree: git {}", args.join(" "));
        let timeout = Duration::from_secs(self.config.op_timeout_secs);
        let out = run_git(self.repo.root(), &args, timeout).await?;
        if !out.ok {
            // Best-effort cleanup of a half-created directory.
            let _ = tokio::fs::remove_dir_all(&path).await;
            return Err(anyhow!(
                "git worktree add failed: {}",
                first_line(&out.stderr)
            ));
        }

        let record = Worktree {
            id,
            path: path.to_string_lossy().to_string(),
            branch: branch.to_string(),
            base_ref: if create_branch { Some(base) } else { None },
            created_branch: create_branch,
            label,
            created_at_unix: now,
            expires_at_unix: now.saturating_add(ttl.cast_signed()),
        };
        record.validate()?;

        // Add to the in-memory state and persist.
        {
            let mut g = self.inner.lock().await;
            g.worktrees.push(record.clone());
        }
        if let Err(e) = self.save_manifest().await {
            // Roll back the on-disk worktree.
            warn!("manifest save failed: {e:#}; rolling back worktree");
            let _ = self.remove_inner(&record, true).await;
            {
                let mut g = self.inner.lock().await;
                g.worktrees.retain(|w| w.id != record.id);
            }
            return Err(anyhow!("manifest save: {e:#}"));
        }

        Ok(record)
    }

    // ------------------------------------------------------------------
    // REMOVE
    // ------------------------------------------------------------------

    /// Remove a worktree by id.
    ///
    /// Idempotent: removing an unknown id succeeds.
    pub async fn remove(&self, id: &str, force: bool) -> Result<()> {
        let record = {
            let g = self.inner.lock().await;
            g.worktrees.iter().find(|w| w.id.as_str() == id).cloned()
        };
        let Some(record) = record else {
            return Ok(());
        };

        self.remove_inner(&record, force).await?;

        {
            let mut g = self.inner.lock().await;
            g.worktrees.retain(|w| w.id != record.id);
        }
        self.save_manifest().await?;
        Ok(())
    }

    async fn remove_inner(&self, record: &Worktree, force: bool) -> Result<()> {
        let path = PathBuf::from(&record.path);
        // BUGFIX: the manifest path is attacker-influenced (hand-edited
        // manifest.json). Confine every removal below to the manager's
        // parent dir before touching disk or spawning git — a tampered
        // path must fail closed, never `remove_dir_all` / `git worktree
        // remove --force` an arbitrary path. The confinement itself is
        // covered by `validate_confined_path_rejects_traversal` and
        // `validate_confined_path_rejects_foreign`.
        validate_confined_path(&path, &self.config.parent_dir)?;
        if !path.exists() {
            // Nothing to remove from disk. We still tell git so the
            // admin entry is pruned.
            let timeout = Duration::from_secs(self.config.op_timeout_secs);
            let _ = run_git(self.repo.root(), &["worktree", "prune"], timeout).await;
            return Ok(());
        }

        let Some(path_str) = path.to_str() else {
            // Non-UTF-8 path: `git worktree remove` cannot name it,
            // so git's own safety checks (dirty/locked refusal
            // without --force) cannot run. Fail closed unless the
            // caller explicitly accepted data loss with force.
            if !force {
                return Err(anyhow!(
                        "worktree path is not valid UTF-8; refusing non-force removal without git's safety checks"
                    ));
            }
            // Best-effort filesystem remove under explicit force.
            let _ = tokio::fs::remove_dir_all(&path).await;
            return Ok(());
        };

        let mut args: Vec<&str> = vec!["worktree", "remove"];
        if force {
            args.push("--force");
        }
        args.push(path_str);

        let timeout = Duration::from_secs(self.config.op_timeout_secs);
        let out = run_git(self.repo.root(), &args, timeout).await?;
        if !out.ok {
            warn!(
                "git worktree remove failed for {}: {}",
                record.id,
                first_line(&out.stderr)
            );
            // Best-effort: if force was requested, try a direct
            // filesystem removal and then prune.
            if force {
                let _ = tokio::fs::remove_dir_all(&path).await;
                let _ = run_git(self.repo.root(), &["worktree", "prune"], timeout).await;
            } else {
                return Err(anyhow!(
                    "git worktree remove failed: {}",
                    first_line(&out.stderr)
                ));
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // CLEANUP
    // ------------------------------------------------------------------

    /// Remove every worktree whose TTL has elapsed.
    pub async fn cleanup_expired(&self) -> Result<usize> {
        let now = now_unix();
        let expired: Vec<Worktree> = {
            let g = self.inner.lock().await;
            g.worktrees
                .iter()
                .filter(|w| w.is_expired_at(now))
                .cloned()
                .collect()
        };
        let mut removed = 0usize;
        for w in expired {
            // Force remove: an expired worktree may have uncommitted
            // changes. The caller asked for a TTL; honour it.
            match self.remove_inner(&w, true).await {
                Ok(()) => removed = removed.saturating_add(1),
                Err(e) => {
                    warn!("cleanup_expired: remove {} failed: {e:#}", w.id);
                }
            }
        }
        if removed > 0 {
            {
                let mut g = self.inner.lock().await;
                g.worktrees.retain(|w| !w.is_expired_at(now));
            }
            self.save_manifest().await?;
        }
        Ok(removed)
    }

    /// Remove directories under `parent_dir` that match our naming
    /// prefix but are not tracked in the manifest.
    ///
    /// This handles the case where the manifest was lost or the
    /// process crashed mid-creation. It never touches directories
    /// that do not match our prefix.
    pub async fn cleanup_orphans(&self) -> Result<usize> {
        let parent = self.config.parent_dir.clone();
        let tracked: std::collections::BTreeSet<String> = {
            let g = self.inner.lock().await;
            g.worktrees.iter().map(|w| w.path.clone()).collect()
        };

        let Ok(entries) = tokio::fs::read_dir(&parent).await else {
            return Ok(0);
        };
        let mut rd = entries;
        let mut removed = 0usize;
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with(DIR_PREFIX) {
                continue;
            }
            let full = entry.path();
            let full_str = full.to_string_lossy().to_string();
            if tracked.contains(&full_str) {
                continue;
            }
            // Also handle a lexical mismatch (e.g. trailing slash).
            if tracked
                .iter()
                .any(|t| Path::new(t).canonicalize().ok() == full.canonicalize().ok())
            {
                continue;
            }
            // Best-effort remove.
            let timeout = Duration::from_secs(self.config.op_timeout_secs);
            let Some(path_str) = full.to_str() else {
                continue;
            };
            let out = run_git(
                self.repo.root(),
                &["worktree", "remove", "--force", path_str],
                timeout,
            )
            .await;
            if out.map(|o| o.ok).unwrap_or(false) {
                removed = removed.saturating_add(1);
            } else {
                // Fall back to filesystem removal.
                if tokio::fs::remove_dir_all(&full).await.is_ok() {
                    removed = removed.saturating_add(1);
                }
            }
        }
        if removed > 0 {
            // Prune git's admin entries.
            let timeout = Duration::from_secs(self.config.op_timeout_secs);
            let _ = run_git(self.repo.root(), &["worktree", "prune"], timeout).await;
        }
        self.orphan_scan_count.fetch_add(1, Ordering::Relaxed);
        Ok(removed)
    }

    /// Remove every worktree managed by this manager.
    pub async fn discard_all(&self) -> Result<usize> {
        let all: Vec<Worktree> = {
            let g = self.inner.lock().await;
            g.worktrees.clone()
        };
        let mut removed = 0usize;
        for w in all {
            match self.remove_inner(&w, true).await {
                Ok(()) => removed = removed.saturating_add(1),
                Err(e) => {
                    warn!("discard_all: remove {} failed: {e:#}", w.id);
                }
            }
        }
        {
            let mut g = self.inner.lock().await;
            g.worktrees.clear();
        }
        let _ = self.save_manifest().await;
        Ok(removed)
    }

    // ------------------------------------------------------------------
    // RENDER
    // ------------------------------------------------------------------

    pub async fn render(&self) -> String {
        let g = self.inner.lock().await;
        let now = now_unix();
        let mut out = String::with_capacity(512);
        out.push_str(&format!(
            "worktree manager: {} of {} active\n",
            g.worktrees.len(),
            self.config.max_active,
        ));
        out.push_str(&format!("  parent: {}\n", self.config.parent_dir.display()));
        for w in g.worktrees.iter().take(32) {
            let exp = if w.expires_at_unix == 0 {
                "never".into()
            } else if w.is_expired_at(now) {
                "EXPIRED".into()
            } else {
                format!("{}s", w.remaining_secs())
            };
            out.push_str(&format!(
                "  {} branch={} remaining={}\n",
                w.id, w.branch, exp
            ));
        }
        if g.worktrees.len() > 32 {
            out.push_str(&format!("  …[{} more]\n", g.worktrees.len() - 32));
        }
        out
    }

    // ------------------------------------------------------------------
    // PERSISTENCE (private)
    // ------------------------------------------------------------------

    async fn save_manifest(&self) -> Result<()> {
        let snapshot = {
            let g = self.inner.lock().await;
            PersistedManifest {
                schema: SCHEMA_VERSION,
                next_seq: g.next_seq,
                saved_at_unix: now_unix(),
                worktrees: g.worktrees.clone(),
            }
        };
        let bytes = serde_json::to_vec_pretty(&snapshot).context("serialize worktree manifest")?;
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(anyhow!("manifest would exceed {MAX_MANIFEST_BYTES} bytes"));
        }
        write_atomic(&self.manifest_path, &bytes).await
    }
}

// ============================================================================
// DROP
// ============================================================================

impl Drop for WorktreeManager {
    fn drop(&mut self) {
        if !self.config.cleanup_on_drop {
            return;
        }
        // Synchronous best-effort cleanup. We read the manifest
        // (which we just wrote on the last successful operation)
        // and run `git worktree remove --force` for each entry.
        //
        // This is deliberately synchronous: an async Drop would
        // require a runtime, and the runtime may already be shutting
        // down when the manager is dropped.
        let Ok(bytes) = std::fs::read(&self.manifest_path) else {
            return;
        };
        let Ok(persisted): Result<PersistedManifest, _> = serde_json::from_slice(&bytes) else {
            return;
        };
        if persisted.worktrees.is_empty() {
            return;
        }
        let timeout = Duration::from_secs(10);
        for w in &persisted.worktrees {
            // BUGFIX: confine Drop cleanup to the manager's parent dir.
            // A tampered manifest must never drive `git worktree remove
            // --force` against an arbitrary path. Same validator, same tests
            // as the removal path above.
            let p = Path::new(&w.path);
            if validate_confined_path(p, &self.config.parent_dir).is_err() {
                continue;
            }
            if !p.exists() {
                continue;
            }
            // Spawn git synchronously. `wait_timeout` is not
            // available in std; we accept a bounded risk of a hung
            // child on a pathological system.
            let mut cmd = crate::childproc::cmd("git");
            cmd.current_dir(self.repo.root())
                .args(["worktree", "remove", "--force", &w.path])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            cmd.env_clear();
            for &name in KEPT_ENV {
                if let Ok(v) = std::env::var(name) {
                    cmd.env(name, v);
                }
            }
            cmd.env("GIT_TERMINAL_PROMPT", "0");
            // `wait_bounded` enforces the deadline. The previous code wrote
            // `let _ = timeout;` — a literal no-op — and then called a bare
            // `wait()`, so a hung `git worktree remove` blocked shutdown
            // forever. The comment claiming "bounded by the OS in practice"
            // was false: neither Windows nor POSIX bounds a child's lifetime.
            if let Ok(mut child) = cmd.spawn() {
                wait_bounded(&mut child, timeout);
            }
        }
        // Prune git's admin entries.
        let mut prune = crate::childproc::cmd("git");
        prune
            .current_dir(self.repo.root())
            .args(["worktree", "prune"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Same environment allowlist as the remove call above. `prune` is
        // still a git process: inheriting the parent environment would let
        // `GIT_CONFIG_*`, `GIT_DIR` or a loader-hijack variable change what
        // it does. The module contract says every subprocess call uses the
        // allowlist; this one did not.
        prune.env_clear();
        for &name in KEPT_ENV {
            if let Ok(v) = std::env::var(name) {
                prune.env(name, v);
            }
        }
        prune.env("GIT_TERMINAL_PROMPT", "0");
        if let Ok(mut child) = prune.spawn() {
            wait_bounded(&mut child, timeout);
        }
    }
}

// ============================================================================
// HELPERS
// ============================================================================

/// Wait for `child` at most `limit`, then kill and reap it.
///
/// `Drop` is synchronous by design (an async `Drop` would need a runtime that
/// may already be shutting down), so the async `run_git` timeout helper is not
/// usable here, and `std` has no `wait_timeout`. Polling `try_wait` is the
/// dependency-free equivalent.
///
/// Returns `true` when the child exited on its own, `false` when it had to be
/// killed or could not be observed.
fn wait_bounded(child: &mut std::process::Child, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {}
            Err(_) => return false,
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            // Reap. On unix an unreaped killed child stays a zombie; on
            // Windows this closes the process handle.
            let _ = child.wait();
            return false;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Validate that `path` is inside `parent`.
fn validate_confined_path(path: &Path, parent: &Path) -> Result<()> {
    if path == parent {
        return Err(anyhow!("path equals parent"));
    }
    // BUGFIX: NUL/control characters have no legitimate use in a managed
    // worktree path (manifest is attacker-influenced). Reject before any
    // disk or git operation. Covered by
    // `validate_confined_path_rejects_control_characters`.
    // (`to_string_lossy` preserves ASCII controls exactly; non-UTF8
    // sequences become U+FFFD, never an ASCII control.)
    if path
        .to_string_lossy()
        .bytes()
        .any(|b| b == 0 || b.is_ascii_control())
    {
        return Err(anyhow!(
            "path contains NUL/control character: {}",
            path.display()
        ));
    }
    // Lexical check: every component of the parent prefix must
    // match, and the path must not contain a `..`.
    for comp in path.components() {
        if comp == Component::ParentDir {
            return Err(anyhow!("path contains '..': {}", path.display()));
        }
    }
    if !path.starts_with(parent) {
        return Err(anyhow!(
            "path {} is not under {}",
            path.display(),
            parent.display()
        ));
    }
    Ok(())
}

/// Lexically resolve a path that may not exist yet, using the
/// nearest existing ancestor for canonicalization.
fn lexical_resolve(path: &Path) -> Option<PathBuf> {
    let mut p = path.to_path_buf();
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if p.exists() {
            let mut base = p.canonicalize().ok()?;
            for s in suffix.iter().rev() {
                base.push(s);
            }
            return Some(base);
        }
        {
            let name = p.file_name()?;
            suffix.push(name.to_os_string());
            if !p.pop() {
                return None;
            }
        }
    }
}

/// Atomic write — delegates to the canonical implementation.
///
/// This was the weakest copy of the family: `File::create` on a
/// predictable temp path (which follows a pre-planted symlink,
/// CWE-377 / CWE-59), a hardcoded `with_extension("json.tmp")` that maps
/// `foo` and `foo.txt` to the same temp name, no symlink refusal on the
/// destination, and no parent-directory fsync.
///
/// Behaviour change, stated plainly: a write that previously succeeded
/// THROUGH a symlink now fails. The refusal is covered by
/// `checkpoint::tests::write_atomic_refuses_symlink_target`.
async fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::checkpoint::write_atomic(path, bytes).await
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

fn first_line(s: &str) -> String {
    s.lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.trim().to_string())
        .unwrap_or_else(|| "(no message)".to_string())
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(1)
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

    // ------------------------------------------------------------------
    // Fixture
    // ------------------------------------------------------------------

    fn init_repo(dir: &Path) {
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .arg("init")
            .output();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["config", "user.email", "test@example.com"])
            .output();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["config", "user.name", "Test"])
            .output();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["config", "commit.gpgsign", "false"])
            .output();
        std::fs::write(dir.join("README.md"), "hello\n").unwrap();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["add", "."])
            .output();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(["commit", "-m", "initial"])
            .output();
    }

    async fn mk_manager(repo_dir: &Path, parent: &Path) -> WorktreeManager {
        let config = WorktreeConfig::new(parent)
            .with_max_active(8)
            .with_cleanup_on_drop(false);
        WorktreeManager::open(repo_dir, config).await.unwrap()
    }

    // ------------------------------------------------------------------
    // WorktreeId
    // ------------------------------------------------------------------

    #[test]
    fn id_generation_is_unique() {
        let a = WorktreeId::generate(1, "main");
        let b = WorktreeId::generate(1, "main");
        assert_ne!(a, b);
    }

    #[test]
    fn id_starts_with_wt() {
        let id = WorktreeId::generate(1, "main");
        assert!(id.as_str().starts_with("wt-"));
    }

    #[test]
    fn id_parse_round_trip() {
        let id = WorktreeId::generate(1, "main");
        let parsed = WorktreeId::parse(id.as_str()).unwrap();
        assert_eq!(parsed, id);
    }

    #[test]
    fn id_parse_rejects_bad() {
        assert!(WorktreeId::parse("").is_err());
        assert!(WorktreeId::parse("not-a-wt").is_err());
        assert!(WorktreeId::parse("wt-1 a").is_err());
    }

    // ------------------------------------------------------------------
    // Config
    // ------------------------------------------------------------------

    #[test]
    fn config_default_valid() {
        assert!(WorktreeConfig::default().validate().is_ok());
    }

    #[test]
    fn config_rejects_relative_parent() {
        let mut c = WorktreeConfig::default();
        c.parent_dir = PathBuf::from("relative/dir");
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_rejects_zero_max_active() {
        let mut c = WorktreeConfig::default();
        c.max_active = 0;
        assert!(c.validate().is_err());
    }

    #[test]
    fn config_builder_clamps() {
        let c = WorktreeConfig::new("/tmp/x")
            .with_max_active(usize::MAX)
            .with_op_timeout(u64::MAX);
        assert_eq!(c.max_active, HARD_MAX_ACTIVE);
        assert_eq!(c.op_timeout_secs, HARD_OP_TIMEOUT_SECS);
    }

    // ------------------------------------------------------------------
    // Worktree record
    // ------------------------------------------------------------------

    #[test]
    fn worktree_validate_ok() {
        // Portable absolute path: `/tmp/wt` is absolute on Unix but
        // root-relative (not absolute) on Windows, which fails
        // validation there for no reason related to the worktree.
        let abs = std::env::temp_dir().join("wt");
        let w = Worktree {
            id: WorktreeId::generate(1, "main"),
            path: abs.to_string_lossy().into_owned(),
            branch: "main".into(),
            base_ref: None,
            created_branch: false,
            label: String::new(),
            created_at_unix: 1,
            expires_at_unix: 100,
        };
        assert!(w.validate().is_ok());
    }

    #[test]
    fn worktree_rejects_relative_path() {
        let w = Worktree {
            id: WorktreeId::generate(1, "main"),
            path: "relative".into(),
            branch: "main".into(),
            base_ref: None,
            created_branch: false,
            label: String::new(),
            created_at_unix: 1,
            expires_at_unix: 100,
        };
        assert!(w.validate().is_err());
    }

    #[test]
    fn worktree_expiry() {
        let w = Worktree {
            id: WorktreeId::generate(1, "main"),
            path: "/tmp/wt".into(),
            branch: "main".into(),
            base_ref: None,
            created_branch: false,
            label: String::new(),
            created_at_unix: 100,
            expires_at_unix: 200,
        };
        assert!(!w.is_expired_at(100));
        assert!(!w.is_expired_at(199));
        assert!(w.is_expired_at(200));
    }

    #[test]
    fn worktree_never_expires() {
        let w = Worktree {
            id: WorktreeId::generate(1, "main"),
            path: "/tmp/wt".into(),
            branch: "main".into(),
            base_ref: None,
            created_branch: false,
            label: String::new(),
            created_at_unix: 100,
            expires_at_unix: 0,
        };
        assert!(!w.is_expired_at(i64::MAX));
        assert_eq!(w.remaining_secs(), u64::MAX);
    }

    // ------------------------------------------------------------------
    // Manager construction
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn manager_opens() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;
        assert!(m.is_empty().await);
    }

    #[tokio::test]
    async fn manager_rejects_parent_inside_repo() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let config = WorktreeConfig::new(dir.path().join("nested"));
        let r = WorktreeManager::open(dir.path(), config).await;
        assert!(r.is_err());
    }

    // ------------------------------------------------------------------
    // Create / list / get
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn create_new_branch_worktree() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;

        let w = m.create("feature", None, true, None, "test").await.unwrap();
        assert_eq!(w.branch, "feature");
        assert!(w.created_branch);
        assert!(Path::new(&w.path).exists());
        assert_eq!(m.len().await, 1);
    }

    #[tokio::test]
    async fn create_existing_branch_worktree() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        // Create the branch first via the CLI.
        let _ = crate::childproc::cmd("git")
            .current_dir(dir.path())
            .args(["branch", "existing"])
            .output();
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;

        let w = m
            .create("existing", None, false, None, "test")
            .await
            .unwrap();
        assert_eq!(w.branch, "existing");
        assert!(!w.created_branch);
    }

    #[tokio::test]
    async fn create_rejects_bad_branch() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;
        assert!(m.create("", None, true, None, "").await.is_err());
        assert!(m.create("bad name", None, true, None, "").await.is_err());
        assert!(m.create("-bad", None, true, None, "").await.is_err());
    }

    #[tokio::test]
    async fn create_rejects_duplicate_branch() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;
        m.create("feat", None, true, None, "").await.unwrap();
        assert!(m.create("feat", None, true, None, "").await.is_err());
    }

    #[tokio::test]
    async fn create_respects_capacity() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let config = WorktreeConfig::new(parent.path())
            .with_max_active(2)
            .with_cleanup_on_drop(false);
        let m = WorktreeManager::open(dir.path(), config).await.unwrap();

        m.create("a", None, true, None, "").await.unwrap();
        m.create("b", None, true, None, "").await.unwrap();
        assert!(m.create("c", None, true, None, "").await.is_err());
    }

    #[tokio::test]
    async fn list_and_get() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;
        let w1 = m.create("a", None, true, None, "").await.unwrap();
        let w2 = m.create("b", None, true, None, "").await.unwrap();
        let list = m.list().await;
        assert_eq!(list.len(), 2);
        assert!(m.get(w1.id.as_str()).await.is_some());
        assert!(m.get(w2.id.as_str()).await.is_some());
        assert!(m.get("nope").await.is_none());
    }

    // ------------------------------------------------------------------
    // Remove
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn remove_deletes_directory() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;
        let w = m.create("a", None, true, None, "").await.unwrap();
        assert!(Path::new(&w.path).exists());
        m.remove(w.id.as_str(), true).await.unwrap();
        assert!(!Path::new(&w.path).exists());
        assert!(m.is_empty().await);
    }

    #[tokio::test]
    async fn remove_unknown_is_idempotent() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;
        assert!(m.remove("wt-000000-aaaaaa", true).await.is_ok());
    }

    // ------------------------------------------------------------------
    // Cleanup
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn cleanup_expired_removes_ttl_worktrees() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;

        // Create a worktree with a very short TTL.
        let w = m
            .create("a", None, true, Some(MIN_TTL_SECS), "")
            .await
            .unwrap();

        // Manually rewind the created_at and expires_at to simulate
        // time passing.
        {
            let mut g = m.inner.lock().await;
            for x in g.worktrees.iter_mut() {
                if x.id == w.id {
                    x.expires_at_unix = 1;
                }
            }
        }

        let removed = m.cleanup_expired().await.unwrap();
        assert_eq!(removed, 1);
        assert!(m.is_empty().await);
    }

    #[tokio::test]
    async fn cleanup_orphans_removes_untracked_dirs() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;

        // Create an orphan directory that looks like one of ours.
        let orphan = parent.path().join(format!("{DIR_PREFIX}orphan"));
        std::fs::create_dir_all(&orphan).unwrap();

        let removed = m.cleanup_orphans().await.unwrap();
        assert_eq!(removed, 1);
        assert!(!orphan.exists());
    }

    #[tokio::test]
    async fn cleanup_orphans_leaves_foreign_dirs() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;

        let foreign = parent.path().join("other-dir");
        std::fs::create_dir_all(&foreign).unwrap();

        let _ = m.cleanup_orphans().await.unwrap();
        assert!(foreign.exists());
    }

    #[tokio::test]
    async fn discard_all_removes_everything() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;
        m.create("a", None, true, None, "").await.unwrap();
        m.create("b", None, true, None, "").await.unwrap();
        m.create("c", None, true, None, "").await.unwrap();

        let n = m.discard_all().await.unwrap();
        assert_eq!(n, 3);
        assert!(m.is_empty().await);
    }

    // ------------------------------------------------------------------
    // Stats / render
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn stats_reports_correctly() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;
        m.create("a", None, true, None, "").await.unwrap();
        m.create("b", None, true, None, "").await.unwrap();
        let s = m.stats().await;
        assert_eq!(s.total, 2);
        assert_eq!(s.active, 2);
        assert_eq!(s.expired, 0);
    }

    #[tokio::test]
    async fn render_contains_state() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let m = mk_manager(dir.path(), parent.path()).await;
        m.create("a", None, true, None, "test").await.unwrap();
        let s = m.render().await;
        assert!(s.contains("worktree manager"));
    }

    // ------------------------------------------------------------------
    // Persistence
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn manifest_persists_across_reopen() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let parent = tempdir().unwrap();
        let id;
        {
            let m = mk_manager(dir.path(), parent.path()).await;
            let w = m.create("a", None, true, None, "").await.unwrap();
            id = w.id.clone();
        }
        // Reopen.
        let m2 = mk_manager(dir.path(), parent.path()).await;
        assert_eq!(m2.len().await, 1);
        assert!(m2.get(id.as_str()).await.is_some());
        // Clean up.
        let _ = m2.discard_all().await;
    }

    // ------------------------------------------------------------------
    // Confinement
    // ------------------------------------------------------------------

    #[test]
    fn validate_confined_path_rejects_traversal() {
        let parent = Path::new("/tmp/parent");
        assert!(validate_confined_path(Path::new("/tmp/parent/../other"), parent).is_err());
    }

    #[test]
    fn validate_confined_path_accepts_child() {
        let parent = Path::new("/tmp/parent");
        assert!(validate_confined_path(Path::new("/tmp/parent/child"), parent).is_ok());
    }

    #[test]
    fn validate_confined_path_rejects_foreign() {
        let parent = Path::new("/tmp/parent");
        assert!(validate_confined_path(Path::new("/tmp/other"), parent).is_err());
    }

    #[test]
    fn validate_confined_path_rejects_control_characters() {
        // A managed worktree path never contains a NUL or a control
        // character: the manifest is attacker-influenced, and the path
        // is handed to `git worktree remove --force`.
        let parent = Path::new("/tmp/parent");
        assert!(validate_confined_path(Path::new("/tmp/parent/a\0b"), parent).is_err());
        assert!(validate_confined_path(Path::new("/tmp/parent/a\nb"), parent).is_err());
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    #[test]
    fn first_line_returns_content() {
        assert_eq!(first_line("hello\nworld"), "hello");
        assert_eq!(first_line("\n\nhello"), "hello");
        assert_eq!(first_line(""), "(no message)");
    }

    #[test]
    fn truncate_string_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn worktree_serde_round_trip() {
        let w = Worktree {
            id: WorktreeId::generate(1, "main"),
            path: "/tmp/wt".into(),
            branch: "main".into(),
            base_ref: Some("HEAD".into()),
            created_branch: true,
            label: "test".into(),
            created_at_unix: 1,
            expires_at_unix: 100,
        };
        let j = serde_json::to_string(&w).unwrap();
        let back: Worktree = serde_json::from_str(&j).unwrap();
        assert_eq!(back.id, w.id);
        assert_eq!(back.base_ref, w.base_ref);
    }

    #[test]
    fn worktree_denies_unknown_fields() {
        let j = r#"{"id":"wt-1-x","path":"/tmp/wt","branch":"main","base_ref":null,"created_branch":false,"label":"","created_at_unix":0,"expires_at_unix":0,"surprise":true}"#;
        assert!(serde_json::from_str::<Worktree>(j).is_err());
    }

    #[test]
    fn stats_serde_round_trip() {
        let s = WorktreeStats {
            total: 1,
            expired: 0,
            active: 1,
            max_active: 8,
        };
        let j = serde_json::to_string(&s).unwrap();
        let back: WorktreeStats = serde_json::from_str(&j).unwrap();
        assert_eq!(back.max_active, s.max_active);
    }

    /// `wait_bounded` must actually enforce its deadline.
    ///
    /// Regression for the `let _ = timeout;` no-op: the old code waited
    /// forever. The child is a real 30-second process, so this fails by
    /// timing out the test (not by passing vacuously) if the deadline is
    /// ignored.
    #[test]
    fn wait_bounded_kills_a_child_that_outlives_its_deadline() {
        #[cfg(windows)]
        let mut child = crate::childproc::cmd("cmd")
            .args(["/c", "ping", "-n", "30", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ping");
        #[cfg(unix)]
        let mut child = crate::childproc::cmd("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep");

        let started = Instant::now();
        let finished = wait_bounded(&mut child, Duration::from_millis(250));
        let elapsed = started.elapsed();

        assert!(!finished, "a 30 s child cannot finish inside 250 ms");
        assert!(
            elapsed < Duration::from_secs(5),
            "wait_bounded must enforce the deadline; took {elapsed:?}"
        );
        assert!(
            child.try_wait().expect("try_wait after kill").is_some(),
            "the child must be killed and reaped, not abandoned"
        );
    }
}
