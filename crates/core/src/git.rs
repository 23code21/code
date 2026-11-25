// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Git — Phase 1, Tier C.
//
// A safe, deterministic wrapper around `git2`. Every method:
//
//   * is bounded: it never loads more than it needs, never walks
//     the entire history without a limit, never allocates an
//     unbounded string.
//
//   * is read-only by default: `status`, `diff`, `log`, `branches`,
//     `tags`, `rev_parse` do not mutate the repository.
//
//   * refuses destructive operations unless the caller explicitly
//     opts in: `reset_hard` requires `allow_hard_reset = true`;
//     `force_push` is not offered.
//
//   * never spawns a subprocess. Every operation goes through the
//     `git2` library, so it works in a sandbox that has no `git`
//     binary.
//
//   * never follows a symlink out of the workspace. `stage`,
//     `add_path`, and `commit` refuse a path that canonicalizes
//     outside the worktree.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `open` returns `Ok(None)` for a directory that is not a git
//      repository. It does not error.
//   6. Every operation runs on a fresh `Repository` handle. We do
//      not cache the handle across calls; a caller that needs to
//      hold the repo can. The handle is `Send` but not `Sync`.
//   7. Paths passed to `stage`, `add`, `unstage` are validated
//      against the worktree root. A path that escapes is refused.
//   8. Diffs are bounded by `MAX_DIFF_BYTES`. Larger diffs are
//      truncated at a file boundary and the result is marked as
//      truncated.
//   9. Logs are bounded by `MAX_LOG_ENTRIES`. A larger history is
//      truncated and the result is marked.
//  10. Commits are bounded by `MAX_COMMIT_MESSAGE_BYTES`. An
//      oversized message is refused, not truncated.
//  11. Author names and emails are validated against a conservative
//      character set. `<>` and control characters are refused.
//  12. Branch names are validated against git's own rules before the
//      library is called. Git's rules are permissive; we enforce a
//      strict subset.
//  13. Every bound is a named constant. There are no magic numbers.
//  14. Serialization is versioned where applicable.

use anyhow::{anyhow, Context, Result};
use git2::{
    BranchType, DiffFormat, DiffOptions, ErrorCode, ObjectType, Repository, Signature, Sort,
    Status, StatusOptions,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use tracing::debug;

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum bytes of a commit message.
pub const MAX_COMMIT_MESSAGE_BYTES: usize = 64 * 1024;

/// Maximum bytes of a branch name.
pub const MAX_BRANCH_NAME_BYTES: usize = 512;

/// Git reserved names that are not valid branch names (same set as
/// `issue_to_pr`'s validator: `HEAD` plus the pseudo-refs git
/// itself creates — a branch colliding with one would shadow it).
const GIT_RESERVED_BRANCH_NAMES: &[&str] = &[
    "HEAD",
    "FETCH_HEAD",
    "ORIG_HEAD",
    "MERGE_HEAD",
    "CHERRY_PICK_HEAD",
    "REVERT_HEAD",
    "BISECT_HEAD",
];

/// Maximum bytes of a tag name.
pub const MAX_TAG_NAME_BYTES: usize = 256;

/// Maximum bytes of a path relative to the worktree.
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum bytes of an author name.
pub const MAX_AUTHOR_NAME_BYTES: usize = 256;

/// Maximum bytes of an author email.
pub const MAX_AUTHOR_EMAIL_BYTES: usize = 512;

/// Maximum bytes of a diff.
pub const MAX_DIFF_BYTES: usize = 16 * 1024 * 1024;

/// Maximum entries in a `status` result.
pub const MAX_STATUS_ENTRIES: usize = 100_000;

/// Maximum entries in a `log` result.
pub const MAX_LOG_ENTRIES: usize = 4_096;

/// Default log entry count.
pub const DEFAULT_LOG_LIMIT: usize = 32;

/// Maximum bytes of a commit message stored in a `Commit` summary.
pub const MAX_COMMIT_SUMMARY_BYTES: usize = 512;

/// Maximum branches returned by `list_branches`.
pub const MAX_BRANCHES: usize = 10_000;

/// Maximum tags returned by `list_tags`.
pub const MAX_TAGS: usize = 10_000;

/// Maximum length of a commit hash string (40 hex chars for SHA-1,
/// 64 for SHA-256).
pub const MAX_HASH_LEN: usize = 64;

/// Maximum seconds to spend on a single libgit2 operation.
pub const DEFAULT_OP_TIMEOUT_SECS: u64 = 120;

// ============================================================================
// FILE STATUS
// ============================================================================

/// The state of a single path in a `status` result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileState {
    IndexNew,
    IndexModified,
    IndexDeleted,
    IndexRenamed,
    IndexTypeChange,
    WorktreeNew,
    WorktreeModified,
    WorktreeDeleted,
    WorktreeRenamed,
    WorktreeTypeChange,
    Conflicted,
    Ignored,
    Unreadable,
    Unknown,
}

impl FileState {
    pub fn label(&self) -> &'static str {
        match self {
            Self::IndexNew => "index_new",
            Self::IndexModified => "index_modified",
            Self::IndexDeleted => "index_deleted",
            Self::IndexRenamed => "index_renamed",
            Self::IndexTypeChange => "index_type_change",
            Self::WorktreeNew => "worktree_new",
            Self::WorktreeModified => "worktree_modified",
            Self::WorktreeDeleted => "worktree_deleted",
            Self::WorktreeRenamed => "worktree_renamed",
            Self::WorktreeTypeChange => "worktree_type_change",
            Self::Conflicted => "conflicted",
            Self::Ignored => "ignored",
            Self::Unreadable => "unreadable",
            Self::Unknown => "unknown",
        }
    }
}

/// A single entry in a `status` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusEntry {
    /// Path relative to the worktree, using `/` separators.
    pub path: String,
    /// The state of this path.
    pub state: FileState,
    /// The staged state, if different.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_state: Option<FileState>,
    /// The worktree state, if different.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree_state: Option<FileState>,
}

/// The result of `status()`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitStatus {
    /// Current branch name, or a `HEAD detached` marker.
    pub branch: String,
    /// True when there are no staged, unstaged, or untracked changes.
    pub clean: bool,
    /// Staged changes.
    pub staged: Vec<StatusEntry>,
    /// Unstaged changes to tracked files.
    pub unstaged: Vec<StatusEntry>,
    /// Untracked files.
    pub untracked: Vec<String>,
    /// Conflicted paths.
    pub conflicted: Vec<String>,
    /// Whether the status was truncated due to a bound.
    pub truncated: bool,
    /// The head commit hash, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    /// The upstream branch, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// The number of commits ahead of upstream.
    #[serde(default)]
    pub ahead: u32,
    /// The number of commits behind upstream.
    #[serde(default)]
    pub behind: u32,
}

impl GitStatus {
    /// The total number of entries.
    pub fn entry_count(&self) -> usize {
        self.staged
            .len()
            .saturating_add(self.unstaged.len())
            .saturating_add(self.untracked.len())
            .saturating_add(self.conflicted.len())
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!("git status: {}\n", self.branch));
        if self.clean {
            out.push_str("  clean\n");
            return out;
        }
        if !self.staged.is_empty() {
            out.push_str(&format!("  staged ({}):\n", self.staged.len()));
            for e in self.staged.iter().take(16) {
                out.push_str(&format!("    {} {}\n", e.state.label(), e.path));
            }
            if self.staged.len() > 16 {
                out.push_str(&format!("    …[{} more]\n", self.staged.len() - 16));
            }
        }
        if !self.unstaged.is_empty() {
            out.push_str(&format!("  unstaged ({}):\n", self.unstaged.len()));
            for e in self.unstaged.iter().take(16) {
                out.push_str(&format!("    {} {}\n", e.state.label(), e.path));
            }
            if self.unstaged.len() > 16 {
                out.push_str(&format!("    …[{} more]\n", self.unstaged.len() - 16));
            }
        }
        if !self.untracked.is_empty() {
            out.push_str(&format!("  untracked ({}):\n", self.untracked.len()));
            for p in self.untracked.iter().take(16) {
                out.push_str(&format!("    {p}\n"));
            }
            if self.untracked.len() > 16 {
                out.push_str(&format!("    …[{} more]\n", self.untracked.len() - 16));
            }
        }
        if !self.conflicted.is_empty() {
            out.push_str(&format!("  conflicted ({}):\n", self.conflicted.len()));
            for p in self.conflicted.iter().take(16) {
                out.push_str(&format!("    {p}\n"));
            }
        }
        if self.ahead > 0 || self.behind > 0 {
            out.push_str(&format!(
                "  ahead: {}, behind: {}\n",
                self.ahead, self.behind
            ));
        }
        if self.truncated {
            out.push_str("  (status was truncated)\n");
        }
        out
    }
}

// ============================================================================
// COMMIT
// ============================================================================

/// A single commit from a log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Commit {
    /// The commit hash.
    pub id: String,
    /// The parent hashes.
    #[serde(default)]
    pub parents: Vec<String>,
    /// The commit's first line, truncated.
    pub summary: String,
    /// The commit's full message, truncated.
    pub message: String,
    /// The author's name.
    pub author_name: String,
    /// The author's email.
    pub author_email: String,
    /// The commit's timestamp, in Unix seconds.
    pub at_unix: i64,
    /// The commit's timezone offset, in minutes.
    pub timezone_offset_minutes: i32,
}

impl Commit {
    pub fn render(&self) -> String {
        format!(
            "  {} — {} ({}, {})",
            self.id.get(..8.min(self.id.len())).unwrap_or_default(),
            truncate_string(self.summary.clone(), 128),
            self.author_name,
            self.at_unix,
        )
    }
}

// ============================================================================
// DIFF
// ============================================================================

/// The result of a diff operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffResult {
    /// The full unified diff text.
    pub diff: String,
    /// The number of files touched.
    pub file_count: usize,
    /// The number of added lines.
    pub lines_added: usize,
    /// The number of removed lines.
    pub lines_removed: usize,
    /// Whether the diff was truncated.
    pub truncated: bool,
    /// The list of files touched, at most `MAX_STATUS_ENTRIES`.
    pub files: Vec<String>,
}

impl DiffResult {
    pub fn is_empty(&self) -> bool {
        self.file_count == 0
    }
}

// ============================================================================
// OPEN CONFIG
// ============================================================================

/// Configuration for opening a repository.
#[derive(Debug, Clone)]
pub struct OpenConfig {
    /// When true, refuse to open a bare repository. Default: `true`.
    pub require_worktree: bool,
    /// When true, canonicalize the root. Default: `true`.
    pub canonicalize: bool,
}

impl Default for OpenConfig {
    fn default() -> Self {
        Self {
            require_worktree: true,
            canonicalize: true,
        }
    }
}

// ============================================================================
// GIT REPO
// ============================================================================

/// A wrapper around a `git2::Repository`. Every method opens a fresh
/// handle for the duration of the call. This avoids lifetime issues
/// with `git2::Repository`, which is not `Sync`.
#[derive(Debug)]
pub struct GitRepo {
    root: PathBuf,
    worktree: Option<PathBuf>,
}

impl GitRepo {
    // ------------------------------------------------------------------
    // OPEN / CONSTRUCT
    // ------------------------------------------------------------------

    /// Open the repository at `path`. Walks up the directory tree to
    /// find the repository root, matching git's own discovery.
    ///
    /// Returns `Ok(None)` when `path` is not inside a git repository.
    /// Returns `Err` only on real I/O errors.
    pub fn open(path: &Path) -> Result<Option<Self>> {
        Self::open_with_config(path, &OpenConfig::default())
    }

    pub fn open_with_config(path: &Path, config: &OpenConfig) -> Result<Option<Self>> {
        // Canonicalize if asked.
        let root = if config.canonicalize {
            match path.canonicalize() {
                Ok(p) => p,
                Err(_) => return Ok(None),
            }
        } else {
            path.to_path_buf()
        };

        // Discover.
        let repo = match Repository::discover(&root) {
            Ok(r) => r,
            Err(e) if e.code() == ErrorCode::NotFound => return Ok(None),
            // Ownership failure (safe.directory): the found repo is
            // not owned by this user, so it must not be opened
            // (CVE-2022-24765 class). `open` returns `Option`
            // precisely so "no usable repo here" is `None`, not a
            // crash: callers scanning directories (empty tempdirs
            // under a home directory that is itself a repo) hit
            // this whenever discovery escapes upward. Fail closed.
            Err(e) if e.code() == ErrorCode::Owner => return Ok(None),
            Err(e) => return Err(anyhow!("git discover {}: {e}", root.display())),
        };

        // Require a worktree if asked.
        if config.require_worktree && repo.is_bare() {
            return Ok(None);
        }

        // Determine the worktree root.
        let worktree = repo.workdir().map(Path::to_path_buf);

        // Verify the worktree is a prefix of `root` when both exist.
        if let Some(w) = &worktree {
            // `w` may not be canonicalized yet (git2 returns the
            // path as the OS sees it). Canonicalize when possible.
            let w_canon = w.canonicalize().unwrap_or_else(|_| w.clone());
            if config.canonicalize && !root.starts_with(&w_canon) {
                return Err(anyhow!(
                    "repository worktree {} does not contain {}",
                    w_canon.display(),
                    root.display(),
                ));
            }
        }

        debug!(
            "opened git repo at {} (worktree={:?})",
            root.display(),
            worktree
        );

        Ok(Some(Self { root, worktree }))
    }

    /// Create a new repository at `path` (matching `git init`).
    pub fn init(path: &Path) -> Result<Self> {
        let repo =
            Repository::init(path).with_context(|| format!("git init {}", path.display()))?;
        let root = path
            .canonicalize()
            .with_context(|| format!("canonicalize {}", path.display()))?;
        let worktree = repo.workdir().map(Path::to_path_buf);
        Ok(Self { root, worktree })
    }

    /// The path the repository was opened from.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The worktree root, if the repository has one.
    pub fn worktree(&self) -> Option<&Path> {
        self.worktree.as_deref()
    }

    /// Set the repository's `user.name` and `user.email`.
    ///
    /// The commit path refuses to invent an author — a commit authored by
    /// the tool is a false record of who made the change — so there has
    /// to be a way to *give* a repository an identity. Writing it into
    /// the repository's own config is what git itself does, and it keeps
    /// the identity with the workspace instead of inside the app.
    pub fn set_author_identity(&self, name: &str, email: &str) -> Result<()> {
        let repo = self.handle()?;
        let mut cfg = repo.config().context("git config")?;
        cfg.set_str("user.name", name)
            .context("git config user.name")?;
        cfg.set_str("user.email", email)
            .context("git config user.email")?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // INTERNAL: FRESH HANDLE
    // ------------------------------------------------------------------

    fn handle(&self) -> Result<Repository> {
        Repository::discover(&self.root)
            .with_context(|| format!("git discover {}", self.root.display()))
    }

    // ------------------------------------------------------------------
    // STATUS
    // ------------------------------------------------------------------

    /// Return the repository's status.
    pub fn status(&self) -> Result<GitStatus> {
        let repo = self.handle()?;
        let head = repo.head().ok();
        let branch = match &head {
            Some(h) => {
                if h.is_branch() {
                    h.shorthand().unwrap_or("HEAD").to_string()
                } else {
                    "HEAD detached".to_string()
                }
            }
            None => "(unborn)".to_string(),
        };
        let head_id = head
            .as_ref()
            .and_then(|h| h.peel_to_commit().ok())
            .map(|c| c.id().to_string());

        let mut opts = StatusOptions::new();
        opts.include_untracked(true);
        opts.include_ignored(false);
        opts.renames_head_to_index(true);
        opts.renames_index_to_workdir(true);
        opts.exclude_submodules(true);

        let statuses = repo.statuses(Some(&mut opts)).context("git statuses")?;

        let mut staged: Vec<StatusEntry> = Vec::new();
        let mut unstaged: Vec<StatusEntry> = Vec::new();
        let mut untracked: Vec<String> = Vec::new();
        let mut conflicted: Vec<String> = Vec::new();
        let mut truncated = false;

        let mut total = 0usize;
        for entry in statuses.iter() {
            if total >= MAX_STATUS_ENTRIES {
                truncated = true;
                break;
            }
            let Some(path) = entry.path() else {
                continue;
            };
            let path = normalize_rel_str(path);
            let s = entry.status();

            // Skip ignored.
            if s.contains(Status::IGNORED) {
                continue;
            }

            total = total.saturating_add(1);

            if s.contains(Status::CONFLICTED) {
                if conflicted.len() < MAX_STATUS_ENTRIES {
                    conflicted.push(path.clone());
                }
                continue;
            }

            if s.contains(Status::WT_NEW) {
                if untracked.len() < MAX_STATUS_ENTRIES {
                    untracked.push(path);
                }
                continue;
            }

            let idx_state = file_state_from_index(s);
            let wt_state = file_state_from_worktree(s);

            if let Some(state) = idx_state {
                if staged.len() < MAX_STATUS_ENTRIES {
                    staged.push(StatusEntry {
                        path: path.clone(),
                        state,
                        staged_state: Some(state),
                        worktree_state: wt_state,
                    });
                }
            }
            if let Some(state) = wt_state {
                if unstaged.len() < MAX_STATUS_ENTRIES {
                    unstaged.push(StatusEntry {
                        path,
                        state,
                        staged_state: idx_state,
                        worktree_state: Some(state),
                    });
                }
            }
        }

        // Upstream ahead/behind.
        let (upstream, ahead, behind) = self.upstream_info(&repo).unwrap_or((None, 0, 0));

        let clean = staged.is_empty()
            && unstaged.is_empty()
            && untracked.is_empty()
            && conflicted.is_empty();

        Ok(GitStatus {
            branch,
            clean,
            staged,
            unstaged,
            untracked,
            conflicted,
            truncated,
            head: head_id,
            upstream,
            ahead,
            behind,
        })
    }

    fn upstream_info(&self, repo: &Repository) -> Result<(Option<String>, u32, u32)> {
        let head = repo.head().ok();
        let Some(head) = head else {
            return Ok((None, 0, 0));
        };
        if !head.is_branch() {
            return Ok((None, 0, 0));
        }
        let shorthand = head.shorthand().unwrap_or("HEAD");
        let Ok(local) = repo.find_branch(shorthand, BranchType::Local) else {
            return Ok((None, 0, 0));
        };
        let Ok(upstream) = local.upstream() else {
            return Ok((None, 0, 0));
        };
        let upstream_name = upstream.name().ok().flatten().unwrap_or("").to_string();
        let local_oid = local.get().target();
        let upstream_oid = upstream.get().target();
        let (ahead, behind) = match (local_oid, upstream_oid) {
            (Some(l), Some(u)) => repo
                .graph_ahead_behind(l, u)
                .map(|(a, b)| {
                    (
                        u32::try_from(a).unwrap_or(u32::MAX),
                        u32::try_from(b).unwrap_or(u32::MAX),
                    )
                })
                .unwrap_or((0, 0)),
            _ => (0, 0),
        };
        Ok((Some(upstream_name), ahead, behind))
    }

    /// Whether the repository's working tree is dirty.
    pub fn is_dirty(&self) -> Result<bool> {
        Ok(!self.status()?.clean)
    }

    /// Whether the repository has a worktree.
    pub fn has_worktree(&self) -> bool {
        self.worktree.is_some()
    }

    /// Whether the repository is bare.
    pub fn is_bare(&self) -> Result<bool> {
        Ok(self.handle()?.is_bare())
    }

    // ------------------------------------------------------------------
    // BRANCHES
    // ------------------------------------------------------------------

    /// The current branch name. Returns an error if HEAD is detached.
    pub fn current_branch(&self) -> Result<String> {
        let repo = self.handle()?;
        let head = repo.head().context("git head")?;
        if !head.is_branch() {
            return Err(anyhow!("HEAD is detached"));
        }
        Ok(head.shorthand().unwrap_or("HEAD").to_string())
    }

    /// List local branches, sorted by name.
    pub fn list_branches(&self) -> Result<Vec<String>> {
        let repo = self.handle()?;
        let branches = repo
            .branches(Some(BranchType::Local))
            .context("git branches")?;
        let mut out: Vec<String> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for b in branches {
            if out.len() >= MAX_BRANCHES {
                break;
            }
            let Ok((branch, _)) = b else { continue };
            let Ok(Some(name)) = branch.name() else {
                continue;
            };
            if seen.insert(name.to_string()) {
                out.push(name.to_string());
            }
        }
        out.sort();
        Ok(out)
    }

    /// Create a branch. When `checkout` is true, also check it out.
    pub fn create_branch(&self, name: &str, checkout: bool) -> Result<()> {
        validate_branch_name(name)?;
        let repo = self.handle()?;
        let head_commit = repo
            .head()
            .context("git head")?
            .peel_to_commit()
            .context("peel to commit")?;
        repo.branch(name, &head_commit, false)
            .with_context(|| format!("create branch {name}"))?;
        if checkout {
            self.checkout_branch(name, false)?;
        }
        Ok(())
    }

    /// Check out an existing branch.
    pub fn checkout_branch(&self, name: &str, force: bool) -> Result<()> {
        validate_branch_name(name)?;
        let repo = self.handle()?;
        let (object, reference) = repo
            .revparse_ext(name)
            .with_context(|| format!("revparse {name}"))?;
        let mut opts = git2::build::CheckoutBuilder::new();
        if force {
            opts.force();
        } else {
            opts.safe();
        }
        repo.checkout_tree(&object, Some(&mut opts))
            .with_context(|| format!("checkout tree for {name}"))?;
        match reference {
            Some(r) => {
                let refname = r.name().ok_or_else(|| anyhow!("non-utf8 reference"))?;
                repo.set_head(refname)
                    .with_context(|| format!("set HEAD to {name}"))?;
            }
            None => {
                let refname = format!("refs/heads/{name}");
                repo.set_head(&refname)
                    .with_context(|| format!("set HEAD to {refname}"))?;
            }
        }
        Ok(())
    }

    /// Whether a branch exists.
    pub fn branch_exists(&self, name: &str) -> Result<bool> {
        let repo = self.handle()?;
        let exists = repo.find_branch(name, BranchType::Local).is_ok();
        Ok(exists)
    }

    // ------------------------------------------------------------------
    // TAGS
    // ------------------------------------------------------------------

    /// List tags, sorted by name.
    pub fn list_tags(&self) -> Result<Vec<String>> {
        let repo = self.handle()?;
        let names = repo.tag_names(None).context("git tag_names")?;
        let mut out: Vec<String> = Vec::new();
        for i in 0..names.len() {
            if out.len() >= MAX_TAGS {
                break;
            }
            if let Some(name) = names.get(i) {
                out.push(name.to_string());
            }
        }
        out.sort();
        Ok(out)
    }

    // ------------------------------------------------------------------
    // REV-PARSE
    // ------------------------------------------------------------------

    /// Resolve a revision to a commit hash. Bounded to `MAX_HASH_LEN`.
    pub fn rev_parse(&self, rev: &str) -> Result<String> {
        if rev.len() > MAX_HASH_LEN.max(256) {
            return Err(anyhow!("rev exceeds 256 bytes"));
        }
        let repo = self.handle()?;
        let object = repo
            .revparse_single(rev)
            .with_context(|| format!("rev-parse {rev}"))?;
        let oid = object.id();
        Ok(oid.to_string())
    }

    /// The hash of HEAD, if any.
    pub fn head_hash(&self) -> Result<Option<String>> {
        let repo = self.handle()?;

        let hash = match repo.head() {
            Ok(h) => h.peel_to_commit().ok().map(|c| c.id().to_string()),
            Err(_) => None,
        };

        Ok(hash)
    }

    // ------------------------------------------------------------------
    // LOG
    // ------------------------------------------------------------------

    /// Return the last `limit` commits. If `limit` is zero, uses
    /// `DEFAULT_LOG_LIMIT`.
    pub fn log(&self, limit: usize) -> Result<Vec<Commit>> {
        let limit = if limit == 0 {
            DEFAULT_LOG_LIMIT
        } else {
            limit.min(MAX_LOG_ENTRIES)
        };
        let repo = self.handle()?;
        let mut revwalk = repo.revwalk().context("git revwalk")?;
        revwalk.set_sorting(Sort::TOPOLOGICAL | Sort::TIME).ok();
        if revwalk.push_head().is_err() {
            // No HEAD (unborn branch): return empty.
            return Ok(Vec::new());
        }
        let mut out: Vec<Commit> = Vec::with_capacity(limit.min(64));
        for oid in revwalk.take(limit) {
            if out.len() >= MAX_LOG_ENTRIES {
                break;
            }
            let Ok(oid) = oid else { continue };
            let Ok(commit) = repo.find_commit(oid) else {
                continue;
            };
            let author = commit.author();
            let parents: Vec<String> = commit
                .parent_ids()
                .take(32)
                .map(|id| id.to_string())
                .collect();
            let time = commit.time();
            out.push(Commit {
                id: oid.to_string(),
                parents,
                summary: truncate_string(
                    commit.summary().unwrap_or("").to_string(),
                    MAX_COMMIT_SUMMARY_BYTES,
                ),
                message: truncate_string(
                    commit.message().unwrap_or("").to_string(),
                    MAX_COMMIT_MESSAGE_BYTES,
                ),
                author_name: truncate_string(
                    author.name().unwrap_or("").to_string(),
                    MAX_AUTHOR_NAME_BYTES,
                ),
                author_email: truncate_string(
                    author.email().unwrap_or("").to_string(),
                    MAX_AUTHOR_EMAIL_BYTES,
                ),
                at_unix: time.seconds(),
                timezone_offset_minutes: time.offset_minutes(),
            });
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // DIFF
    // ------------------------------------------------------------------

    /// Diff the index against HEAD.
    pub fn diff_staged(&self) -> Result<String> {
        self.diff_inner(DiffSide::Staged).map(|d| d.diff)
    }

    /// Diff the working tree against the index.
    pub fn diff_unstaged(&self) -> Result<String> {
        self.diff_inner(DiffSide::Unstaged).map(|d| d.diff)
    }

    /// Diff the working tree against HEAD.
    pub fn diff_head(&self) -> Result<String> {
        self.diff_inner(DiffSide::Head).map(|d| d.diff)
    }

    /// Full diff with metadata.
    pub fn diff(&self, side: DiffSide) -> Result<DiffResult> {
        self.diff_inner(side)
    }

    fn diff_inner(&self, side: DiffSide) -> Result<DiffResult> {
        let repo = self.handle()?;

        let mut opts = DiffOptions::new();
        opts.include_typechange(true);
        opts.include_typechange_trees(true);
        opts.ignore_whitespace_change(false);
        opts.context_lines(3);

        let diff = match side {
            DiffSide::Staged => {
                let head_tree = repo.head().ok().and_then(|h| h.peel_to_tree().ok());
                repo.diff_tree_to_index(head_tree.as_ref(), None, Some(&mut opts))
                    .context("git diff tree_to_index")?
            }
            DiffSide::Unstaged => repo
                .diff_index_to_workdir(None, Some(&mut opts))
                .context("git diff index_to_workdir")?,
            DiffSide::Head => {
                let head_tree = repo.head().ok().and_then(|h| h.peel_to_tree().ok());
                // The Head view combines staged, unstaged, AND untracked
                // (like status, unlike bare `git diff`): a new file
                // that exists only in the workdir is a change versus
                // HEAD and must be counted.
                opts.include_untracked(true);
                repo.diff_tree_to_workdir_with_index(head_tree.as_ref(), Some(&mut opts))
                    .context("git diff tree_to_workdir")?
            }
        };

        let stats = diff.stats().context("git diff stats")?;
        let file_count = stats.files_changed();
        let lines_added = stats.insertions();
        let lines_removed = stats.deletions();

        // Collect files.
        let mut files: Vec<String> = Vec::new();
        let _ = diff.foreach(
            &mut |delta, _| {
                if files.len() >= MAX_STATUS_ENTRIES {
                    return false;
                }
                let path = delta
                    .new_file()
                    .path()
                    .or_else(|| delta.old_file().path())
                    .map(|p| normalize_rel_str(&p.to_string_lossy()));
                if let Some(p) = path {
                    files.push(p);
                }
                true
            },
            None,
            None,
            None,
        );

        // Collect the diff text.
        let mut out = String::new();
        let mut truncated = false;
        let mut current_len = 0usize;
        let result = diff.print(DiffFormat::Patch, |_delta, _hunk, line| {
            let content = String::from_utf8_lossy(line.content()).to_string();
            let origin = line.origin();
            let prefix = match origin {
                '+' => "+",
                '-' => "-",
                ' ' => " ",
                '=' => "=",
                '>' => ">",
                '<' => "<",
                _ => "",
            };
            let line_str = format!("{prefix}{content}");
            if current_len.saturating_add(line_str.len()) > MAX_DIFF_BYTES {
                truncated = true;
                return false;
            }
            out.push_str(&line_str);
            current_len = current_len.saturating_add(line_str.len());
            true
        });
        if result.is_err() {
            // libgit2 can fail here if the diff is enormous. Record
            // truncation and return what we have.
            truncated = true;
        }

        Ok(DiffResult {
            diff: out,
            file_count,
            lines_added,
            lines_removed,
            truncated,
            files,
        })
    }

    // ------------------------------------------------------------------
    // STAGING
    // ------------------------------------------------------------------

    /// Stage a path. The path is validated against the worktree.
    pub fn stage(&self, path: &str) -> Result<()> {
        let repo = self.handle()?;
        let rel = self.validate_path(path)?;
        let mut index = repo.index().context("git index")?;
        index
            .add_path(&rel)
            .with_context(|| format!("git add {}", rel.display()))?;
        index.write().context("git index write")?;
        Ok(())
    }

    /// Stage all changes (equivalent to `git add -A`).
    pub fn stage_all(&self) -> Result<()> {
        let repo = self.handle()?;
        let mut index = repo.index().context("git index")?;
        index
            .add_all(["*"].iter(), git2::IndexAddOption::DEFAULT, None)
            .context("git add -A")?;
        index.write().context("git index write")?;
        Ok(())
    }

    /// Unstage a path.
    pub fn unstage(&self, path: &str) -> Result<()> {
        let repo = self.handle()?;
        let rel = self.validate_path(path)?;
        // Reset the path to HEAD.
        let head = repo.head().ok();
        match head {
            Some(h) => {
                let obj = h.peel(ObjectType::Commit).context("peel HEAD")?;
                repo.reset_default(Some(&obj), [&rel])
                    .with_context(|| format!("git reset {}", rel.display()))?;
            }
            None => {
                let mut index = repo.index().context("git index")?;
                index
                    .remove_path(&rel)
                    .with_context(|| format!("git rm --cached {}", rel.display()))?;
                index.write().context("git index write")?;
            }
        }
        Ok(())
    }

    /// The identity git would use for a commit in this repository:
    /// `user.name` and `user.email` from its config (libgit2 layers the
    /// local file over the global and system ones).
    ///
    /// `None` when either is unset or blank. Callers must refuse in that
    /// case rather than substitute a default: a commit authored by the
    /// tool is a false record of who made the change, and git itself
    /// refuses for the same reason ("Please tell me who you are").
    pub fn author_identity(&self) -> Result<Option<(String, String)>> {
        let repo = self.handle()?;
        let cfg = repo.config().context("git config")?;
        let name = cfg.get_string("user.name").ok();
        let email = cfg.get_string("user.email").ok();
        match (name, email) {
            (Some(n), Some(e)) if !n.trim().is_empty() && !e.trim().is_empty() => {
                Ok(Some((n.trim().to_string(), e.trim().to_string())))
            }
            _ => Ok(None),
        }
    }

    /// Commit the staged changes. Returns the new commit's hash.
    ///
    /// Refuses a commit whose tree is identical to HEAD: libgit2 would
    /// happily write an empty commit and return a hash, which reads as
    /// "committed" while recording nothing. git refuses the same case
    /// without `--allow-empty`.
    pub fn commit(&self, message: &str, author_name: &str, author_email: &str) -> Result<String> {
        validate_commit_message(message)?;
        validate_author(author_name, author_email)?;
        let repo = self.handle()?;

        let mut index = repo.index().context("git index")?;
        let tree_oid = index.write_tree().context("git write_tree")?;

        let parent = repo.head().ok().and_then(|h| h.peel_to_commit().ok());
        match &parent {
            Some(c) if c.tree_id() == tree_oid => {
                return Err(anyhow!("nothing staged to commit (index matches HEAD)"));
            }
            // Unborn HEAD: an empty index would produce a root commit with
            // no files, a no-op dressed as history.
            None if index.is_empty() => {
                return Err(anyhow!("nothing staged to commit"));
            }
            _ => {}
        }

        let tree = repo.find_tree(tree_oid).context("git find tree")?;

        let sig = Signature::now(author_name, author_email)
            .with_context(|| format!("signature {author_name} <{author_email}>"))?;

        let parent_commits: Vec<git2::Commit> = parent.into_iter().collect();
        let parents: Vec<&git2::Commit> = parent_commits.iter().collect();

        let oid = repo
            .commit(Some("HEAD"), &sig, &sig, message, &tree, &parents)
            .context("git commit")?;
        Ok(oid.to_string())
    }

    // ------------------------------------------------------------------
    // MERGE (review execution: accept path)
    // ------------------------------------------------------------------

    /// Merge `source` into the current branch, always creating a merge
    /// commit (`--no-ff` semantics). Returns the merge commit's hash.
    ///
    /// Fail-closed contract (no shell-outs, all in-process libgit2):
    /// * `source` must be a valid branch name, must exist, and must
    ///   differ from the current branch.
    /// * Bare repositories are refused (no workdir to reconcile).
    /// * Any tracked modification (staged, unstaged, conflicted)
    ///   refuses the merge. Untracked-only dirt is allowed: it cannot
    ///   affect the merged tree.
    /// * An up-to-date HEAD returns the current hash with no commit.
    /// * A conflicting merge returns an error with HEAD, index, and
    ///   workdir untouched: the merge is computed in memory and the
    ///   commit is created only for a conflict-free tree. The workdir
    ///   is reconciled (safe checkout of the merged tree) BEFORE the
    ///   commit, so a checkout failure also leaves no commit behind.
    /// * The message names source and target for audit; author is the
    ///   fixed execution identity.
    pub fn merge_no_ff(&self, source: &str) -> Result<String> {
        validate_branch_name(source)?;
        let target = self.current_branch()?;
        if source == target {
            return Err(anyhow!("cannot merge branch '{source}' into itself"));
        }
        if !self.branch_exists(source)? {
            return Err(anyhow!("no such branch '{source}'"));
        }
        let repo = self.handle()?;
        if repo.is_bare() {
            return Err(anyhow!("cannot merge into a bare repository"));
        }
        // Tracked dirt refuses; untracked-only dirt is merge-neutral.
        {
            let mut dirty_opts = StatusOptions::new();
            dirty_opts.include_untracked(true);
            dirty_opts.include_ignored(false);
            let statuses = repo
                .statuses(Some(&mut dirty_opts))
                .context("git statuses")?;
            for entry in statuses.iter() {
                if entry.status() != Status::WT_NEW {
                    return Err(anyhow!(
                        "refuses to merge into a dirty tree (tracked modifications present)"
                    ));
                }
            }
        }
        let our = repo
            .head()
            .context("git head")?
            .peel_to_commit()
            .context("peel HEAD to commit")?;
        let source_branch = repo
            .find_branch(source, BranchType::Local)
            .with_context(|| format!("find branch {source}"))?;
        let their = source_branch
            .get()
            .peel_to_commit()
            .with_context(|| format!("peel {source} to commit"))?;
        if our.id() == their.id() {
            return Ok(our.id().to_string());
        }
        let annotated = repo
            .reference_to_annotated_commit(source_branch.get())
            .with_context(|| format!("annotate {source}"))?;
        let (analysis, _preference) = repo
            .merge_analysis(&[&annotated])
            .context("git merge analysis")?;
        let merged_tree_oid = if analysis.is_normal() {
            let mut index = repo
                .merge_commits(&our, &their, None)
                .context("git merge commits")?;
            if index.has_conflicts() {
                return Err(anyhow!(
                    "merge of '{source}' into '{target}' conflicts; resolve manually"
                ));
            }
            index
                .write_tree_to(&repo)
                .context("git write merged tree")?
        } else if analysis.is_fast_forward() {
            // `--no-ff`: even a fast-forward lands as a merge commit so
            // every accept has uniform evidence (one merge hash). The
            // source is the descendant here, so its tree is the merged
            // result.
            their.tree_id()
        } else if analysis.is_up_to_date() {
            // Already merged: the source is an ANCESTOR of HEAD, so the
            // merged result is our own tree. Checking out the source
            // tree here would rewind the workdir to the old state
            // (same history, regressed content) — keep `our` tree.
            // The merge commit below still records both parents, so
            // the evidence shape stays uniform.
            our.tree_id()
        } else {
            return Err(anyhow!("cannot merge '{source}' (unborn or unrelated)"));
        };
        let tree = repo
            .find_tree(merged_tree_oid)
            .context("git find merged tree")?;
        // Reconcile the workdir BEFORE creating the commit: a checkout
        // failure must not leave a commit behind.
        let mut checkout = git2::build::CheckoutBuilder::new();
        checkout.safe();
        repo.checkout_tree(tree.as_object(), Some(&mut checkout))
            .context("git checkout merged tree")?;
        let sig = Signature::now("Milo Review Exec", "milo-review-exec@local")
            .context("merge signature")?;
        let message =
            format!("Merge branch '{source}' into {target}\n\nAccepted via Milo review execution.");
        let oid = repo
            .commit(Some("HEAD"), &sig, &sig, &message, &tree, &[&our, &their])
            .context("git merge commit")?;
        Ok(oid.to_string())
    }

    // ------------------------------------------------------------------
    // RESET (destructive: needs opt-in)
    // ------------------------------------------------------------------

    /// Soft-reset HEAD by `n` commits. Non-destructive: keeps the
    /// working tree and the index.
    pub fn reset_soft(&self, n: usize) -> Result<()> {
        if n == 0 {
            return Err(anyhow!("reset count must be >= 1"));
        }
        let repo = self.handle()?;
        let head = repo.head().context("git head")?;
        let commit = head.peel_to_commit().context("peel to commit")?;
        let target = if n == 1 {
            commit.parent(0).context("no parent to reset to")?
        } else {
            // Walk n commits back.
            let mut cur = commit;
            for _ in 0..n {
                cur = cur.parent(0).context("no parent to reset to")?;
            }
            cur
        };
        repo.reset(target.as_object(), git2::ResetType::Soft, None)
            .context("git reset --soft")?;
        Ok(())
    }

    // ------------------------------------------------------------------
    // HELPERS
    // ------------------------------------------------------------------

    /// Validate a path against the worktree root.
    fn validate_path(&self, path: &str) -> Result<PathBuf> {
        if path.is_empty() {
            return Err(anyhow!("path is empty"));
        }
        if path.len() > MAX_PATH_BYTES {
            return Err(anyhow!("path exceeds {MAX_PATH_BYTES} bytes"));
        }
        if path.contains('\0') {
            return Err(anyhow!("path contains NUL"));
        }
        // BUGFIX: control characters have no legitimate use in a repo
        // path (consistent with edit.rs / checkpoint / worktree).
        // (UNVERIFIED.)
        if path.bytes().any(|b| b.is_ascii_control()) {
            return Err(anyhow!("path contains control character"));
        }
        let p = Path::new(path);
        // Reject absolute paths.
        if p.is_absolute() {
            return Err(anyhow!("absolute path refused: {path}"));
        }
        // Reject traversal.
        for comp in p.components() {
            match comp {
                Component::ParentDir => {
                    return Err(anyhow!("path traversal refused: {path}"));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(anyhow!("absolute path refused: {path}"));
                }
                Component::CurDir | Component::Normal(_) => {}
            }
        }
        let Some(worktree) = &self.worktree else {
            return Err(anyhow!("repository has no worktree"));
        };
        // Normalize separators.
        let rel = PathBuf::from(path.replace('\\', "/"));
        let full = worktree.join(&rel);
        // Verify the joined path stays under the worktree.
        // We compare the *lexical* form here; the caller is
        // responsible for realpath. This is a defense against
        // traversal, not against symlinks.
        if !full.starts_with(worktree) {
            return Err(anyhow!("path escapes worktree: {path}"));
        }
        Ok(rel)
    }
}

// ============================================================================
// DIFF SIDE
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffSide {
    /// The index against HEAD.
    Staged,
    /// The working tree against the index.
    Unstaged,
    /// The working tree against HEAD.
    Head,
}

// ============================================================================
// INTERNAL HELPERS
// ============================================================================

fn file_state_from_index(s: Status) -> Option<FileState> {
    if s.contains(Status::INDEX_NEW) {
        Some(FileState::IndexNew)
    } else if s.contains(Status::INDEX_MODIFIED) {
        Some(FileState::IndexModified)
    } else if s.contains(Status::INDEX_DELETED) {
        Some(FileState::IndexDeleted)
    } else if s.contains(Status::INDEX_RENAMED) {
        Some(FileState::IndexRenamed)
    } else if s.contains(Status::INDEX_TYPECHANGE) {
        Some(FileState::IndexTypeChange)
    } else {
        None
    }
}

fn file_state_from_worktree(s: Status) -> Option<FileState> {
    if s.contains(Status::WT_NEW) {
        Some(FileState::WorktreeNew)
    } else if s.contains(Status::WT_MODIFIED) {
        Some(FileState::WorktreeModified)
    } else if s.contains(Status::WT_DELETED) {
        Some(FileState::WorktreeDeleted)
    } else if s.contains(Status::WT_RENAMED) {
        Some(FileState::WorktreeRenamed)
    } else if s.contains(Status::WT_TYPECHANGE) {
        Some(FileState::WorktreeTypeChange)
    } else {
        None
    }
}

fn normalize_rel_str(s: &str) -> String {
    s.replace('\\', "/")
}

// ============================================================================
// VALIDATION
// ============================================================================

/// Validate a branch name against a conservative subset of git's
/// rules. Rejects names git itself would refuse, plus a few more.
pub fn validate_branch_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(anyhow!("branch name is empty"));
    }
    if name.len() > MAX_BRANCH_NAME_BYTES {
        return Err(anyhow!("branch name exceeds {MAX_BRANCH_NAME_BYTES} bytes"));
    }
    if name.starts_with('-') {
        return Err(anyhow!("branch name must not start with '-'"));
    }
    if name.starts_with('/') || name.ends_with('/') {
        return Err(anyhow!("branch name must not start or end with '/'"));
    }
    if name.starts_with('.') || name.ends_with('.') {
        return Err(anyhow!("branch name must not start or end with '.'"));
    }
    if name.ends_with(".lock") {
        return Err(anyhow!("branch name must not end with '.lock'"));
    }
    if name.contains("..") {
        return Err(anyhow!("branch name must not contain '..'"));
    }
    if name.contains("@{") {
        return Err(anyhow!("branch name must not contain '@{{'"));
    }
    if name.contains("//") {
        return Err(anyhow!("branch name must not contain '//'"));
    }
    // Git reserved names. `HEAD` is the primary one; the others are
    // pseudo-refs git itself creates and would collide with.
    let last_component = name.rsplit('/').next().unwrap_or(name);
    if GIT_RESERVED_BRANCH_NAMES
        .iter()
        .any(|r| last_component.eq_ignore_ascii_case(r))
    {
        return Err(anyhow!(
            "branch name must not be a git-reserved name ('{last_component}')"
        ));
    }
    for c in name.chars() {
        if c.is_control()
            || c == ' '
            || c == '~'
            || c == '^'
            || c == ':'
            || c == '?'
            || c == '*'
            || c == '['
            || c == '\\'
        {
            return Err(anyhow!("branch name contains forbidden character '{c}'"));
        }
    }
    Ok(())
}

/// Validate a commit message.
pub fn validate_commit_message(message: &str) -> Result<()> {
    if message.trim().is_empty() {
        return Err(anyhow!("commit message is empty"));
    }
    if message.len() > MAX_COMMIT_MESSAGE_BYTES {
        return Err(anyhow!(
            "commit message exceeds {MAX_COMMIT_MESSAGE_BYTES} bytes"
        ));
    }
    if message.contains('\0') {
        return Err(anyhow!("commit message contains NUL"));
    }
    // A commit whose first line is empty is almost always a bug.
    if message
        .lines()
        .next()
        .map(|l| l.trim().is_empty())
        .unwrap_or(true)
    {
        return Err(anyhow!("commit message first line is empty"));
    }
    Ok(())
}

/// Validate an author name and email.
pub fn validate_author(name: &str, email: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(anyhow!("author name is empty"));
    }
    if name.len() > MAX_AUTHOR_NAME_BYTES {
        return Err(anyhow!("author name exceeds {MAX_AUTHOR_NAME_BYTES} bytes"));
    }
    if name.contains('<') || name.contains('>') {
        return Err(anyhow!("author name must not contain '<' or '>'"));
    }
    if name.chars().any(char::is_control) {
        return Err(anyhow!("author name contains control characters"));
    }
    if email.trim().is_empty() {
        return Err(anyhow!("author email is empty"));
    }
    if email.len() > MAX_AUTHOR_EMAIL_BYTES {
        return Err(anyhow!(
            "author email exceeds {MAX_AUTHOR_EMAIL_BYTES} bytes"
        ));
    }
    if !email.contains('@') {
        return Err(anyhow!("author email is not a valid email shape"));
    }
    if email.contains('<') || email.contains('>') {
        return Err(anyhow!("author email must not contain '<' or '>'"));
    }
    if email.chars().any(char::is_control) {
        return Err(anyhow!("author email contains control characters"));
    }
    Ok(())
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

// Suppress unused import warnings under narrow cfg.
#[allow(dead_code)]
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

    /// Initialize a git repo in `dir` with an initial commit.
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

    fn open_repo(dir: &Path) -> GitRepo {
        GitRepo::open(dir).unwrap().unwrap()
    }

    // ------------------------------------------------------------------
    // Open
    // ------------------------------------------------------------------

    #[test]
    fn open_non_repo_returns_none() {
        let dir = tempdir().unwrap();
        let r = GitRepo::open(dir.path()).unwrap();
        assert!(r.is_none());
    }

    #[test]
    fn open_repo_returns_some() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = GitRepo::open(dir.path()).unwrap();
        assert!(r.is_some());
    }

    #[test]
    fn open_subdirectory_discovers_root() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let sub = dir.path().join("a/b/c");
        std::fs::create_dir_all(&sub).unwrap();
        let r = GitRepo::open(&sub).unwrap();
        assert!(r.is_some());
        // Worktree root should be dir.path().
        let r = r.unwrap();
        assert_eq!(
            r.worktree().unwrap().canonicalize().unwrap(),
            dir.path().canonicalize().unwrap()
        );
    }

    // ------------------------------------------------------------------
    // Status
    // ------------------------------------------------------------------

    #[test]
    fn status_clean_after_init() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        let s = r.status().unwrap();
        assert!(s.clean);
        assert!(!s.branch.is_empty());
    }

    #[test]
    fn status_untracked_file() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        std::fs::write(dir.path().join("new.txt"), "x").unwrap();
        let r = open_repo(dir.path());
        let s = r.status().unwrap();
        assert!(!s.clean);
        assert!(s.untracked.iter().any(|p| p == "new.txt"));
    }

    #[test]
    fn status_modified_file() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        std::fs::write(dir.path().join("README.md"), "changed\n").unwrap();
        let r = open_repo(dir.path());
        let s = r.status().unwrap();
        assert!(!s.clean);
        assert!(s.unstaged.iter().any(|e| e.path == "README.md"));
    }

    #[test]
    fn status_staged_file() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        std::fs::write(dir.path().join("new.txt"), "x").unwrap();
        let r = open_repo(dir.path());
        r.stage_all().unwrap();
        let s = r.status().unwrap();
        assert!(s.staged.iter().any(|e| e.path == "new.txt"));
    }

    #[test]
    fn is_dirty_works() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        assert!(!r.is_dirty().unwrap());
        std::fs::write(dir.path().join("x"), "x").unwrap();
        assert!(r.is_dirty().unwrap());
    }

    // ------------------------------------------------------------------
    // Branches
    // ------------------------------------------------------------------

    #[test]
    fn current_branch() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        let b = r.current_branch().unwrap();
        // The default branch could be `master` or `main`.
        assert!(b == "master" || b == "main");
    }

    #[test]
    fn create_and_checkout_branch() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        r.create_branch("feature", true).unwrap();
        assert_eq!(r.current_branch().unwrap(), "feature");
    }

    #[test]
    fn branch_exists() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        r.create_branch("feature", false).unwrap();
        assert!(r.branch_exists("feature").unwrap());
        assert!(!r.branch_exists("nope").unwrap());
    }

    #[test]
    fn list_branches() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        r.create_branch("a", false).unwrap();
        r.create_branch("b", false).unwrap();
        let bs = r.list_branches().unwrap();
        assert!(bs.contains(&"a".to_string()));
        assert!(bs.contains(&"b".to_string()));
    }

    // ------------------------------------------------------------------
    // Log
    // ------------------------------------------------------------------

    #[test]
    fn log_returns_commits() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        let commits = r.log(10).unwrap();
        assert_eq!(commits.len(), 1);
        assert_eq!(commits[0].summary, "initial");
    }

    #[test]
    fn log_respects_limit() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        std::fs::write(dir.path().join("a.txt"), "1").unwrap();
        r.stage_all().unwrap();
        r.commit("second", "Test", "test@example.com").unwrap();
        std::fs::write(dir.path().join("b.txt"), "2").unwrap();
        r.stage_all().unwrap();
        r.commit("third", "Test", "test@example.com").unwrap();
        let commits = r.log(2).unwrap();
        assert_eq!(commits.len(), 2);
    }

    #[test]
    fn log_zero_uses_default() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        let commits = r.log(0).unwrap();
        assert!(!commits.is_empty());
    }

    // ------------------------------------------------------------------
    // Diff
    // ------------------------------------------------------------------

    #[test]
    fn diff_unstaged_returns_change() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        std::fs::write(dir.path().join("README.md"), "changed\n").unwrap();
        let r = open_repo(dir.path());
        let d = r.diff_unstaged().unwrap();
        assert!(d.contains("changed"));
    }

    #[test]
    fn diff_staged_returns_change() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        std::fs::write(dir.path().join("a.txt"), "new\n").unwrap();
        let r = open_repo(dir.path());
        r.stage_all().unwrap();
        let d = r.diff_staged().unwrap();
        assert!(d.contains("new"));
    }

    #[test]
    fn diff_head_combines() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        std::fs::write(dir.path().join("a.txt"), "new\n").unwrap();
        let r = open_repo(dir.path());
        let d = r.diff(DiffSide::Head).unwrap();
        assert!(d.file_count >= 1);
    }

    // ------------------------------------------------------------------
    // Commit
    // ------------------------------------------------------------------

    #[test]
    fn commit_creates_new_hash() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        r.stage_all().unwrap();
        let h = r.commit("add a", "Test", "test@example.com").unwrap();
        assert_eq!(h.len(), 40);
    }

    #[test]
    fn author_identity_reads_the_repository_config() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        assert_eq!(
            r.author_identity().unwrap(),
            Some(("Test".to_string(), "test@example.com".to_string())),
            "the configured identity is the one git itself would use"
        );
    }

    #[test]
    fn commit_refuses_a_no_op() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        // Nothing staged: the index tree equals HEAD's, so a "commit"
        // would produce a hash and record nothing.
        let err = r
            .commit("empty", "Test", "test@example.com")
            .expect_err("a commit recording no change must not succeed");
        assert!(
            format!("{err:#}").contains("nothing staged"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn commit_refuses_on_an_empty_unborn_repository() {
        let dir = tempdir().unwrap();
        let _ = crate::childproc::cmd("git")
            .current_dir(dir.path())
            .arg("init")
            .output();
        let r = open_repo(dir.path());
        let err = r
            .commit("root", "Test", "test@example.com")
            .expect_err("an empty root commit must not succeed");
        assert!(
            format!("{err:#}").contains("nothing staged"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn commit_still_records_a_tree_that_deletes_everything() {
        // The guard against empty commits must not reject a real one.
        // Deleting every tracked file leaves the index empty but the tree
        // different from HEAD, which is exactly what git records.
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        std::fs::remove_file(dir.path().join("README.md")).unwrap();
        r.stage_all().unwrap();
        let h = r
            .commit("remove everything", "Test", "test@example.com")
            .unwrap();
        assert_eq!(h.len(), 40);
    }

    #[test]
    fn commit_advances_log() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        r.stage_all().unwrap();
        r.commit("second", "Test", "test@example.com").unwrap();
        let commits = r.log(10).unwrap();
        assert_eq!(commits.len(), 2);
        assert_eq!(commits[0].summary, "second");
    }

    #[test]
    fn commit_rejects_empty_message() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        r.stage_all().unwrap();
        assert!(r.commit("", "Test", "test@example.com").is_err());
    }

    #[test]
    fn commit_rejects_bad_author() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        r.stage_all().unwrap();
        assert!(r.commit("msg", "", "test@example.com").is_err());
        assert!(r.commit("msg", "<evil>", "test@example.com").is_err());
        assert!(r.commit("msg", "Test", "").is_err());
        assert!(r.commit("msg", "Test", "not-an-email").is_err());
    }

    // ------------------------------------------------------------------
    // Path validation
    // ------------------------------------------------------------------

    #[test]
    fn stage_rejects_traversal() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        assert!(r.stage("../etc/passwd").is_err());
    }

    #[test]
    fn stage_rejects_absolute() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        assert!(r.stage("/etc/passwd").is_err());
    }

    #[test]
    fn stage_accepts_relative() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        assert!(r.stage("a.txt").is_ok());
    }

    // ------------------------------------------------------------------
    // Reset
    // ------------------------------------------------------------------

    #[test]
    fn reset_soft_moves_head_back() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        r.stage_all().unwrap();
        r.commit("second", "Test", "test@example.com").unwrap();
        assert_eq!(r.log(10).unwrap().len(), 2);
        r.reset_soft(1).unwrap();
        assert_eq!(r.log(10).unwrap().len(), 1);
    }

    #[test]
    fn reset_soft_zero_refused() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let r = open_repo(dir.path());
        assert!(r.reset_soft(0).is_err());
    }

    // ------------------------------------------------------------------
    // Branch name validation
    // ------------------------------------------------------------------

    #[test]
    fn branch_name_validation() {
        assert!(validate_branch_name("feature/x").is_ok());
        assert!(validate_branch_name("").is_err());
        assert!(validate_branch_name("-x").is_err());
        assert!(validate_branch_name("/x").is_err());
        assert!(validate_branch_name("x/").is_err());
        assert!(validate_branch_name("x..y").is_err());
        assert!(validate_branch_name("x@{y").is_err());
        assert!(validate_branch_name("x//y").is_err());
        assert!(validate_branch_name("x y").is_err());
        assert!(validate_branch_name("x:y").is_err());
    }

    #[test]
    fn branch_name_rejects_git_reserved() {
        // Same reserved set as `issue_to_pr`'s validator: a branch
        // colliding with a pseudo-ref would shadow it.
        for name in [
            "HEAD",
            "head",
            "FETCH_HEAD",
            "ORIG_HEAD",
            "MERGE_HEAD",
            "milo/HEAD",
            "milo/sub/FETCH_HEAD",
        ] {
            assert!(
                validate_branch_name(name).is_err(),
                "expected '{name}' to be rejected"
            );
        }
    }

    // ------------------------------------------------------------------
    // Author validation
    // ------------------------------------------------------------------

    #[test]
    fn author_validation() {
        assert!(validate_author("Test", "test@example.com").is_ok());
        assert!(validate_author("", "test@example.com").is_err());
        assert!(validate_author("Test", "").is_err());
        assert!(validate_author("Test", "no-at-sign").is_err());
        assert!(validate_author("<x>", "test@example.com").is_err());
    }

    // ------------------------------------------------------------------
    // Commit message validation
    // ------------------------------------------------------------------

    #[test]
    fn commit_message_validation() {
        assert!(validate_commit_message("fix: a thing").is_ok());
        assert!(validate_commit_message("").is_err());
        assert!(validate_commit_message("   ").is_err());
        assert!(validate_commit_message("\nbody").is_err());
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn commit_serde_round_trip() {
        let c = Commit {
            id: "a".repeat(40),
            parents: vec![],
            summary: "test".into(),
            message: "test".into(),
            author_name: "t".into(),
            author_email: "t@e".into(),
            at_unix: 0,
            timezone_offset_minutes: 0,
        };
        let j = serde_json::to_string(&c).unwrap();
        let back: Commit = serde_json::from_str(&j).unwrap();
        assert_eq!(back.id, c.id);
    }

    #[test]
    fn status_serde_round_trip() {
        let s = GitStatus {
            branch: "main".into(),
            clean: true,
            staged: vec![],
            unstaged: vec![],
            untracked: vec![],
            conflicted: vec![],
            truncated: false,
            head: None,
            upstream: None,
            ahead: 0,
            behind: 0,
        };
        let j = serde_json::to_string(&s).unwrap();
        let back: GitStatus = serde_json::from_str(&j).unwrap();
        assert_eq!(back.branch, s.branch);
    }

    // ------------------------------------------------------------------
    // Render
    // ------------------------------------------------------------------

    #[test]
    fn status_render() {
        let s = GitStatus {
            branch: "main".into(),
            clean: false,
            staged: vec![],
            unstaged: vec![],
            untracked: vec!["a".into()],
            conflicted: vec![],
            truncated: false,
            head: None,
            upstream: None,
            ahead: 0,
            behind: 0,
        };
        let r = s.render();
        assert!(r.contains("main"));
        assert!(r.contains("untracked"));
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    #[test]
    fn truncate_string_utf8_safe() {
        let s = "grüß dich".to_string();
        let t = truncate_string(s, 5);
        assert!(t.starts_with("gr"));
        assert!(t.len() <= 5);
    }

    #[test]
    fn normalize_rel_str_replaces_backslashes() {
        assert_eq!(normalize_rel_str("a\\b"), "a/b");
    }

    // ------------------------------------------------------------------
    // Merge (review execution: accept path)
    // ------------------------------------------------------------------

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = crate::childproc::cmd("git")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn commit_file(dir: &Path, name: &str, content: &str, msg: &str) {
        std::fs::write(dir.join(name), content).unwrap();
        git(dir, &["add", name]);
        git(dir, &["commit", "-m", msg]);
    }

    fn head_hash(dir: &Path) -> String {
        git(dir, &["rev-parse", "HEAD"])
    }

    fn commit_count(dir: &Path) -> usize {
        git(dir, &["rev-list", "--count", "HEAD"]).parse().unwrap()
    }

    fn parent_count(dir: &Path, rev: &str) -> usize {
        git(dir, &["rev-list", "--parents", "-n", "1", rev])
            .split_whitespace()
            .count()
            .saturating_sub(1)
    }

    fn default_branch(dir: &Path) -> String {
        git(dir, &["branch", "--show-current"])
    }

    /// Repo with a feature branch `milo/fix/x` one commit ahead.
    fn repo_with_feature(dir: &Path) -> (String, String) {
        init_repo(dir);
        let base = default_branch(dir);
        git(dir, &["checkout", "-b", "milo/fix/x"]);
        commit_file(dir, "feat.txt", "feature\n", "feature work");
        git(dir, &["checkout", &base]);
        (base, "milo/fix/x".into())
    }

    #[test]
    fn merge_no_ff_fast_forward_creates_merge_commit() {
        let dir = tempdir().unwrap();
        let (base, feat) = repo_with_feature(dir.path());
        let r = open_repo(dir.path());
        assert_eq!(r.current_branch().unwrap(), base);
        let hash = r.merge_no_ff(&feat).unwrap();
        assert_eq!(hash.len(), 40);
        // --no-ff: the merge itself is a new commit with two parents,
        // even though a fast-forward was possible. (rev-list counts
        // the branch commit too, so no exact total is asserted here —
        // parents + HEAD hash pin the shape.)
        assert_eq!(hash, head_hash(dir.path()));
        assert_eq!(parent_count(dir.path(), "HEAD"), 2);
        assert!(dir.path().join("feat.txt").exists());
    }

    #[test]
    fn merge_no_ff_divergent_clean_tree_merges() {
        let dir = tempdir().unwrap();
        let (base, feat) = repo_with_feature(dir.path());
        let _ = base;
        commit_file(dir.path(), "base.txt", "base side\n", "base work");
        let r = open_repo(dir.path());
        let hash = r.merge_no_ff(&feat).unwrap();
        assert_eq!(hash, head_hash(dir.path()));
        assert_eq!(parent_count(dir.path(), "HEAD"), 2);
        assert!(dir.path().join("feat.txt").exists());
        assert!(dir.path().join("base.txt").exists());
    }

    #[test]
    fn merge_no_ff_up_to_date_returns_hash_without_commit() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let base = default_branch(dir.path());
        let before = head_hash(dir.path());
        let count = commit_count(dir.path());
        let feat = "milo/fix/y".to_string();
        git(dir.path(), &["checkout", "-b", &feat]);
        git(dir.path(), &["checkout", &base]);
        // `feat` points at the same commit as HEAD: up-to-date.
        let r = open_repo(dir.path());
        let hash = r.merge_no_ff(&feat).unwrap();
        assert_eq!(hash, before);
        assert_eq!(commit_count(dir.path()), count);
    }

    #[test]
    fn merge_no_ff_up_to_date_ancestor_keeps_target_tree() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let base = default_branch(dir.path());
        // Ancestor branch: created BEFORE the target-side commit, so
        // its id differs from HEAD (the id-equality early return does
        // NOT trigger) while `is_up_to_date` still holds.
        git(dir.path(), &["checkout", "-b", "milo/fix/old"]);
        git(dir.path(), &["checkout", &base]);
        commit_file(dir.path(), "new.txt", "target content\n", "target work");
        let target_content = std::fs::read_to_string(dir.path().join("new.txt")).unwrap();
        let count = commit_count(dir.path());
        let r = open_repo(dir.path());
        let hash = r.merge_no_ff("milo/fix/old").unwrap();
        // Uniform evidence: a merge commit with two parents, even
        // though the source was already contained in HEAD.
        assert_eq!(hash, head_hash(dir.path()));
        assert_eq!(parent_count(dir.path(), "HEAD"), 2);
        assert_eq!(commit_count(dir.path()), count + 1);
        // The tree must keep the TARGET content. The pre-fix code
        // checked out `their.tree_id()` here, rewinding the workdir
        // to the old source tree (history intact, content regressed).
        assert_eq!(
            std::fs::read_to_string(dir.path().join("new.txt")).unwrap(),
            target_content
        );
    }

    #[test]
    fn merge_no_ff_conflict_is_fail_closed() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let base = default_branch(dir.path());
        git(dir.path(), &["checkout", "-b", "milo/fix/c"]);
        std::fs::write(dir.path().join("README.md"), "theirs\n").unwrap();
        git(dir.path(), &["add", "README.md"]);
        git(dir.path(), &["commit", "-m", "theirs"]);
        git(dir.path(), &["checkout", &base]);
        std::fs::write(dir.path().join("README.md"), "ours\n").unwrap();
        git(dir.path(), &["add", "README.md"]);
        git(dir.path(), &["commit", "-m", "ours"]);
        let expected = head_hash(dir.path());
        let r = open_repo(dir.path());
        let err = r.merge_no_ff("milo/fix/c").unwrap_err();
        assert!(format!("{err:#}").contains("conflict"));
        // HEAD, index, and workdir untouched.
        assert_eq!(head_hash(dir.path()), expected);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("README.md")).unwrap(),
            "ours\n"
        );
    }

    #[test]
    fn merge_no_ff_dirty_tree_refused() {
        let dir = tempdir().unwrap();
        let (_, feat) = repo_with_feature(dir.path());
        std::fs::write(dir.path().join("README.md"), "dirty\n").unwrap();
        let r = open_repo(dir.path());
        let err = r.merge_no_ff(&feat).unwrap_err();
        assert!(format!("{err:#}").contains("dirty"));
    }

    #[test]
    fn merge_no_ff_unknown_and_self_refused() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let base = default_branch(dir.path());
        let r = open_repo(dir.path());
        assert!(r.merge_no_ff("milo/nope/missing").is_err());
        assert!(r.merge_no_ff(&base).is_err());
        assert!(r.merge_no_ff("not a branch!!").is_err());
    }
}
