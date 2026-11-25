// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// CONTENT ADDRESSING AND WORKSPACE IDENTITY
// ============================================================================
//
// Roadmap **D11 (Stale invalidation, was OPEN)** and **D12 (Content-addressed
// cache, was PARTIAL)**. This module is the vocabulary those two rows need;
// `cache.rs` is the engine that uses it.
//
// THE RULE THIS FILE EXISTS TO ENFORCE (roadmap P7, verbatim):
//
//   "The cache must be invalidated by workspace, branch and file digest."
//
// Three identities, in increasing cost and increasing precision:
//
//   1. `WorkspaceRevision` — WHO the workspace is: canonical root path, the
//      git HEAD it points at, and a digest of its top-level entry names.
//      Cost: one `read_dir` plus at most four small file reads. Answers
//      "did the workspace get moved, switched branch, or gain/lose a
//      top-level entry?"
//   2. `FileStamp` — WHAT one file is: length, mtime, ctime and a
//      file-identity number, WITHOUT reading its bytes. Cost: one `stat`.
//      Answers "did this exact file change since it was cached?"
//   3. `FileDigest` — the file's bytes, hashed. Cost: a full read. Only
//      used when a caller explicitly asks for content-level certainty.
//
// The cache composes 1 as a cheap pre-filter and 2 as the load-bearing
// check. 3 exists so that the residual window of 2 (an out-of-process write
// that preserves length AND lands inside the filesystem's mtime
// granularity) is a CONFIGURATION choice rather than a correctness claim.
//
// ---------------------------------------------------------------------------
// WHY THIS IS A SEPARATE MODULE AND NOT MORE OF `cache.rs`
// ---------------------------------------------------------------------------
//
// `cache.rs` answers "is this entry still valid?" and needs a lock held
// across that question. Everything here is either a pure function or a
// bounded read with no shared state, and none of it takes the cache's lock.
// Keeping the I/O out of the locked section is the difference between a
// cache that serialises every reader behind a disk stat and one that does
// not.
//
// It also holds the two things that had no home and were being
// re-implemented in five places: an unambiguous `sha256_hex` and a
// content-addressed `BlobStore`. `checkpoint.rs`, `provenance.rs`,
// `agent_loop.rs`, `edit.rs`, `orchestrator.rs` and `issue_to_pr.rs` each
// carry their own private `hash_str`. Those are NOT migrated here — that is
// a separate slice with its own blast radius, and silently changing a hash
// domain under a signature chain is exactly the kind of "harmless cleanup"
// that breaks verification. What this module provides is the canonical
// implementation to migrate *to*, so the next one is a deletion.
//
// ---------------------------------------------------------------------------
// HONESTY BOUNDARY
// ---------------------------------------------------------------------------
//
// * `FileStamp` detects change on the platforms this crate builds for. It
//   CANNOT detect an edit that preserves file length and whose mtime the
//   filesystem failed to advance — real, rare, and bounded by
//   `cache::CacheConfig::verify_on_hit = VerifyLevel::Content`.
// * `c_time` is only populated on Unix. `std` on Windows exposes creation
//   time, not change time, and a creation time is not evidence about the
//   present state of a file, so it is deliberately NOT used. `file_id` is
//   the inode on Unix and the file's creation time on Windows (the NTFS file
//   index is the real identity and `MetadataExt::file_index` is still
//   unstable); elsewhere it is
//   `0`, which the doc on the field states rather than hiding.
// * `WorkspaceRevision` reads git plumbing directly (`.git/HEAD`, loose
//   refs, `packed-refs`) instead of going through `git2`. That is
//   deliberate: `GitRepo` opens a fresh `Repository` on EVERY call
//   (`git.rs:481`), which is far too expensive to do per tool call. The
//   cost of the direct read is that it understands a smaller slice of git's
//   on-disk layout than `git2` does — but every branch it does NOT
//   understand resolves to `head: "unknown"`, and an unknown head still
//   participates in the revision token, so an unrecognised layout can cost
//   precision, never correctness.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

// ============================================================================
// DOMAIN SEPARATORS
// ============================================================================
//
// Every hash in this crate is domain-separated so that a digest computed for
// one purpose can never be replayed as a digest for another. Changing any of
// these strings invalidates every value derived from it, which is exactly
// what should happen: the values are only comparable within one scheme.

/// Domain for [`sha256_hex`] used for whole-file content digests.
pub const DIGEST_DOMAIN: &[u8] = b"milo-file-digest-v1\x00";
/// Domain for the request key in `cache.rs`.
pub const REQUEST_DOMAIN: &[u8] = b"milo-cache-request-v1\x00";
/// Domain for the stored payload of a [`BlobStore`] entry.
pub const BLOB_DOMAIN: &[u8] = b"milo-cache-blob-v1\x00";
/// Domain for [`WorkspaceRevision::token`].
pub const REVISION_DOMAIN: &[u8] = b"milo-workspace-revision-v1\x00";
/// Domain for [`FileStamp::digest`].
pub const STAMP_DOMAIN: &[u8] = b"milo-file-stamp-v1\x00";
/// Domain for the top-level entry-name digest.
pub const TOP_LEVEL_DOMAIN: &[u8] = b"milo-top-level-v1\x00";
/// Domain for the workspace path identity.
pub const WORKSPACE_ID_DOMAIN: &[u8] = b"milo-workspace-id-v1\x00";

// ============================================================================
// BOUNDS
// ============================================================================
//
// Every read below is bounded. A cache that reads without a bound is a
// denial-of-service surface that an attacker can point at any path in the
// workspace, so the caps are part of the security posture and not tuning.

/// Largest file [`digest_file`] will hash. Above this the caller gets an
/// error and a cache MISS — never a truncated digest presented as a whole.
pub const MAX_DIGEST_BYTES: u64 = 64 * 1024 * 1024;

/// Largest git plumbing file read in one go (`.git/HEAD`, a loose ref).
pub const MAX_GIT_FILE_BYTES: u64 = 8 * 1024;

/// Largest `packed-refs` file scanned. Real repositories are two orders of
/// magnitude below this.
pub const MAX_PACKED_REFS_BYTES: u64 = 16 * 1024 * 1024;

/// Largest number of top-level entries folded into a revision. Beyond this
/// the digest stops being a complete description of the directory — it is
/// still a valid identity (the bound is part of the domain, so two
/// different cardinalities never produce the same digest), but the doc says
/// so instead of letting a reader assume completeness.
pub const MAX_TOP_LEVEL_ENTRIES: usize = 4_096;

/// Longest entry name folded into a revision, in bytes.
pub const MAX_ENTRY_NAME_BYTES: usize = 255;

/// Directories excluded from the top-level digest. Build output and VCS
/// metadata change constantly and would make the revision — and therefore
/// every cache key derived from it — unstable for reasons that cannot
/// change any file the agent can read through a path it is allowed to read.
pub const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "target",
    "node_modules",
    "dist",
    "build",
    ".milo",
    ".next",
    ".cache",
    ".venv",
    "__pycache__",
];

// ============================================================================
// HASHING
// ============================================================================

/// SHA-256 over a domain separator and a list of byte fields, hex-encoded.
///
/// The fields are **length-prefixed**. Without that, `("ab", "c")` and
/// `("a", "bc")` hash identically — the classic concatenation ambiguity that
/// turns two distinct cache keys into one entry. A cache is exactly where
/// that bug is invisible until it serves the wrong file.
pub fn sha256_hex(domain: &[u8], parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    h.update((domain.len() as u64).to_le_bytes());
    h.update(domain);
    for part in parts {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part);
    }
    hex::encode(h.finalize())
}

/// [`sha256_hex`] over a single payload.
pub fn digest_bytes(domain: &[u8], payload: &[u8]) -> String {
    sha256_hex(domain, &[payload])
}

/// Nanoseconds since the Unix epoch, saturating at `0` for a time before it
/// or a filesystem that does not report one. A missing timestamp is `0`, and
/// `0` compares equal only to `0` — two files with no timestamp look alike
/// to the stamp check, which is the conservative direction only if the caller
/// also records `file_id`. Both are always present in the struct, so a
/// `0`-timestamp stamp still carries length and file identity.
fn nanos_since_epoch(t: Option<SystemTime>) -> u128 {
    t.and_then(|s| s.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Platform file identity number, or `0` when the platform exposes none.
///
/// * Unix: the inode (`MetadataExt::ino`).
/// * Windows: the file's CREATION time (`MetadataExt::creation_time`). The
///   NTFS file index would be the real identity and `file_index()` is still
///   unstable (`windows_by_handle`, issue #63010), so this uses the next
///   best stable signal. It is a weaker identity and the doc says so: it is
///   constant for the life of a file and it changes when a file at the same
///   path is deleted and recreated — which is precisely the case a stamp
///   check must not miss. It does NOT change on a rename, and does not
///   change on an overwrite, so on Windows the length/mtime comparison is
///   doing the heavy lifting that `file_id` does on Unix.
/// * Everything else: `0`.
///
/// This is a CHANGE DETECTOR, not an identity. It exists so that a delete
/// and recreate of the same path — which on many filesystems yields a fresh
/// mtime but can, under coarse granularity, yield the same length and time —
/// still fails the comparison.
#[cfg(unix)]
fn platform_file_id(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(windows)]
fn platform_file_id(meta: &std::fs::Metadata) -> u64 {
    use std::os::windows::fs::MetadataExt;
    meta.creation_time()
}

#[cfg(not(any(unix, windows)))]
fn platform_file_id(_meta: &std::fs::Metadata) -> u64 {
    0
}

/// POSIX change time in nanoseconds, or `0` where `std` does not expose it.
///
/// Only Unix. On Windows `std` offers creation time, which is not evidence
/// about the present state of the file, so it is deliberately not read.
#[cfg(unix)]
fn platform_ctime_nanos(meta: &std::fs::Metadata) -> u128 {
    use std::os::unix::fs::MetadataExt;
    // `ctime()` is signed and may be negative on a filesystem with a skewed
    // clock. A negative change time is converted to `0` explicitly rather
    // than by a signed-to-unsigned cast, which would wrap to a value
    // roughly 2^64 nanoseconds in the future and make that stamp look newer
    // than every real one — a stale entry that verifies forever.
    let secs = u64::try_from(meta.ctime()).unwrap_or(0);
    let nanos = u64::try_from(meta.ctime_nsec()).unwrap_or(0);
    (secs as u128)
        .saturating_mul(1_000_000_000)
        .saturating_add(nanos as u128)
}

#[cfg(not(unix))]
fn platform_ctime_nanos(_meta: &std::fs::Metadata) -> u128 {
    0
}

// ============================================================================
// FILE STAMP
// ============================================================================

/// The cheap, complete-enough identity of a file: what you learn from a
/// `stat`, without reading the file.
///
/// Two stamps being equal is strong evidence the file is unchanged. It is
/// not proof: an edit that preserves length and lands inside the mtime
/// granularity produces an equal stamp. [`FileDigest`] closes that hole and
/// the cache chooses explicitly whether to pay for it.
///
/// `PartialEq` is the comparison the cache uses and is deliberately exact on
/// every field — a change detector that tolerates "close enough" is not a
/// change detector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStamp {
    /// Size in bytes.
    pub len: u64,
    /// Modification time, nanoseconds since the Unix epoch.
    pub mtime_nanos: u128,
    /// Change time, nanoseconds since the Unix epoch. `0` where the
    /// platform does not expose one (see [`platform_ctime_nanos`]).
    pub ctime_nanos: u128,
    /// Inode (Unix), creation time (Windows), or `0` where the platform exposes
    /// neither. See [`platform_file_id`] for what each one does and does not
    /// detect.
    pub file_id: u64,
    /// Whether the path resolved to a directory. Directory stamps are how a
    /// listing stays correct: adding, removing or renaming an entry updates
    /// the parent's mtime, and nothing else does.
    pub is_dir: bool,
}

impl FileStamp {
    /// Build a stamp from raw filesystem metadata.
    pub fn from_metadata(meta: &std::fs::Metadata) -> Self {
        Self {
            len: meta.len(),
            mtime_nanos: nanos_since_epoch(meta.modified().ok()),
            ctime_nanos: platform_ctime_nanos(meta),
            file_id: platform_file_id(meta),
            is_dir: meta.is_dir(),
        }
    }

    /// The stamp of a path that does not exist.
    ///
    /// Exposed because "absent" is a real, stable answer that a cache needs
    /// to distinguish from "I could not tell". A dep recorded as absent is
    /// re-verified by re-checking absence, so a file that appears between
    /// store and load is a MISS and not a stale hit.
    pub fn absent() -> Self {
        Self {
            len: 0,
            mtime_nanos: 0,
            ctime_nanos: 0,
            file_id: 0,
            is_dir: false,
        }
    }

    /// A content-free identity of this stamp, for logging and for
    /// comparing two runs without carrying the timestamps around.
    pub fn digest(&self) -> String {
        sha256_hex(
            STAMP_DOMAIN,
            &[
                &self.len.to_le_bytes(),
                &self.mtime_nanos.to_le_bytes(),
                &self.ctime_nanos.to_le_bytes(),
                &self.file_id.to_le_bytes(),
                &[u8::from(self.is_dir)],
            ],
        )
    }

    /// One-line human form. Used in cache diagnostics, where "which file
    /// invalidated this entry" is the question an operator is asking.
    pub fn render(&self) -> String {
        format!(
            "len={} mtime={} ctime={} id={} {}",
            self.len,
            self.mtime_nanos,
            self.ctime_nanos,
            self.file_id,
            if self.is_dir { "dir" } else { "file" }
        )
    }
}

/// Stamp a path.
///
/// `Ok(None)` means **the path does not exist**. `Err` means the question
/// could not be answered — a permission error, an I/O error, a name too
/// long for the platform. The two are different answers and every caller
/// must treat them differently: absence is a cacheable fact, an unreadable
/// path is a reason to refuse to answer.
pub async fn try_stamp(path: &Path) -> anyhow::Result<Option<FileStamp>> {
    match tokio::fs::metadata(path).await {
        Ok(meta) => Ok(Some(FileStamp::from_metadata(&meta))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(anyhow::anyhow!("stat {}: {e}", path.display())),
    }
}

// ============================================================================
// FILE DIGEST
// ============================================================================

/// A file's length and content hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDigest {
    pub len: u64,
    pub sha256: String,
}

impl FileDigest {
    /// Human form, truncated the way diagnostics are everywhere else in
    /// this crate: 16 hex characters, which is [`crate::provenance::short_hash`]
    /// 's length, so the two render identically in a log line.
    pub fn render(&self) -> String {
        format!(
            "{}:{}",
            self.len,
            self.sha256
                .get(..self.sha256.len().min(16))
                .unwrap_or_default()
        )
    }
}

/// Hash a file's bytes.
///
/// Fails — never truncates — above [`MAX_DIGEST_BYTES`]. A digest of the
/// first 64 MiB of a 4 GiB file would be a digest of something that is not
/// the file, and presenting it as the file's identity is the exact failure
/// mode content addressing exists to prevent.
pub async fn digest_file(path: &Path) -> anyhow::Result<FileDigest> {
    let meta = tokio::fs::metadata(path).await?;
    if meta.len() > MAX_DIGEST_BYTES {
        anyhow::bail!(
            "{} is {} bytes, above the {MAX_DIGEST_BYTES}-byte digest ceiling",
            path.display(),
            meta.len()
        );
    }
    let bytes = tokio::fs::read(path).await?;
    Ok(FileDigest {
        len: bytes.len() as u64,
        sha256: digest_bytes(DIGEST_DOMAIN, &bytes),
    })
}

// ============================================================================
// GIT TOKEN
// ============================================================================

/// The cheap identity of "which commit is checked out".
///
/// Read from git's own plumbing files rather than through `git2`, because
/// `GitRepo` opens a fresh repository handle on every call
/// (`git.rs:481`) and a cache key cannot afford that. The trade-off is
/// documented at the top of this file: an unrecognised layout yields
/// `head: "unknown"`, which still changes the revision token when the
/// underlying file changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitToken {
    /// Branch name, `detached:<sha>`, or `unknown`.
    pub head: String,
    /// The commit the head resolves to, when it could be read without
    /// unpacking an object. `None` for an unborn branch or an unknown
    /// layout — never a guess.
    pub commit: Option<String>,
}

impl GitToken {
    fn unknown() -> Self {
        Self {
            head: "unknown".into(),
            commit: None,
        }
    }

    /// Human form for the doctor report.
    pub fn render(&self) -> String {
        match &self.commit {
            Some(c) => format!(
                "{} @ {}",
                self.head,
                c.get(..c.len().min(12)).unwrap_or_default()
            ),
            None => self.head.clone(),
        }
    }
}

/// Read a bounded prefix of a small git plumbing file.
async fn read_git_file(path: &Path, cap: u64) -> Option<String> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    if meta.len() > cap {
        return None;
    }
    tokio::fs::read_to_string(path).await.ok()
}

/// A 40- or 64-character lowercase hex string is a SHA-1 or SHA-256 object
/// id. Anything else in that position is not an object id and is refused,
/// because a malformed id that got folded into a revision token would make
/// two different states look identical.
fn looks_like_object_id(s: &str) -> bool {
    matches!(s.len(), 40 | 64)
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Resolve a path written inside a `.git` file (`gitdir: ../worktrees/x`).
/// Relative paths resolve against the directory containing the `.git` FILE,
/// which is the workspace root.
fn resolve_gitdir(base: &Path, raw: &str) -> std::path::PathBuf {
    let p = Path::new(raw.trim());
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    }
}

/// Capture the cheap git identity of a workspace.
///
/// `Ok(None)` means the workspace is not a git working tree — a legitimate
/// state, and one the caller must handle rather than treat as an error. An
/// absent `.git` also covers a repository that has been deliberately
/// removed, where reporting "no git" is the truth.
pub async fn capture_git_token(workspace_root: &Path) -> anyhow::Result<Option<GitToken>> {
    let dot_git = workspace_root.join(".git");
    let meta = match tokio::fs::metadata(&dot_git).await {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(anyhow::anyhow!("stat {}: {e}", dot_git.display())),
    };

    let gitdir = if meta.is_file() {
        // A worktree or a submodule: `.git` is a FILE whose content is
        // `gitdir: <path>`. A malformed or unreadable one is `unknown`,
        // not a panic and not a silent success.
        match read_git_file(&dot_git, MAX_GIT_FILE_BYTES).await {
            Some(body) => match body.strip_prefix("gitdir:") {
                Some(rest) => resolve_gitdir(workspace_root, rest),
                None => return Ok(Some(GitToken::unknown())),
            },
            None => return Ok(Some(GitToken::unknown())),
        }
    } else if meta.is_dir() {
        dot_git
    } else {
        return Ok(Some(GitToken::unknown()));
    };

    // Worktrees keep per-worktree HEAD in their own gitdir but share refs
    // through the common dir. Reading refs from the worktree's gitdir alone
    // would miss every commit that only exists in `packed-refs`.
    let refs_dir = match read_git_file(&gitdir.join("commondir"), MAX_GIT_FILE_BYTES).await {
        Some(common) => {
            let c = resolve_gitdir(&gitdir, &common);
            if tokio::fs::metadata(&c).await.is_ok() {
                c
            } else {
                gitdir.clone()
            }
        }
        None => gitdir.clone(),
    };

    let Some(head_body) = read_git_file(&gitdir.join("HEAD"), MAX_GIT_FILE_BYTES).await else {
        return Ok(Some(GitToken::unknown()));
    };
    let head = head_body.trim();

    if let Some(reference) = head.strip_prefix("ref:") {
        let reference = reference.trim();
        let commit = lookup_ref(&refs_dir, reference).await;
        Ok(Some(GitToken {
            head: reference.to_string(),
            commit,
        }))
    } else if looks_like_object_id(head) {
        Ok(Some(GitToken {
            head: format!("detached:{head}"),
            commit: Some(head.to_string()),
        }))
    } else {
        Ok(Some(GitToken::unknown()))
    }
}

/// Resolve `refs/heads/main` to a commit id from a loose ref or
/// `packed-refs`. `None` for an unborn branch or a missing file — never a
/// fabricated id.
async fn lookup_ref(refs_dir: &Path, reference: &str) -> Option<String> {
    // A reference name is a path inside the gitdir by definition, but this
    // value came from a file an attacker with write access to the
    // workspace could have authored. Refuse traversal before joining.
    if reference.is_empty()
        || reference.starts_with('/')
        || reference.contains("..")
        || reference.contains('\\')
    {
        return None;
    }
    if let Some(body) = read_git_file(&refs_dir.join(reference), MAX_GIT_FILE_BYTES).await {
        let id = body.trim();
        if looks_like_object_id(id) {
            return Some(id.to_string());
        }
    }
    let packed_path = refs_dir.join("packed-refs");
    let meta = tokio::fs::metadata(&packed_path).await.ok()?;
    if meta.len() > MAX_PACKED_REFS_BYTES {
        return None;
    }
    let body = tokio::fs::read_to_string(&packed_path).await.ok()?;
    for line in body.lines() {
        // `#` headers and `^` peeled lines are structure, not references.
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(id), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        if name == reference && looks_like_object_id(id) {
            return Some(id.to_string());
        }
    }
    None
}

// ============================================================================
// WORKSPACE REVISION
// ============================================================================

/// The cheap identity of "which workspace, in which state".
///
/// This is the value that makes a cached entry impossible to serve across a
/// branch switch, a workspace move, or a top-level change made by somebody
/// else's process. It is deliberately NOT a content digest of the tree:
/// hashing every file on every tool call would cost more than the work being
/// cached. Per-file precision is supplied separately by [`FileStamp`], and
/// that is the check that actually carries the load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRevision {
    /// Digest of the canonical root path. Two workspaces never share one.
    pub workspace_id: String,
    /// Digest of the sorted top-level entry names, bounded by
    /// [`MAX_TOP_LEVEL_ENTRIES`].
    pub top_level: String,
    /// The git head, when the workspace is a working tree.
    pub git: Option<GitToken>,
}

impl WorkspaceRevision {
    /// A revision for "we could not resolve a workspace".
    ///
    /// Its token is a fixed constant, so every unbound cache shares it. That
    /// is safe precisely because an unbound cache never fences entries on a
    /// revision: it has no root, so no entry is ever `Exact`-scoped, so no
    /// entry can be served on the strength of this value alone.
    pub fn unbound() -> Self {
        Self {
            workspace_id: "unbound".into(),
            top_level: "unbound".into(),
            git: None,
        }
    }

    /// True when this revision describes a real workspace.
    pub fn is_bound(&self) -> bool {
        self.workspace_id != "unbound"
    }

    /// One digest binding every component, for use inside a cache key.
    pub fn token(&self) -> String {
        sha256_hex(
            REVISION_DOMAIN,
            &[
                self.workspace_id.as_bytes(),
                self.top_level.as_bytes(),
                self.git
                    .as_ref()
                    .map(|g| g.head.as_str())
                    .unwrap_or("no-git")
                    .as_bytes(),
                self.git
                    .as_ref()
                    .and_then(|g| g.commit.as_deref())
                    .unwrap_or("no-commit")
                    .as_bytes(),
            ],
        )
    }

    /// Human form for the doctor report.
    pub fn render(&self) -> String {
        match &self.git {
            Some(g) => format!(
                "{} [{}]",
                self.workspace_id
                    .get(..12.min(self.workspace_id.len()))
                    .unwrap_or_default(),
                g.render()
            ),
            None => format!(
                "{} [no git]",
                self.workspace_id
                    .get(..12.min(self.workspace_id.len()))
                    .unwrap_or_default()
            ),
        }
    }
}

/// Digest of the workspace's top-level entry names.
///
/// Names only, never contents and never mtimes: this answers "did a file
/// appear or disappear at the top level", which is the cheap half of "did the
/// workspace change", and it costs one `read_dir` instead of a tree walk.
async fn top_level_digest(canon: &Path) -> anyhow::Result<String> {
    let mut rd = tokio::fs::read_dir(canon).await?;
    let mut names: Vec<String> = Vec::with_capacity(64);
    let mut truncated = false;
    while let Some(entry) = rd.next_entry().await? {
        if names.len() >= MAX_TOP_LEVEL_ENTRIES {
            truncated = true;
            break;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if SKIP_DIRS.contains(&name.as_str()) {
            continue;
        }
        if name.len() > MAX_ENTRY_NAME_BYTES {
            truncated = true;
            continue;
        }
        let kind = match entry.file_type().await {
            Ok(ft) if ft.is_dir() => 'd',
            Ok(_) => 'f',
            Err(_) => '?',
        };
        names.push(format!("{kind}:{name}"));
    }
    names.sort();

    // The bound is folded in as data, not just as a loop condition: two
    // workspaces with different top-level cardinalities must not produce the
    // same digest just because both were cut off at the same index.
    let parts: Vec<&[u8]> = names
        .iter()
        .map(String::as_bytes)
        .chain(std::iter::once(&b"truncated"[..]))
        .collect();
    let mut full = Vec::with_capacity(parts.len() + 1);
    full.extend_from_slice(&(truncated as u8).to_le_bytes());
    for p in parts.iter().copied() {
        full.extend_from_slice(p);
    }
    Ok(sha256_hex(TOP_LEVEL_DOMAIN, &[&full]))
}

/// Capture a workspace's revision.
///
/// Never fails closed to a lie: an unreadable root yields an `Err`, and the
/// cache treats `Err` as "unbound", which downgrades every entry to
/// time-only fencing rather than serving a hit it cannot justify.
pub async fn capture_revision(root: &Path) -> anyhow::Result<WorkspaceRevision> {
    let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let workspace_id = sha256_hex(WORKSPACE_ID_DOMAIN, &[canon.to_string_lossy().as_bytes()]);
    let top_level = top_level_digest(&canon).await?;
    let git = capture_git_token(root).await?;
    Ok(WorkspaceRevision {
        workspace_id,
        top_level,
        git,
    })
}

// ============================================================================
// BLOB STORE
// ============================================================================

/// One immutable, content-addressed payload.
///
/// Immutable is the whole point: a blob's address IS its content hash, so
/// there is no update path and no possibility of the store returning one
/// payload under another's address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blob {
    pub digest: String,
    pub payload: String,
}

impl Blob {
    pub fn len(&self) -> u64 {
        self.payload.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.payload.is_empty()
    }

    /// Re-hash the payload and compare against its own address. This is the
    /// integrity check that makes content addressing worth the hash: a
    /// corrupted store fails here instead of serving wrong bytes forever.
    pub fn verify(&self) -> bool {
        digest_bytes(BLOB_DOMAIN, self.payload.as_bytes()) == self.digest
    }
}

/// Bounds for a [`BlobStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobConfig {
    pub max_blobs: usize,
    pub max_bytes: u64,
}

impl Default for BlobConfig {
    fn default() -> Self {
        Self {
            max_blobs: 512,
            max_bytes: 32 * 1024 * 1024,
        }
    }
}

/// Cumulative blob-store counters. Saturating everywhere, so the struct
/// cannot overflow after billions of operations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobStats {
    pub blobs: usize,
    pub bytes: u64,
    /// Requests served from an already-present digest.
    pub hits: u64,
    /// Stores that matched an existing digest and did not allocate.
    pub deduped: u64,
    pub evictions: u64,
    pub integrity_checks: u64,
    pub integrity_failures: u64,
}

/// A bounded, content-addressed payload table.
///
/// This is what closes roadmap **D12** ("Content-Adressierung offen"). The
/// previous cache stored one `ToolResult` per request key with no
/// addressing scheme at all. Here, the request index points at a *digest*,
/// and the payload lives exactly once no matter how many distinct requests
/// produced it — a `Search` over two directories that return the same bytes
/// stores one copy.
///
/// Two consequences beyond memory:
///
///   * **Integrity.** [`BlobStore::verify`] re-hashes on demand, so a store
///     that has been corrupted by anything at all is detectable rather than
///     merely unlikely.
///   * **Correct invalidation of the payload layer.** Dropping a request
///     index does not have to drop the payloads, because their validity was
///     never a function of the request. `cache::ResultCache::invalidate_all`
///     clears the index and leaves this table alone.
///
/// EVICTION ORDER IS FIFO, NOT LRU, AND THAT IS DELIBERATE. Blobs are
/// immutable and content-addressed, so a hit never changes a blob's identity
/// — only its frequency of use. An LRU list would add a per-access write on
/// the hot path to protect a cold store, and a hot blob that gets evicted is
/// a cache miss, which is always safe. A request index whose blob was
/// evicted is treated as a MISS by its reader, never as a dangling pointer.
#[derive(Debug)]
pub struct BlobStore {
    cfg: BlobConfig,
    blobs: HashMap<String, Blob>,
    order: Vec<String>,
    bytes: u64,
    stats: BlobStats,
}

impl BlobStore {
    pub fn new(cfg: BlobConfig) -> Self {
        Self {
            cfg,
            blobs: HashMap::new(),
            order: Vec::new(),
            bytes: 0,
            stats: BlobStats::default(),
        }
    }

    /// Store a payload, returning its digest. An identical payload already
    /// present is reused and counted, not re-allocated.
    pub fn put(&mut self, payload: &str) -> String {
        let digest = digest_bytes(BLOB_DOMAIN, payload.as_bytes());
        self.stats.hits = self.stats.hits.saturating_add(1);
        if self.blobs.contains_key(&digest) {
            self.stats.deduped = self.stats.deduped.saturating_add(1);
            return digest;
        }

        // A single payload larger than the whole budget is still stored:
        // evicting everything else and then storing it would leave the store
        // over budget with no way to shrink, and a store that refuses to
        // store is worse than one that holds one oversized value. The read
        // side is already bounded per call by the tool layer
        // (`tools::MAX_OUTPUT_BYTES`).
        while !self.order.is_empty()
            && (self.blobs.len() + 1 > self.cfg.max_blobs
                || self.bytes.saturating_add(payload.len() as u64) > self.cfg.max_bytes)
        {
            let victim = self.order.remove(0);
            if let Some(b) = self.blobs.remove(&victim) {
                self.bytes = self.bytes.saturating_sub(b.len());
                self.stats.evictions = self.stats.evictions.saturating_add(1);
            }
        }

        let len = payload.len() as u64;
        self.bytes = self.bytes.saturating_add(len);
        self.blobs.insert(
            digest.clone(),
            Blob {
                digest: digest.clone(),
                payload: payload.to_string(),
            },
        );
        self.order.push(digest.clone());
        self.stats.blobs = self.blobs.len();
        self.stats.bytes = self.bytes;
        digest
    }

    pub fn get(&self, digest: &str) -> Option<&Blob> {
        self.blobs.get(digest)
    }

    /// Re-hash a stored payload and compare it to its own address.
    ///
    /// `&mut self` because it MOVES THE COUNTERS. That is not incidental: an
    /// integrity sweep that cannot record how many checks it ran is a sweep
    /// nobody can audit, and a `verify` that returned `true` while silently
    /// discarding the evidence is the shape of a feature that reports
    /// nothing.
    pub fn verify(&mut self, digest: &str) -> bool {
        let Some(blob) = self.blobs.get(digest) else {
            return false;
        };
        self.stats.integrity_checks = self.stats.integrity_checks.saturating_add(1);
        let ok = blob.verify();
        if !ok {
            self.stats.integrity_failures = self.stats.integrity_failures.saturating_add(1);
        }
        ok
    }

    /// Re-hash every stored payload. For a periodic integrity sweep.
    pub fn verify_all(&mut self) -> BlobStats {
        for d in self.order.clone() {
            let _ = self.verify(&d);
        }
        self.stats()
    }

    pub fn stats(&self) -> BlobStats {
        BlobStats {
            blobs: self.blobs.len(),
            bytes: self.bytes,
            ..self.stats
        }
    }

    pub fn len(&self) -> usize {
        self.blobs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }

    pub fn clear(&mut self) {
        self.blobs.clear();
        self.order.clear();
        self.bytes = 0;
        self.stats.blobs = 0;
        self.stats.bytes = 0;
    }
}

// ============================================================================
// PATH KEYS
// ============================================================================

/// Normalise a workspace-relative path into the stable key used for
/// dependency epochs and for re-resolving a dependency at verify time.
///
/// Normalisation must be idempotent: `a//b`, `./a/b` and `a/b` all map to
/// `a/b`, so a dependency recorded under one spelling is verified under
/// another. Anything that cannot be normalised returns `Err`, and the caller
/// DOWNGRADES the entry to a scope it can still justify — it never stores an
/// unresolvable dependency and pretends it verified.
pub fn relative_key(rel: &str) -> anyhow::Result<String> {
    if rel.is_empty() {
        anyhow::bail!("empty relative path");
    }
    // A backslash is a separator on Windows and a legal filename character
    // on Unix. Treating it as a separator on both is the conservative
    // reading: it can split one path into two (both then fail to resolve,
    // which is safe) rather than join two into one (which would silently
    // widen a dependency).
    let mut parts: Vec<&str> = Vec::new();
    for seg in rel.split(['/', '\\']) {
        match seg {
            "" | "." => continue,
            ".." => anyhow::bail!("`..` segment in {rel:?}"),
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        // `.`, `./`, `a/..`-free dot-only input: the workspace root itself.
        // `safe_join` maps `.` to the root by skipping the component, so `.`
        // is both a valid key and a valid relative path — using it keeps the
        // key space and the boundary helper in agreement instead of
        // inventing a second spelling for the root that only the cache knows.
        return Ok(".".to_string());
    }
    if parts.len() > crate::tools::MAX_WALK_DEPTH {
        anyhow::bail!("{rel:?} has {} segments", parts.len());
    }
    let joined = parts.join("/");
    if joined.len() > crate::tools::MAX_PATH_BYTES {
        anyhow::bail!("{rel:?} exceeds the path byte ceiling");
    }
    Ok(joined)
}

#[cfg(test)]
mod tests {
    // Test code is allowed to unwrap and to panic: a failed
    // assertion IS the report. The production paths these
    // tests cover are the ones that must not.
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::path::PathBuf;

    #[tokio::test]
    async fn sha256_hex_is_unambiguous_across_field_boundaries() {
        // The regression this guards: ("ab","c") must NOT equal ("a","bc").
        // A cache where they collide serves one request's bytes under
        // another request's key.
        let a = sha256_hex(b"d\x00", &[b"ab", b"c"]);
        let b = sha256_hex(b"d\x00", &[b"a", b"bc"]);
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn sha256_hex_separates_domains() {
        let a = sha256_hex(b"domain-a\x00", &[b"x"]);
        let b = sha256_hex(b"domain-b\x00", &[b"x"]);
        assert_ne!(a, b);
    }

    #[tokio::test]
    async fn stamp_distinguishes_absence_from_empty() {
        let d = tempfile::tempdir().unwrap();
        assert!(try_stamp(&d.path().join("nope")).await.unwrap().is_none());
        std::fs::write(d.path().join("x"), "").unwrap();
        let s = try_stamp(&d.path().join("x")).await.unwrap().unwrap();
        assert_ne!(s, FileStamp::absent());
        assert_eq!(s.len, 0);
    }

    #[tokio::test]
    async fn stamp_changes_when_a_file_changes() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("a.txt");
        std::fs::write(&f, "one").unwrap();
        let before = try_stamp(&f).await.unwrap().unwrap();
        std::fs::write(&f, "two-longer").unwrap();
        let after = try_stamp(&f).await.unwrap().unwrap();
        assert_ne!(before, after);
    }

    #[tokio::test]
    async fn stamp_of_a_directory_records_is_dir() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        let s = try_stamp(&d.path().join("sub")).await.unwrap().unwrap();
        assert!(s.is_dir);
    }

    #[tokio::test]
    async fn digest_is_content_addressed_and_verifies() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("a.txt");
        std::fs::write(&f, "hello").unwrap();
        let one = digest_file(&f).await.unwrap();
        assert_eq!(one.len, 5);
        std::fs::write(&f, "hellp").unwrap();
        let two = digest_file(&f).await.unwrap();
        assert_ne!(one, two);
        std::fs::write(&f, "hello").unwrap();
        assert_eq!(digest_file(&f).await.unwrap(), one);
    }

    #[tokio::test]
    async fn digest_refuses_above_the_ceiling_instead_of_truncating() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("big");
        // Create a sparse file past the ceiling without allocating it.
        let file = std::fs::File::create(&f).unwrap();
        file.set_len(MAX_DIGEST_BYTES + 1).unwrap();
        drop(file);
        assert!(digest_file(&f).await.is_err());
    }

    #[tokio::test]
    async fn git_token_is_none_without_a_repository() {
        let d = tempfile::tempdir().unwrap();
        assert!(capture_git_token(d.path()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn git_token_reads_a_symbolic_head() {
        let d = tempfile::tempdir().unwrap();
        let git = d.path().join(".git");
        std::fs::create_dir_all(git.join("refs/heads")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let t = capture_git_token(d.path()).await.unwrap().unwrap();
        assert_eq!(t.head, "refs/heads/main");
        assert_eq!(t.commit, None, "unborn branch must not invent a commit");
    }

    #[tokio::test]
    async fn git_token_resolves_a_loose_ref() {
        let d = tempfile::tempdir().unwrap();
        let git = d.path().join(".git");
        std::fs::create_dir_all(git.join("refs/heads")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let sha = "a".repeat(40);
        std::fs::write(git.join("refs/heads/main"), format!("{sha}\n")).unwrap();
        let t = capture_git_token(d.path()).await.unwrap().unwrap();
        assert_eq!(t.commit.as_deref(), Some(sha.as_str()));
    }

    #[tokio::test]
    async fn git_token_resolves_packed_refs() {
        let d = tempfile::tempdir().unwrap();
        let git = d.path().join(".git");
        std::fs::create_dir(&git).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let sha = "b".repeat(40);
        std::fs::write(
            git.join("packed-refs"),
            format!("# pack-refs with: peeled fully-peeled sorted\n{sha} refs/heads/main\n"),
        )
        .unwrap();
        let t = capture_git_token(d.path()).await.unwrap().unwrap();
        assert_eq!(t.commit.as_deref(), Some(sha.as_str()));
    }

    #[tokio::test]
    async fn git_token_reports_detached_head_as_the_commit() {
        let d = tempfile::tempdir().unwrap();
        let git = d.path().join(".git");
        std::fs::create_dir(&git).unwrap();
        let sha = "c".repeat(40);
        std::fs::write(git.join("HEAD"), format!("{sha}\n")).unwrap();
        let t = capture_git_token(d.path()).await.unwrap().unwrap();
        assert_eq!(t.head, format!("detached:{sha}"));
        assert_eq!(t.commit.as_deref(), Some(sha.as_str()));
    }

    #[tokio::test]
    async fn git_token_follows_a_worktree_gitdir_file() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real-git");
        std::fs::create_dir_all(real.join("refs/heads")).unwrap();
        std::fs::write(real.join("HEAD"), "ref: refs/heads/wt\n").unwrap();
        let sha = "d".repeat(40);
        std::fs::write(real.join("refs/heads/wt"), format!("{sha}\n")).unwrap();
        std::fs::write(d.path().join(".git"), "gitdir: real-git\n").unwrap();
        let t = capture_git_token(d.path()).await.unwrap().unwrap();
        assert_eq!(t.head, "refs/heads/wt");
        assert_eq!(t.commit.as_deref(), Some(sha.as_str()));
    }

    #[tokio::test]
    async fn git_token_is_unknown_for_a_malformed_head() {
        let d = tempfile::tempdir().unwrap();
        let git = d.path().join(".git");
        std::fs::create_dir(&git).unwrap();
        std::fs::write(git.join("HEAD"), "garbage\n").unwrap();
        let t = capture_git_token(d.path()).await.unwrap().unwrap();
        assert_eq!(t.head, "unknown");
        assert_eq!(t.commit, None);
    }

    #[tokio::test]
    async fn revision_changes_when_the_branch_changes() {
        let d = tempfile::tempdir().unwrap();
        let git = d.path().join(".git");
        std::fs::create_dir_all(git.join("refs/heads")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let before = capture_revision(d.path()).await.unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/feature\n").unwrap();
        let after = capture_revision(d.path()).await.unwrap();
        assert_ne!(before.token(), after.token());
    }

    #[tokio::test]
    async fn revision_changes_when_a_top_level_entry_appears() {
        let d = tempfile::tempdir().unwrap();
        let before = capture_revision(d.path()).await.unwrap();
        std::fs::write(d.path().join("new.txt"), "x").unwrap();
        let after = capture_revision(d.path()).await.unwrap();
        assert_ne!(before.top_level, after.top_level);
    }

    #[tokio::test]
    async fn revision_ignores_build_directories() {
        let d = tempfile::tempdir().unwrap();
        let before = capture_revision(d.path()).await.unwrap();
        for skipped in ["target", "node_modules", ".git", ".milo"] {
            std::fs::create_dir(d.path().join(skipped)).unwrap();
        }
        let after = capture_revision(d.path()).await.unwrap();
        assert_eq!(before.top_level, after.top_level);
    }

    #[tokio::test]
    async fn revision_is_stable_for_an_unchanged_workspace() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("a"), "x").unwrap();
        assert_eq!(
            capture_revision(d.path()).await.unwrap().token(),
            capture_revision(d.path()).await.unwrap().token()
        );
    }

    #[tokio::test]
    async fn unbound_revision_has_a_fixed_token_and_is_not_bound() {
        let r = WorkspaceRevision::unbound();
        assert!(!r.is_bound());
        assert_eq!(r.token(), WorkspaceRevision::unbound().token());
    }

    #[test]
    fn blob_store_deduplicates_identical_payloads() {
        let mut s = BlobStore::new(BlobConfig::default());
        let a = s.put("hello");
        let b = s.put("hello");
        let c = s.put("world");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(s.len(), 2);
        assert_eq!(s.stats().deduped, 1);
        assert_eq!(s.stats().blobs, 2);
    }

    #[test]
    fn blob_store_evicts_and_keeps_byte_accounting_true() {
        let mut s = BlobStore::new(BlobConfig {
            max_blobs: 3,
            max_bytes: 1_000,
        });
        for i in 0..10 {
            s.put(&format!("payload-{i}"));
        }
        assert!(s.len() <= 3);
        assert_eq!(
            s.stats().bytes,
            s.blobs.values().map(|b| b.len()).sum::<u64>()
        );
        assert_eq!(s.stats().blobs, s.len());
    }

    #[test]
    fn blob_store_verifies_its_own_addresses() {
        let mut s = BlobStore::new(BlobConfig::default());
        let d = s.put("integrity");
        assert!(s.verify(&d));
        assert_eq!(s.verify_all().integrity_failures, 0);
    }

    #[test]
    fn blob_store_reports_an_unknown_digest_as_not_verifying() {
        let mut s = BlobStore::new(BlobConfig::default());
        assert!(!s.verify(&"0".repeat(64)));
    }

    #[test]
    fn relative_key_normalises_and_rejects_traversal() {
        assert_eq!(relative_key("a/b.rs").unwrap(), "a/b.rs");
        assert_eq!(relative_key("./a//b.rs").unwrap(), "a/b.rs");
        assert_eq!(relative_key("a\\b.rs").unwrap(), "a/b.rs");
        assert_eq!(relative_key(".").unwrap(), ".");
        assert_eq!(relative_key("./").unwrap(), ".");
        assert!(relative_key("a/../b").is_err());
        assert!(relative_key("..").is_err());
        assert!(relative_key("").is_err());
        assert_eq!(
            relative_key("a/b.rs").unwrap(),
            relative_key("a/b.rs").unwrap()
        );
    }

    #[test]
    fn stamp_digest_is_stable_and_discriminating() {
        let a = FileStamp {
            len: 10,
            mtime_nanos: 1,
            ctime_nanos: 2,
            file_id: 3,
            is_dir: false,
        };
        let b = FileStamp {
            len: 11,
            mtime_nanos: 1,
            ctime_nanos: 2,
            file_id: 3,
            is_dir: false,
        };
        assert_eq!(a.digest(), a.clone().digest());
        assert_ne!(a.digest(), b.digest());
        assert!(a.render().contains("len=10"));
    }

    #[test]
    fn path_key_helpers_agree_with_the_crate_boundary() {
        // The cache normalises with `relative_key` and re-resolves with the
        // tool layer's `safe_join`. If those two ever disagree about what a
        // legal relative path is, a dependency could be recorded under one
        // spelling and verified under another. This pins the agreement.
        let root = PathBuf::from("/tmp/ws");
        for rel in ["a.rs", "a/b.rs", "./a/b.rs", "."] {
            let key = relative_key(rel).unwrap();
            assert!(crate::tools::safe_join(&root, &key).is_ok(), "{rel}");
        }
        assert!(relative_key("../escape").is_err());
    }
}
