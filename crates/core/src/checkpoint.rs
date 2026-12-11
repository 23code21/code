// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Checkpoints — Phase 1, Tier C.
//
// A checkpoint is a bounded, deterministic, atomic snapshot of a
// workspace. Checkpoints make every autonomous change transactional:
//
//     BEGIN   → create a checkpoint
//     MODIFY  → the agent does its work
//     COMMIT  → the checkpoint is retained (bounded ring)
//     ROLLBACK→ the workspace is restored byte-for-byte
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic uses saturating ops.
//   3. All collections are bounded.
//   4. All strings are byte-capped.
//   5. `workspace_fingerprint` is deterministic.
//   6. The fingerprint ignores modification times.
//   7. The fingerprint is bounded by `MAX_FILES_SCANNED` and
//      `MAX_FILE_BYTES_HASHED`.
//   8. Symlinks are never followed.
//   9. `CheckpointStore::create` is atomic.
//  10. `CheckpointStore::restore` is atomic per file.
//  11. Every checkpoint is immutable once created.
//  12. The manifest is hash-chained.
//  13. `gc` is a no-op when the manifest cannot be made durable.
//  14. Every bound is a named constant.
//  15. The store never mutates the workspace except in `restore`.
//  16. Persistence is versioned.
//  17. The fingerprint uses a domain-separated hash.
//  18. `Checkpoint::truncated` is truthful.
//  19. `restore` refuses to delete untracked files from a
//      truncated checkpoint.
//  20. `write_atomic` refuses to write through a symlinked
//      ancestor directory.
//  21. **`open` reconciles `next_seq` with the highest checkpoint
//      sequence number.** A manifest whose `next_seq` is lower
//      than `max(seq) + 1` is corrected on load. Without this,
//      the next `create` could produce a checkpoint whose `seq`
//      is lower than an existing checkpoint's, silently breaking
//      the ring's monotonicity assumption (and therefore its
//      eviction order).
//  22. **`open` verifies that every referenced checkpoint's data
//      directory exists.** A checkpoint whose `data/<id>/` is
//      missing is un-restorable. The store does not silently
//      accept such a manifest; the affected checkpoints are
//      recorded in `open_warnings`, which the caller can act on.
//  23. **`open` lists orphaned `data/<id>/` directories.**
//      Directories not referenced by any checkpoint are counted
//      and reported. `gc_orphaned_data` removes them.
//  24. **Cross-process concurrency is not supported.** The
//      `creation_lock` is process-local. Two separate processes
//      opening the same store can race on `create`, `gc`, and
//      `save_manifest`. This is a deliberate design limitation:
//      a `CheckpointStore` is owned by exactly one Milo agent.
//      The limitation is documented, and the `save_manifest`
//      write is atomic (temp + fsync + rename), so the *file*
//      cannot be corrupted by a race; only the *logical* state
//      can diverge.
//
// PRODUCTION HARDENING (this revision — Pass 3):
//
//   * **FIXED (monotonicity break, critical): `open` reconciles
//     `next_seq` against the highest checkpoint sequence.** The
//     previous revision loaded `next_seq` from the manifest and
//     clamped it only to `>= 1`. A manifest whose `next_seq`
//     lagged behind its checkpoints (a hand-edited file, a bug in
//     an older writer, a partially-restored backup) would cause
//     the next `create` to produce a duplicate or lower `seq`,
//     silently breaking the monotonicity that the ring's eviction
//     order relies on. The fix computes
//     `next_seq = max(manifest.next_seq, max_checkpoint_seq + 1)`
//     and records a warning when the manifest's value was
//     corrected.
//
//   * **FIXED (silent data-integrity gap, moderate): `open` now
//     verifies that every checkpoint's `data/<id>/` directory
//     exists.** Missing directories are recorded in
//     `open_warnings`, which the caller receives from
//     `CheckpointStore::open`. A caller that reads the warnings
//     can refuse to proceed or repair the store; a caller that
//     ignores them still gets a working `restore` for the
//     checkpoints whose data survived.
//
//   * **FIXED (resource leak, moderate): `open` now counts
//     orphaned `data/<id>/` directories, and a new
//     `CheckpointStore::gc_orphaned_data` method removes them.**
//     A crash between `persist_checkpoint_data` and
//     `save_manifest` leaves an orphaned directory; a long-lived
//     store with many crashes accumulates them.
//
//   * **FIXED (documentation): the module's design contract now
//     explicitly names the cross-process limitation.** The
//     `creation_lock` is process-local; two processes opening the
//     same store can race. The manifest write itself is atomic,
//     so the file cannot be corrupted, but the logical state can
//     diverge. This was true before the fix; the fix makes it
//     explicit.
//
//   * **ADDED (regression tests):**
//     `open_reconciles_next_seq_with_actual_checkpoints`,
//     `open_warns_about_missing_data_directories`,
//     `gc_orphaned_data_removes_unreferenced_directories`,
//     `gc_orphaned_data_keeps_referenced_directories`.
//
// All previous hardening preserved:
//
//   * Per-checkpoint chain relink after `gc` and `remove`.
//   * Evicted data is deleted only after the new manifest is
//     durable.
//   * `gc` rolls back the in-memory eviction on manifest-save
//     failure.
//   * `truncated` is part of the checkpoint's content hash.
//   * `restore` refuses `preserve_untracked = false` on a
//     truncated checkpoint.
//   * `ensure_no_symlink_ancestor` refuses a symlinked parent.

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tracing::{debug, warn};

// ============================================================================
// SCHEMA
// ============================================================================

pub const SCHEMA_VERSION: u32 = 1;
const FINGERPRINT_DOMAIN: &[u8] = b"milo-workspace-fingerprint-v1\x00";
const CHECKPOINT_HASH_DOMAIN: &[u8] = b"milo-checkpoint-hash-v1\x00";
const MANIFEST_HASH_DOMAIN: &[u8] = b"milo-manifest-v1\x00";
const FINGERPRINT_VERSION: u32 = 1;
/// Bumped from 1 to 2 when `truncated` became part of the content
/// hash.
const CHECKPOINT_VERSION: u32 = 2;
const MANIFEST_VERSION: u32 = 1;

/// The `prev_hash` of the first manifest entry.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// ============================================================================
// BOUNDS
// ============================================================================

pub const MAX_FINGERPRINT_BYTES: usize = 64;
pub const MAX_ID_BYTES: usize = 128;
pub const MAX_LABEL_BYTES: usize = 256;
pub const MAX_NOTE_BYTES: usize = 1_024;
pub const MAX_PATH_BYTES: usize = 4_096;
pub const MAX_FILES_SCANNED: usize = 100_000;
pub const MAX_WALK_DEPTH: usize = 32;
pub const MAX_FILE_BYTES_HASHED: u64 = 64 * 1024 * 1024;
pub const MAX_CHECKPOINT_FILE_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_CHECKPOINT_FILES: usize = 200_000;
pub const MAX_CHECKPOINT_TOTAL_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const DEFAULT_MAX_CHECKPOINTS: usize = 256;
pub const HARD_MAX_CHECKPOINTS: usize = 100_000;
pub const MAX_MANIFEST_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_RENDER_BYTES: usize = 128 * 1024;
pub const MAX_WARNINGS: usize = 64;
pub const MAX_WARNING_BYTES: usize = 512;
pub const DEFAULT_OP_TIMEOUT_SECS: u64 = 300;
pub const HARD_OP_TIMEOUT_SECS: u64 = 3_600;

/// P3 — rollback plan (pure). A rollback MUST name its checkpoint,
/// MUST flow through the task state machine (`Failed/Completed →
/// RolledBack`), and MUST preserve pre-existing user edits: only
/// product-managed paths are reverted. External side effects
/// (deploys, published artifacts) are NEVER claimed as undone —
/// they need separate compensation, surfaced explicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackPlan {
    pub checkpoint_id: String,
    pub reason: String,
    pub preserve_user_edits: bool,
}

impl RollbackPlan {
    pub fn validate(&self) -> Result<()> {
        if self.checkpoint_id.trim().is_empty() || self.checkpoint_id.len() > MAX_ID_BYTES {
            return Err(anyhow::anyhow!("rollback needs a bounded checkpoint id"));
        }
        if self.reason.len() > MAX_NOTE_BYTES {
            return Err(anyhow::anyhow!("rollback reason exceeds cap"));
        }
        if !self.preserve_user_edits {
            return Err(anyhow::anyhow!(
                "rollback must preserve pre-existing user edits"
            ));
        }
        Ok(())
    }
}

/// Maximum number of orphaned data directories reported in one
/// `open` call. The counter saturates; the underlying count is not
/// lost but the warning list is bounded.
pub const MAX_ORPHAN_REPORT: usize = 32;

/// Directories that are always skipped.
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "dist",
    "build",
    ".next",
    ".cache",
    "vendor",
    "venv",
    ".venv",
    "__pycache__",
    ".milo",
    ".code",
];

/// File extensions that are always skipped.
const SKIP_EXT: &[&str] = &[
    "lock", "sum", "pyc", "pyo", "class", "o", "a", "so", "dylib", "dll", "exe", "bin", "rlib",
    "rmeta", "d", "pdb",
];

// ============================================================================
// CHECKPOINT ID
// ============================================================================

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CheckpointId(String);

impl CheckpointId {
    fn from_parts(seq: u64, fingerprint: &str) -> Self {
        let short = fingerprint.get(..16).unwrap_or(fingerprint);
        Self(format!("ckpt-{seq:08}-{short}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        if s.is_empty() {
            return Err(anyhow!("checkpoint id is empty"));
        }
        if s.len() > MAX_ID_BYTES {
            return Err(anyhow!("checkpoint id exceeds {MAX_ID_BYTES} bytes"));
        }
        if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(anyhow!("checkpoint id contains forbidden characters"));
        }
        Ok(Self(s.to_string()))
    }
}

impl std::fmt::Display for CheckpointId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::fmt::Debug for CheckpointId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CheckpointId({})", self.0)
    }
}

// ============================================================================
// FILE ENTRY
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub path: String,
    pub hash: String,
    pub size: u64,
    pub mode: u32,
    #[serde(default)]
    pub symlink: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

// ============================================================================
// CHECKPOINT
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub schema: u32,
    pub id: CheckpointId,
    pub seq: u64,
    pub label: String,
    #[serde(default)]
    pub note: String,
    pub fingerprint: String,
    pub files: Vec<FileEntry>,
    #[serde(default)]
    pub truncated: bool,
    pub created_at_unix: i64,
    #[serde(default)]
    pub base: bool,
    pub content_hash: String,
    pub prev_hash: String,
    pub chain_hash: String,
}

impl Checkpoint {
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn total_size(&self) -> u64 {
        self.files
            .iter()
            .fold(0u64, |a, f| a.saturating_add(f.size))
    }

    fn compute_content_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(CHECKPOINT_HASH_DOMAIN);
        h.update(CHECKPOINT_VERSION.to_le_bytes());
        h.update(self.seq.to_le_bytes());
        write_len_str(&mut h, self.id.as_str());
        write_len_str(&mut h, &self.label);
        write_len_str(&mut h, &self.note);
        write_len_str(&mut h, &self.fingerprint);
        h.update([if self.truncated { 1 } else { 0 }]);
        h.update(
            u32::try_from(self.files.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for f in &self.files {
            write_len_str(&mut h, &f.path);
            write_len_str(&mut h, &f.hash);
            h.update(f.size.to_le_bytes());
            h.update(f.mode.to_le_bytes());
            h.update([if f.symlink { 1 } else { 0 }]);
            match &f.target {
                Some(t) => {
                    h.update([1u8]);
                    write_len_str(&mut h, t);
                }
                None => h.update([0u8]),
            }
        }
        h.update(self.created_at_unix.to_le_bytes());
        h.update([if self.base { 1 } else { 0 }]);
        h.update(self.prev_hash.as_bytes());
        hex::encode(h.finalize())
    }

    fn compute_chain_hash(&self) -> String {
        let mut h = Sha256::new();
        h.update(MANIFEST_HASH_DOMAIN);
        h.update(MANIFEST_VERSION.to_le_bytes());
        write_len_str(&mut h, &self.prev_hash);
        write_len_str(&mut h, &self.content_hash);
        hex::encode(h.finalize())
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != SCHEMA_VERSION {
            return Err(anyhow!(
                "checkpoint schema mismatch: got {}, expected {}",
                self.schema,
                SCHEMA_VERSION
            ));
        }
        if self.seq == 0 {
            return Err(anyhow!("checkpoint seq must be >= 1"));
        }
        if self.label.len() > MAX_LABEL_BYTES {
            return Err(anyhow!("checkpoint label exceeds {MAX_LABEL_BYTES} bytes"));
        }
        if self.note.len() > MAX_NOTE_BYTES {
            return Err(anyhow!("checkpoint note exceeds {MAX_NOTE_BYTES} bytes"));
        }
        if self.fingerprint.len() != MAX_FINGERPRINT_BYTES {
            return Err(anyhow!(
                "checkpoint fingerprint must be {MAX_FINGERPRINT_BYTES} hex chars"
            ));
        }
        if !self.fingerprint.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(anyhow!("checkpoint fingerprint is not hex"));
        }
        if self.files.len() > MAX_CHECKPOINT_FILES {
            return Err(anyhow!(
                "checkpoint has {} files, cap is {MAX_CHECKPOINT_FILES}",
                self.files.len()
            ));
        }
        let mut total_size: u64 = 0;
        let mut seen_paths: BTreeSet<&str> = BTreeSet::new();
        for f in &self.files {
            if f.path.is_empty() {
                return Err(anyhow!("checkpoint file path is empty"));
            }
            if f.path.len() > MAX_PATH_BYTES {
                return Err(anyhow!(
                    "checkpoint file path exceeds {MAX_PATH_BYTES} bytes"
                ));
            }
            if !seen_paths.insert(f.path.as_str()) {
                return Err(anyhow!("checkpoint has duplicate file path: {}", f.path));
            }
            if f.hash.len() != MAX_FINGERPRINT_BYTES {
                return Err(anyhow!(
                    "checkpoint file hash must be {MAX_FINGERPRINT_BYTES} hex chars"
                ));
            }
            if !f.hash.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(anyhow!("checkpoint file hash is not hex"));
            }
            total_size = total_size.saturating_add(f.size);
            if total_size > MAX_CHECKPOINT_TOTAL_BYTES {
                return Err(anyhow!(
                    "checkpoint total size exceeds {MAX_CHECKPOINT_TOTAL_BYTES} bytes"
                ));
            }
            if let Some(t) = &f.target {
                if t.len() > MAX_PATH_BYTES {
                    return Err(anyhow!(
                        "checkpoint symlink target exceeds {MAX_PATH_BYTES} bytes"
                    ));
                }
            }
        }
        let expected_content = self.compute_content_hash();
        if expected_content != self.content_hash {
            return Err(anyhow!("checkpoint '{}' content hash mismatch", self.id));
        }
        let expected_chain = self.compute_chain_hash();
        if expected_chain != self.chain_hash {
            return Err(anyhow!("checkpoint '{}' chain hash mismatch", self.id));
        }
        if self.prev_hash.len() != MAX_FINGERPRINT_BYTES {
            return Err(anyhow!(
                "checkpoint prev_hash must be {MAX_FINGERPRINT_BYTES} hex chars"
            ));
        }
        if !self.prev_hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(anyhow!("checkpoint prev_hash is not hex"));
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        format!(
            "  [{}] '{}' — {} file(s), {} bytes, fingerprint={}{}",
            self.id,
            self.label,
            self.files.len(),
            self.total_size(),
            self.fingerprint
                .get(..16.min(self.fingerprint.len()))
                .unwrap_or_default(),
            if self.truncated { " [TRUNCATED]" } else { "" },
        )
    }
}

// ============================================================================
// WORKSPACE FINGERPRINT
// ============================================================================

pub fn workspace_fingerprint(root: &Path) -> String {
    match try_workspace_fingerprint(root) {
        Ok(f) => f,
        Err(e) => {
            // BUGFIX note: this lenient wrapper is kept for the existing
            // `String`-typed callers (desktop attestation, async bridge).
            // The synthetic fallback is logged, surfaces as a fingerprint
            // mismatch at restore time, and new code must use
            // `try_workspace_fingerprint()` to fail closed instead.
            // (UNVERIFIED.)
            warn!("workspace_fingerprint failed: {e:#}");
            let mut h = Sha256::new();
            h.update(FINGERPRINT_DOMAIN);
            h.update(FINGERPRINT_VERSION.to_le_bytes());
            h.update(b"error");
            h.update(root.to_string_lossy().as_bytes());
            hex::encode(h.finalize())
        }
    }
}

/// Fail-closed workspace fingerprint: propagates I/O errors instead of
/// substituting a synthetic hash. Prefer this in new code.
pub fn try_workspace_fingerprint(root: &Path) -> Result<String> {
    compute_fingerprint(root)
}

pub async fn workspace_fingerprint_async(root: &Path) -> String {
    let root = root.to_path_buf();
    tokio::task::spawn_blocking(move || workspace_fingerprint(&root))
        .await
        .unwrap_or_else(|_| {
            let mut h = Sha256::new();
            h.update(FINGERPRINT_DOMAIN);
            h.update(b"join-error");
            hex::encode(h.finalize())
        })
}

fn compute_fingerprint(root: &Path) -> Result<String> {
    let canon = root
        .canonicalize()
        .with_context(|| format!("canonicalize {}", root.display()))?;
    if !canon.is_dir() {
        return Err(anyhow!("{} is not a directory", canon.display()));
    }

    let mut entries: Vec<FileEntry> = Vec::new();
    let mut truncated = false;

    let mut stack: Vec<(PathBuf, usize, String)> = vec![(canon.clone(), 0, String::new())];
    let mut visited: BTreeSet<PathBuf> = BTreeSet::new();

    'walk: while let Some((dir, depth, rel_dir)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            continue;
        }
        if !visited.insert(dir.clone()) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if entries.len() >= MAX_FILES_SCANNED {
                truncated = true;
                break 'walk;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if SKIP_DIRS.iter().any(|d| *d == name) {
                continue;
            }
            let path = entry.path();
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            let Ok(ft) = entry.file_type() else { continue };

            if ft.is_symlink() {
                let target = std::fs::read_link(&path)
                    .ok()
                    .map(|p| p.to_string_lossy().to_string());
                entries.push(FileEntry {
                    path: rel,
                    hash: hash_symlink_target(target.as_deref()),
                    size: 0,
                    mode: 0,
                    symlink: true,
                    target,
                });
                continue;
            }

            if ft.is_dir() {
                stack.push((path, depth.saturating_add(1), rel));
                continue;
            }

            if !ft.is_file() {
                continue;
            }

            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if SKIP_EXT.iter().any(|e| *e == ext) {
                continue;
            }

            let Ok(meta) = entry.metadata() else { continue };
            let size = meta.len();
            if size > MAX_FILE_BYTES_HASHED {
                entries.push(FileEntry {
                    path: rel,
                    hash: hash_large_file(size),
                    size,
                    mode: mode_of(&meta),
                    symlink: false,
                    target: None,
                });
                continue;
            }

            let Ok(content) = std::fs::read(&path) else {
                continue;
            };
            entries.push(FileEntry {
                path: rel,
                hash: hash_bytes(&content),
                size,
                mode: mode_of(&meta),
                symlink: false,
                target: None,
            });
        }
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));

    let mut h = Sha256::new();
    h.update(FINGERPRINT_DOMAIN);
    h.update(FINGERPRINT_VERSION.to_le_bytes());
    // Hash the CANONICAL root, not the caller-supplied spelling: the
    // same directory written as `C:\…` vs `\\?\C:\…` (Windows
    // `canonicalize`) must fingerprint identically, or `restore` can
    // never verify on Windows. Proven by
    // `restore_returns_to_checkpoint`.
    h.update(b"root=");
    h.update(canon.to_string_lossy().as_bytes());
    h.update(b"\x00");
    h.update(
        u32::try_from(entries.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    h.update([if truncated { 1 } else { 0 }]);
    for e in &entries {
        write_len_str(&mut h, &e.path);
        write_len_str(&mut h, &e.hash);
        h.update(e.size.to_le_bytes());
        h.update(e.mode.to_le_bytes());
        h.update([if e.symlink { 1 } else { 0 }]);
        if let Some(t) = &e.target {
            write_len_str(&mut h, t);
        }
    }
    Ok(hex::encode(h.finalize()))
}

fn hash_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-file-content-v1\x00");
    h.update(bytes);
    hex::encode(h.finalize())
}

fn hash_symlink_target(target: Option<&str>) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-symlink-v1\x00");
    if let Some(t) = target {
        h.update(t.as_bytes());
    }
    hex::encode(h.finalize())
}

fn hash_large_file(size: u64) -> String {
    let mut h = Sha256::new();
    h.update(b"milo-large-file-v1\x00");
    h.update(size.to_le_bytes());
    hex::encode(h.finalize())
}

#[cfg(unix)]
fn mode_of(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::MetadataExt;
    (meta.mode() & 0o7777) as u32
}

#[cfg(not(unix))]
fn mode_of(_meta: &std::fs::Metadata) -> u32 {
    0
}

// ============================================================================
// MANIFEST
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedManifest {
    schema: u32,
    capacity: usize,
    next_seq: u64,
    head_hash: String,
    checkpoints: Vec<Checkpoint>,
    saved_at_unix: i64,
}

/// The result of a successful `open`, carrying the store plus the
/// warnings the store produced while loading.
///
/// **`open_warnings` are non-fatal.** A caller that ignores them
/// still gets a working store for the checkpoints whose data
/// survived. A caller that reads them can act — repair the store,
/// refuse to proceed, log the anomaly — before running `restore`
/// against a checkpoint whose data is missing.
#[derive(Debug)]
pub struct OpenOutcome {
    pub store: CheckpointStore,
    pub open_warnings: Vec<String>,
}

// ============================================================================
// CHECKPOINT STORE
// ============================================================================

#[derive(Clone)]
pub struct CheckpointStore {
    inner: Arc<Mutex<StoreInner>>,
    root: PathBuf,
    capacity: usize,
    /// Serializes the entire mutation path — `create`, `remove`,
    /// `gc`, `gc_orphaned_data` — so that the sequence allocation,
    /// the chain relink, the data persistence, and the manifest
    /// commit are atomic with respect to each other.
    ///
    /// **Process-local.** This lock does not coordinate with other
    /// processes that open the same store directory. A
    /// `CheckpointStore` is owned by exactly one Milo agent; two
    /// agents must not share a store directory. The manifest write
    /// itself is atomic (temp + fsync + rename), so a race cannot
    /// corrupt the file; the race can only cause the two processes'
    /// logical views to diverge.
    ///
    /// Lock ordering: `creation_lock` is always acquired before
    /// `inner`. No code path acquires them in the reverse order.
    creation_lock: Arc<Mutex<()>>,
}

struct StoreInner {
    checkpoints: VecDeque<Checkpoint>,
    next_seq: u64,
    head_hash: String,
}

impl std::fmt::Debug for CheckpointStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckpointStore")
            .field("root", &self.root)
            .field("capacity", &self.capacity)
            .finish()
    }
}

impl CheckpointStore {
    // ------------------------------------------------------------------
    // CONSTRUCTION
    // ------------------------------------------------------------------

    /// Open or create a store at `root`.
    ///
    /// Returns a `CheckpointStore` plus the warnings produced while
    /// loading. See `OpenOutcome` for the semantics of the warnings.
    pub async fn open(root: impl Into<PathBuf>) -> Result<OpenOutcome> {
        Self::open_with_capacity(root, DEFAULT_MAX_CHECKPOINTS).await
    }

    /// Open or create a store at `root` with an explicit capacity.
    pub async fn open_with_capacity(
        root: impl Into<PathBuf>,
        capacity: usize,
    ) -> Result<OpenOutcome> {
        let root = root.into();
        let cap = capacity.clamp(1, HARD_MAX_CHECKPOINTS);
        let manifest_path = root.join("manifest.json");
        let mut open_warnings: Vec<String> = Vec::new();

        // Try to load an existing manifest.
        let inner = match tokio::fs::read(&manifest_path).await {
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

                // Per-checkpoint structural validation.
                for cp in &persisted.checkpoints {
                    cp.validate()?;
                }

                // Chain validation.
                validate_chain(&persisted.checkpoints, &persisted.head_hash)?;

                // **`next_seq` reconciliation.** The manifest's
                // `next_seq` may have drifted below the highest
                // checkpoint sequence (hand-edited file, older
                // writer, partially-restored backup). Loading it
                // unchanged would let the next `create` produce a
                // checkpoint whose `seq` is not greater than an
                // existing one — a silent monotonicity break.
                let max_seq = persisted
                    .checkpoints
                    .iter()
                    .map(|c| c.seq)
                    .max()
                    .unwrap_or(0);
                let floor = max_seq.saturating_add(1);
                let reconciled = persisted.next_seq.max(floor).max(1);
                if reconciled != persisted.next_seq {
                    open_warnings.push(truncate_string(
                        format!(
                            "manifest next_seq={} is below the checkpoint \
                             floor ({}); corrected to {}",
                            persisted.next_seq, floor, reconciled,
                        ),
                        MAX_WARNING_BYTES,
                    ));
                }

                // **Data-directory presence check.** A checkpoint
                // whose `data/<id>/` directory is missing is
                // un-restorable. We do not refuse the load — the
                // other checkpoints are still usable — but we
                // record the anomaly so the caller can act.
                let mut missing = 0usize;
                for cp in &persisted.checkpoints {
                    let data_dir = root.join("data").join(cp.id.as_str());
                    match tokio::fs::metadata(&data_dir).await {
                        Ok(m) if m.is_dir() => {}
                        Ok(_) => {
                            missing = missing.saturating_add(1);
                            if open_warnings.len() < MAX_WARNINGS {
                                open_warnings.push(truncate_string(
                                    format!(
                                        "checkpoint '{}' data path is not a \
                                         directory; restore will fail",
                                        cp.id
                                    ),
                                    MAX_WARNING_BYTES,
                                ));
                            }
                        }
                        Err(_) => {
                            missing = missing.saturating_add(1);
                            if open_warnings.len() < MAX_WARNINGS {
                                open_warnings.push(truncate_string(
                                    format!(
                                        "checkpoint '{}' data directory is \
                                         missing; restore will fail",
                                        cp.id
                                    ),
                                    MAX_WARNING_BYTES,
                                ));
                            }
                        }
                    }
                }
                if missing > 0 {
                    open_warnings.push(truncate_string(
                        format!(
                            "{missing} checkpoint(s) have missing data \
                             directories; consider `gc_orphaned_data` or \
                             discarding the affected checkpoints"
                        ),
                        MAX_WARNING_BYTES,
                    ));
                }

                // **Orphan scan.** Directories under `data/` that
                // are not referenced by any checkpoint are leaked
                // bytes from a crashed `create` or `gc`. We count
                // them and record a bounded report; the caller can
                // call `gc_orphaned_data` to reclaim the space.
                let referenced: BTreeSet<&str> = persisted
                    .checkpoints
                    .iter()
                    .map(|c| c.id.as_str())
                    .collect();
                if let Ok(mut rd) = tokio::fs::read_dir(root.join("data")).await {
                    let mut orphans: Vec<String> = Vec::new();
                    while let Ok(Some(entry)) = rd.next_entry().await {
                        let name = entry.file_name().to_string_lossy().to_string();
                        if !referenced.contains(name.as_str()) {
                            orphans.push(name);
                            if orphans.len() >= MAX_ORPHAN_REPORT {
                                break;
                            }
                        }
                    }
                    if !orphans.is_empty() {
                        open_warnings.push(truncate_string(
                            format!(
                                "{} orphaned data director{} detected \
                                 (e.g. {}); call `gc_orphaned_data` to \
                                 reclaim",
                                orphans.len(),
                                if orphans.len() == 1 { "y" } else { "ies" },
                                orphans
                                    .iter()
                                    .take(3)
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join(", "),
                            ),
                            MAX_WARNING_BYTES,
                        ));
                    }
                }

                StoreInner {
                    checkpoints: persisted.checkpoints.into_iter().collect(),
                    next_seq: reconciled,
                    head_hash: persisted.head_hash,
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tokio::fs::create_dir_all(&root).await?;
                tokio::fs::create_dir_all(root.join("data")).await?;
                StoreInner {
                    checkpoints: VecDeque::new(),
                    next_seq: 1,
                    head_hash: GENESIS_HASH.to_string(),
                }
            }
            Err(e) => {
                return Err(anyhow!("read manifest {}: {e}", manifest_path.display()));
            }
        };

        // The store holds workspace snapshots and manifests. On Unix,
        // tighten the directories to owner-only access:
        // `create_dir_all` inherits the umask (commonly 0755 =
        // world-readable), and the snapshot files inside would
        // otherwise be readable by every local account. Runs for
        // first-run creation AND legacy stores created before this
        // rule. Mirrors the deployment and microvm runtime dirs
        // (0o700). A failure degrades to the inherited mode with a
        // loud warning — it never bricks an otherwise valid store;
        // content stays hash-verified either way.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let data_dir = root.join("data");
            for dir in [&root, &data_dir] {
                if let Err(e) =
                    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                {
                    warn!(
                        "checkpoint store dir {} could not be tightened to 0700: {e:#}",
                        dir.display()
                    );
                }
            }
        }

        let store = Self {
            inner: Arc::new(Mutex::new(inner)),
            root,
            capacity: cap,
            creation_lock: Arc::new(Mutex::new(())),
        };
        Ok(OpenOutcome {
            store,
            open_warnings,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    // ------------------------------------------------------------------
    // CREATE
    // ------------------------------------------------------------------

    /// Create a new checkpoint of `workspace`.
    pub async fn create(
        &self,
        workspace: &Path,
        label: impl Into<String>,
        note: impl Into<String>,
        base: bool,
    ) -> Result<Checkpoint> {
        let label = truncate_string(label.into(), MAX_LABEL_BYTES);
        let note = truncate_string(note.into(), MAX_NOTE_BYTES);

        let _creation_guard = self.creation_lock.lock().await;

        let fingerprint = {
            let root = workspace.to_path_buf();
            tokio::task::spawn_blocking(move || workspace_fingerprint(&root))
                .await
                .map_err(|e| anyhow!("fingerprint join: {e}"))?
        };

        let ws = workspace.to_path_buf();
        let (entries, walk_truncated) = tokio::task::spawn_blocking(move || collect_entries(&ws))
            .await
            .map_err(|e| anyhow!("collect join: {e}"))??;

        let (seq, prev_hash, evicted) = {
            let mut g = self.inner.lock().await;

            let mut evicted: Vec<Checkpoint> = Vec::new();
            while g.checkpoints.len() >= self.capacity {
                let pos = g.checkpoints.iter().position(|c| !c.base).unwrap_or(0);
                match g.checkpoints.remove(pos) {
                    Some(cp) => evicted.push(cp),
                    None => break,
                }
            }
            if !evicted.is_empty() {
                relink_chain(&mut g.checkpoints);
                g.head_hash = g
                    .checkpoints
                    .back()
                    .map(|c| c.chain_hash.clone())
                    .unwrap_or_else(|| GENESIS_HASH.to_string());
            }

            let seq = g.next_seq;
            let prev_hash = g.head_hash.clone();
            (seq, prev_hash, evicted)
        };

        let id = CheckpointId::from_parts(seq, &fingerprint);
        let mut cp = Checkpoint {
            schema: SCHEMA_VERSION,
            id: id.clone(),
            seq,
            label,
            note,
            fingerprint,
            files: entries,
            truncated: walk_truncated,
            created_at_unix: now_unix(),
            base,
            content_hash: String::new(),
            prev_hash,
            chain_hash: String::new(),
        };
        cp.content_hash = cp.compute_content_hash();
        cp.chain_hash = cp.compute_chain_hash();
        cp.validate()?;

        self.persist_checkpoint_data(&cp, workspace).await?;

        {
            let mut g = self.inner.lock().await;
            g.checkpoints.push_back(cp.clone());
            g.next_seq = g.next_seq.saturating_add(1);
            g.head_hash = cp.chain_hash.clone();
        }

        self.save_manifest().await?;

        for evicted_cp in &evicted {
            let _ = self.delete_checkpoint_data(evicted_cp).await;
        }

        Ok(cp)
    }

    // ------------------------------------------------------------------
    // LOOKUP
    // ------------------------------------------------------------------

    pub async fn len(&self) -> usize {
        self.inner.lock().await.checkpoints.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.inner.lock().await.checkpoints.is_empty()
    }

    pub async fn get(&self, id: &CheckpointId) -> Option<Checkpoint> {
        let g = self.inner.lock().await;
        g.checkpoints.iter().find(|c| &c.id == id).cloned()
    }

    pub async fn list(&self) -> Vec<Checkpoint> {
        let g = self.inner.lock().await;
        g.checkpoints.iter().cloned().collect()
    }

    pub async fn tail(&self, limit: usize) -> Vec<Checkpoint> {
        let g = self.inner.lock().await;
        let n = g.checkpoints.len().min(limit);
        let start = g.checkpoints.len().saturating_sub(n);
        g.checkpoints.iter().skip(start).cloned().collect()
    }

    pub async fn head_hash(&self) -> String {
        self.inner.lock().await.head_hash.clone()
    }

    pub async fn next_seq(&self) -> u64 {
        self.inner.lock().await.next_seq
    }

    pub async fn latest_base(&self) -> Option<Checkpoint> {
        let g = self.inner.lock().await;
        g.checkpoints.iter().rev().find(|c| c.base).cloned()
    }

    pub async fn latest(&self) -> Option<Checkpoint> {
        self.inner.lock().await.checkpoints.back().cloned()
    }

    // ------------------------------------------------------------------
    // RESTORE
    // ------------------------------------------------------------------

    /// Restore a checkpoint to the workspace.
    pub async fn restore(
        &self,
        id: &CheckpointId,
        workspace: &Path,
        preserve_untracked: bool,
    ) -> Result<RestoreReport> {
        let started = Instant::now();
        let Some(cp) = self.get(id).await else {
            return Err(anyhow!("checkpoint '{id}' not found"));
        };
        cp.validate()?;

        if cp.truncated && !preserve_untracked {
            return Err(anyhow!(
                "cannot restore checkpoint '{id}' with \
                 preserve_untracked = false: the checkpoint was \
                 truncated by a bound and does not list every file \
                 in the workspace; deleting untracked files would \
                 delete files the snapshot never captured. Pass \
                 preserve_untracked = true, or re-create the \
                 checkpoint with a higher file cap."
            ));
        }

        let canon_ws = workspace
            .canonicalize()
            .with_context(|| format!("canonicalize {}", workspace.display()))?;

        let current = {
            let ws = canon_ws.clone();
            tokio::task::spawn_blocking(move || collect_entries(&ws))
                .await
                .map_err(|e| anyhow!("collect join: {e}"))??
                .0
        };
        let current_paths: BTreeSet<&str> = current.iter().map(|f| f.path.as_str()).collect();
        let target_paths: BTreeSet<&str> = cp.files.iter().map(|f| f.path.as_str()).collect();

        let mut to_delete: Vec<&str> = Vec::new();
        if !preserve_untracked {
            for p in &current_paths {
                if !target_paths.contains(p) {
                    to_delete.push(p);
                }
            }
        }

        let mut to_write: Vec<&FileEntry> = Vec::new();
        let mut unchanged: usize = 0;
        let current_by_path: BTreeMap<&str, &FileEntry> =
            current.iter().map(|f| (f.path.as_str(), f)).collect();
        for f in &cp.files {
            match current_by_path.get(f.path.as_str()) {
                Some(cur) if cur.hash == f.hash && cur.symlink == f.symlink => {
                    unchanged = unchanged.saturating_add(1);
                }
                _ => to_write.push(f),
            }
        }

        let mut deleted = 0usize;
        let mut skipped = 0usize;
        for p in &to_delete {
            if let Some(full) = safe_join(&canon_ws, p) {
                // BUGFIX: the write path checks symlink ancestors below;
                // the delete path must too — otherwise a symlinked ancestor
                // redirects the delete outside the workspace.
                // (UNVERIFIED.)
                if ensure_no_symlink_ancestor(&canon_ws, &full).is_err() {
                    skipped = skipped.saturating_add(1);
                    continue;
                }
                if full.is_file() || full.is_symlink() {
                    // Truthful counting (same rule as
                    // `execution_ticket::revoke_all`): a delete that
                    // fails (locked file, permissions) must not be
                    // reported as deleted — count it as skipped. The
                    // fingerprint check below would catch the leftover
                    // anyway; this keeps the counters honest too.
                    if tokio::fs::remove_file(&full).await.is_ok() {
                        deleted = deleted.saturating_add(1);
                    } else {
                        skipped = skipped.saturating_add(1);
                    }
                } else if full.is_dir() {
                    if tokio::fs::remove_dir_all(&full).await.is_ok() {
                        deleted = deleted.saturating_add(1);
                    } else {
                        skipped = skipped.saturating_add(1);
                    }
                }
            }
        }

        let mut written = 0usize;
        for f in &to_write {
            let Some(full) = safe_join(&canon_ws, &f.path) else {
                skipped = skipped.saturating_add(1);
                continue;
            };
            if ensure_no_symlink_ancestor(&canon_ws, &full).is_err() {
                skipped = skipped.saturating_add(1);
                continue;
            }
            if let Some(parent) = full.parent() {
                tokio::fs::create_dir_all(parent).await.ok();
            }
            if f.symlink {
                let Some(_target) = &f.target else {
                    skipped = skipped.saturating_add(1);
                    continue;
                };
                // BUGFIX: a checkpoint must never plant an escaping symlink
                // (absolute target, `..`, UNC/drive prefix, NUL/control).
                // Fail closed: skip the entry instead of linking outside
                // the workspace. (UNVERIFIED.)
                if _target.is_empty()
                    || _target.contains('\0')
                    || _target.bytes().any(|b| b.is_ascii_control())
                    || Path::new(_target).is_absolute()
                    || Path::new(_target).components().any(|c| {
                        matches!(
                            c,
                            Component::ParentDir | Component::RootDir | Component::Prefix(_)
                        )
                    })
                {
                    skipped = skipped.saturating_add(1);
                    continue;
                }
                let _ = tokio::fs::remove_file(&full).await;
                #[cfg(unix)]
                {
                    if tokio::fs::symlink(_target, &full).await.is_ok() {
                        written = written.saturating_add(1);
                    } else {
                        skipped = skipped.saturating_add(1);
                    }
                }
                #[cfg(not(unix))]
                {
                    skipped = skipped.saturating_add(1);
                }
                continue;
            }
            match self.read_blob(&cp, f).await {
                Ok(content) => {
                    if write_atomic(&full, &content).await.is_ok() {
                        written = written.saturating_add(1);
                    } else {
                        skipped = skipped.saturating_add(1);
                    }
                }
                Err(_) => {
                    skipped = skipped.saturating_add(1);
                }
            }
        }

        let post = {
            let ws = canon_ws.clone();
            tokio::task::spawn_blocking(move || workspace_fingerprint(&ws))
                .await
                .map_err(|e| anyhow!("fingerprint join: {e}"))?
        };

        let matches = post == cp.fingerprint;

        Ok(RestoreReport {
            checkpoint_id: cp.id.clone(),
            workspace: canon_ws.to_string_lossy().to_string(),
            files_written: written,
            files_deleted: deleted,
            files_unchanged: unchanged,
            files_skipped: skipped,
            post_fingerprint: post,
            checkpoint_fingerprint: cp.fingerprint.clone(),
            fingerprint_matches: matches,
            duration_ms: u64::try_from(started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
            restored_at_unix: now_unix(),
        })
    }

    // ------------------------------------------------------------------
    // DELETE
    // ------------------------------------------------------------------

    pub async fn remove(&self, id: &CheckpointId) -> Result<bool> {
        let _creation_guard = self.creation_lock.lock().await;

        let removed: Option<Checkpoint> = {
            let mut g = self.inner.lock().await;
            match g.checkpoints.iter().position(|c| &c.id == id) {
                Some(pos) => {
                    let cp = g.checkpoints.remove(pos);
                    relink_chain(&mut g.checkpoints);
                    g.head_hash = g
                        .checkpoints
                        .back()
                        .map(|c| c.chain_hash.clone())
                        .unwrap_or_else(|| GENESIS_HASH.to_string());
                    cp
                }
                None => None,
            }
        };

        let Some(cp) = removed else {
            return Ok(false);
        };

        self.save_manifest().await?;
        let _ = self.delete_checkpoint_data(&cp).await;
        Ok(true)
    }

    /// Evict the oldest checkpoints down to `keep`.
    ///
    /// **No-op when the manifest cannot be persisted.**
    pub async fn gc(&self, keep: usize) -> usize {
        let _creation_guard = self.creation_lock.lock().await;

        let (original_checkpoints, original_head_hash) = {
            let g = self.inner.lock().await;
            (g.checkpoints.clone(), g.head_hash.clone())
        };

        let mut removed_with_pos: Vec<(usize, Checkpoint)> = Vec::new();

        {
            let mut g = self.inner.lock().await;
            while g.checkpoints.len() > keep {
                let pos = g.checkpoints.iter().position(|c| !c.base).unwrap_or(0);
                match g.checkpoints.remove(pos) {
                    Some(cp) => {
                        removed_with_pos.push((pos, cp));
                    }
                    None => break,
                }
            }
            if !removed_with_pos.is_empty() {
                relink_chain(&mut g.checkpoints);
                g.head_hash = g
                    .checkpoints
                    .back()
                    .map(|c| c.chain_hash.clone())
                    .unwrap_or_else(|| GENESIS_HASH.to_string());
            }
        }

        let evicted_count = removed_with_pos.len();
        if evicted_count == 0 {
            return 0;
        }

        match self.save_manifest().await {
            Ok(()) => {
                for (_, cp) in &removed_with_pos {
                    let _ = self.delete_checkpoint_data(cp).await;
                }
                evicted_count
            }
            Err(e) => {
                warn!(
                    "gc: manifest save failed; rolling back in-memory \
                     eviction of {evicted_count} checkpoint(s): {e:#}"
                );
                let mut g = self.inner.lock().await;
                for (pos, cp) in removed_with_pos.into_iter().rev() {
                    if pos <= g.checkpoints.len() {
                        g.checkpoints.insert(pos, cp);
                    } else {
                        g.checkpoints.push_back(cp);
                    }
                }
                relink_chain(&mut g.checkpoints);
                g.head_hash = g
                    .checkpoints
                    .back()
                    .map(|c| c.chain_hash.clone())
                    .unwrap_or_else(|| GENESIS_HASH.to_string());
                debug_assert_eq!(
                    g.checkpoints, original_checkpoints,
                    "gc rollback produced a different checkpoint sequence"
                );
                debug_assert_eq!(
                    g.head_hash, original_head_hash,
                    "gc rollback produced a different head hash"
                );
                0
            }
        }
    }

    /// Remove `data/<id>/` directories that are not referenced by any
    /// checkpoint in the manifest.
    ///
    /// Returns the number of orphaned directories removed.
    ///
    /// **Safety.** The method only removes directories whose name is
    /// not the `id` of a checkpoint currently in the manifest. A
    /// directory that looks like an id but is not (e.g. a `.keep`
    /// placeholder) is left alone. The operation is serialized
    /// against `create`, `remove`, and `gc` by the same
    /// `creation_lock`.
    pub async fn gc_orphaned_data(&self) -> usize {
        let _creation_guard = self.creation_lock.lock().await;

        let referenced: BTreeSet<String> = {
            let g = self.inner.lock().await;
            g.checkpoints
                .iter()
                .map(|c| c.id.as_str().to_string())
                .collect()
        };

        let data_dir = self.root.join("data");
        let mut orphans: Vec<PathBuf> = Vec::new();
        let Ok(mut rd) = tokio::fs::read_dir(&data_dir).await else {
            return 0;
        };
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            // A valid checkpoint id starts with the `ckpt-` prefix.
            // A directory that does not match the prefix is left
            // alone, even if it is unreferenced.
            if !name.starts_with("ckpt-") {
                continue;
            }
            if referenced.contains(&name) {
                continue;
            }
            orphans.push(entry.path());
        }

        let mut removed = 0usize;
        for path in orphans {
            if tokio::fs::remove_dir_all(&path).await.is_ok() {
                removed = removed.saturating_add(1);
            } else {
                debug!(
                    "gc_orphaned_data: failed to remove orphan {}",
                    path.display()
                );
            }
        }
        removed
    }

    // ------------------------------------------------------------------
    // PERSISTENCE (private)
    // ------------------------------------------------------------------

    async fn persist_checkpoint_data(&self, cp: &Checkpoint, workspace: &Path) -> Result<()> {
        let dir = self.root.join("data").join(cp.id.as_str());
        tokio::fs::create_dir_all(&dir).await?;
        let canon_ws = workspace
            .canonicalize()
            .unwrap_or_else(|_| workspace.to_path_buf());
        let mut seen_hashes: BTreeSet<String> = BTreeSet::new();
        for f in &cp.files {
            if f.symlink {
                continue;
            }
            if !seen_hashes.insert(f.hash.clone()) {
                continue;
            }
            let Some(full) = safe_join(&canon_ws, &f.path) else {
                continue;
            };
            let Ok(meta) = tokio::fs::metadata(&full).await else {
                continue;
            };
            if meta.len() > MAX_CHECKPOINT_FILE_BYTES {
                warn!(
                    "checkpoint: skipping oversized file '{}' ({} bytes)",
                    f.path,
                    meta.len()
                );
                continue;
            }
            let Ok(content) = tokio::fs::read(&full).await else {
                continue;
            };
            let blob_path = dir.join(format!("{}.bin", f.hash));
            write_atomic(&blob_path, &content).await?;
        }
        Ok(())
    }

    async fn read_blob(&self, cp: &Checkpoint, f: &FileEntry) -> Result<Vec<u8>> {
        let blob_path = self
            .root
            .join("data")
            .join(cp.id.as_str())
            .join(format!("{}.bin", f.hash));
        let content = tokio::fs::read(&blob_path)
            .await
            .with_context(|| format!("read blob {}", blob_path.display()))?;
        Ok(content)
    }

    async fn delete_checkpoint_data(&self, cp: &Checkpoint) -> Result<()> {
        let dir = self.root.join("data").join(cp.id.as_str());
        tokio::fs::remove_dir_all(&dir).await.ok();
        Ok(())
    }

    async fn save_manifest(&self) -> Result<()> {
        let snapshot = {
            let g = self.inner.lock().await;
            PersistedManifest {
                schema: SCHEMA_VERSION,
                capacity: self.capacity,
                next_seq: g.next_seq,
                head_hash: g.head_hash.clone(),
                checkpoints: g.checkpoints.iter().cloned().collect(),
                saved_at_unix: now_unix(),
            }
        };
        let bytes = serde_json::to_vec_pretty(&snapshot).context("serialize manifest")?;
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(anyhow!("manifest would exceed {MAX_MANIFEST_BYTES} bytes"));
        }
        let path = self.root.join("manifest.json");
        write_atomic(&path, &bytes).await
    }

    // ------------------------------------------------------------------
    // RENDER
    // ------------------------------------------------------------------

    pub async fn render(&self) -> String {
        let g = self.inner.lock().await;
        let mut out = String::with_capacity(1_024);
        out.push_str(&format!(
            "checkpoint store: {} checkpoint(s) (capacity {}), next_seq={}, head={}\n",
            g.checkpoints.len(),
            self.capacity,
            g.next_seq,
            g.head_hash
                .get(..16.min(g.head_hash.len()))
                .unwrap_or_default(),
        ));
        for cp in g.checkpoints.iter().rev().take(16) {
            out.push_str(&cp.render());
            out.push('\n');
            if out.len() > MAX_RENDER_BYTES {
                out.truncate(MAX_RENDER_BYTES);
                return out;
            }
        }
        if g.checkpoints.len() > 16 {
            out.push_str(&format!(
                "  …[{} earlier checkpoints]\n",
                g.checkpoints.len() - 16
            ));
        }
        out
    }
}

// ============================================================================
// RESTORE REPORT
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestoreReport {
    pub checkpoint_id: CheckpointId,
    pub workspace: String,
    pub files_written: usize,
    pub files_deleted: usize,
    pub files_unchanged: usize,
    pub files_skipped: usize,
    pub post_fingerprint: String,
    pub checkpoint_fingerprint: String,
    pub fingerprint_matches: bool,
    pub duration_ms: u64,
    pub restored_at_unix: i64,
}

impl RestoreReport {
    pub fn render(&self) -> String {
        format!(
            "restore of {}: {} written, {} deleted, {} unchanged, {} skipped ({}, {:.1}%)\n",
            self.checkpoint_id,
            self.files_written,
            self.files_deleted,
            self.files_unchanged,
            self.files_skipped,
            if self.fingerprint_matches {
                "verified"
            } else {
                "DIVERGED"
            },
            (self.files_written + self.files_deleted) as f32
                / (self.files_written + self.files_deleted + self.files_unchanged).max(1) as f32
                * 100.0,
        )
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn collect_entries(root: &Path) -> Result<(Vec<FileEntry>, bool)> {
    let canon = root
        .canonicalize()
        .with_context(|| format!("canonicalize {}", root.display()))?;
    let mut entries: Vec<FileEntry> = Vec::new();
    let mut stack: Vec<(PathBuf, usize, String)> = vec![(canon.clone(), 0, String::new())];
    let mut visited: BTreeSet<PathBuf> = BTreeSet::new();
    let mut truncated = false;

    'walk: while let Some((dir, depth, rel_dir)) = stack.pop() {
        if depth > MAX_WALK_DEPTH {
            continue;
        }
        if !visited.insert(dir.clone()) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            if entries.len() >= MAX_CHECKPOINT_FILES {
                truncated = true;
                break 'walk;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if SKIP_DIRS.iter().any(|d| *d == name) {
                continue;
            }
            let path = entry.path();
            let rel = if rel_dir.is_empty() {
                name.clone()
            } else {
                format!("{rel_dir}/{name}")
            };
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                let target = std::fs::read_link(&path)
                    .ok()
                    .map(|p| p.to_string_lossy().to_string());
                entries.push(FileEntry {
                    path: rel,
                    hash: hash_symlink_target(target.as_deref()),
                    size: 0,
                    mode: 0,
                    symlink: true,
                    target,
                });
                continue;
            }
            if ft.is_dir() {
                stack.push((path, depth.saturating_add(1), rel));
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if SKIP_EXT.iter().any(|e| *e == ext) {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let size = meta.len();
            if size > MAX_CHECKPOINT_FILE_BYTES {
                entries.push(FileEntry {
                    path: rel,
                    hash: hash_large_file(size),
                    size,
                    mode: mode_of(&meta),
                    symlink: false,
                    target: None,
                });
                continue;
            }
            let Ok(content) = std::fs::read(&path) else {
                continue;
            };
            entries.push(FileEntry {
                path: rel,
                hash: hash_bytes(&content),
                size,
                mode: mode_of(&meta),
                symlink: false,
                target: None,
            });
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((entries, truncated))
}

/// Workspace boundary — a thin adapter over the CANONICAL one.
///
/// This used to be a second, weaker implementation living in this
/// module. It rejected `..`, absolute paths, NUL and control
/// characters, but ACCEPTED `...`, `....`, `~/x` and `\\host\share` —
/// all of which `tools::safe_join` refuses, and all of which the
/// boundary rule names explicitly. On a path whose job includes
/// DELETING files, a weaker second boundary is exactly the duplicate
/// that must not exist.
///
/// `tools::safe_join` is the single implementation: same crate, no new
/// dependency, no signature change. The `Option` shape is kept so the
/// three call sites stay byte-identical and a refusal still lands in
/// their existing fail-closed branch rather than a new error path.
fn safe_join(root: &Path, rel: &str) -> Option<PathBuf> {
    crate::tools::safe_join(root, rel).ok()
}

/// Canonical "is this component a link-like indirection?" predicate
/// for the workspace boundary (17.10.2026).
///
/// Nearly thirty call sites asked this with their own copy of
/// `FileType::is_symlink()` (count measured, not remembered: 29
/// production sites in 14 modules — `tools`, `checkpoint`, `memory`,
/// `execution_ticket`, `phase1_e2e_proof`, `edit`, `vault`,
/// `cloud_agents`, `continuous_engineering`, `deployment`, `mutation`,
/// `reproducibility_v2`, `microvm_firecracker`, `microvm_orchestrator`).
/// This helper is the single answer, so the boundary rule cannot drift
/// between 29 sites again.
///
/// **What this is NOT, stated to prevent a false security claim:** the
/// first version of this doc asserted that a Windows **junction** slips
/// past `is_symlink()` because its reparse tag is
/// `IO_REPARSE_TAG_MOUNT_POINT` (0xA0000003) rather than
/// `IO_REPARSE_TAG_SYMLINK` (0xA000000C). Measured on this box, that
/// is **wrong**: `mklink /J` succeeds unelevated, `fsutil reparsepoint
/// query` reports tag `0xa0000003` (`docs/verification/junction-probe.log`)
/// — and Rust's `FileType::is_symlink()` still returns **true**, because
/// stdlib decides it from `FILE_ATTRIBUTE_REPARSE_POINT` and provides
/// `is_symlink_dir` / `is_symlink_file` as the tag-precise variants.
/// So the pre-existing guard already refused junctions; the four
/// junction tests in `tools.rs` are regression tests for a property
/// that held, not proof of a hole that was closed.
///
/// What the helper buys is therefore explicit rather than dramatic:
/// the predicate names `FILE_ATTRIBUTE_REPARSE_POINT` itself, so it
/// keeps its fail-closed meaning (every reparse point, present and
/// future) even if a toolchain narrows `is_symlink()` to the symlink
/// tag. Unix has no reparse points, so there the predicate is exactly
/// `is_symlink()` and behaviour is bit-for-bit unchanged.
///
/// KNOWN LIMIT, measured and NOT fixable here (see
/// `docs/verification/hardlink-probe.log`): an NTFS **hard link**
/// into the workspace is a normal directory entry - no reparse
/// point, no `is_symlink` - and an unelevated process can read and
/// write outside content through one. No path predicate can tell it
/// apart from a file the workspace legitimately holds; closing it
/// would need volume-level (MFT/USN) knowledge, and refusing every
/// file with a link count above one would refuse ordinary build
/// output. Recorded so the gap is not mistaken for an oversight.
#[cfg(windows)]
pub fn is_link_like(m: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
pub fn is_link_like(m: &std::fs::Metadata) -> bool {
    m.file_type().is_symlink()
}

/// Refuse paths that pass through a link-like ancestor.
///
/// Walks `root/<rel…>` component by component with
/// `symlink_metadata` (never following links). An existing
/// symlinked ancestor is refused; a missing tail is allowed (the
/// caller may create it); any other I/O error fails closed.
/// The root itself is never tested — only the walk below it.
/// Cross-crate surface for desktop IPC (`walk_tree`, search,
/// `read/write/create` IPC): same rule as checkpoint restore.
///
/// Windows: "symlinked" here means `is_link_like`, i.e. any reparse
/// point — see that helper for why `is_symlink()` alone was not
/// enough. The refusal message keeps the word "symlink" because
/// existing callers match on it.
pub fn ensure_no_symlink_ancestor(root: &Path, path: &Path) -> Result<()> {
    let rel = path
        .strip_prefix(root)
        .map_err(|_| anyhow!("path not under root"))?;
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        if cur == path {
            break;
        }
        match std::fs::symlink_metadata(&cur) {
            Ok(m) => {
                if is_link_like(&m) {
                    return Err(anyhow!(
                        "refusing to write through symlinked ancestor: {}",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(());
            }
            Err(e) => {
                // Fail-closed BUGFIX: any I/O error other than NotFound
                // (permission, TOCTOU race) must deny the write, not allow
                // it. Previous code returned Ok(()) here, letting a write
                // proceed through a possibly-symlinked ancestor.
                // (UNVERIFIED, no build/test in this pass.)
                return Err(anyhow!(
                    "refusing write: cannot verify ancestor {}: {e}",
                    cur.display()
                ));
            }
        }
    }
    Ok(())
}

fn relink_chain(checkpoints: &mut VecDeque<Checkpoint>) {
    let mut prev = GENESIS_HASH.to_string();
    for cp in checkpoints.iter_mut() {
        if cp.prev_hash != prev {
            cp.prev_hash = prev.clone();
            cp.content_hash = cp.compute_content_hash();
            cp.chain_hash = cp.compute_chain_hash();
        }
        prev = cp.chain_hash.clone();
    }
}

fn temp_path(target: &Path, tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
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

/// The one atomic write. Delegates use this rather than re-deriving it.
///
/// Four properties, each of which a re-derived copy lost:
///
///   1. refuses to write THROUGH a symlink (`symlink_metadata` check)
///   2. creates the temp file with `create_new(true)`, so a pre-planted
///      symlink at the temp path cannot redirect the write
///      (CWE-377 / CWE-59 — `File::create` follows it)
///   3. randomises the temp name (pid + nanos + counter), so parallel
///      writers and same-stem siblings cannot clobber each other
///   4. fsyncs the parent directory after the rename, so the rename
///      survives a crash
///
/// Properties 1-4 are pinned by the tests in this module
/// (`write_atomic_refuses_symlink_target`, `write_atomic_uses_random_temp_path`,
/// `write_atomic_leaves_no_tmp_files`). UNVERIFIED — no test run in the
/// pass that made this `pub(crate)`.
pub(crate) async fn write_atomic(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.ok();
    }

    if let Ok(meta) = tokio::fs::symlink_metadata(path).await {
        if is_link_like(&meta) {
            return Err(anyhow!(
                "refusing to write through symlink: {}",
                path.display()
            ));
        }
    }

    let tmp = temp_path(path, "milo");
    let content_for_write = content.to_vec();
    let tmp_for_write = tmp.clone();

    let write_result = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        let mut f = opts.open(&tmp_for_write)?;
        f.write_all(&content_for_write)?;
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

/// fsync a directory so a rename into it survives a crash.
///
/// `pub(crate)` rather than private: `edit_transaction` performs the same
/// durability step after its own deferred rename, and a second private copy
/// is exactly the duplication this crate's own history records (`edit.rs`
/// carried a private `write_atomic` until 17.10. that had a temp-name
/// collision the canonical one had already fixed).
pub(crate) async fn fsync_dir(dir: &Path) -> Result<()> {
    let dir_owned = dir.to_path_buf();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let f = std::fs::File::open(&dir_owned)?;
        f.sync_all()
    })
    .await
    .map_err(|e| anyhow!("join: {e}"))?
    .map_err(|e| anyhow!("fsync dir: {e}"))?;
    Ok(())
}

fn validate_chain(checkpoints: &[Checkpoint], head_hash: &str) -> Result<()> {
    let mut expected_prev = GENESIS_HASH.to_string();
    for (i, cp) in checkpoints.iter().enumerate() {
        if cp.prev_hash != expected_prev {
            return Err(anyhow!(
                "manifest chain break at index {i}: {} vs {}",
                cp.prev_hash
                    .get(..16.min(cp.prev_hash.len()))
                    .unwrap_or_default(),
                expected_prev
                    .get(..16.min(expected_prev.len()))
                    .unwrap_or_default(),
            ));
        }
        expected_prev = cp.chain_hash.clone();
    }
    if checkpoints.is_empty() {
        if head_hash != GENESIS_HASH {
            return Err(anyhow!(
                "manifest head hash is not genesis on an empty store"
            ));
        }
    } else if expected_prev != head_hash {
        return Err(anyhow!(
            "manifest head hash mismatch: {} vs {}",
            head_hash.get(..16.min(head_hash.len())).unwrap_or_default(),
            expected_prev
                .get(..16.min(expected_prev.len()))
                .unwrap_or_default(),
        ));
    }
    Ok(())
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

fn write_len_str(h: &mut Sha256, s: &str) {
    let b = s.as_bytes();
    h.update(u32::try_from(b.len()).unwrap_or(u32::MAX).to_le_bytes());
    h.update(b);
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(1)
}

#[allow(dead_code)]
fn _keep(_: Duration) {}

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
    // CheckpointId
    // ------------------------------------------------------------------

    #[test]
    fn id_from_parts() {
        let id = CheckpointId::from_parts(1, &"a".repeat(64));
        assert!(id.as_str().starts_with("ckpt-00000001-"));
    }

    #[test]
    fn id_parse_ok() {
        let id = CheckpointId::parse("ckpt-1-abc").unwrap();
        assert_eq!(id.as_str(), "ckpt-1-abc");
    }

    #[test]
    fn id_parse_rejects_empty() {
        assert!(CheckpointId::parse("").is_err());
    }

    #[test]
    fn id_parse_rejects_control() {
        assert!(CheckpointId::parse("bad\nid").is_err());
    }

    // ------------------------------------------------------------------
    // Fingerprint
    // ------------------------------------------------------------------

    #[test]
    fn fingerprint_empty_dir() {
        let dir = tempdir().unwrap();
        let f = workspace_fingerprint(dir.path());
        assert_eq!(f.len(), 64);
    }

    #[test]
    fn fingerprint_is_deterministic() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "hello").unwrap();
        let f1 = workspace_fingerprint(dir.path());
        let f2 = workspace_fingerprint(dir.path());
        assert_eq!(f1, f2);
    }

    #[test]
    fn fingerprint_changes_with_content() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "hello").unwrap();
        let f1 = workspace_fingerprint(dir.path());
        std::fs::write(dir.path().join("a.txt"), "world").unwrap();
        let f2 = workspace_fingerprint(dir.path());
        assert_ne!(f1, f2);
    }

    #[test]
    fn fingerprint_ignores_mtime() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "hello").unwrap();
        let f1 = workspace_fingerprint(dir.path());
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(dir.path().join("a.txt"), "hello").unwrap();
        let f2 = workspace_fingerprint(dir.path());
        assert_eq!(f1, f2);
    }

    #[test]
    fn fingerprint_skips_git_dir() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        let f1 = workspace_fingerprint(dir.path());
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        std::fs::write(dir.path().join(".git/HEAD"), "ref").unwrap();
        let f2 = workspace_fingerprint(dir.path());
        assert_eq!(f1, f2);
    }

    #[tokio::test]
    async fn fingerprint_async_matches_sync() {
        let dir = tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "x").unwrap();
        let sync = workspace_fingerprint(dir.path());
        let async_ = workspace_fingerprint_async(dir.path()).await;
        assert_eq!(sync, async_);
    }

    // ------------------------------------------------------------------
    // Checkpoint
    // ------------------------------------------------------------------

    #[test]
    fn checkpoint_validate_ok() {
        let mut cp = Checkpoint {
            schema: SCHEMA_VERSION,
            id: CheckpointId::from_parts(1, &"0".repeat(64)),
            seq: 1,
            label: "test".into(),
            note: String::new(),
            fingerprint: "0".repeat(64),
            files: Vec::new(),
            truncated: false,
            created_at_unix: 100,
            base: true,
            content_hash: String::new(),
            prev_hash: GENESIS_HASH.to_string(),
            chain_hash: String::new(),
        };
        cp.content_hash = cp.compute_content_hash();
        cp.chain_hash = cp.compute_chain_hash();
        assert!(cp.validate().is_ok());
    }

    #[test]
    fn content_hash_covers_truncated() {
        let mk = |truncated: bool| {
            let mut cp = Checkpoint {
                schema: SCHEMA_VERSION,
                id: CheckpointId::from_parts(1, &"0".repeat(64)),
                seq: 1,
                label: "test".into(),
                note: String::new(),
                fingerprint: "0".repeat(64),
                files: Vec::new(),
                truncated,
                created_at_unix: 100,
                base: true,
                content_hash: String::new(),
                prev_hash: GENESIS_HASH.to_string(),
                chain_hash: String::new(),
            };
            cp.content_hash = cp.compute_content_hash();
            cp.chain_hash = cp.compute_chain_hash();
            cp
        };
        let a = mk(false);
        let b = mk(true);
        assert_ne!(a.content_hash, b.content_hash);
        let mut tampered = a.clone();
        tampered.truncated = true;
        assert!(tampered.validate().is_err());
    }

    // ------------------------------------------------------------------
    // Store: create, list, get
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn store_open_creates_dir() {
        let dir = tempdir().unwrap();
        let store_dir = dir.path().join("checkpoints");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        assert!(store_dir.exists());
        assert!(outcome.store.is_empty().await);
        assert!(outcome.open_warnings.is_empty());
    }

    #[tokio::test]
    async fn store_create_checkpoint() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("a.txt"), "hello").unwrap();

        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        let store = outcome.store;
        let cp = store.create(&ws, "test", "note", true).await.unwrap();
        assert_eq!(cp.seq, 1);
        assert!(cp.base);
        assert!(cp.file_count() >= 1);
        assert!(!cp.truncated);
        assert_eq!(store.len().await, 1);
    }

    #[tokio::test]
    async fn store_chain_is_valid() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        let store = outcome.store;
        std::fs::write(ws.join("a.txt"), "1").unwrap();
        store.create(&ws, "c1", "", true).await.unwrap();
        std::fs::write(ws.join("b.txt"), "2").unwrap();
        store.create(&ws, "c2", "", false).await.unwrap();
        std::fs::write(ws.join("c.txt"), "3").unwrap();
        store.create(&ws, "c3", "", false).await.unwrap();

        let cps = store.list().await;
        assert_eq!(cps.len(), 3);
        let mut expected_prev = GENESIS_HASH.to_string();
        for cp in &cps {
            assert_eq!(cp.prev_hash, expected_prev);
            expected_prev = cp.chain_hash.clone();
        }
        assert_eq!(store.head_hash().await, expected_prev);
    }

    // ------------------------------------------------------------------
    // Store: restore
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn restore_returns_to_checkpoint() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("a.txt"), "original").unwrap();

        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        let store = outcome.store;
        let cp = store.create(&ws, "base", "", true).await.unwrap();

        std::fs::write(ws.join("a.txt"), "modified").unwrap();
        std::fs::write(ws.join("new.txt"), "new").unwrap();

        let report = store.restore(&cp.id, &ws, false).await.unwrap();
        assert!(report.fingerprint_matches, "report: {report:?}");
        assert_eq!(
            std::fs::read_to_string(ws.join("a.txt")).unwrap(),
            "original"
        );
        assert!(!ws.join("new.txt").exists());
    }

    #[tokio::test]
    async fn restore_preserves_untracked_when_asked() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("a.txt"), "original").unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        let store = outcome.store;
        let cp = store.create(&ws, "base", "", true).await.unwrap();
        std::fs::write(ws.join("new.txt"), "new").unwrap();
        store.restore(&cp.id, &ws, true).await.unwrap();
        assert!(ws.join("new.txt").exists());
    }

    #[tokio::test]
    async fn restore_unknown_id_errors() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        let store = outcome.store;
        let fake = CheckpointId::parse("ckpt-99999-abc").unwrap();
        assert!(store.restore(&fake, &ws, false).await.is_err());
    }

    #[tokio::test]
    async fn restore_refuses_unsafe_truncated_restore() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("a.txt"), "x").unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        let store = outcome.store;
        let cp = store.create(&ws, "base", "", true).await.unwrap();

        let mut truncated = cp.clone();
        truncated.truncated = true;
        truncated.content_hash = truncated.compute_content_hash();
        truncated.chain_hash = truncated.compute_chain_hash();
        {
            let mut g = store.inner.lock().await;
            if let Some(slot) = g.checkpoints.iter_mut().find(|c| c.id == cp.id) {
                *slot = truncated.clone();
            }
            g.head_hash = g
                .checkpoints
                .back()
                .map(|c| c.chain_hash.clone())
                .unwrap_or_else(|| GENESIS_HASH.to_string());
        }
        store.save_manifest().await.unwrap();

        let r = store.restore(&cp.id, &ws, false).await;
        assert!(r.is_err());
        let msg = format!("{:#}", r.unwrap_err());
        assert!(
            msg.contains("truncated") && msg.contains("preserve_untracked"),
            "error should explain the truncated-checkpoint contract: {msg}"
        );

        let r = store.restore(&cp.id, &ws, true).await;
        assert!(r.is_ok(), "the safe path must be accepted: {r:?}");
    }

    // ------------------------------------------------------------------
    // Store: capacity + gc
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn store_respects_capacity() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open_with_capacity(&store_dir, 3)
            .await
            .unwrap();
        let store = outcome.store;
        for i in 0..10 {
            std::fs::write(ws.join(format!("f{i}.txt")), format!("{i}")).unwrap();
            store.create(&ws, format!("c{i}"), "", false).await.unwrap();
        }
        assert!(store.len().await <= 3);
    }

    #[tokio::test]
    async fn store_gc_evicts_oldest() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open_with_capacity(&store_dir, 10)
            .await
            .unwrap();
        let store = outcome.store;
        for i in 0..6 {
            std::fs::write(ws.join(format!("f{i}.txt")), format!("{i}")).unwrap();
            store.create(&ws, format!("c{i}"), "", false).await.unwrap();
        }
        assert_eq!(store.len().await, 6);
        let evicted = store.gc(2).await;
        assert_eq!(evicted, 4);
        assert_eq!(store.len().await, 2);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn gc_is_a_no_op_when_the_manifest_cannot_be_persisted() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open_with_capacity(&store_dir, 10)
            .await
            .unwrap();
        let store = outcome.store;
        for i in 0..4 {
            std::fs::write(ws.join(format!("f{i}.txt")), format!("{i}")).unwrap();
            store.create(&ws, format!("c{i}"), "", false).await.unwrap();
        }
        assert_eq!(store.len().await, 4);
        let pre_list = store.list().await;
        let pre_head = store.head_hash().await;

        let mut perms = std::fs::metadata(&store_dir).unwrap().permissions();
        let original_mode = perms.mode();
        perms.set_mode(0o500);
        std::fs::set_permissions(&store_dir, perms).unwrap();

        let evicted = store.gc(1).await;

        let mut perms = std::fs::metadata(&store_dir).unwrap().permissions();
        perms.set_mode(original_mode);
        std::fs::set_permissions(&store_dir, perms).unwrap();

        assert_eq!(evicted, 0);
        assert_eq!(store.len().await, 4);
        assert_eq!(store.list().await, pre_list);
        assert_eq!(store.head_hash().await, pre_head);
    }

    // ------------------------------------------------------------------
    // Store: remove
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn store_remove_checkpoint() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        let store = outcome.store;
        let cp = store.create(&ws, "c", "", true).await.unwrap();
        assert!(store.remove(&cp.id).await.unwrap());
        assert!(store.is_empty().await);
    }

    // ------------------------------------------------------------------
    // Store: persistence
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn store_persists_across_reopen() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("a.txt"), "hello").unwrap();
        let store_dir = dir.path().join("store");
        let cp_id;
        {
            let outcome = CheckpointStore::open(&store_dir).await.unwrap();
            let cp = outcome.store.create(&ws, "test", "", true).await.unwrap();
            cp_id = cp.id.clone();
        }
        {
            let outcome = CheckpointStore::open(&store_dir).await.unwrap();
            assert_eq!(outcome.store.len().await, 1);
            let cp = outcome.store.get(&cp_id).await.unwrap();
            assert_eq!(cp.id, cp_id);
        }
    }

    #[tokio::test]
    async fn store_persists_head_hash() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let store_dir = dir.path().join("store");
        let head;
        {
            let outcome = CheckpointStore::open(&store_dir).await.unwrap();
            outcome.store.create(&ws, "c", "", true).await.unwrap();
            head = outcome.store.head_hash().await;
        }
        {
            let outcome = CheckpointStore::open(&store_dir).await.unwrap();
            assert_eq!(outcome.store.head_hash().await, head);
        }
    }

    // ------------------------------------------------------------------
    // Regression: relink after gc
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn gc_relinks_chain_after_eviction() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let store_dir = dir.path().join("store");
        {
            let outcome = CheckpointStore::open_with_capacity(&store_dir, 10)
                .await
                .unwrap();
            let store = outcome.store;
            for i in 0..6 {
                std::fs::write(ws.join(format!("f{i}.txt")), format!("{i}")).unwrap();
                store
                    .create(&ws, format!("c{i}"), "", i == 0)
                    .await
                    .unwrap();
            }
            let evicted = store.gc(2).await;
            assert_eq!(evicted, 4);
            let cps = store.list().await;
            let mut expected_prev = GENESIS_HASH.to_string();
            for cp in &cps {
                assert_eq!(cp.prev_hash, expected_prev);
                assert_eq!(cp.content_hash, cp.compute_content_hash());
                assert_eq!(cp.chain_hash, cp.compute_chain_hash());
                expected_prev = cp.chain_hash.clone();
            }
        }
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        assert_eq!(outcome.store.len().await, 2);
    }

    #[tokio::test]
    async fn remove_relinks_chain() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        let store = outcome.store;
        std::fs::write(ws.join("a.txt"), "1").unwrap();
        let c1 = store.create(&ws, "c1", "", true).await.unwrap();
        std::fs::write(ws.join("b.txt"), "2").unwrap();
        let c2 = store.create(&ws, "c2", "", false).await.unwrap();
        std::fs::write(ws.join("c.txt"), "3").unwrap();
        let _c3 = store.create(&ws, "c3", "", false).await.unwrap();

        assert!(store.remove(&c2.id).await.unwrap());
        assert_eq!(store.len().await, 2);
        let cps = store.list().await;
        assert_eq!(cps.len(), 2);
        assert_eq!(cps[0].id, c1.id);
        assert_eq!(cps[1].prev_hash, cps[0].chain_hash);
        assert_eq!(store.head_hash().await, cps[1].chain_hash);
        drop(store);
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        assert_eq!(outcome.store.len().await, 2);
    }

    #[tokio::test]
    async fn concurrent_creates_do_not_break_chain() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("a.txt"), "x").unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        let store = Arc::new(outcome.store);

        let mut handles = Vec::new();
        for i in 0..8 {
            let store = store.clone();
            let ws = ws.clone();
            handles.push(tokio::spawn(async move {
                store
                    .create(&ws, format!("c{i}"), "", false)
                    .await
                    .map(|cp| cp.seq)
            }));
        }
        let mut seqs = Vec::new();
        for h in handles {
            seqs.push(h.await.unwrap().unwrap());
        }
        seqs.sort();
        let dedup: BTreeSet<u64> = seqs.iter().copied().collect();
        assert_eq!(
            dedup.len(),
            seqs.len(),
            "sequence numbers must be unique: {seqs:?}"
        );

        let cps = store.list().await;
        let mut expected_prev = GENESIS_HASH.to_string();
        for cp in &cps {
            assert_eq!(cp.prev_hash, expected_prev);
            expected_prev = cp.chain_hash.clone();
        }
        assert_eq!(store.head_hash().await, expected_prev);

        drop(store);
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        assert_eq!(outcome.store.len().await, 8);
    }

    #[tokio::test]
    async fn reopen_after_gc_succeeds() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let store_dir = dir.path().join("store");
        {
            let outcome = CheckpointStore::open_with_capacity(&store_dir, 5)
                .await
                .unwrap();
            let store = outcome.store;
            for i in 0..10 {
                std::fs::write(ws.join(format!("f{i}.txt")), format!("{i}")).unwrap();
                store.create(&ws, format!("c{i}"), "", false).await.unwrap();
            }
            store.gc(3).await;
        }
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        assert!(outcome.store.len().await <= 3);
    }

    // ------------------------------------------------------------------
    // Temp path
    // ------------------------------------------------------------------

    #[test]
    fn temp_path_is_randomized() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("manifest.json");
        let p1 = temp_path(&target, "milo");
        let p2 = temp_path(&target, "milo");
        assert_ne!(p1, p2);
        assert_eq!(p1.parent(), target.parent());
        assert_eq!(p2.parent(), target.parent());
    }

    #[tokio::test]
    async fn write_atomic_uses_random_temp_path() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("out.txt");
        let a = b"aaaa".repeat(1024);
        let b = b"bbbb".repeat(1024);
        let t1 = target.clone();
        let t2 = target.clone();
        let a2 = a.clone();
        let b2 = b.clone();
        let h1 = tokio::spawn(async move { write_atomic(&t1, &a2).await });
        let h2 = tokio::spawn(async move { write_atomic(&t2, &b2).await });
        h1.await.unwrap().unwrap();
        h2.await.unwrap().unwrap();
        let got = std::fs::read(&target).unwrap();
        assert!(got == a || got == b);
    }

    #[tokio::test]
    async fn write_atomic_leaves_no_tmp_files() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("out.txt");
        write_atomic(&target, b"hello").await.unwrap();
        let mut entries = tokio::fs::read_dir(dir.path()).await.unwrap();
        let mut count = 0usize;
        while let Ok(Some(_)) = entries.next_entry().await {
            count += 1;
        }
        assert_eq!(count, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn write_atomic_refuses_symlink_target() {
        let dir = tempdir().unwrap();
        let real = dir.path().join("real.txt");
        std::fs::write(&real, "original").unwrap();
        let link = dir.path().join("link.txt");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let r = write_atomic(&link, b"new").await;
        assert!(r.is_err());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "original");
    }

    // ------------------------------------------------------------------
    // ensure_no_symlink_ancestor
    // ------------------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn ensure_no_symlink_ancestor_rejects_symlinked_parent() {
        let root = tempdir().unwrap();
        let real_target = tempdir().unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(real_target.path(), &link).unwrap();
        let proposed = root.path().join("link").join("file.txt");
        let r = ensure_no_symlink_ancestor(root.path(), &proposed);
        assert!(r.is_err());
    }

    #[test]
    fn ensure_no_symlink_ancestor_accepts_regular_parent() {
        let root = tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("a/b")).unwrap();
        let proposed = root.path().join("a/b/file.txt");
        assert!(ensure_no_symlink_ancestor(root.path(), &proposed).is_ok());
    }

    #[test]
    fn ensure_no_symlink_ancestor_accepts_nonexistent_parent() {
        let root = tempdir().unwrap();
        let proposed = root.path().join("new/a/file.txt");
        assert!(ensure_no_symlink_ancestor(root.path(), &proposed).is_ok());
    }

    #[test]
    fn ensure_no_symlink_ancestor_rejects_path_outside_root() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let proposed = outside.path().join("file.txt");
        assert!(ensure_no_symlink_ancestor(root.path(), &proposed).is_err());
    }

    // ------------------------------------------------------------------
    // Serde
    // ------------------------------------------------------------------

    #[test]
    fn checkpoint_serde_round_trip() {
        let mut cp = Checkpoint {
            schema: SCHEMA_VERSION,
            id: CheckpointId::from_parts(1, &"0".repeat(64)),
            seq: 1,
            label: "test".into(),
            note: "note".into(),
            fingerprint: "0".repeat(64),
            files: vec![FileEntry {
                path: "a.txt".into(),
                hash: "a".repeat(64),
                size: 5,
                mode: 0o644,
                symlink: false,
                target: None,
            }],
            truncated: false,
            created_at_unix: 100,
            base: true,
            content_hash: String::new(),
            prev_hash: GENESIS_HASH.to_string(),
            chain_hash: String::new(),
        };
        cp.content_hash = cp.compute_content_hash();
        cp.chain_hash = cp.compute_chain_hash();
        let j = serde_json::to_string(&cp).unwrap();
        let back: Checkpoint = serde_json::from_str(&j).unwrap();
        assert_eq!(back.id, cp.id);
        assert_eq!(back.files.len(), 1);
    }

    #[test]
    fn checkpoint_denies_unknown_fields() {
        let j = r#"{"schema":1,"id":"x","seq":1,"label":"x","note":"","fingerprint":"0000000000000000000000000000000000000000000000000000000000000000","files":[],"truncated":false,"created_at_unix":0,"base":false,"content_hash":"","prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","chain_hash":"","surprise":true}"#;
        assert!(serde_json::from_str::<Checkpoint>(j).is_err());
    }

    // ------------------------------------------------------------------
    // Pass-3 regression suite
    // ------------------------------------------------------------------

    /// **The `next_seq` reconciliation regression test.**
    ///
    /// A manifest whose `next_seq` is below the highest checkpoint
    /// sequence must be corrected on `open`. Without the correction,
    /// the next `create` would produce a checkpoint whose `seq` is
    /// not greater than an existing one.
    #[tokio::test]
    async fn open_reconciles_next_seq_with_actual_checkpoints() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let store_dir = dir.path().join("store");

        // Create a store with three checkpoints (seq 1..=3).
        {
            let outcome = CheckpointStore::open(&store_dir).await.unwrap();
            for i in 0..3 {
                std::fs::write(ws.join(format!("f{i}.txt")), format!("{i}")).unwrap();
                outcome
                    .store
                    .create(&ws, format!("c{i}"), "", false)
                    .await
                    .unwrap();
            }
            assert_eq!(outcome.store.next_seq().await, 4);
        }

        // Hand-edit the manifest to set `next_seq = 1`. This
        // simulates a manifest written by an older or buggy writer.
        {
            let manifest_path = store_dir.join("manifest.json");
            let bytes = std::fs::read(&manifest_path).unwrap();
            let mut v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            v["next_seq"] = serde_json::json!(1);
            let patched = serde_json::to_vec_pretty(&v).unwrap();
            std::fs::write(&manifest_path, patched).unwrap();
        }

        // Reopen. The next_seq must be corrected to 4.
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        assert_eq!(
            outcome.store.next_seq().await,
            4,
            "next_seq must be reconciled to max_checkpoint_seq + 1"
        );
        // The correction is recorded.
        assert!(
            outcome.open_warnings.iter().any(|w| w.contains("next_seq")),
            "a warning must name the correction: {:?}",
            outcome.open_warnings
        );

        // A subsequent create must produce seq = 4, not a duplicate.
        std::fs::write(ws.join("new.txt"), "new").unwrap();
        let cp = outcome
            .store
            .create(&ws, "post-fix", "", false)
            .await
            .unwrap();
        assert_eq!(cp.seq, 4);
        // And the whole sequence is now strictly monotonic.
        let seqs: Vec<u64> = outcome.store.list().await.iter().map(|c| c.seq).collect();
        let mut sorted = seqs.clone();
        sorted.sort();
        assert_eq!(seqs, sorted, "checkpoint seqs must be monotonic");
        let unique: BTreeSet<u64> = seqs.iter().copied().collect();
        assert_eq!(unique.len(), seqs.len(), "checkpoint seqs must be unique");
    }

    /// **The missing-data-directory regression test.**
    ///
    /// If a checkpoint's `data/<id>/` directory is missing at open
    /// time, the store records a warning. The checkpoint itself is
    /// still loaded (its chain position is valid); only the
    /// `restore` will fail.
    #[tokio::test]
    async fn open_warns_about_missing_data_directories() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("a.txt"), "x").unwrap();
        let store_dir = dir.path().join("store");

        let cp_id;
        {
            let outcome = CheckpointStore::open(&store_dir).await.unwrap();
            let cp = outcome.store.create(&ws, "base", "", true).await.unwrap();
            cp_id = cp.id.clone();
        }

        // Delete the checkpoint's data directory.
        let data_dir = store_dir.join("data").join(cp_id.as_str());
        std::fs::remove_dir_all(&data_dir).unwrap();

        // Reopen. The warning must name the missing data.
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        assert!(
            outcome
                .open_warnings
                .iter()
                .any(|w| w.contains("data directory") && w.contains(cp_id.as_str())),
            "a warning must name the missing data directory: {:?}",
            outcome.open_warnings
        );
        // The checkpoint itself is still loaded.
        assert_eq!(outcome.store.len().await, 1);

        // A restore of the affected checkpoint fails predictably —
        // but only when content is actually needed: restoring an
        // UNCHANGED workspace is a legitimate no-op success (nothing
        // to write, fingerprint already matches). Diverge first so the
        // restore must read the deleted blobs.
        std::fs::write(ws.join("a.txt"), "diverged").unwrap();
        let r = outcome.store.restore(&cp_id, &ws, true).await;
        assert!(
            r.is_err() || r.unwrap().files_skipped > 0,
            "restore of a checkpoint with missing data must fail or skip"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_tightens_store_dirs_to_owner_only() {
        // Regression for the umask-inherited store permissions:
        // `create_dir_all` leaves the dirs commonly at 0755
        // (world-readable), but the store holds workspace snapshots.
        // `open` must tighten root and data/ to 0o700 — for first-run
        // creation and for legacy stores alike.
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        let mode_root = std::fs::metadata(&store_dir).unwrap().permissions().mode();
        assert_eq!(mode_root & 0o777, 0o700, "store root must be 0700");
        let mode_data = std::fs::metadata(store_dir.join("data"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode_data & 0o777, 0o700, "data dir must be 0700");
        drop(outcome);
    }

    /// **The orphaned-data regression test.**
    ///
    /// A `data/<id>/` directory with no corresponding checkpoint is
    /// an orphan. `gc_orphaned_data` removes it.
    #[tokio::test]
    async fn gc_orphaned_data_removes_unreferenced_directories() {
        let dir = tempdir().unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        let store = outcome.store;

        // Simulate an orphan: a directory named like a checkpoint
        // id but not referenced by the manifest.
        let orphan = store_dir
            .join("data")
            .join("ckpt-99999999-abcdef0123456789");
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::write(orphan.join("dummy.bin"), b"x").unwrap();
        assert!(orphan.exists());

        let removed = store.gc_orphaned_data().await;
        assert_eq!(removed, 1);
        assert!(!orphan.exists(), "the orphan must be removed");

        // A second call finds nothing.
        assert_eq!(store.gc_orphaned_data().await, 0);
    }

    /// **The `gc_orphaned_data` safety regression test.**
    ///
    /// A referenced data directory must never be removed.
    #[tokio::test]
    async fn gc_orphaned_data_keeps_referenced_directories() {
        let dir = tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("a.txt"), "x").unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        let store = outcome.store;
        let cp = store.create(&ws, "base", "", true).await.unwrap();

        let referenced = store_dir.join("data").join(cp.id.as_str());
        assert!(referenced.is_dir(), "the referenced data dir must exist");

        let removed = store.gc_orphaned_data().await;
        assert_eq!(removed, 0, "no orphans must be removed");
        assert!(
            referenced.is_dir(),
            "the referenced data dir must survive gc_orphaned_data"
        );
    }

    #[tokio::test]
    async fn gc_orphaned_data_ignores_non_ckpt_directories() {
        let dir = tempdir().unwrap();
        let store_dir = dir.path().join("store");
        let outcome = CheckpointStore::open(&store_dir).await.unwrap();
        let store = outcome.store;

        // A directory that does not start with `ckpt-` is not a
        // checkpoint id and must be left alone.
        let not_a_checkpoint = store_dir.join("data").join("user-notes");
        std::fs::create_dir_all(&not_a_checkpoint).unwrap();
        std::fs::write(not_a_checkpoint.join("readme.md"), b"do not delete").unwrap();

        let removed = store.gc_orphaned_data().await;
        assert_eq!(removed, 0);
        assert!(
            not_a_checkpoint.exists(),
            "non-checkpoint dirs must be preserved"
        );
    }
}
