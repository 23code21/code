// Milo — Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// ============================================================================
// EDIT TRANSACTIONS · FILE LEASES · BASE HASHES  (Epic E)
// ============================================================================
//
// This module closes three OPEN rows of the roadmap's Epic E ("Editing"),
// and it closes them on an execution path rather than on paper:
//
//     E03  Edit transactions   — multi-file, all-or-nothing mutation
//                                units with a durable journal, a
//                                deterministic recovery pass, and
//                                full undo.
//     E04  Base hash           — the content digest a transaction
//                                captured when it first touched a
//                                file, re-verified before every apply,
//                                so a change made by anybody else in
//                                the meantime is a refusal rather than
//                                a silent overwrite.
//     E06  File leases         — durable, owner-scoped, TTL'd, fenced
//                                claims on a workspace path, so two
//                                agents editing the same file cannot
//                                both believe they own it.
//
// ---------------------------------------------------------------------------
// WHY EXISTING INFRASTRUCTURE WAS NOT ENOUGH
// ---------------------------------------------------------------------------
//
// `edit.rs` already guarantees a great deal: path confinement, UTF-8
// enforcement, size bounds, per-file atomic writes (tmp + fsync +
// rename), and symbol-accurate edits. What it cannot guarantee is
// anything that spans MORE THAN ONE FILE.
//
// Three real failures follow from that, and all three are invisible
// to a per-file primitive:
//
//   1. A rename that touches two paths, or a set of edits produced by
//      one planning step, can be half-applied. The first file is
//      durable; the second write fails with ENOSPC; the workspace now
//      holds a state that no caller ever asked for and no caller can
//      describe, because the caller only ever saw "an error".
//
//   2. Two agents editing the same file interleave. `Editor` reads,
//      transforms, writes. Between its read and its write, another
//      agent may have written. The result is a merge that neither
//      agent authored — and the roadmap's own rule ("conflicts are
//      visible and deterministic, never silent overwrite") is not
//      merely unmet, it is unmeetable without a base to compare against.
//
//   3. Nobody knows who is currently mid-edit on a file, so "wait" and
//      "proceed anyway" are indistinguishable, and the operator has no
//      way to see that two runs are fighting over one file.
//
// The three roadmap rows are exactly the three missing primitives. That
// is why they are implemented together and in one place.
//
// ---------------------------------------------------------------------------
// WHAT IS DELIBERATELY NOT HERE
// ---------------------------------------------------------------------------
//
//   * No second filesystem boundary. Paths go through
//     `crate::tools::safe_join` and `crate::checkpoint::ensure_no_symlink_ancestor`
//     — the same two predicates every other write path uses. A third
//     copy would be a third set of rules.
//   * No second content hash. `ContentDigest` is the same
//     domain-separated SHA-256 construction `edit.rs` and
//     `provenance.rs` already use, with its own domain tag so a digest
//     from this module can never be mistaken for one of theirs.
//   * No silent retry of an expensive operation, and no fabricated
//     state. A commit that cannot finish is rolled back and reported;
//     it is never retried behind the caller's back.
//   * No floating point, no wall-clock-derived money, no `sleep`.
//     Ordering comes from the journal sequence, not from time.
//
// ---------------------------------------------------------------------------
// DESIGN CONTRACT
// ---------------------------------------------------------------------------
//
//   1. No `unsafe`, no `panic!`, no `unwrap`/`expect` outside tests.
//   2. Every bound is a named constant.
//   3. Every collection is bounded.
//   4. Determinism: the same operations produce the same journal
//      sequence and the same digests. `now` is injected, never read
//      from the clock inside a hashing path.
//   5. Fail closed. A transaction that cannot prove it owns a file
//      does not touch it.
//   6. A partially applied transaction is never left behind. Either
//      every entry landed, or every entry that landed was restored.
//   7. Errors are typed. `TxError` is `Clone + PartialEq + Eq`, so a
//      caller can branch on `StaleBase` without string matching.
//
// ---------------------------------------------------------------------------
// STORAGE LAYOUT
// ---------------------------------------------------------------------------
//
//     <root>/.milo/edit-tx/
//         leases.json                  durable lease table + fences
//         blobs/<aa>/<digest>          content-addressed before/after bytes
//         journal/<tx_id>.jsonl        append-only hash-chained log
//         tx/<tx_id>.json              the transaction manifest
//
// The blob store is content-addressed, which makes `put` idempotent and
// makes a retried stage free. The journal is hash-chained, which is what
// makes `recover()` able to say *where* a record stream stopped being
// trustworthy instead of guessing.
//
// KNOWN LIMIT, stated rather than hidden: the blob store and the
// journal are NOT one atomic unit. A crash between "blob written" and
// "manifest updated" leaves an unreferenced blob — harmless, reclaimed
// by `gc`. A crash between "entry applied" and "`applied` persisted"
// leaves a file changed with no record of it; that is why `commit()`
// writes the `Applied` journal record and the manifest BEFORE moving
// on, and why `recover()` treats an unknown state as "restore what the
// manifest says was applied".

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::debug;

use crate::checkpoint::{ensure_no_symlink_ancestor, is_link_like, write_atomic};
use crate::edit::{semantic_merge, MergeConflict};

// ============================================================================
// BOUNDS
// ============================================================================

/// Schema version of [`TxManifest`].
pub const TX_SCHEMA_VERSION: u32 = 1;

/// Schema version of the durable lease document.
pub const LEASE_SCHEMA_VERSION: u32 = 1;

/// Workspace-relative directory holding all durable transaction state.
pub const STATE_DIR: &str = ".milo/edit-tx";

/// Maximum files one transaction may touch.
pub const MAX_TX_FILES: usize = 512;

/// Maximum bytes of a single staged blob.
pub const MAX_CONTENT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum bytes of a single staged blob.
///
/// Distinct from [`MAX_CONTENT_BYTES`], which bounds caller-supplied
/// NEW content. A stored *before-image* must be able to hold whatever
/// was already on disk, so the store's bound is the larger read bound.
pub const MAX_BLOB_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bytes read from an existing file when capturing a base hash.
pub const MAX_OBSERVE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum simultaneously active leases.
pub const MAX_LEASES: usize = 4_096;

/// Maximum bytes of a canonical relative path key.
pub const MAX_PATH_KEY_BYTES: usize = 4_096;

/// Maximum bytes of an owner/holder identifier.
pub const MAX_ACTOR_BYTES: usize = 256;

/// Maximum bytes of a transaction label.
pub const MAX_LABEL_BYTES: usize = 256;

/// Maximum bytes of the free-text notes field.
pub const MAX_NOTES_BYTES: usize = 2_048;

/// Maximum records read from one journal.
pub const MAX_JOURNAL_RECORDS: usize = 262_144;

/// Maximum manifests returned by one listing.
pub const MAX_TX_LISTED: usize = 1_000;

/// Maximum bytes rendered by any `render()` in this module.
pub const MAX_RENDER_BYTES: usize = 64 * 1024;

/// Minimum lease TTL, in seconds.
pub const MIN_LEASE_TTL_SECS: u64 = 5;

/// Maximum lease TTL, in seconds.
pub const MAX_LEASE_TTL_SECS: u64 = 86_400;

/// Default lease TTL, in seconds.
pub const DEFAULT_LEASE_TTL_SECS: u64 = 300;

/// Hash domain for the append-only transaction journal.
pub const JOURNAL_DOMAIN: &[u8] = b"milo-edit-tx-journal-v1\x00";

/// Hash domain for the durable lease document.
pub const LEASE_DOMAIN: &[u8] = b"milo-edit-tx-lease-v1\x00";

/// Hash domain for file content digests.
pub const CONTENT_DOMAIN: &[u8] = b"milo-edit-tx-content-v1\x00";

/// Hash domain for transaction identifiers.
pub const TX_ID_DOMAIN: &[u8] = b"milo-edit-tx-id-v1\x00";

/// `prev` of the first journal record.
pub const JOURNAL_GENESIS: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum conflicting segments named in one report.
pub const MAX_CONFLICT_SEGMENTS: usize = 512;

/// Maximum bytes of merged text carried inside a [`ConflictReport`].
///
/// A report rides inside an error, which may be logged, so it stays
/// small. The full merged text goes to the blob store instead, and
/// `rebase` reads it from there.
pub const MAX_CONFLICT_PREVIEW_BYTES: usize = 64 * 1024;

// ============================================================================
// ERROR
// ============================================================================

/// Every way a transaction can fail.
///
/// `Clone + PartialEq + Eq` is a deliberate property, not a convenience:
/// a caller deciding whether to retry, surface a conflict, or abort must
/// branch on the variant, and matching on a string is how "the lease was
/// held" turns into "lease held" in a log nobody can query.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TxError {
    /// The path failed the workspace boundary. `reason` carries the
    /// verbatim refusal from the canonical predicate.
    #[error("path refused ({rel}): {reason}")]
    PathRefused { rel: String, reason: String },

    /// The resolved path is not below the workspace root.
    #[error("path escapes the workspace: {rel}")]
    PathEscapes { rel: String },

    /// Filesystem failure, with the operation named.
    #[error("{op} failed for {path}: {detail}")]
    Io {
        op: &'static str,
        path: String,
        detail: String,
    },

    /// Serialization failure for one of the durable documents.
    #[error("cannot encode {what}: {detail}")]
    Encode { what: String, detail: String },

    /// Another holder owns the lease and it has not expired.
    #[error("{path} is leased by {holder} until {expires_at_unix} (fence {fence})")]
    LeaseConflict {
        path: String,
        holder: String,
        expires_at_unix: i64,
        fence: u64,
    },

    /// The transaction must hold the lease before it may touch a file.
    #[error("{path} is not leased by {holder}; acquire the lease first")]
    LeaseRequired { path: String, holder: String },

    /// The lease was taken over after this holder acquired it. The
    /// holder's fence is stale and its writes must not land.
    #[error("lease on {path} was taken over: holding fence {held}, current fence {current}")]
    LeaseFenced {
        path: String,
        held: u64,
        current: u64,
    },

    /// The lease table is saturated.
    #[error("lease table is full ({MAX_LEASES} active leases)")]
    LeaseTableFull,

    /// An illegal phase transition was attempted.
    #[error("transaction {id} is {phase}; cannot {action}")]
    BadPhase {
        id: String,
        phase: &'static str,
        action: &'static str,
    },

    /// The file changed after the transaction captured its base hash.
    ///
    /// Carries the symbol-level three-way analysis (E05) whenever all
    /// three versions could be read. Two digests tell a caller that it
    /// lost; the report tells it WHICH symbols collide and whether the
    /// merge is automatic — which is the difference between an
    /// unrecoverable conflict and a one-line rebase.
    #[error("{path} changed underneath the transaction: base {expected}, on disk {actual}")]
    StaleBase {
        path: String,
        expected: String,
        actual: String,
        conflict: Option<Box<ConflictReport>>,
    },

    /// A rebase was requested and the three-way merge cannot decide it.
    #[error("{path} cannot be merged automatically: {reason}")]
    Conflicted {
        path: String,
        reason: String,
        report: Box<ConflictReport>,
    },

    /// The transaction touches more files than the bound allows.
    #[error("transaction touches {count} files; the limit is {MAX_TX_FILES}")]
    TooManyFiles { count: usize },

    /// Staged content exceeds [`MAX_CONTENT_BYTES`].
    #[error("content for {path} is {len} bytes; the limit is {MAX_CONTENT_BYTES}")]
    ContentTooLarge { path: String, len: usize },

    /// A digest referenced by a manifest is absent from the blob store.
    #[error("blob {digest} is missing from the store")]
    BlobMissing { digest: String },

    /// The journal hash chain does not verify.
    #[error("journal for {id} is untrustworthy at record {seq}: {reason}")]
    JournalBroken {
        id: String,
        seq: u64,
        reason: String,
    },

    /// No manifest exists for this identifier.
    #[error("transaction {id} is unknown")]
    UnknownTransaction { id: String },

    /// The request is well-formed but not allowed.
    #[error("{rel}: {reason}")]
    Invalid { rel: String, reason: String },

    /// A lease document on disk could not be parsed. Treated as fatal
    /// rather than as "no leases": silently discarding a lease table
    /// would hand every held path to whoever asked next.
    #[error("lease document {path} is unreadable: {detail}")]
    LeaseDocumentUnreadable { path: String, detail: String },
}

impl TxError {
    /// Classify an I/O failure with the operation and path attached.
    ///
    /// `AsRef<Path>` rather than `Display`: `&Path` and `&PathBuf` do not
    /// implement `Display` at all, so a `Display` signature would force
    /// a `.display()` at every one of the thirty call sites below, and
    /// one of them would eventually be forgotten — leaving an error that
    /// names the operation but not the file.
    fn io(op: &'static str, path: impl AsRef<Path>, detail: impl fmt::Display) -> Self {
        Self::Io {
            op,
            path: path.as_ref().display().to_string(),
            detail: detail.to_string(),
        }
    }

    fn invalid(rel: impl fmt::Display, reason: impl fmt::Display) -> Self {
        Self::Invalid {
            rel: rel.to_string(),
            reason: reason.to_string(),
        }
    }

    /// True when the failure is a concurrency conflict that a later
    /// attempt could legitimately resolve (after the other holder
    /// finishes, or after its lease expires).
    ///
    /// Deliberately narrow. A retry loop that treated every error as
    /// transient would re-run an expensive apply against a permission
    /// error forever.
    pub fn is_conflict(&self) -> bool {
        matches!(
            self,
            Self::LeaseConflict { .. }
                | Self::LeaseFenced { .. }
                | Self::LeaseRequired { .. }
                | Self::StaleBase { .. }
                | Self::Conflicted { .. }
                | Self::BadPhase { .. }
        )
    }

    /// The symbol-level three-way analysis attached to this error, if any.
    ///
    /// A caller that wants to resolve rather than merely report reads
    /// this and hands the transaction to `EditTransaction::rebase`.
    pub fn conflict(&self) -> Option<&ConflictReport> {
        match self {
            Self::StaleBase { conflict, .. } => conflict.as_deref(),
            Self::Conflicted { report, .. } => Some(report.as_ref()),
            // Exhaustive rather than `_ => None`: a new variant then
            // becomes a compile error here, which is where it belongs,
            // instead of silently reporting "no conflict".
            Self::PathRefused { .. }
            | Self::PathEscapes { .. }
            | Self::Io { .. }
            | Self::Encode { .. }
            | Self::LeaseConflict { .. }
            | Self::LeaseRequired { .. }
            | Self::LeaseFenced { .. }
            | Self::LeaseTableFull
            | Self::BadPhase { .. }
            | Self::TooManyFiles { .. }
            | Self::ContentTooLarge { .. }
            | Self::BlobMissing { .. }
            | Self::JournalBroken { .. }
            | Self::UnknownTransaction { .. }
            | Self::Invalid { .. }
            | Self::LeaseDocumentUnreadable { .. } => None,
        }
    }
}

// ============================================================================
// CONFLICT REPORT  (E05)
// ============================================================================

/// A symbol-level three-way analysis of one stale file (E05).
///
/// What `StaleBase` used to leave out: two digests say the base moved,
/// but not whether the two edits actually collide. `semantic_merge`
/// aligns the three versions by SYMBOL, so two agents editing different
/// functions do not conflict, and one agent editing the same function
/// differently does — and the report says which, by name.
///
/// `clean == true` means the merge is fully automatic and
/// `merged_preview` is a complete file with no conflict markers. That is
/// the case `EditTransaction::rebase` acts on; anything else stops and
/// asks a human.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictReport {
    /// Canonical relative path key.
    pub path: String,
    /// The transaction's base, short digest.
    pub base: String,
    /// What this transaction intends to write, short digest.
    pub ours: String,
    /// What is on disk now, short digest, or `absent`.
    pub theirs: String,
    /// Did the three-way merge resolve without a human?
    pub clean: bool,
    /// Why it did not, when `clean` is false. Empty when it did.
    pub reason: String,
    /// Conflicting symbols, bounded by [`MAX_CONFLICT_SEGMENTS`].
    pub conflicts: Vec<MergeConflict>,
    pub auto_merged_segments: usize,
    pub total_segments: usize,
    /// The merged file when `clean`, bounded by
    /// [`MAX_CONFLICT_PREVIEW_BYTES`]. A diagnostic, not the artifact —
    /// `rebase` stores the full text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_preview: Option<String>,
}

impl ConflictReport {
    /// Can `rebase` act on this without a human?
    pub fn is_auto_mergeable(&self) -> bool {
        self.clean && self.merged_preview.is_some()
    }

    /// Bounded human rendering.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!(
            "conflict {}\n  base {}  ours {}  theirs {}\n",
            self.path, self.base, self.ours, self.theirs
        ));
        if self.clean {
            out.push_str(&format!(
                "  clean 3-way merge: {auto} of {total} segment(s) auto-merged, 0 conflicting\n",
                auto = self.auto_merged_segments,
                total = self.total_segments,
            ));
            if let Some(p) = &self.merged_preview {
                out.push_str("  merged (preview):\n");
                for line in p.lines().take(MAX_RENDER_BYTES.saturating_div(64)) {
                    out.push_str("    | ");
                    out.push_str(line);
                    out.push('\n');
                }
                if out.len() > MAX_RENDER_BYTES {
                    out = truncate(out, MAX_RENDER_BYTES);
                    return out;
                }
            }
        } else {
            out.push_str(&format!("  {}\n", self.reason));
            out.push_str(&format!(
                "  {} conflicting segment(s) of {}\n",
                self.conflicts.len(),
                self.total_segments
            ));
            for c in self
                .conflicts
                .iter()
                .take(MAX_RENDER_BYTES.saturating_div(96))
            {
                out.push_str(&format!(
                    "    {:<40} base {} / ours {} / theirs {} lines\n",
                    c.key.replace('\0', " "),
                    c.base_lines,
                    c.left_lines,
                    c.right_lines
                ));
            }
        }
        truncate(out, MAX_RENDER_BYTES)
    }
}

// ============================================================================
// CONTENT DIGEST  (E04)
// ============================================================================

/// A domain-separated SHA-256 digest of file content.
///
/// `None` in [`TxEntry::before`] / [`TxEntry::after`] means *the file did
/// not exist*. That distinction matters: "empty file" and "absent file"
/// are different states, and a rollback that cannot tell them apart
/// leaves an empty file behind where there was none.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContentDigest(String);

impl ContentDigest {
    /// Digest of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(CONTENT_DOMAIN);
        h.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
        h.update(bytes);
        Self(hex::encode(h.finalize()))
    }

    /// The full hex digest.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The first 12 hex characters — enough for a human-facing diff and
    /// short enough not to wrap a terminal row.
    pub fn short(&self) -> &str {
        // `get(..)` rather than `[..n]`: the digest is hex today, and a
        // panic in a display helper is not an acceptable price for that.
        self.0
            .get(..self.0.len().min(12))
            .unwrap_or(self.0.as_str())
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::str::FromStr for ContentDigest {
    type Err = TxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(TxError::invalid(s, "not a 64-character hex digest"));
        }
        Ok(Self(s.to_ascii_lowercase()))
    }
}

// ============================================================================
// PATH RESOLUTION  (shared boundary)
// ============================================================================

/// The canonical relative key for `abs`, using `/` separators.
///
/// The key is derived from what the boundary predicate actually accepted,
/// not from the caller's spelling. Two callers that name the same file as
/// `src/a.rs` and `./src/a.rs` therefore get the same key and contend for
/// the same lease — which is the entire point of a lease.
pub fn rel_key(root: &Path, abs: &Path) -> Result<String, TxError> {
    let rel = abs.strip_prefix(root).map_err(|_| TxError::PathEscapes {
        rel: abs.display().to_string(),
    })?;
    let mut out = String::with_capacity(rel.as_os_str().len());
    for comp in rel.components() {
        let piece = comp.as_os_str().to_string_lossy();
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(&piece);
    }
    if out.is_empty() {
        return Err(TxError::PathEscapes {
            rel: abs.display().to_string(),
        });
    }
    if out.len() > MAX_PATH_KEY_BYTES {
        return Err(TxError::invalid(
            &out,
            format!("path key exceeds {MAX_PATH_KEY_BYTES} bytes"),
        ));
    }
    Ok(out)
}

/// Resolve `rel` inside `root`, returning `(canonical key, absolute path)`.
///
/// Runs the workspace boundary in the same order every other write path
/// uses: lexical join, link check on the final component, link check on
/// every ancestor. There is no relaxed mode.
pub fn resolve(root: &Path, rel: &str) -> Result<(String, PathBuf), TxError> {
    let abs = crate::tools::safe_join(root, rel).map_err(|e| TxError::PathRefused {
        rel: truncate(rel.to_string(), 256),
        reason: format!("{e:#}"),
    })?;
    let key = rel_key(root, &abs)?;
    match std::fs::symlink_metadata(&abs) {
        Ok(m) if is_link_like(&m) => {
            return Err(TxError::PathRefused {
                rel: key,
                reason: "refusing to act through a symlink or junction".to_string(),
            })
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(TxError::io("stat", &key, e));
        }
    }
    ensure_no_symlink_ancestor(root, &abs).map_err(|e| TxError::PathRefused {
        rel: key.clone(),
        reason: format!("{e:#}"),
    })?;
    Ok((key, abs))
}

// ============================================================================
// LEASES  (E06)
// ============================================================================

/// One active claim on a workspace path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    /// Canonical relative path key.
    pub path: String,
    /// Logical actor (`"agent"`, a mission id, a user name).
    pub owner: String,
    /// Unique holder identity (a run id, a process-scoped handle).
    pub holder: String,
    /// Transaction that acquired it, or empty for a bare lease.
    pub tx_id: String,
    /// Monotonic per-path fencing token.
    ///
    /// Increments on every fresh acquisition and is NOT reset by
    /// release. A holder that comes back from a long GC pause with
    /// `fence = 7` after the path was taken and retaken can see that the
    /// current fence is 9 and knows its claim is void — which is the one
    /// thing a TTL alone cannot express.
    pub fence: u64,
    pub acquired_at_unix: i64,
    pub renewed_at_unix: i64,
    pub expires_at_unix: i64,
}

impl Lease {
    /// Is this lease still valid at `now`?
    pub fn is_active_at(&self, now: i64) -> bool {
        self.expires_at_unix > now
    }

    /// Seconds left, floored at zero.
    pub fn ttl_remaining(&self, now: i64) -> i64 {
        (self.expires_at_unix - now).max(0)
    }
}

/// A lease as presented to a caller or a CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseView {
    pub path: String,
    pub owner: String,
    pub holder: String,
    pub tx_id: String,
    pub fence: u64,
    pub expires_at_unix: i64,
    pub ttl_remaining_secs: i64,
    pub active: bool,
}

/// The in-memory lease table.
///
/// Pure state plus the transitions; no I/O. [`LeaseStore`] wraps it with
/// durability. Splitting them is what lets the conflict rules be read in
/// one screen without an `await` in sight.
#[derive(Debug, Default)]
pub struct LeaseTable {
    state: Mutex<LeaseState>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct LeaseState {
    /// Active leases by path key.
    leases: BTreeMap<String, Lease>,
    /// Highest fence ever issued per path. Never decreases.
    fences: BTreeMap<String, u64>,
}

impl LeaseTable {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<MutexGuard<'_, LeaseState>, TxError> {
        self.state
            .lock()
            .map_err(|_| TxError::io("lock", "<lease-table>", "mutex poisoned"))
    }

    /// Claim `path` for `holder`, or renew an existing claim by the same
    /// holder.
    ///
    /// Re-acquisition by the *same* holder is a renewal and keeps the
    /// fence: it did not lose the file, so making it re-prove ownership
    /// would only invite a spurious conflict.
    pub fn acquire(
        &self,
        path: &str,
        owner: &str,
        holder: &str,
        tx_id: &str,
        ttl_secs: u64,
        now: i64,
    ) -> Result<Lease, TxError> {
        check_actor(owner, "owner")?;
        check_actor(holder, "holder")?;
        let ttl = clamp_ttl(ttl_secs);
        let mut st = self.lock()?;
        st.reap_expired(now);

        if let Some(existing) = st.leases.get(path) {
            if existing.holder == holder {
                let mut renewed = existing.clone();
                renewed.renewed_at_unix = now;
                renewed.expires_at_unix =
                    now.saturating_add(i64::try_from(ttl).unwrap_or(i64::MAX));
                st.leases.insert(path.to_string(), renewed.clone());
                return Ok(renewed);
            }
            return Err(TxError::LeaseConflict {
                path: path.to_string(),
                holder: existing.holder.clone(),
                expires_at_unix: existing.expires_at_unix,
                fence: existing.fence,
            });
        }

        if st.leases.len() >= MAX_LEASES {
            return Err(TxError::LeaseTableFull);
        }

        let fence = st.fences.entry(path.to_string()).or_insert(0);
        *fence = fence.saturating_add(1);
        let fence = *fence;

        let lease = Lease {
            path: path.to_string(),
            owner: owner.to_string(),
            holder: holder.to_string(),
            tx_id: tx_id.to_string(),
            fence,
            acquired_at_unix: now,
            renewed_at_unix: now,
            expires_at_unix: now.saturating_add(i64::try_from(ttl).unwrap_or(i64::MAX)),
        };
        st.leases.insert(path.to_string(), lease.clone());
        Ok(lease)
    }

    /// Extend a lease this holder already owns.
    pub fn renew(
        &self,
        path: &str,
        holder: &str,
        ttl_secs: u64,
        now: i64,
    ) -> Result<Lease, TxError> {
        let ttl = clamp_ttl(ttl_secs);
        let mut st = self.lock()?;
        let existing = st
            .leases
            .get(path)
            .cloned()
            .ok_or_else(|| TxError::LeaseRequired {
                path: path.to_string(),
                holder: holder.to_string(),
            })?;
        if existing.holder != holder {
            return Err(TxError::LeaseConflict {
                path: path.to_string(),
                holder: existing.holder.clone(),
                expires_at_unix: existing.expires_at_unix,
                fence: existing.fence,
            });
        }
        let mut renewed = existing;
        renewed.renewed_at_unix = now;
        renewed.expires_at_unix = now.saturating_add(i64::try_from(ttl).unwrap_or(i64::MAX));
        st.leases.insert(path.to_string(), renewed.clone());
        Ok(renewed)
    }

    /// Drop a lease. Returns the released lease when it belonged to
    /// `holder`, `None` when there was nothing to release or it belonged
    /// to somebody else.
    pub fn release(&self, path: &str, holder: &str) -> Option<Lease> {
        let mut st = self.lock().ok()?;
        let matches = st.leases.get(path).is_some_and(|l| l.holder == holder);
        if !matches {
            return None;
        }
        st.leases.remove(path)
    }

    /// Drop every lease recorded for a transaction.
    pub fn release_tx(&self, tx_id: &str) -> Vec<Lease> {
        let Ok(mut st) = self.lock() else {
            return Vec::new();
        };
        let doomed: Vec<String> = st
            .leases
            .iter()
            .filter(|(_, l)| l.tx_id == tx_id)
            .map(|(p, _)| p.clone())
            .collect();
        doomed
            .into_iter()
            .filter_map(|p| st.leases.remove(&p))
            .collect()
    }

    /// The active lease on `path`, if any.
    pub fn holder_of(&self, path: &str, now: i64) -> Option<Lease> {
        let st = self.lock().ok()?;
        st.leases.get(path).filter(|l| l.is_active_at(now)).cloned()
    }

    /// The highest fence ever issued for `path`, whether or not the lease
    /// is still active. This is the value a holder compares against.
    pub fn fence_for(&self, path: &str) -> u64 {
        self.lock()
            .map(|st| st.fences.get(path).copied().unwrap_or(0))
            .unwrap_or(0)
    }

    /// Remove every lease that expired at or before `now`.
    pub fn reap_expired(&self, now: i64) -> Vec<Lease> {
        let Ok(mut st) = self.lock() else {
            return Vec::new();
        };
        st.reap_expired(now)
    }

    /// Every lease, active or not, sorted by path.
    pub fn snapshot(&self, now: i64) -> Vec<LeaseView> {
        let Ok(st) = self.lock() else {
            return Vec::new();
        };
        st.leases
            .values()
            .map(|l| LeaseView {
                path: l.path.clone(),
                owner: l.owner.clone(),
                holder: l.holder.clone(),
                tx_id: l.tx_id.clone(),
                fence: l.fence,
                expires_at_unix: l.expires_at_unix,
                ttl_remaining_secs: l.ttl_remaining(now),
                active: l.is_active_at(now),
            })
            .collect()
    }

    /// Number of active leases.
    pub fn active_len(&self, now: i64) -> usize {
        self.lock()
            .map(|st| st.leases.values().filter(|l| l.is_active_at(now)).count())
            .unwrap_or(0)
    }

    /// Serialize the whole table, fences included.
    pub fn to_document(&self) -> LeaseDocument {
        let st = self.lock().map(|g| g.clone()).unwrap_or_default();
        LeaseDocument {
            schema: LEASE_SCHEMA_VERSION,
            leases: st.leases.into_values().collect(),
            fences: st.fences,
        }
    }

    /// Replace the table wholesale — used when loading from disk.
    pub fn load_document(&self, doc: LeaseDocument) {
        if let Ok(mut st) = self.lock() {
            st.leases = doc
                .leases
                .into_iter()
                .map(|l| (l.path.clone(), l))
                .collect();
            st.fences = doc.fences;
        }
    }
}

impl LeaseState {
    fn reap_expired(&mut self, now: i64) -> Vec<Lease> {
        let doomed: Vec<String> = self
            .leases
            .iter()
            .filter(|(_, l)| !l.is_active_at(now))
            .map(|(p, _)| p.clone())
            .collect();
        doomed
            .into_iter()
            .filter_map(|p| self.leases.remove(&p))
            .collect()
    }
}

/// The durable form of [`LeaseTable`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseDocument {
    pub schema: u32,
    pub leases: Vec<Lease>,
    /// Highest fence per path, including for released paths.
    pub fences: BTreeMap<String, u64>,
}

/// A [`LeaseTable`] that writes itself to disk.
///
/// Every mutating transition persists before it returns. A lease that is
/// only in memory is a lease that a second process cannot see, which is
/// the failure mode that makes cooperative locking a lie.
#[derive(Debug)]
pub struct LeaseStore {
    path: PathBuf,
    table: Arc<LeaseTable>,
}

impl LeaseStore {
    /// Open (and create) the durable store at `dir/leases.json`.
    pub async fn open(dir: &Path) -> Result<Self, TxError> {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| TxError::io("create_dir_all", dir, e))?;
        let path = dir.join("leases.json");
        let table = Arc::new(LeaseTable::new());

        match tokio::fs::read(&path).await {
            Ok(raw) => {
                let doc: LeaseDocument =
                    serde_json::from_slice(&raw).map_err(|e| TxError::LeaseDocumentUnreadable {
                        path: path.display().to_string(),
                        detail: e.to_string(),
                    })?;
                if doc.schema != LEASE_SCHEMA_VERSION {
                    return Err(TxError::LeaseDocumentUnreadable {
                        path: path.display().to_string(),
                        detail: format!(
                            "schema {} is not the expected {LEASE_SCHEMA_VERSION}",
                            doc.schema
                        ),
                    });
                }
                table.load_document(doc);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(TxError::io("read", &path, e)),
        }

        Ok(Self { path, table })
    }

    /// The in-memory table.
    pub fn table(&self) -> &Arc<LeaseTable> {
        &self.table
    }

    /// Where the document lives.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Write the current table durably.
    pub async fn persist(&self) -> Result<(), TxError> {
        let doc = self.table.to_document();
        let raw = serde_json::to_vec_pretty(&doc).map_err(|e| TxError::Encode {
            what: "lease document".to_string(),
            detail: e.to_string(),
        })?;
        write_atomic(&self.path, &raw)
            .await
            .map_err(|e| TxError::io("persist", &self.path, format!("{e:#}")))
    }

    /// Acquire and persist in one step.
    pub async fn acquire(
        &self,
        path: &str,
        owner: &str,
        holder: &str,
        tx_id: &str,
        ttl_secs: u64,
        now: i64,
    ) -> Result<Lease, TxError> {
        let lease = self
            .table
            .acquire(path, owner, holder, tx_id, ttl_secs, now)?;
        self.persist().await?;
        Ok(lease)
    }

    /// Renew and persist in one step.
    pub async fn renew(
        &self,
        path: &str,
        holder: &str,
        ttl_secs: u64,
        now: i64,
    ) -> Result<Lease, TxError> {
        let lease = self.table.renew(path, holder, ttl_secs, now)?;
        self.persist().await?;
        Ok(lease)
    }

    /// Release and persist in one step.
    pub async fn release(&self, path: &str, holder: &str) -> Option<Lease> {
        let lease = self.table.release(path, holder);
        if let Err(e) = self.persist().await {
            // The in-memory release succeeded; the document did not.
            // Surfacing the error is right, but the caller still owns a
            // lease object, so return it alongside the failure.
            tracing::warn!(path, error = %e, "lease released in memory but not persisted");
        }
        lease
    }

    /// Release every lease of a transaction and persist once.
    pub async fn release_tx(&self, tx_id: &str) -> Vec<Lease> {
        let released = self.table.release_tx(tx_id);
        if !released.is_empty() {
            if let Err(e) = self.persist().await {
                tracing::warn!(tx_id, error = %e, "transaction leases released but not persisted");
            }
        }
        released
    }

    /// Reap expired leases and persist once.
    pub async fn reap_expired(&self, now: i64) -> Vec<Lease> {
        let reaped = self.table.reap_expired(now);
        if !reaped.is_empty() {
            if let Err(e) = self.persist().await {
                tracing::warn!(error = %e, "expired leases reaped in memory but not persisted");
            }
        }
        reaped
    }
}

fn clamp_ttl(ttl_secs: u64) -> u64 {
    ttl_secs.clamp(MIN_LEASE_TTL_SECS, MAX_LEASE_TTL_SECS)
}

fn check_actor(value: &str, what: &str) -> Result<(), TxError> {
    if value.trim().is_empty() {
        return Err(TxError::invalid(what, "must not be empty"));
    }
    if value.len() > MAX_ACTOR_BYTES {
        return Err(TxError::invalid(
            what,
            format!("exceeds {MAX_ACTOR_BYTES} bytes"),
        ));
    }
    if value.chars().any(char::is_control) {
        return Err(TxError::invalid(
            what,
            "must not contain control characters",
        ));
    }
    Ok(())
}

// ============================================================================
// BLOB STORE
// ============================================================================

/// Content-addressed storage for before/after bytes.
///
/// Content addressing makes `put` idempotent, makes staging the same
/// content twice free, and makes recovery verifiable: if the blob for a
/// digest is present, the bytes are exactly the ones that digest names.
#[derive(Debug, Clone)]
pub struct BlobStore {
    dir: PathBuf,
}

impl BlobStore {
    /// Open (and create) the store rooted at `dir`.
    pub async fn open(dir: impl Into<PathBuf>) -> Result<Self, TxError> {
        let dir = dir.into();
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|e| TxError::io("create_dir_all", &dir, e))?;
        Ok(Self { dir })
    }

    /// Where a digest lives on disk.
    pub fn path_for(&self, digest: &ContentDigest) -> PathBuf {
        let s = digest.as_str();
        let prefix = s.get(..2).unwrap_or("zz");
        self.dir.join(prefix).join(s)
    }

    /// Store `bytes`, returning their digest.
    ///
    /// The bound is [`MAX_OBSERVE_BYTES`], not [`MAX_CONTENT_BYTES`], and
    /// the difference is deliberate: a staged *new* body is caller-supplied
    /// and capped at 4 MB, while a *before-image* has to hold whatever was
    /// already on disk — up to the same 16 MB `edit.rs` will touch. Capping
    /// the store at the smaller of the two would mean a 6 MB source file
    /// could be edited but never restored.
    pub async fn put(&self, bytes: &[u8]) -> Result<ContentDigest, TxError> {
        if bytes.len() > MAX_BLOB_BYTES {
            return Err(TxError::ContentTooLarge {
                path: "<blob>".to_string(),
                len: bytes.len(),
            });
        }
        let digest = ContentDigest::of(bytes);
        let path = self.path_for(&digest);
        if tokio::fs::try_exists(&path).await.unwrap_or(false) {
            return Ok(digest);
        }
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| TxError::io("create_dir_all", parent, e))?;
        }
        write_atomic(&path, bytes)
            .await
            .map_err(|e| TxError::io("write", &path, format!("{e:#}")))?;
        Ok(digest)
    }

    /// Read the bytes a digest names.
    pub async fn get(&self, digest: &ContentDigest) -> Result<Vec<u8>, TxError> {
        let path = self.path_for(digest);
        let bytes = tokio::fs::read(&path)
            .await
            .map_err(|_| TxError::BlobMissing {
                digest: digest.to_string(),
            })?;
        // Re-derive and compare. A blob whose bytes no longer hash to its
        // name is worse than a missing blob: the caller would restore
        // silently wrong content believing it was the original.
        if ContentDigest::of(&bytes) != *digest {
            return Err(TxError::BlobMissing {
                digest: format!("{} (content does not match its name)", digest.short()),
            });
        }
        Ok(bytes)
    }

    /// Is this digest present?
    pub async fn has(&self, digest: &ContentDigest) -> bool {
        tokio::fs::try_exists(self.path_for(digest))
            .await
            .unwrap_or(false)
    }

    /// Delete a blob. A missing blob is success.
    pub async fn remove(&self, digest: &ContentDigest) -> Result<u64, TxError> {
        let path = self.path_for(digest);
        match tokio::fs::metadata(&path).await {
            Ok(m) => {
                let size = m.len();
                tokio::fs::remove_file(&path)
                    .await
                    .map_err(|e| TxError::io("remove", &path, e))?;
                Ok(size)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(TxError::io("stat", &path, e)),
        }
    }
}

// ============================================================================
// JOURNAL
// ============================================================================

/// One thing that happened to a transaction.
///
/// The variant set is chosen so that recovery can reconstruct the exact
/// set of writes from the log alone, without trusting the manifest — the
/// manifest can be stale by one record after a crash, the journal cannot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum JournalEvent {
    Begin {
        tx_id: String,
        label: String,
        owner: String,
        holder: String,
        files: usize,
    },
    Staged {
        path: String,
        mode: EntryMode,
        before: Option<ContentDigest>,
        after: Option<ContentDigest>,
    },
    Leased {
        path: String,
        fence: u64,
    },
    Prepared {
        entries: usize,
    },
    ApplyStarted {
        path: String,
        fence: u64,
    },
    Applied {
        path: String,
        before: Option<ContentDigest>,
        after: Option<ContentDigest>,
    },
    ApplyFailed {
        path: String,
        reason: String,
    },
    RestoreStarted {
        path: String,
    },
    Restored {
        path: String,
        to: Option<ContentDigest>,
    },
    RestoreFailed {
        path: String,
        reason: String,
    },
    RestoreSkipped {
        path: String,
        reason: String,
    },
    Committed {
        entries: usize,
    },
    Aborted {
        reason: String,
    },
    Rebased {
        path: String,
        from: Option<ContentDigest>,
        to: Option<ContentDigest>,
        merged: Option<ContentDigest>,
    },
    Recovered {
        action: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalLine {
    seq: u64,
    prev: String,
    event: JournalEvent,
    hash: String,
}

#[derive(Debug, Clone, Serialize)]
struct JournalPayload<'a> {
    seq: u64,
    prev: &'a str,
    event: &'a JournalEvent,
}

/// Append-only, hash-chained transaction log.
///
/// The chain is what turns "the process died mid-commit" from an
/// unrecoverable state into a bounded one: recovery can prove which
/// records it trusts and stop at the first that does not verify.
#[derive(Debug)]
pub struct Journal {
    id: String,
    path: PathBuf,
    seq: u64,
    head: String,
}

impl Journal {
    /// Open the journal of `id`, verifying whatever is already there.
    pub async fn open(dir: &Path, id: &str) -> Result<Self, TxError> {
        tokio::fs::create_dir_all(dir)
            .await
            .map_err(|e| TxError::io("create_dir_all", dir, e))?;
        let path = journal_path(dir, id);
        let mut journal = Self {
            id: id.to_string(),
            path,
            seq: 0,
            head: JOURNAL_GENESIS.to_string(),
        };
        if journal.path.exists() {
            let lines = read_lines(&journal).await?;
            let (last, head) = journal.absorb(lines)?;
            journal.seq = last;
            // The head MUST be the last record's hash. A journal that is
            // reopened - which is every journal that a second process
            // touches, e.g. `milo tx rollback` on a transaction an agent
            // started - appends its next record with `prev` set to this
            // value. Leaving it at the genesis hash made every such
            // append write a record whose `prev` pointed nowhere, and
            // the chain broke at exactly that record. The break was
            // silent: the append succeeded, and the corruption surfaced
            // only when somebody verified the journal afterwards.
            journal.head = head;
        }
        Ok(journal)
    }

    /// Fold verified lines into `seq`/`head`, returning the final seq and
    /// the final head hash.
    fn absorb(&self, lines: Vec<JournalLine>) -> Result<(u64, String), TxError> {
        let mut seq = 0u64;
        let mut prev = JOURNAL_GENESIS.to_string();
        for line in lines {
            if line.seq != seq {
                return Err(TxError::JournalBroken {
                    id: self.id.clone(),
                    seq: line.seq,
                    reason: format!("expected sequence {seq}"),
                });
            }
            if line.prev != prev {
                return Err(TxError::JournalBroken {
                    id: self.id.clone(),
                    seq: line.seq,
                    reason: "previous-hash link does not match".to_string(),
                });
            }
            let expect = line_hash(line.seq, &line.prev, &line.event).map_err(|reason| {
                TxError::JournalBroken {
                    id: self.id.clone(),
                    seq: line.seq,
                    reason,
                }
            })?;
            if expect != line.hash {
                return Err(TxError::JournalBroken {
                    id: self.id.clone(),
                    seq: line.seq,
                    reason: "record hash does not match its contents".to_string(),
                });
            }
            prev = line.hash;
            seq = line.seq.saturating_add(1);
        }
        Ok((seq, prev))
    }

    /// Append one record and fsync it. Returns the new chain head.
    pub async fn append(&mut self, event: JournalEvent) -> Result<String, TxError> {
        let seq = self.seq;
        let hash = line_hash(seq, &self.head, &event).map_err(|detail| TxError::Encode {
            what: format!("journal payload {seq}"),
            detail,
        })?;
        let line = JournalLine {
            seq,
            prev: self.head.clone(),
            event,
            hash: hash.clone(),
        };
        let mut encoded = serde_json::to_string(&line).map_err(|e| TxError::Encode {
            what: format!("journal record {seq}"),
            detail: e.to_string(),
        })?;
        encoded.push('\n');
        let encoded_len = encoded.len();

        let path = self.path.clone();
        let bytes = encoded.into_bytes();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)?;
            f.write_all(&bytes)?;
            f.sync_all()
        })
        .await
        .map_err(|e| TxError::io("join", &self.path, e))
        .and_then(|r| r.map_err(|e| TxError::io("append", &self.path, e)))?;
        debug!(
            tx = %self.id,
            seq,
            record_bytes = encoded_len,
            "journal record appended"
        );

        // The append is the last durable act before the caller is allowed
        // to proceed, so the head advances only now - never before the
        // fsync returned. A head that claims a record the disk does not
        // have would make recovery trust a write that never landed.
        self.seq = seq.saturating_add(1);
        self.head = hash.clone();
        Ok(hash)
    }

    /// The last record hash written.
    pub fn head(&self) -> &str {
        &self.head
    }

    /// Number of records written by this handle.
    pub fn seq(&self) -> u64 {
        self.seq
    }
}

fn journal_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.jsonl"))
}

async fn read_lines(journal: &Journal) -> Result<Vec<JournalLine>, TxError> {
    let raw = tokio::fs::read(&journal.path)
        .await
        .map_err(|e| TxError::io("read", &journal.path, e))?;
    let text = String::from_utf8_lossy(&raw);
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if out.len() >= MAX_JOURNAL_RECORDS {
            return Err(TxError::JournalBroken {
                id: journal.id.clone(),
                seq: i as u64,
                reason: format!("journal exceeds {MAX_JOURNAL_RECORDS} records"),
            });
        }
        let parsed: JournalLine =
            serde_json::from_str(line).map_err(|e| TxError::JournalBroken {
                id: journal.id.clone(),
                seq: i as u64,
                reason: format!("unparsable record: {e}"),
            })?;
        out.push(parsed);
    }
    Ok(out)
}

fn line_hash(seq: u64, prev: &str, event: &JournalEvent) -> Result<String, String> {
    let payload =
        serde_json::to_string(&JournalPayload { seq, prev, event }).map_err(|e| e.to_string())?;
    let mut h = Sha256::new();
    h.update(JOURNAL_DOMAIN);
    h.update(seq.to_le_bytes());
    h.update(prev.as_bytes());
    h.update(payload.as_bytes());
    Ok(hex::encode(h.finalize()))
}

/// Read and verify a journal without holding a handle.
pub async fn read_journal(dir: &Path, id: &str) -> Result<Vec<JournalEvent>, TxError> {
    let path = journal_path(dir, id);
    let raw = match tokio::fs::read(&path).await {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(TxError::io("read", &path, e)),
    };
    let text = String::from_utf8_lossy(&raw);
    let mut events = Vec::new();
    let mut prev = JOURNAL_GENESIS.to_string();
    let mut seq = 0u64;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if events.len() >= MAX_JOURNAL_RECORDS {
            return Err(TxError::JournalBroken {
                id: id.to_string(),
                seq: i as u64,
                reason: format!("journal exceeds {MAX_JOURNAL_RECORDS} records"),
            });
        }
        let parsed: JournalLine =
            serde_json::from_str(line).map_err(|e| TxError::JournalBroken {
                id: id.to_string(),
                seq: i as u64,
                reason: format!("unparsable record: {e}"),
            })?;
        if parsed.seq != seq || parsed.prev != prev {
            return Err(TxError::JournalBroken {
                id: id.to_string(),
                seq: parsed.seq,
                reason: "sequence or previous-hash link does not match".to_string(),
            });
        }
        let expect = line_hash(parsed.seq, &parsed.prev, &parsed.event).map_err(|reason| {
            TxError::JournalBroken {
                id: id.to_string(),
                seq: parsed.seq,
                reason,
            }
        })?;
        if expect != parsed.hash {
            return Err(TxError::JournalBroken {
                id: id.to_string(),
                seq: parsed.seq,
                reason: "record hash does not match its contents".to_string(),
            });
        }
        prev = parsed.hash;
        seq = parsed.seq.saturating_add(1);
        events.push(parsed.event);
    }
    Ok(events)
}

/// The report plus the full merged text.
///
/// The text is kept OUT of [`ConflictReport`] on purpose: the report
/// travels inside an error that may be logged, and `rebase` wants the
/// whole file, not a truncated preview.
#[derive(Debug, Clone)]
struct ConflictAnalysis {
    report: ConflictReport,
    merged: Option<Vec<u8>>,
}

// ============================================================================
// TRANSACTION MODEL
// ============================================================================

/// Lifecycle of a transaction.
///
/// The transitions are a whitelist, not a convention: `commit()` on an
/// aborted transaction returns [`TxError::BadPhase`] rather than writing
/// files. A lifecycle enforced by comment is a lifecycle a caller
/// eventually violates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxPhase {
    /// Accepting staged mutations.
    Open,
    /// Preconditions verified; nothing written yet.
    Prepared,
    /// Entries are being applied.
    Committing,
    /// Every entry landed.
    Committed,
    /// Entries are being restored.
    RollingBack,
    /// Every entry that had landed was restored.
    RolledBack,
    /// Abandoned before any write.
    Aborted,
    /// Could not be completed or restored; needs a human.
    Failed,
}

impl TxPhase {
    /// Human label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Prepared => "prepared",
            Self::Committing => "committing",
            Self::Committed => "committed",
            Self::RollingBack => "rolling_back",
            Self::RolledBack => "rolled_back",
            Self::Aborted => "aborted",
            Self::Failed => "failed",
        }
    }

    /// No further transition is legal.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Committed | Self::RolledBack | Self::Aborted | Self::Failed
        )
    }

    /// Is `self -> next` legal?
    ///
    /// Spelled as an exhaustive `matches!` rather than a `match` with a
    /// `_ => false` arm on purpose: adding a phase then becomes a
    /// COMPILE error here instead of a silent "illegal until somebody
    /// notices".
    pub fn allows(self, next: Self) -> bool {
        use TxPhase::*;
        matches!(
            (self, next),
            (Open, Prepared)
                | (Open, Aborted)
                // An interrupted `Open` transaction has written nothing,
                // so "roll it back" is trivially correct — and refusing
                // it would leave crash recovery unable to close a
                // transaction that was merely mid-staging.
                | (Open, RollingBack)
                | (Prepared, Committing)
                | (Prepared, Aborted)
                | (Prepared, RollingBack)
                | (Committing, Committed)
                | (Committing, RollingBack)
                | (RollingBack, RolledBack)
                | (RollingBack, Failed)
                // Undo of a landed transaction. This is the "uncommit"
                // that makes a committed edit reversible without a
                // checkpoint.
                | (Committed, RollingBack)
        )
    }
}

impl fmt::Display for TxPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// What a single file is having done to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryMode {
    /// Did not exist before; will exist after.
    Create,
    /// Existed and is being replaced.
    Overwrite,
    /// Existed and is being removed.
    Delete,
    /// The source half of a rename.
    RenameFrom,
    /// The destination half of a rename.
    RenameTo,
}

impl EntryMode {
    /// Human label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Overwrite => "overwrite",
            Self::Delete => "delete",
            Self::RenameFrom => "rename_from",
            Self::RenameTo => "rename_to",
        }
    }

    /// Does applying this entry leave the path present?
    pub fn results_in_present(self) -> bool {
        !matches!(self, Self::Delete | Self::RenameFrom)
    }
}

/// One file's planned and applied change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxEntry {
    /// Canonical relative path key.
    pub path: String,
    pub mode: EntryMode,
    /// Digest before the transaction, `None` if the file was absent.
    pub before: Option<ContentDigest>,
    /// Digest after the transaction, `None` if the file will be absent.
    pub after: Option<ContentDigest>,
    /// Has the write for this entry landed?
    #[serde(default)]
    pub applied: bool,
}

impl TxEntry {
    /// Does this entry change anything at all?
    pub fn is_noop(&self) -> bool {
        self.before == self.after
    }
}

/// The durable description of a transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxManifest {
    pub schema: u32,
    pub id: String,
    pub label: String,
    pub owner: String,
    pub holder: String,
    pub phase: TxPhase,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
    /// Workspace fingerprint captured when the transaction opened.
    ///
    /// Recorded, never compared. A workspace-wide fingerprint changes
    /// whenever ANY file changes, including files this transaction never
    /// touched, so gating a write on it would refuse correct work. Its
    /// value is forensic: "the workspace looked like this when we
    /// started".
    pub base_workspace: String,
    pub journal_head: String,
    pub notes: String,
    /// Sorted by `path`; uniqueness is checked by `validate`.
    pub entries: Vec<TxEntry>,
}

impl TxManifest {
    /// Structural check. Called before every persist.
    pub fn validate(&self) -> Result<(), TxError> {
        if self.schema != TX_SCHEMA_VERSION {
            return Err(TxError::invalid(
                &self.id,
                format!("schema {} is not {TX_SCHEMA_VERSION}", self.schema),
            ));
        }
        if self.id.is_empty() || self.id.len() > 64 {
            return Err(TxError::invalid(&self.id, "transaction id is malformed"));
        }
        if self.label.len() > MAX_LABEL_BYTES {
            return Err(TxError::invalid(
                &self.id,
                format!("label exceeds {MAX_LABEL_BYTES} bytes"),
            ));
        }
        if self.notes.len() > MAX_NOTES_BYTES {
            return Err(TxError::invalid(
                &self.id,
                format!("notes exceed {MAX_NOTES_BYTES} bytes"),
            ));
        }
        if self.entries.len() > MAX_TX_FILES {
            return Err(TxError::TooManyFiles {
                count: self.entries.len(),
            });
        }
        let mut seen: BTreeMap<&str, ()> = BTreeMap::new();
        for e in &self.entries {
            if e.path.is_empty() || e.path.len() > MAX_PATH_KEY_BYTES {
                return Err(TxError::invalid(&self.id, "entry path is malformed"));
            }
            if seen.insert(e.path.as_str(), ()).is_some() {
                return Err(TxError::invalid(
                    e.path.clone(),
                    "duplicate entry for the same path",
                ));
            }
        }
        // Sortedness is an invariant the in-memory map maintains; a
        // manifest read from disk that violates it is corruption, not
        // something to sort silently.
        for pair in self.entries.windows(2) {
            if pair[0].path >= pair[1].path {
                return Err(TxError::invalid(
                    &self.id,
                    "entries are not in canonical path order",
                ));
            }
        }
        Ok(())
    }

    /// Bounded human rendering.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!(
            "transaction {} [{}] {}\n",
            short_id(&self.id),
            self.phase.label(),
            self.label
        ));
        out.push_str(&format!(
            "  owner={} holder={} files={}\n",
            self.owner,
            self.holder,
            self.entries.len()
        ));
        for e in self.entries.iter().take(MAX_TX_FILES) {
            out.push_str(&format!(
                "    {:<10} {}  {} -> {}{}\n",
                e.mode.label(),
                e.path,
                short_or_absent(e.before.as_ref()),
                short_or_absent(e.after.as_ref()),
                if e.applied { "  [applied]" } else { "" }
            ));
        }
        truncate(out, MAX_RENDER_BYTES)
    }
}

/// The verified precondition set produced by `prepare()`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxPlan {
    pub tx_id: String,
    pub entries: Vec<TxEntry>,
    /// Fence held for each touched path at prepare time. The commit
    /// re-checks these, so a takeover between prepare and commit is
    /// caught even if the file content happens to be unchanged.
    pub fences: BTreeMap<String, u64>,
    pub base_workspace: String,
    pub prepared_at_unix: i64,
}

impl TxPlan {
    /// Files this plan will write.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Does this plan write nothing?
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// The result of a finished (or rolled-back) transaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxOutcome {
    pub tx_id: String,
    pub phase: TxPhase,
    pub label: String,
    pub files: Vec<TxEntry>,
    pub bytes_written: u64,
    pub bytes_removed: u64,
    pub restored: Vec<String>,
    pub rollback_failures: Vec<String>,
    pub journal_head: String,
    pub started_at_unix: i64,
    pub finished_at_unix: i64,
}

impl TxOutcome {
    /// Did every entry land?
    pub fn is_committed(&self) -> bool {
        self.phase == TxPhase::Committed
    }

    /// Did anything need to be undone?
    pub fn was_rolled_back(&self) -> bool {
        !self.restored.is_empty()
    }

    /// Bounded human rendering.
    pub fn render(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str(&format!(
            "transaction {} {} — {} file(s), +{} / -{} bytes\n",
            short_id(&self.tx_id),
            self.phase.label(),
            self.files.len(),
            self.bytes_written,
            self.bytes_removed
        ));
        if !self.restored.is_empty() {
            out.push_str(&format!("  restored {} file(s)\n", self.restored.len()));
        }
        for r in &self.rollback_failures {
            out.push_str(&format!("  ROLLBACK FAILED: {r}\n"));
        }
        for f in &self.files {
            out.push_str(&format!(
                "  {:<10} {}  {} -> {}\n",
                f.mode.label(),
                f.path,
                short_or_absent(f.before.as_ref()),
                short_or_absent(f.after.as_ref())
            ));
        }
        truncate(out, MAX_RENDER_BYTES)
    }
}

/// A path recovery deliberately did not touch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverySkip {
    pub tx_id: String,
    pub path: String,
    pub reason: String,
}

/// What `recover()` found and did.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub scanned: usize,
    pub interrupted: usize,
    pub rolled_back: Vec<String>,
    pub already_terminal: usize,
    pub expired_leases_reaped: Vec<String>,
    pub skips: Vec<RecoverySkip>,
}

impl RecoveryReport {
    /// True when nothing needed intervention.
    pub fn is_clean(&self) -> bool {
        self.interrupted == 0 && self.skips.is_empty()
    }

    /// Bounded human rendering.
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "recovery: {scanned} transaction(s) scanned, {interrupted} interrupted, \
             {done} already terminal\n",
            scanned = self.scanned,
            interrupted = self.interrupted,
            done = self.already_terminal
        ));
        for id in &self.rolled_back {
            out.push_str(&format!("  rolled back {id}\n"));
        }
        for p in &self.expired_leases_reaped {
            out.push_str(&format!("  expired lease reaped: {p}\n"));
        }
        for s in &self.skips {
            out.push_str(&format!(
                "  SKIPPED {}/{}: {}\n",
                short_id(&s.tx_id),
                s.path,
                s.reason
            ));
        }
        truncate(out, MAX_RENDER_BYTES)
    }
}

/// What `gc()` reclaimed.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GcReport {
    pub transactions_removed: usize,
    pub blobs_removed: usize,
    pub bytes_reclaimed: u64,
    pub transactions_kept: usize,
    pub blobs_referenced: usize,
}

impl GcReport {
    /// Bounded human rendering.
    pub fn render(&self) -> String {
        truncate(
            format!(
                "gc: removed {} transaction(s), {} blob(s), reclaimed {} bytes; \
                 kept {} transaction(s) referencing {} blob(s)\n",
                self.transactions_removed,
                self.blobs_removed,
                self.bytes_reclaimed,
                self.transactions_kept,
                self.blobs_referenced
            ),
            MAX_RENDER_BYTES,
        )
    }
}

/// One operation handed to [`EditCoordinator::apply`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxOp {
    /// Write `content` to `path`, creating or replacing.
    Write { path: String, content: Vec<u8> },
    /// Remove `path`.
    Delete { path: String },
    /// Move `from` onto `to`.
    Rename { from: String, to: String },
}

impl TxOp {
    /// Human label.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Write { .. } => "write",
            Self::Delete { .. } => "delete",
            Self::Rename { .. } => "rename",
        }
    }
}

// ============================================================================
// HELPERS
// ============================================================================

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn truncate(mut s: String, max: usize) -> String {
    if s.len() <= max {
        return s;
    }
    let mut cut = max;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s.push('\u{2026}');
    s
}

static TX_COUNTER: AtomicU64 = AtomicU64::new(0);

fn new_tx_id(holder: &str, now: i64) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = TX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h = Sha256::new();
    h.update(TX_ID_DOMAIN);
    h.update(std::process::id().to_le_bytes());
    h.update(nanos.to_le_bytes());
    h.update(now.to_le_bytes());
    h.update(seq.to_le_bytes());
    h.update(holder.as_bytes());
    hex::encode(h.finalize())
}

/// `Some(d) -> d.short()`, `None -> "absent"`. The distinction matters:
/// an empty file and an absent file are different states.
fn short_or_absent(d: Option<&ContentDigest>) -> &str {
    d.map_or("absent", ContentDigest::short)
}

fn digest_text(d: Option<&ContentDigest>) -> String {
    d.map(ContentDigest::short)
        .map(str::to_string)
        .unwrap_or_else(|| "absent".to_string())
}

/// The first 12 bytes of an identifier, on a character boundary.
///
/// `&id[..12]` panics on a multi-byte character. Ids are hex in every
/// normal case, but a manifest name is read off the filesystem — a
/// truncated id is a cosmetic defect, a panic in a `render()` is not.
fn short_id(id: &str) -> &str {
    let mut cut = id.len().min(12);
    while cut > 0 && !id.is_char_boundary(cut) {
        cut -= 1;
    }
    id.get(..cut).unwrap_or(id)
}

// ============================================================================
// TRANSACTION STORE
// ============================================================================

/// The durable home of every transaction, lease and blob under one
/// workspace root.
///
/// One store per root. Everything else — [`EditTransaction`],
/// [`EditCoordinator`] — is a handle onto it, so two agents in the same
/// process and two `milo` invocations on disk contend for the same
/// leases instead of each believing they are alone.
#[derive(Debug, Clone)]
pub struct TransactionStore {
    root: PathBuf,
    dir: PathBuf,
    blobs: BlobStore,
    leases: Arc<LeaseStore>,
}

impl TransactionStore {
    /// Open (creating if absent) the store for `root`.
    ///
    /// Fails when the root does not exist or when `<root>/.milo` cannot
    /// be created. That refusal is deliberate and is NOT swallowed by
    /// any caller: a transaction engine that cannot record what it did
    /// must not be used to record what it did.
    pub async fn open(root: impl Into<PathBuf>) -> Result<Self, TxError> {
        let raw = root.into();
        let root = raw
            .canonicalize()
            .map_err(|e| TxError::io("canonicalize", &raw, e))?;
        if !root.is_dir() {
            return Err(TxError::invalid(
                root.display(),
                "workspace root is not a directory",
            ));
        }
        let dir = root.join(STATE_DIR);
        for sub in ["blobs", "journal", "tx"] {
            let p = dir.join(sub);
            tokio::fs::create_dir_all(&p)
                .await
                .map_err(|e| TxError::io("create_dir_all", &p, e))?;
        }
        let blobs = BlobStore::open(dir.join("blobs")).await?;
        let leases = Arc::new(LeaseStore::open(&dir).await?);
        Ok(Self {
            root,
            dir,
            blobs,
            leases,
        })
    }

    /// The canonical workspace root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Where the durable state lives.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The content-addressed blob store.
    pub fn blobs(&self) -> &BlobStore {
        &self.blobs
    }

    /// The durable lease store.
    pub fn leases(&self) -> &Arc<LeaseStore> {
        &self.leases
    }

    /// Directory holding transaction journals.
    pub fn journal_dir(&self) -> PathBuf {
        self.dir.join("journal")
    }

    /// Directory holding transaction manifests.
    pub fn manifest_dir(&self) -> PathBuf {
        self.dir.join("tx")
    }

    /// Path of one manifest.
    pub fn manifest_path(&self, id: &str) -> PathBuf {
        self.manifest_dir().join(format!("{id}.json"))
    }

    /// Open a new transaction. Nothing is written to the workspace yet.
    pub async fn begin(&self, owner: &str, label: &str) -> Result<EditTransaction, TxError> {
        check_actor(owner, "owner")?;
        if label.len() > MAX_LABEL_BYTES {
            return Err(TxError::invalid(
                owner,
                format!("label exceeds {MAX_LABEL_BYTES} bytes"),
            ));
        }
        let now = now_unix();
        let holder = format!("{}:{owner}", std::process::id());

        // An id collision would mean two transactions sharing a journal
        // and a manifest, which is unrecoverable corruption rather than a
        // retryable condition. The entropy makes it vanishingly
        // unlikely; the loop makes it impossible to hit silently.
        let mut id = String::new();
        for _ in 0..8 {
            let candidate = new_tx_id(&holder, now);
            if !self.manifest_path(&candidate).exists() {
                id = candidate;
                break;
            }
        }
        if id.is_empty() {
            return Err(TxError::invalid(
                "transaction id",
                "could not allocate a unique identifier",
            ));
        }

        let mut journal = Journal::open(&self.journal_dir(), &id).await?;
        let label = truncate(label.to_string(), MAX_LABEL_BYTES);
        journal
            .append(JournalEvent::Begin {
                tx_id: id.clone(),
                label: label.clone(),
                owner: owner.to_string(),
                holder: holder.clone(),
                files: 0,
            })
            .await?;

        let manifest = TxManifest {
            schema: TX_SCHEMA_VERSION,
            id: id.clone(),
            label,
            owner: owner.to_string(),
            holder: holder.clone(),
            phase: TxPhase::Open,
            created_at_unix: now,
            updated_at_unix: now,
            base_workspace: crate::checkpoint::workspace_fingerprint(&self.root),
            journal_head: journal.head().to_string(),
            notes: String::new(),
            entries: Vec::new(),
        };
        write_manifest_at(&self.manifest_path(&id), &manifest).await?;

        Ok(EditTransaction {
            store: Arc::new(self.clone()),
            manifest,
            journal,
            fences: BTreeMap::new(),
            started_at_unix: now,
        })
    }

    /// Re-open an existing transaction so it can be inspected, rolled back
    /// or aborted.
    ///
    /// Deliberately asymmetric with [`TransactionStore::begin`]: a
    /// resumed transaction carries the ORIGINAL holder identity and does
    /// NOT acquire leases. It can therefore undo what it did — which must
    /// never be blocked by a lease, or a crash would leave the workspace
    /// permanently un-un-doinable — but it cannot commit again, because
    /// `commit` demands a fence this handle does not hold.
    pub async fn resume(&self, manifest: &TxManifest) -> Result<EditTransaction, TxError> {
        let fresh = self.load(&manifest.id).await?;
        if fresh.phase.is_terminal() && fresh.phase != TxPhase::Committed {
            return Err(TxError::BadPhase {
                id: fresh.id,
                phase: fresh.phase.label(),
                action: "resume",
            });
        }
        let journal = Journal::open(&self.journal_dir(), &fresh.id).await?;
        Ok(EditTransaction {
            store: Arc::new(self.clone()),
            manifest: fresh,
            journal,
            fences: BTreeMap::new(),
            started_at_unix: 0,
        })
    }

    /// Read one manifest. Fails closed on anything untrustworthy.
    pub async fn load(&self, id: &str) -> Result<TxManifest, TxError> {
        let path = self.manifest_path(id);
        if !path.exists() {
            return Err(TxError::UnknownTransaction { id: id.to_string() });
        }
        read_manifest_at(&path).await
    }

    /// Every readable manifest, newest first.
    ///
    /// Manifests that fail to parse are returned in the second element
    /// rather than dropped: a corrupt file that silently vanished from
    /// the listing would look exactly like a transaction that never
    /// existed.
    pub async fn list_detailed(&self) -> Result<(Vec<TxManifest>, Vec<RecoverySkip>), TxError> {
        let dir = self.manifest_dir();
        let mut rd = match tokio::fs::read_dir(&dir).await {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Vec::new(), Vec::new()))
            }
            Err(e) => return Err(TxError::io("read_dir", &dir, e)),
        };
        let mut ok: Vec<TxManifest> = Vec::new();
        let mut bad: Vec<RecoverySkip> = Vec::new();
        while let Ok(Some(entry)) = rd.next_entry().await {
            if ok.len() >= MAX_TX_LISTED {
                break;
            }
            let path = entry.path();
            let is_json = path.extension().map(|e| e == "json").unwrap_or(false);
            if !is_json {
                continue;
            }
            match read_manifest_at(&path).await {
                Ok(m) => ok.push(m),
                Err(e) => bad.push(RecoverySkip {
                    tx_id: path
                        .file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| path.display().to_string()),
                    path: "<manifest>".to_string(),
                    reason: format!("{e}"),
                }),
            }
        }
        ok.sort_by(|a, b| {
            b.created_at_unix
                .cmp(&a.created_at_unix)
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok((ok, bad))
    }

    /// Every readable manifest, newest first.
    pub async fn list(&self) -> Result<Vec<TxManifest>, TxError> {
        Ok(self.list_detailed().await?.0)
    }

    /// Bring the store back to a consistent state after a crash.
    ///
    /// The rule is deliberately one-directional: an interrupted
    /// transaction is **rolled back, never rolled forward**. Rolling
    /// forward would apply mutations whose intent belonged to a process
    /// that no longer exists; rolling back restores a state the caller
    /// can reason about. Where even that is unsafe - the file changed
    /// after the transaction wrote it - the file is left alone and the
    /// refusal is reported rather than guessed at.
    ///
    /// A transaction that still holds a **valid lease** is not touched at
    /// all. The lease is the liveness signal: an expired lease (reaped
    /// above) is what makes a transaction a crash candidate, and a live
    /// one means another process may still be writing. Rolling that back
    /// would destroy work that is running, so it is reported as a skip
    /// and left alone.
    pub async fn recover(&self) -> Result<RecoveryReport, TxError> {
        self.recover_inner(false).await
    }

    /// Recovery that ignores a still-valid lease.
    ///
    /// The safe default ([`Self::recover`]) leaves a transaction alone
    /// while its lease is valid, because the lease is the liveness
    /// signal. That is right for a machine-agnostic store and wrong in
    /// one specific, common case: the holder died a minute ago and its
    /// lease has not expired yet. The holder identity carries the
    /// process id (`"<pid>:<owner>"`), so the operator can see that and
    /// decide - and this method is that decision.
    ///
    /// Use it when you know the holder is gone. It rolls back a
    /// transaction that another process may still be writing.
    pub async fn recover_force(&self) -> Result<RecoveryReport, TxError> {
        self.recover_inner(true).await
    }

    async fn recover_inner(&self, force: bool) -> Result<RecoveryReport, TxError> {
        let now = now_unix();
        let mut report = RecoveryReport::default();

        for lease in self.leases.reap_expired(now).await {
            report.expired_leases_reaped.push(lease.path);
        }

        let (manifests, corrupt) = self.list_detailed().await?;
        report.skips.extend(corrupt);
        report.scanned = manifests.len();

        // Leases that are still valid after the reaper ran are leases
        // somebody is holding RIGHT NOW.
        let live_leases = self.leases.table().snapshot(now);

        for m in manifests {
            if m.phase.is_terminal() {
                report.already_terminal = report.already_terminal.saturating_add(1);
                continue;
            }
            report.interrupted = report.interrupted.saturating_add(1);

            // A transaction that still holds a valid lease may be in
            // flight in another process, right now. Rolling it back
            // would destroy work that is still running - and the lease
            // is precisely the mechanism that says "someone is here".
            //
            // Only a transaction whose lease has expired (and was
            // therefore reaped above) is presumed crashed. The cost of
            // that rule is that a crash is noticed one TTL late; the
            // cost of breaking it is another agent's edit vanishing.
            //
            // `recover_force` skips the check on purpose: the operator has
            // decided that the holder is gone.
            let held = m
                .entries
                .iter()
                .find_map(|e| live_leases.iter().find(|l| l.path == e.path && l.active));
            if let Some(blocked) = held {
                if !force {
                    report.skips.push(RecoverySkip {
                        tx_id: m.id.clone(),
                        path: blocked.path.clone(),
                        reason: format!(
                            "still leased by {} (holder {}); not rolled back - a valid \
                             lease means the owner may still be working on it",
                            blocked.owner, blocked.holder
                        ),
                    });
                    continue;
                }
            }

            // The manifest's `applied` flags can be one record behind the
            // disk after a crash. The journal cannot be behind the disk,
            // because `commit()` fsyncs the record before it fsyncs the
            // manifest. So the journal is the authority, and the
            // manifest's view is unioned in — which is safe because
            // `undo` only restores a file that still holds what this
            // transaction wrote.
            let mut applied_paths: BTreeSet<String> = m
                .entries
                .iter()
                .filter(|e| e.applied)
                .map(|e| e.path.clone())
                .collect();
            match applied_from_journal(&self.journal_dir(), &m.id).await {
                Ok(paths) => {
                    for p in paths {
                        applied_paths.insert(p);
                    }
                }
                Err(e) => report.skips.push(RecoverySkip {
                    tx_id: m.id.clone(),
                    path: "<journal>".to_string(),
                    reason: format!("journal not trusted, using the manifest only: {e}"),
                }),
            }

            let journal = match Journal::open(&self.journal_dir(), &m.id).await {
                Ok(j) => j,
                Err(e) => {
                    report.skips.push(RecoverySkip {
                        tx_id: m.id.clone(),
                        path: "<journal>".to_string(),
                        reason: format!("cannot open journal for append: {e}"),
                    });
                    continue;
                }
            };

            let targets: Vec<TxEntry> = m
                .entries
                .iter()
                .filter(|e| applied_paths.contains(&e.path))
                .cloned()
                .collect();

            let mut tx = EditTransaction {
                store: Arc::new(self.clone()),
                manifest: m.clone(),
                journal,
                fences: BTreeMap::new(),
                started_at_unix: m.created_at_unix,
            };

            if let Err(e) = tx.begin_rollback().await {
                report.skips.push(RecoverySkip {
                    tx_id: m.id.clone(),
                    path: "<transaction>".to_string(),
                    reason: format!("cannot enter rolling_back: {e}"),
                });
                continue;
            }
            let (restored, failures) = tx.undo(&targets).await;
            for entry in tx.manifest.entries.iter_mut() {
                if !applied_paths.contains(&entry.path) {
                    entry.applied = false;
                }
            }
            debug!(
                tx = %m.id,
                restored = restored.len(),
                failures = failures.len(),
                "recovered an interrupted transaction"
            );
            tx.manifest.phase = if failures.is_empty() {
                TxPhase::RolledBack
            } else {
                TxPhase::Failed
            };
            tx.manifest.notes = truncate(
                format!("recovered after interruption at phase {}", m.phase.label()),
                MAX_NOTES_BYTES,
            );
            tx.manifest.updated_at_unix = now_unix();
            let _ = tx
                .journal
                .append(JournalEvent::Recovered {
                    action: "rolled_back".to_string(),
                })
                .await;
            tx.manifest.journal_head = tx.journal.head().to_string();
            if let Err(e) = write_manifest_at(&self.manifest_path(&m.id), &tx.manifest).await {
                report.skips.push(RecoverySkip {
                    tx_id: m.id.clone(),
                    path: "<manifest>".to_string(),
                    reason: format!("cannot record recovery: {e}"),
                });
                continue;
            }
            self.leases.release_tx(&m.id).await;
            if failures.is_empty() {
                report.rolled_back.push(m.id);
            } else {
                for f in failures {
                    report.skips.push(RecoverySkip {
                        tx_id: m.id.clone(),
                        path: f,
                        reason: "could not be restored automatically".to_string(),
                    });
                }
            }
        }

        Ok(report)
    }

    /// Drop old transactions and every blob nothing references.
    ///
    /// Reference-counted rather than age-based: a blob is deleted because
    /// no retained manifest names it, not because it is old. An
    /// unfinished transaction is never dropped, however old.
    pub async fn gc(&self, keep: usize) -> Result<GcReport, TxError> {
        let mut report = GcReport::default();
        let (manifests, _corrupt) = self.list_detailed().await?;
        // Clamped against BOTH the reporting bound and the real length:
        // `split_at` panics when asked to keep more than it has.
        let keep_n = keep.min(MAX_TX_LISTED).min(manifests.len());
        let (kept, droppable) = manifests.split_at(keep_n);

        let mut referenced: BTreeSet<ContentDigest> = BTreeSet::new();
        for m in kept {
            for e in &m.entries {
                if let Some(d) = &e.before {
                    referenced.insert(d.clone());
                }
                if let Some(d) = &e.after {
                    referenced.insert(d.clone());
                }
            }
        }
        report.transactions_kept = kept.len();
        report.blobs_referenced = referenced.len();

        for m in droppable {
            if !m.phase.is_terminal() {
                continue;
            }
            let path = self.manifest_path(&m.id);
            match tokio::fs::remove_file(&path).await {
                Ok(()) => {
                    report.transactions_removed = report.transactions_removed.saturating_add(1);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(TxError::io("remove", &path, e)),
            }
            let jp = journal_path(&self.journal_dir(), &m.id);
            let _ = tokio::fs::remove_file(&jp).await;
        }

        let blob_root = self.dir.join("blobs");
        let mut prefixes = match tokio::fs::read_dir(&blob_root).await {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(report),
            Err(e) => return Err(TxError::io("read_dir", &blob_root, e)),
        };
        while let Ok(Some(prefix)) = prefixes.next_entry().await {
            if !prefix
                .file_type()
                .await
                .map(|t| t.is_dir())
                .unwrap_or(false)
            {
                continue;
            }
            let Ok(mut files) = tokio::fs::read_dir(prefix.path()).await else {
                continue;
            };
            while let Ok(Some(f)) = files.next_entry().await {
                let name = f.file_name().to_string_lossy().to_string();
                let Ok(digest) = name.parse::<ContentDigest>() else {
                    continue;
                };
                if referenced.contains(&digest) {
                    continue;
                }
                let freed = self.blobs.remove(&digest).await?;
                if freed > 0 {
                    report.blobs_removed = report.blobs_removed.saturating_add(1);
                    report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(freed);
                }
            }
        }
        Ok(report)
    }
}

async fn write_manifest_at(path: &Path, manifest: &TxManifest) -> Result<(), TxError> {
    manifest.validate()?;
    let raw = serde_json::to_vec_pretty(manifest).map_err(|e| TxError::Encode {
        what: format!("manifest {}", manifest.id),
        detail: e.to_string(),
    })?;
    write_atomic(path, &raw)
        .await
        .map_err(|e| TxError::io("write", path, format!("{e:#}")))
}

async fn read_manifest_at(path: &Path) -> Result<TxManifest, TxError> {
    let raw = tokio::fs::read(path)
        .await
        .map_err(|e| TxError::io("read", path, e))?;
    let manifest: TxManifest = serde_json::from_slice(&raw).map_err(|e| TxError::Encode {
        what: path.display().to_string(),
        detail: e.to_string(),
    })?;
    manifest.validate()?;
    Ok(manifest)
}

/// Paths the journal records as `Applied`.
async fn applied_from_journal(dir: &Path, id: &str) -> Result<Vec<String>, TxError> {
    let events = read_journal(dir, id).await?;
    let mut out = Vec::new();
    for e in events {
        if let JournalEvent::Applied { path, .. } = e {
            if out.len() < MAX_TX_FILES {
                out.push(path);
            }
        }
    }
    Ok(out)
}

// ============================================================================
// EDIT TRANSACTION  (E03 + E04 + E06)
// ============================================================================

/// A multi-file, all-or-nothing mutation unit.
///
/// The contract, in order:
///
///   * `stage_*` changes nothing on disk. It captures the **base hash**
///     (E04) the first time a path is touched and stores the intended
///     bytes in the blob store.
///   * `lease_all` claims every touched path (E06). Without the leases,
///     `prepare` refuses.
///   * `prepare` proves, for every path, that this transaction still
///     holds the lease *and* that the file still holds its base hash.
///   * `commit` writes entries in canonical path order, re-proving the
///     base hash immediately before each write, and restores everything
///     it already wrote if any step fails.
///
/// The guarantee is therefore not "each file is written atomically" —
/// that was already true — but "either all of these files changed, or
/// none of them did, and the operator is told which".
#[derive(Debug)]
pub struct EditTransaction {
    store: Arc<TransactionStore>,
    manifest: TxManifest,
    journal: Journal,
    /// Fence held per path at `prepare` time, re-checked at commit.
    fences: BTreeMap<String, u64>,
    started_at_unix: i64,
}

impl EditTransaction {
    /// Transaction identifier.
    pub fn id(&self) -> &str {
        &self.manifest.id
    }

    /// The current manifest.
    pub fn manifest(&self) -> &TxManifest {
        &self.manifest
    }

    /// The current phase.
    pub fn phase(&self) -> TxPhase {
        self.manifest.phase
    }

    /// Paths this transaction has staged.
    pub fn paths(&self) -> Vec<String> {
        self.manifest
            .entries
            .iter()
            .map(|e| e.path.clone())
            .collect()
    }

    /// The store this transaction belongs to.
    pub fn store(&self) -> &Arc<TransactionStore> {
        &self.store
    }

    fn require_phase(&self, want: TxPhase, action: &'static str) -> Result<(), TxError> {
        if self.manifest.phase == want {
            return Ok(());
        }
        Err(TxError::BadPhase {
            id: self.manifest.id.clone(),
            phase: self.manifest.phase.label(),
            action,
        })
    }

    fn require_staging(&self) -> Result<(), TxError> {
        self.require_phase(TxPhase::Open, "stage changes")
    }

    fn ensure_capacity(&self, additional: usize) -> Result<(), TxError> {
        let total = self.manifest.entries.len().saturating_add(additional);
        if total > MAX_TX_FILES {
            return Err(TxError::TooManyFiles { count: total });
        }
        Ok(())
    }

    async fn abs_for(&self, key: &str) -> Result<PathBuf, TxError> {
        resolve(self.store.root(), key).map(|(_, abs)| abs)
    }

    /// Read the bytes at `abs`, or `None` when it does not exist.
    ///
    /// Bounds and refusals live here so `observe` (which only needs the
    /// digest) and `capture_base` (which needs the bytes) can never
    /// disagree about what counts as readable.
    async fn read_limited(&self, abs: &Path) -> Result<Option<Vec<u8>>, TxError> {
        match tokio::fs::metadata(abs).await {
            Ok(m) => {
                if m.is_dir() {
                    return Err(TxError::invalid(
                        abs.display(),
                        "is a directory, not a file",
                    ));
                }
                if m.len() > MAX_OBSERVE_BYTES {
                    return Err(TxError::invalid(
                        abs.display(),
                        format!("exceeds {MAX_OBSERVE_BYTES} bytes"),
                    ));
                }
                let bytes = tokio::fs::read(abs)
                    .await
                    .map_err(|e| TxError::io("read", abs, e))?;
                Ok(Some(bytes))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(TxError::io("stat", abs, e)),
        }
    }

    /// Digest the file at `abs`, or `None` when it does not exist.
    ///
    /// Pure read — it never writes to the blob store. This runs again in
    /// `prepare` and immediately before every apply, and persisting what
    /// it saw would fill the store with versions of files nobody asked to
    /// change.
    async fn observe(&self, abs: &Path) -> Result<Option<ContentDigest>, TxError> {
        Ok(self.read_limited(abs).await?.map(|b| ContentDigest::of(&b)))
    }

    /// The base hash for `key`: already captured if this transaction has
    /// touched the path, otherwise observed AND STORED now.
    ///
    /// Captured once and then frozen. Re-observing on every stage would
    /// silently widen the transaction: stage A, someone else edits,
    /// stage B, and the "before" for the pair is no longer the state the
    /// transaction started from.
    ///
    /// **The bytes are kept, not just the digest.** Recording a name
    /// without keeping the thing it names yields a transaction that
    /// commits correctly and then cannot be undone — the one failure
    /// mode that would make this layer worse than no layer at all. The
    /// store is content-addressed, so the cost is one file per distinct
    /// version and nothing at all when two files happen to agree.
    async fn capture_base(&self, key: &str, abs: &Path) -> Result<Option<ContentDigest>, TxError> {
        if let Some(e) = self.manifest.entries.iter().find(|e| e.path == key) {
            return Ok(e.before.clone());
        }
        match self.read_limited(abs).await? {
            Some(bytes) => Ok(Some(self.store.blobs.put(&bytes).await?)),
            None => Ok(None),
        }
    }

    async fn upsert_entry(&mut self, entry: TxEntry) -> Result<(), TxError> {
        let mut entries = std::mem::take(&mut self.manifest.entries);
        match entries.binary_search_by(|e| e.path.cmp(&entry.path)) {
            Ok(i) => entries[i] = entry,
            Err(i) => entries.insert(i, entry),
        }
        self.manifest.entries = entries;
        self.manifest.updated_at_unix = now_unix();
        Ok(())
    }

    async fn journal_append(&mut self, event: JournalEvent) -> Result<(), TxError> {
        self.journal.append(event).await?;
        self.manifest.journal_head = self.journal.head().to_string();
        Ok(())
    }

    async fn persist(&mut self) -> Result<(), TxError> {
        self.manifest.journal_head = self.journal.head().to_string();
        write_manifest_at(&self.store.manifest_path(&self.manifest.id), &self.manifest).await
    }

    async fn transition(&mut self, next: TxPhase) -> Result<(), TxError> {
        if !self.manifest.phase.allows(next) {
            return Err(TxError::BadPhase {
                id: self.manifest.id.clone(),
                phase: self.manifest.phase.label(),
                action: next.label(),
            });
        }
        self.manifest.phase = next;
        self.manifest.updated_at_unix = now_unix();
        self.persist().await
    }

    // ------------------------------------------------------------------
    // STAGING  (nothing on disk changes)
    // ------------------------------------------------------------------

    /// Stage a write of `content` to `rel`.
    pub async fn stage_write(&mut self, rel: &str, content: &[u8]) -> Result<(), TxError> {
        self.require_staging()?;
        if content.len() > MAX_CONTENT_BYTES {
            return Err(TxError::ContentTooLarge {
                path: truncate(rel.to_string(), MAX_PATH_KEY_BYTES),
                len: content.len(),
            });
        }
        self.ensure_capacity(1)?;
        let (key, abs) = resolve(self.store.root(), rel)?;
        let before = self.capture_base(&key, &abs).await?;
        let after = self.store.blobs.put(content).await?;
        let mode = if before.is_none() {
            EntryMode::Create
        } else {
            EntryMode::Overwrite
        };
        let entry = TxEntry {
            path: key.clone(),
            mode,
            before: before.clone(),
            after: Some(after.clone()),
            applied: false,
        };
        self.upsert_entry(entry).await?;
        self.journal_append(JournalEvent::Staged {
            path: key,
            mode,
            before,
            after: Some(after),
        })
        .await
    }

    /// Stage removal of `rel`.
    pub async fn stage_delete(&mut self, rel: &str) -> Result<(), TxError> {
        self.require_staging()?;
        self.ensure_capacity(1)?;
        let (key, abs) = resolve(self.store.root(), rel)?;
        let before = self.capture_base(&key, &abs).await?;
        if before.is_none() {
            return Err(TxError::invalid(key, "file does not exist"));
        }
        let entry = TxEntry {
            path: key.clone(),
            mode: EntryMode::Delete,
            before: before.clone(),
            after: None,
            applied: false,
        };
        self.upsert_entry(entry).await?;
        self.journal_append(JournalEvent::Staged {
            path: key,
            mode: EntryMode::Delete,
            before,
            after: None,
        })
        .await
    }

    /// Stage a move from `from` to `to`.
    ///
    /// Modelled as two entries — the source becomes absent, the
    /// destination takes the source's digest — so apply and undo are the
    /// same generic code path as for writes and deletes.
    ///
    /// Renaming A→B while also renaming B→C is refused rather than
    /// half-supported: entry order would decide which content lands where,
    /// and a rename that depends on sort order is not a rename anybody
    /// can reason about.
    pub async fn stage_rename(&mut self, from: &str, to: &str) -> Result<(), TxError> {
        self.require_staging()?;
        if from == to {
            return Err(TxError::invalid(
                truncate(from.to_string(), MAX_PATH_KEY_BYTES),
                "rename source and destination are the same path",
            ));
        }
        let (from_key, from_abs) = resolve(self.store.root(), from)?;
        let (to_key, to_abs) = resolve(self.store.root(), to)?;
        if self
            .manifest
            .entries
            .iter()
            .any(|e| e.path == to_key && e.mode == EntryMode::RenameFrom)
        {
            return Err(TxError::invalid(
                to_key,
                "destination of one rename cannot be the source of another in the same \
                 transaction; use two transactions",
            ));
        }
        self.ensure_capacity(2)?;

        let from_before = self.capture_base(&from_key, &from_abs).await?;
        let Some(source_digest) = from_before else {
            return Err(TxError::invalid(from_key, "rename source does not exist"));
        };
        let to_before = self.capture_base(&to_key, &to_abs).await?;

        let src_entry = TxEntry {
            path: from_key.clone(),
            mode: EntryMode::RenameFrom,
            before: Some(source_digest.clone()),
            after: None,
            applied: false,
        };
        let dst_entry = TxEntry {
            path: to_key.clone(),
            mode: EntryMode::RenameTo,
            before: to_before,
            after: Some(source_digest.clone()),
            applied: false,
        };
        self.upsert_entry(src_entry.clone()).await?;
        self.upsert_entry(dst_entry.clone()).await?;
        self.journal_append(JournalEvent::Staged {
            path: from_key,
            mode: EntryMode::RenameFrom,
            before: src_entry.before,
            after: None,
        })
        .await?;
        self.journal_append(JournalEvent::Staged {
            path: to_key,
            mode: EntryMode::RenameTo,
            before: dst_entry.before,
            after: Some(source_digest),
        })
        .await
    }

    // ------------------------------------------------------------------
    // LEASES
    // ------------------------------------------------------------------

    /// Acquire a lease on every staged path.
    ///
    /// All-or-nothing: a conflict on the third path releases the first
    /// two, so a failed acquisition never leaves a caller holding part of
    /// what it asked for.
    pub async fn lease_all(&mut self, ttl_secs: u64) -> Result<Vec<Lease>, TxError> {
        // Leases may also be taken for a `Prepared` transaction: that is
        // what an operator does after a crash, to take the path back
        // before finishing or undoing the work. `Open` is the normal
        // case (the tool path leases right after staging).
        if !matches!(self.manifest.phase, TxPhase::Open | TxPhase::Prepared) {
            return Err(TxError::BadPhase {
                id: self.manifest.id.clone(),
                phase: self.manifest.phase.label(),
                action: "lease",
            });
        }
        let now = now_unix();
        let mut out: Vec<Lease> = Vec::new();
        for entry in self.manifest.entries.clone() {
            match self
                .store
                .leases
                .acquire(
                    &entry.path,
                    &self.manifest.owner,
                    &self.manifest.holder,
                    &self.manifest.id,
                    ttl_secs,
                    now,
                )
                .await
            {
                Ok(lease) => {
                    let fence = lease.fence;
                    // Record the fence this transaction now holds. Without
                    // it a RESUMED transaction (one reconstructed from its
                    // manifest, e.g. by the CLI) has no fence at all, and
                    // `commit` refuses to write a path it cannot prove it
                    // holds.
                    self.fences.insert(entry.path.clone(), fence);
                    out.push(lease);
                    self.journal_append(JournalEvent::Leased {
                        path: entry.path.clone(),
                        fence,
                    })
                    .await?;
                }
                Err(e) => {
                    let _ = self.store.leases.release_tx(&self.manifest.id).await;
                    return Err(e);
                }
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------------
    // THE ADOPTION BRIDGE
    // ------------------------------------------------------------------
    //
    // `edit::Editor` already writes atomically (tmp + fsync + rename).
    // Re-implementing that here to route a symbol edit through a
    // transaction would be a second, worse atomic writer. So the three
    // methods below let the transaction *own the guarantees it adds*
    // — the lease, the base-hash proof, the journal record, the undo —
    // while the existing writer performs the byte swap.

    /// Register `rel` as an entry whose content this transaction will not
    /// supply, because an external writer will produce it.
    ///
    /// The base hash is captured now and `after` is provisionally equal to
    /// it. `prepare` therefore still proves the two things that matter —
    /// "this holder owns the file" and "the file is still what it was when
    /// we looked" — and `seal` replaces the placeholder with the real
    /// digest afterwards.
    ///
    /// Returns the canonical path key.
    pub async fn adopt(&mut self, rel: &str) -> Result<String, TxError> {
        self.require_staging()?;
        self.ensure_capacity(1)?;
        let (key, abs) = resolve(self.store.root(), rel)?;
        let before = self.capture_base(&key, &abs).await?;
        let mode = if before.is_none() {
            EntryMode::Create
        } else {
            EntryMode::Overwrite
        };
        let journalled_before = before.clone();
        let entry = TxEntry {
            path: key.clone(),
            mode,
            before: before.clone(),
            after: before,
            applied: false,
        };
        self.upsert_entry(entry).await?;
        self.journal_append(JournalEvent::Staged {
            path: key.clone(),
            mode,
            before: journalled_before,
            after: None,
        })
        .await?;
        Ok(key)
    }

    /// Record the content an adopted entry actually ended up with.
    ///
    /// Reads the file back rather than being told what it contains, so the
    /// journal and the manifest describe the disk rather than an
    /// assumption about it.
    pub async fn seal(&mut self, key: &str) -> Result<(), TxError> {
        let abs = self.abs_for(key).await?;
        // The content is read ONCE. The digest that goes into the manifest
        // and the bytes that go into the store have to describe the same
        // version of the file, and reading twice leaves a window in which
        // they do not.
        let written = self.read_limited(&abs).await?;
        let current = written.as_ref().map(|b| ContentDigest::of(b));
        let Some(idx) = self.manifest.entries.iter().position(|e| e.path == key) else {
            return Err(TxError::invalid(key, "not staged in this transaction"));
        };
        if self.manifest.entries[idx].applied {
            return Err(TxError::BadPhase {
                id: self.manifest.id.clone(),
                phase: "already sealed",
                action: "seal",
            });
        }
        // The written content must be STORED, not merely named. A rebase
        // needs the "ours" side of the three-way merge and loads it from
        // the blob store; a digest alone cannot be merged. This is the
        // same defect class `capture_base` exists to prevent, one step
        // later in the same transaction - and it is silent: without the
        // bytes the rebase simply cannot be computed, and the operator
        // is told to "re-read the file and stage the change again".
        let stored_after = match &written {
            Some(bytes) => Some(self.store.blobs.put(bytes).await?),
            None => None,
        };
        self.manifest.entries[idx].after = stored_after;
        self.manifest.entries[idx].mode = if current.is_none() {
            EntryMode::Delete
        } else if self.manifest.entries[idx].before.is_none() {
            EntryMode::Create
        } else {
            EntryMode::Overwrite
        };
        self.manifest.entries[idx].applied = true;
        let after = current;
        let before = self.manifest.entries[idx].before.clone();
        self.journal_append(JournalEvent::Applied {
            path: key.to_string(),
            before,
            after,
        })
        .await?;
        self.persist().await
    }

    /// Undo an adopted entry that was written but not sealed.
    ///
    /// Unconditional: it restores the base hash whether or not the file
    /// currently holds the expected content. An external writer that
    /// failed *after* its rename has left a changed file, and the only
    /// honest response to "I do not know what it wrote" is to put back
    /// what was there before. `commit` and `undo` use the guarded
    /// variant instead, because by then a divergence is somebody else's
    /// work and must not be clobbered.
    pub async fn revert(&mut self, key: &str) -> Result<bool, TxError> {
        let Some(entry) = self
            .manifest
            .entries
            .iter()
            .find(|e| e.path == key)
            .cloned()
        else {
            return Ok(false);
        };
        let abs = self.abs_for(key).await?;
        self.journal_append(JournalEvent::RestoreStarted {
            path: key.to_string(),
        })
        .await?;
        match self.restore_entry(&entry, &abs).await {
            Ok(()) => {
                if let Some(idx) = self.manifest.entries.iter().position(|e| e.path == key) {
                    self.manifest.entries[idx].applied = false;
                    self.manifest.entries[idx].after = self.manifest.entries[idx].before.clone();
                }
                let to = self
                    .manifest
                    .entries
                    .iter()
                    .find(|e| e.path == key)
                    .and_then(|e| e.after.clone());
                self.journal_append(JournalEvent::Restored {
                    path: key.to_string(),
                    to,
                })
                .await?;
                self.persist().await?;
                Ok(true)
            }
            Err(e) => {
                let reason = format!("{e}");
                self.journal_append(JournalEvent::RestoreFailed {
                    path: key.to_string(),
                    reason: reason.clone(),
                })
                .await?;
                Err(TxError::Invalid {
                    rel: key.to_string(),
                    reason: format!("could not restore after a failed write: {reason}"),
                })
            }
        }
    }

    // ------------------------------------------------------------------
    // CONFLICT ANALYSIS AND REBASE  (E05)
    // ------------------------------------------------------------------

    /// Analyse one stale entry at symbol level (E05).
    ///
    /// Reads all three versions — base, ours, theirs — and runs the
    /// canonical `edit::semantic_merge` over them. Returns `None` when
    /// a version could not be read or decoded; the caller then reports a
    /// bare stale base, which is honest: "these two digests differ" is
    /// true even when no analysis is possible.
    ///
    /// Reads only. "Theirs" is NOT written to the blob store: nobody
    /// asked this transaction to keep that version, and storing every
    /// rival edit would make the store's growth rate a function of how
    /// contentious the repository is.
    async fn analyse_conflict(
        &self,
        entry: &TxEntry,
        theirs: Option<&ContentDigest>,
    ) -> Option<ConflictAnalysis> {
        // Base. An absent base merges against empty: "both sides created
        // this file" is a real case, not a degenerate one.
        let base_bytes = match entry.before.as_ref() {
            Some(d) => self.store.blobs.get(d).await.ok()?,
            None => Vec::new(),
        };
        // Ours. A delete has no body; merging it against empty is what
        // lets the merge notice that the other side edited the same
        // file we wanted to remove.
        let ours_bytes = match entry.after.as_ref() {
            Some(d) => self.store.blobs.get(d).await.ok()?,
            None => Vec::new(),
        };
        let theirs_bytes = match theirs {
            // `theirs` is only a presence test here — the bytes come
            // from disk, never from the blob store. Storing a version
            // nobody asked this transaction to keep would make the
            // store grow with the number of arguments the file has had.
            Some(_) => {
                let abs = resolve(self.store.root(), &entry.path).ok()?.1;
                self.read_limited(&abs).await.ok()??
            }
            None => Vec::new(),
        };

        let base_s = String::from_utf8(base_bytes).ok()?;
        let ours_s = String::from_utf8(ours_bytes).ok()?;
        let theirs_s = String::from_utf8(theirs_bytes).ok()?;

        // Nothing to say when the file simply vanished on the other side
        // and we were going to overwrite it. Merging would produce a
        // file the other holder deliberately deleted.
        if theirs.is_none() && !ours_s.is_empty() {
            return Some(ConflictAnalysis {
                report: ConflictReport {
                    path: entry.path.clone(),
                    base: digest_text(entry.before.as_ref()),
                    ours: digest_text(entry.after.as_ref()),
                    theirs: "absent".to_string(),
                    clean: false,
                    reason: "the other holder deleted the file after this transaction opened"
                        .to_string(),
                    conflicts: Vec::new(),
                    auto_merged_segments: 0,
                    total_segments: 0,
                    merged_preview: None,
                },
                merged: None,
            });
        }

        let outcome = semantic_merge(&base_s, &ours_s, &theirs_s, Path::new(&entry.path)).ok()?;

        let clean = outcome.is_clean();
        let merged: Option<Vec<u8>> = if clean {
            Some(outcome.merged.into_bytes())
        } else {
            None
        };
        Some(ConflictAnalysis {
            report: ConflictReport {
                path: entry.path.clone(),
                base: digest_text(entry.before.as_ref()),
                ours: digest_text(entry.after.as_ref()),
                theirs: theirs.map_or("absent".to_string(), |d| d.short().to_string()),
                clean,
                reason: if clean {
                    String::new()
                } else {
                    format!(
                        "{} symbol(s) changed differently on both sides",
                        outcome.conflicts.len()
                    )
                },
                conflicts: outcome
                    .conflicts
                    .into_iter()
                    .take(MAX_CONFLICT_SEGMENTS)
                    .collect(),
                auto_merged_segments: outcome.auto_merged_segments,
                total_segments: outcome.total_segments,
                merged_preview: merged.as_ref().map(|m| {
                    truncate(
                        String::from_utf8_lossy(m).into_owned(),
                        MAX_CONFLICT_PREVIEW_BYTES,
                    )
                }),
            },
            merged,
        })
    }

    /// Build the `StaleBase` error for `entry`, carrying the analysis
    /// when one is possible.
    async fn stale_base_for(&self, entry: &TxEntry, theirs: Option<&ContentDigest>) -> TxError {
        let conflict = self
            .analyse_conflict(entry, theirs)
            .await
            .map(|a| Box::new(a.report));
        TxError::StaleBase {
            path: entry.path.clone(),
            expected: digest_text(entry.before.as_ref()),
            actual: theirs.map_or("absent".to_string(), |d| d.short().to_string()),
            conflict,
        }
    }

    /// Re-apply this transaction on top of whatever is on disk now.
    ///
    /// The explicit half of E05. `prepare` refuses a stale base; this is
    /// how a caller says "merge it instead". It refuses anything the
    /// three-way merge cannot decide — a rebase that quietly picked a
    /// side would be exactly the lost edit this whole layer exists to
    /// prevent.
    ///
    /// Only legal while `Open`, so a rebase can never race an apply. On
    /// success the entry's base becomes the merged version and its
    /// `after` the merged result, and `prepare` must be called again.
    ///
    /// Returns one report per path whose base actually moved. Paths that
    /// nobody else touched are left exactly as they were — a rebase that
    /// rewrote unchanged files would be churn dressed up as a merge.
    pub async fn rebase(&mut self) -> Result<Vec<ConflictReport>, TxError> {
        // A rebase is meaningful in two states:
        //
        //   Open     - the change was staged but never written. There is
        //              nothing to re-apply, and the engine refuses that
        //              below rather than silently adopting the other
        //              holder's version.
        //   Prepared - the change WAS written (the adoption bridge seals
        //              it) and the file has since moved. This is the
        //              state the production path leaves behind when a
        //              process dies between the write and the commit,
        //              and it is the state in which all three sides of
        //              the merge exist.
        //
        // The old rule (`Open` only) made the feature unreachable: the
        // production order is adopt -> lease -> prepare -> write -> seal,
        // so by the time there is content to re-apply, the phase is
        // already `Prepared`.
        if !matches!(self.manifest.phase, TxPhase::Open | TxPhase::Prepared) {
            return Err(TxError::BadPhase {
                id: self.manifest.id.clone(),
                phase: self.manifest.phase.label(),
                action: "rebase",
            });
        }
        if self.manifest.entries.is_empty() {
            return Err(TxError::invalid(
                &self.manifest.id,
                "transaction has no staged changes",
            ));
        }
        let mut reports: Vec<ConflictReport> = Vec::new();
        // Entries to drop are COLLECTED, not removed in place: the loop
        // indexes `entries` by position, and removing from a Vec mid-loop
        // shifts every later index — which turns a legal delete into an
        // out-of-bounds panic on the next iteration.
        let mut dropped: Vec<String> = Vec::new();
        for idx in 0..self.manifest.entries.len() {
            let entry = self.manifest.entries[idx].clone();
            let abs = self.abs_for(&entry.path).await?;
            let theirs = self.observe(&abs).await?;
            if theirs == entry.before {
                continue;
            }

            // A rebase re-applies OUR content onto theirs. If this
            // transaction never produced any content for this path, there
            // is nothing to re-apply - and merging anyway would compute
            // merge(base, base, theirs) = theirs, which silently adopts
            // the other holder's version and drops the intended change.
            // Refusing is the honest answer: the change has to be
            // recomputed against the current file.
            if !entry.applied || entry.after == entry.before {
                return Err(TxError::invalid(
                    &entry.path,
                    "this transaction has no recorded content for this path (it staged it but \
                     never wrote it), so there is nothing to re-apply; the change has to be \
                     recomputed against the current file",
                ));
            }

            // Both sides want the file gone. There is nothing to merge,
            // and running the merge would hand back an EMPTY body —
            // which re-staging would then turn into "create an empty
            // file" where two parties agreed on deletion. Dropping the
            // entry is the only outcome that means what both sides
            // said.
            if theirs.is_none() && entry.after.is_none() {
                let path = entry.path.clone();
                dropped.push(path.clone());
                self.journal_append(JournalEvent::Rebased {
                    path,
                    from: entry.before,
                    to: None,
                    merged: None,
                })
                .await?;
                continue;
            }

            let Some(analysis) = self.analyse_conflict(&entry, theirs.as_ref()).await else {
                return Err(TxError::invalid(
                    &entry.path,
                    "the file changed underneath the transaction and no three-way analysis \
                     could be computed; re-read the file and stage the change again",
                ));
            };
            if !analysis.report.clean {
                return Err(TxError::Conflicted {
                    path: entry.path.clone(),
                    reason: analysis.report.reason.clone(),
                    report: Box::new(analysis.report),
                });
            }
            let Some(merged) = analysis.merged else {
                return Err(TxError::invalid(
                    &entry.path,
                    "the merge reported clean but produced no text",
                ));
            };

            let new_after = self.store.blobs.put(&merged).await?;

            // The NEW base must be stored, not merely named. Adopting
            // their bytes as the base while keeping only their digest
            // would produce a transaction that rebases and then cannot
            // be rolled back — the same defect `capture_base` exists to
            // prevent, reintroduced one layer up.
            let stored_theirs = match self.read_limited(&abs).await? {
                Some(bytes) => Some(self.store.blobs.put(&bytes).await?),
                None => None,
            };
            debug_assert_eq!(
                stored_theirs, theirs,
                "stored bytes must hash to the observed digest"
            );

            let from = entry.before.clone();
            self.manifest.entries[idx].before = stored_theirs.clone();
            self.manifest.entries[idx].after = Some(new_after.clone());
            self.manifest.entries[idx].applied = false;
            self.manifest.entries[idx].mode = if stored_theirs.is_none() {
                EntryMode::Create
            } else {
                EntryMode::Overwrite
            };
            let path = entry.path.clone();
            self.journal_append(JournalEvent::Rebased {
                path,
                from,
                to: stored_theirs,
                merged: Some(new_after),
            })
            .await?;
            reports.push(analysis.report);
        }
        self.manifest.updated_at_unix = now_unix();

        for path in &dropped {
            if let Some(at) = self.manifest.entries.iter().position(|e| e.path == *path) {
                self.manifest.entries.remove(at);
            }
        }
        debug!(
            tx = %self.manifest.id,
            dropped = dropped.len(),
            rebased = reports.len(),
            "rebase complete"
        );

        // A rebase can legitimately consume the whole plan: two parties
        // agreeing on a deletion drops the entry, and nothing is left to
        // commit. Leaving the transaction `Open` in that state would
        // strand it — `recover()` would report it as interrupted on
        // every future run, forever. Ending it `Aborted` is the honest
        // terminal state for "there is no longer anything to do".
        if self.manifest.entries.is_empty() {
            self.journal_append(JournalEvent::Aborted {
                reason: "every staged change was already resolved by another holder".to_string(),
            })
            .await?;
            self.manifest.phase = TxPhase::Aborted;
            self.manifest.updated_at_unix = now_unix();
            self.persist().await?;
            self.store.leases.release_tx(&self.manifest.id).await;
            return Ok(reports);
        }

        self.persist().await?;
        Ok(reports)
    }

    // ------------------------------------------------------------------
    // PREPARE
    // ------------------------------------------------------------------

    /// Prove every precondition. Writes nothing.
    pub async fn prepare(&mut self) -> Result<TxPlan, TxError> {
        self.require_phase(TxPhase::Open, "prepare")?;
        if self.manifest.entries.is_empty() {
            return Err(TxError::invalid(
                &self.manifest.id,
                "transaction has no staged changes",
            ));
        }
        let now = now_unix();
        let table = self.store.leases.table();

        let mut fences: BTreeMap<String, u64> = BTreeMap::new();
        for entry in &self.manifest.entries {
            match table.holder_of(&entry.path, now) {
                Some(lease) if lease.holder == self.manifest.holder => {
                    let current = table.fence_for(&entry.path);
                    if lease.fence != current {
                        return Err(TxError::LeaseFenced {
                            path: entry.path.clone(),
                            held: lease.fence,
                            current,
                        });
                    }
                    fences.insert(entry.path.clone(), current);
                }
                Some(lease) => {
                    return Err(TxError::LeaseConflict {
                        path: entry.path.clone(),
                        holder: lease.holder,
                        expires_at_unix: lease.expires_at_unix,
                        fence: lease.fence,
                    })
                }
                None => {
                    return Err(TxError::LeaseRequired {
                        path: entry.path.clone(),
                        holder: self.manifest.holder.clone(),
                    })
                }
            }
        }

        for entry in &self.manifest.entries {
            let abs = self.abs_for(&entry.path).await?;
            let current = self.observe(&abs).await?;
            if current != entry.before {
                return Err(self.stale_base_for(entry, current.as_ref()).await);
            }
        }

        self.journal_append(JournalEvent::Prepared {
            entries: self.manifest.entries.len(),
        })
        .await?;
        self.fences = fences.clone();
        self.transition(TxPhase::Prepared).await?;

        Ok(TxPlan {
            tx_id: self.manifest.id.clone(),
            entries: self.manifest.entries.clone(),
            fences,
            base_workspace: self.manifest.base_workspace.clone(),
            prepared_at_unix: now,
        })
    }

    // ------------------------------------------------------------------
    // COMMIT
    // ------------------------------------------------------------------

    /// Apply every staged entry, or none of them.
    pub async fn commit(&mut self) -> Result<TxOutcome, TxError> {
        self.require_phase(TxPhase::Prepared, "commit")?;
        self.transition(TxPhase::Committing).await?;

        let mut bytes_written: u64 = 0;
        let mut bytes_removed: u64 = 0;
        let mut applied: Vec<TxEntry> = Vec::new();

        for idx in 0..self.manifest.entries.len() {
            let entry = self.manifest.entries[idx].clone();

            // An entry sealed through the adoption bridge was written by
            // an external atomic writer *after* `prepare` proved its base
            // hash. Re-proving that hash now would fail by construction,
            // and writing it again would double the write. Skipping it is
            // what makes `seal` and `stage_write` interchangeable from
            // here on.
            if entry.applied {
                // The adoption bridge: an external writer produced this
                // content and `seal` recorded it. The file must STILL
                // hold that content. If another holder took the file over
                // after the seal, committing would attest to a result this
                // transaction did not produce - and the other holder's
                // content would be silently adopted as ours.
                let abs = self.abs_for(&entry.path).await?;
                let current = self.observe(&abs).await?;
                if current != entry.after {
                    let cause = TxError::Invalid {
                        rel: entry.path.clone(),
                        reason: format!(
                            "the content this transaction wrote was replaced before the commit \
                             (expected {}, found {}); the file belongs to another holder now",
                            digest_text(entry.after.as_ref()),
                            digest_text(current.as_ref())
                        ),
                    };
                    let _ = self
                        .journal_append(JournalEvent::ApplyFailed {
                            path: entry.path.clone(),
                            reason: format!("{cause}"),
                        })
                        .await;
                    // Nothing is restored: the file belongs to the other
                    // holder now, and putting our old bytes back would
                    // destroy their work. The transaction is closed as
                    // FAILED so that a human sees it.
                    let _ = self.transition(TxPhase::RollingBack).await;
                    self.manifest.phase = TxPhase::Failed;
                    self.manifest.notes =
                        truncate(format!("commit failed: {cause}"), MAX_NOTES_BYTES);
                    self.manifest.updated_at_unix = now_unix();
                    let _ = self.persist().await;
                    self.store.leases.release_tx(&self.manifest.id).await;
                    return Err(cause);
                }
                continue;
            }

            let abs = self.abs_for(&entry.path).await?;

            // Re-prove the base hash immediately before the write. The
            // window between `prepare` and here is real: another agent
            // may have committed in it. Re-proving costs one stat and
            // one read per file, and it is the difference between a
            // detected conflict and a lost edit.
            let current = self.observe(&abs).await?;
            if current != entry.before {
                let cause = self.stale_base_for(&entry, current.as_ref()).await;
                let _ = self
                    .journal_append(JournalEvent::ApplyFailed {
                        path: entry.path.clone(),
                        reason: format!("{cause}"),
                    })
                    .await;
                return Err(self.fail_commit(applied, cause).await);
            }

            // A takeover can happen without a byte changing, so the fence
            // is checked independently of the content.
            let current_fence = self.store.leases.table().fence_for(&entry.path);
            match self.fences.get(&entry.path) {
                Some(held) if *held == current_fence => {}
                Some(held) => {
                    let cause = TxError::LeaseFenced {
                        path: entry.path.clone(),
                        held: *held,
                        current: current_fence,
                    };
                    let _ = self
                        .journal_append(JournalEvent::ApplyFailed {
                            path: entry.path.clone(),
                            reason: format!("{cause}"),
                        })
                        .await;
                    return Err(self.fail_commit(applied, cause).await);
                }
                None => {
                    let cause = TxError::LeaseRequired {
                        path: entry.path.clone(),
                        holder: self.manifest.holder.clone(),
                    };
                    let _ = self
                        .journal_append(JournalEvent::ApplyFailed {
                            path: entry.path.clone(),
                            reason: format!("{cause}"),
                        })
                        .await;
                    return Err(self.fail_commit(applied, cause).await);
                }
            }

            self.journal_append(JournalEvent::ApplyStarted {
                path: entry.path.clone(),
                fence: current_fence,
            })
            .await?;

            match self.apply_entry(&entry, &abs).await {
                Ok(size) => {
                    if entry.mode.results_in_present() {
                        bytes_written = bytes_written.saturating_add(size);
                    } else {
                        bytes_removed = bytes_removed.saturating_add(size);
                    }
                    self.manifest.entries[idx].applied = true;
                    applied.push(entry.clone());
                    self.journal_append(JournalEvent::Applied {
                        path: entry.path.clone(),
                        before: entry.before.clone(),
                        after: entry.after.clone(),
                    })
                    .await?;
                    // Persist after every single entry. That is what
                    // makes crash recovery exact rather than
                    // approximate: the manifest can never claim more was
                    // written than the journal proves, and can lag only
                    // in the safe direction.
                    //
                    // A failure here is NOT propagated bare. The bytes
                    // are already on disk, so the only responsible
                    // answer is to undo this entry and everything
                    // before it — which is the same path a failed
                    // `apply_entry` takes.
                    if let Err(e) = self.persist().await {
                        let _ = self
                            .journal_append(JournalEvent::ApplyFailed {
                                path: entry.path.clone(),
                                reason: format!("cannot record the applied entry: {e}"),
                            })
                            .await;
                        return Err(self.fail_commit(applied, e).await);
                    }
                }
                Err(e) => {
                    let _ = self
                        .journal_append(JournalEvent::ApplyFailed {
                            path: entry.path.clone(),
                            reason: format!("{e}"),
                        })
                        .await;
                    return Err(self.fail_commit(applied, e).await);
                }
            }
        }

        self.journal_append(JournalEvent::Committed {
            entries: self.manifest.entries.len(),
        })
        .await?;
        self.manifest.phase = TxPhase::Committed;
        self.manifest.updated_at_unix = now_unix();
        self.persist().await?;
        let released = self.store.leases.release_tx(&self.manifest.id).await;
        debug!(tx = %self.manifest.id, entries = self.manifest.entries.len(), released = released.len(), "transaction committed");

        Ok(self.outcome(bytes_written, bytes_removed, Vec::new(), Vec::new()))
    }

    async fn apply_entry(&self, entry: &TxEntry, abs: &Path) -> Result<u64, TxError> {
        match &entry.after {
            Some(digest) => {
                let bytes = self.store.blobs.get(digest).await?;
                if let Some(parent) = abs.parent() {
                    tokio::fs::create_dir_all(parent)
                        .await
                        .map_err(|e| TxError::io("create_dir_all", parent, e))?;
                }
                write_atomic(abs, &bytes)
                    .await
                    .map_err(|e| TxError::io("write", abs, format!("{e:#}")))?;
                Ok(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            }
            None => {
                // Size is read BEFORE the unlink. Measuring afterwards
                // would always report zero, which is the kind of number
                // that looks honest and is not.
                let size = tokio::fs::metadata(abs).await.map(|m| m.len()).unwrap_or(0);
                match tokio::fs::remove_file(abs).await {
                    Ok(()) => Ok(size),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
                    Err(e) => Err(TxError::io("remove", abs, e)),
                }
            }
        }
    }

    /// Undo a failed commit. Always returns; never masks the cause.
    async fn fail_commit(&mut self, applied: Vec<TxEntry>, cause: TxError) -> TxError {
        debug!(tx = %self.manifest.id, error = %cause, applied = applied.len(), "commit failed; restoring");
        if self.manifest.phase != TxPhase::RollingBack {
            if let Err(e) = self.transition(TxPhase::RollingBack).await {
                tracing::error!(tx = %self.manifest.id, error = %e, "cannot enter rolling_back");
                self.manifest.phase = TxPhase::Failed;
            }
        }
        let (restored, failures) = self.undo(&applied).await;
        let applied_paths: BTreeSet<&str> = applied.iter().map(|e| e.path.as_str()).collect();
        for entry in self.manifest.entries.iter_mut() {
            if !applied_paths.contains(entry.path.as_str()) {
                entry.applied = false;
            }
        }
        self.manifest.phase = if failures.is_empty() {
            TxPhase::RolledBack
        } else {
            TxPhase::Failed
        };
        self.manifest.notes = truncate(format!("commit failed: {cause}"), MAX_NOTES_BYTES);
        self.manifest.updated_at_unix = now_unix();
        if let Err(e) = self.persist().await {
            tracing::error!(tx = %self.manifest.id, error = %e, "cannot persist rollback state");
        }
        let _ = self.store.leases.release_tx(&self.manifest.id).await;
        if failures.is_empty() {
            cause
        } else {
            TxError::Invalid {
                rel: self.manifest.id.clone(),
                reason: format!(
                    "{cause}; {} file(s) restored, {} could NOT be restored: {}",
                    restored.len(),
                    failures.len(),
                    failures.join(", ")
                ),
            }
        }
    }

    /// Restore `targets` to their `before` state, newest first.
    ///
    /// A file whose content no longer matches what this transaction
    /// wrote is **skipped, not restored**: somebody else owns it now,
    /// and putting the old bytes back would destroy their work. The skip
    /// is reported as a failure so it cannot pass for a clean rollback.
    async fn undo(&mut self, targets: &[TxEntry]) -> (Vec<String>, Vec<String>) {
        let mut restored: Vec<String> = Vec::new();
        let mut failures: Vec<String> = Vec::new();
        for entry in targets.iter().rev() {
            let abs = match self.abs_for(&entry.path).await {
                Ok(a) => a,
                Err(e) => {
                    let reason = format!("cannot resolve {}: {e}", entry.path);
                    let _ = self
                        .journal_append(JournalEvent::RestoreFailed {
                            path: entry.path.clone(),
                            reason: reason.clone(),
                        })
                        .await;
                    failures.push(reason);
                    continue;
                }
            };
            let current = match self.observe(&abs).await {
                Ok(c) => c,
                Err(e) => {
                    let reason = format!("cannot read {}: {e}", entry.path);
                    let _ = self
                        .journal_append(JournalEvent::RestoreFailed {
                            path: entry.path.clone(),
                            reason: reason.clone(),
                        })
                        .await;
                    failures.push(reason);
                    continue;
                }
            };
            if current != entry.after {
                let reason = format!(
                    "{}: content changed since this transaction wrote it; left untouched",
                    entry.path
                );
                let _ = self
                    .journal_append(JournalEvent::RestoreSkipped {
                        path: entry.path.clone(),
                        reason: reason.clone(),
                    })
                    .await;
                failures.push(reason);
                continue;
            }
            let _ = self
                .journal_append(JournalEvent::RestoreStarted {
                    path: entry.path.clone(),
                })
                .await;
            match self.restore_entry(entry, &abs).await {
                Ok(()) => {
                    let _ = self
                        .journal_append(JournalEvent::Restored {
                            path: entry.path.clone(),
                            to: entry.before.clone(),
                        })
                        .await;
                    restored.push(entry.path.clone());
                }
                Err(e) => {
                    let reason = format!("{}: {e}", entry.path);
                    let _ = self
                        .journal_append(JournalEvent::RestoreFailed {
                            path: entry.path.clone(),
                            reason: reason.clone(),
                        })
                        .await;
                    failures.push(reason);
                }
            }
        }
        (restored, failures)
    }

    async fn restore_entry(&self, entry: &TxEntry, abs: &Path) -> Result<(), TxError> {
        match &entry.before {
            Some(digest) => {
                let bytes = self.store.blobs.get(digest).await?;
                if let Some(parent) = abs.parent() {
                    tokio::fs::create_dir_all(parent)
                        .await
                        .map_err(|e| TxError::io("create_dir_all", parent, e))?;
                }
                write_atomic(abs, &bytes)
                    .await
                    .map_err(|e| TxError::io("restore", abs, format!("{e:#}")))
            }
            None => match tokio::fs::remove_file(abs).await {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(TxError::io("restore-remove", abs, e)),
            },
        }
    }

    // ------------------------------------------------------------------
    // ABORT AND UNDO
    // ------------------------------------------------------------------

    /// Give up. Legal before anything was written.
    pub async fn abort(&mut self) -> Result<(), TxError> {
        match self.manifest.phase {
            TxPhase::Open | TxPhase::Prepared => {
                let _ = self
                    .journal_append(JournalEvent::Aborted {
                        reason: "aborted by holder".to_string(),
                    })
                    .await;
                self.manifest.phase = TxPhase::Aborted;
                self.manifest.updated_at_unix = now_unix();
                self.persist().await?;
                self.store.leases.release_tx(&self.manifest.id).await;
                Ok(())
            }
            TxPhase::Committing | TxPhase::Committed => self.rollback().await.map(|_| ()),
            TxPhase::RollingBack | TxPhase::RolledBack | TxPhase::Aborted | TxPhase::Failed => {
                Err(TxError::BadPhase {
                    id: self.manifest.id.clone(),
                    phase: self.manifest.phase.label(),
                    action: "abort",
                })
            }
        }
    }

    /// Undo a committed (or half-committed) transaction.
    ///
    /// This is the "uncommit": it does not need a checkpoint, because
    /// the transaction kept every `before` blob itself.
    pub async fn rollback(&mut self) -> Result<TxOutcome, TxError> {
        match self.manifest.phase {
            TxPhase::Prepared | TxPhase::Committing | TxPhase::Committed => {}
            TxPhase::Open
            | TxPhase::Aborted
            | TxPhase::RollingBack
            | TxPhase::RolledBack
            | TxPhase::Failed => {
                return Err(TxError::BadPhase {
                    id: self.manifest.id.clone(),
                    phase: self.manifest.phase.label(),
                    action: "roll back",
                })
            }
        }
        self.begin_rollback().await?;

        let targets: Vec<TxEntry> = self
            .manifest
            .entries
            .iter()
            .filter(|e| e.applied)
            .cloned()
            .collect();
        let (restored, failures) = self.undo(&targets).await;
        for entry in self.manifest.entries.iter_mut() {
            entry.applied = false;
        }
        self.manifest.phase = if failures.is_empty() {
            TxPhase::RolledBack
        } else {
            TxPhase::Failed
        };
        self.manifest.updated_at_unix = now_unix();
        self.persist().await?;
        let released = self.store.leases.release_tx(&self.manifest.id).await;
        debug!(tx = %self.manifest.id, restored = restored.len(), released = released.len(), "transaction rolled back");
        Ok(self.outcome(0, 0, restored, failures))
    }

    async fn begin_rollback(&mut self) -> Result<(), TxError> {
        if self.manifest.phase == TxPhase::RollingBack {
            return Ok(());
        }
        self.transition(TxPhase::RollingBack).await
    }

    fn outcome(
        &self,
        bytes_written: u64,
        bytes_removed: u64,
        restored: Vec<String>,
        rollback_failures: Vec<String>,
    ) -> TxOutcome {
        TxOutcome {
            tx_id: self.manifest.id.clone(),
            phase: self.manifest.phase,
            label: self.manifest.label.clone(),
            files: self.manifest.entries.clone(),
            bytes_written,
            bytes_removed,
            restored,
            rollback_failures,
            journal_head: self.journal.head().to_string(),
            started_at_unix: self.started_at_unix,
            finished_at_unix: now_unix(),
        }
    }
}

// ============================================================================
// COORDINATOR  (the integration facade)
// ============================================================================

/// The one-call entry point: lease, stage, prepare, commit — or leave
/// nothing behind.
///
/// This is what a caller should use. `EditTransaction` exists for callers
/// that need the intermediate states (a review UI showing a plan before
/// it is applied, for instance); everything else should call
/// [`EditCoordinator::apply`] and get a total outcome.
#[derive(Debug, Clone)]
pub struct EditCoordinator {
    store: Arc<TransactionStore>,
    owner: String,
    ttl_secs: u64,
}

impl EditCoordinator {
    /// Open a coordinator for `root`.
    pub async fn open(root: impl Into<PathBuf>, owner: &str) -> Result<Self, TxError> {
        check_actor(owner, "owner")?;
        let store = TransactionStore::open(root).await?;
        Ok(Self {
            store: Arc::new(store),
            owner: owner.to_string(),
            ttl_secs: DEFAULT_LEASE_TTL_SECS,
        })
    }

    /// Wrap an already-open store — for callers that batch several
    /// coordinators over one workspace.
    pub fn with_store(store: Arc<TransactionStore>, owner: &str) -> Result<Self, TxError> {
        check_actor(owner, "owner")?;
        Ok(Self {
            store,
            owner: owner.to_string(),
            ttl_secs: DEFAULT_LEASE_TTL_SECS,
        })
    }

    /// Set the lease TTL used by [`EditCoordinator::apply`].
    pub fn with_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.ttl_secs = clamp_ttl(ttl_secs);
        self
    }

    /// The underlying store.
    pub fn store(&self) -> &Arc<TransactionStore> {
        &self.store
    }

    /// The owner label stamped on every transaction this coordinator
    /// opens.
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// The lease TTL used by [`EditCoordinator::apply`].
    pub fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    /// Apply `ops` atomically.
    ///
    /// On any failure — a conflict, a validation error, a write error —
    /// nothing is left behind and the leases are released, so the next
    /// attempt starts from the same state this one found.
    pub async fn apply(&self, label: &str, ops: &[TxOp]) -> Result<TxOutcome, TxError> {
        if ops.is_empty() {
            return Err(TxError::invalid(label, "no operations supplied"));
        }
        if ops.len() > MAX_TX_FILES {
            return Err(TxError::TooManyFiles { count: ops.len() });
        }

        let mut tx = self.store.begin(&self.owner, label).await?;
        let staged = Self::stage_all(&mut tx, ops).await;
        if let Err(e) = staged {
            let _ = tx.abort().await;
            return Err(e);
        }
        if let Err(e) = tx.lease_all(self.ttl_secs).await {
            let _ = tx.abort().await;
            return Err(e);
        }
        match tx.prepare().await {
            Ok(plan) => {
                debug!(
                    tx = %plan.tx_id,
                    entries = plan.len(),
                    "transaction prepared"
                );
            }
            Err(e) => {
                let _ = tx.abort().await;
                return Err(e);
            }
        }
        match tx.commit().await {
            Ok(outcome) => Ok(outcome),
            Err(e) => Err(e),
        }
    }

    async fn stage_all(tx: &mut EditTransaction, ops: &[TxOp]) -> Result<(), TxError> {
        for op in ops {
            match op {
                TxOp::Write { path, content } => tx.stage_write(path, content).await?,
                TxOp::Delete { path } => tx.stage_delete(path).await?,
                TxOp::Rename { from, to } => tx.stage_rename(from, to).await?,
            }
        }
        Ok(())
    }

    /// Every lease, active or expired, newest state first.
    pub async fn leases(&self) -> Result<Vec<LeaseView>, TxError> {
        Ok(self.store.leases.table().snapshot(now_unix()))
    }

    /// Reclaim expired leases and undo interrupted transactions.
    pub async fn recover(&self) -> Result<RecoveryReport, TxError> {
        self.store.recover().await
    }

    /// Recovery that ignores a still-valid lease. See
    /// [`TransactionStore::recover_force`] for when that is the right
    /// call and what it costs.
    pub async fn recover_force(&self) -> Result<RecoveryReport, TxError> {
        self.store.recover_force().await
    }

    /// Reclaim storage.
    pub async fn gc(&self, keep: usize) -> Result<GcReport, TxError> {
        self.store.gc(keep).await
    }
}
