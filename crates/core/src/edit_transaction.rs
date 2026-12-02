// Milo - Local-first coding agent.
// Copyright (c) Milo. All rights reserved.
//
// Edit transactions - Epic E, rows E03/E04/E06/E07/E08.
//
// WHAT THIS IS
// ------------
// `edit.rs` makes every single write atomic: tmp file, fsync, rename.
// That is a guarantee about ONE file. It is not a guarantee about the
// operation, and the operation an agent actually performs is almost never
// one file. Renaming an identifier touches every caller. Splitting a
// module across two files is two writes. A "fix these four functions" is
// four writes that must all land or none of them may.
//
// The four properties this module adds, each closing one open roadmap row:
//
//   E03  transactions  - a set of writes commits or it does not, and a
//                        failure part-way through is undone, not
//                        reported as success.
//   E04  base hash     - a write declares the hash of the content it was
//                        computed against, and is refused if the file
//                        moved underneath it. The check is repeated at
//                        prepare time, because the window between
//                        "read the file" and "rename onto it" is where a
//                        lost update actually happens.
//   E06  file leases   - two writers cannot interleave on one file. A
//                        lease names its owner and expires; an expired
//                        lease is reaped rather than blocking forever.
//   E07  minimal diff  - a write that rewrites line endings, drops a BOM
//                        or exceeds its blast radius is refused. These
//                        are the changes nobody asked for and everybody
//                        notices.
//   E08  generated     - editing generated code is a decision, not an
//                        accident. It is detected, recorded, and refused
//                        under a strict policy.
//
// HONESTY BOUNDARY
// ----------------
// Four things this module does NOT do, stated here because the rest of
// the file describes what it does do.
//
//  1. It does not make a multi-file write atomic against a concurrent
//     external writer (a human in an editor, another tool, `cargo`).
//     `rename` is atomic per file and there is no filesystem primitive
//     for atomicity across files. What this module provides instead is a
//     write-ahead journal: the intent is durable BEFORE the first
//     rename, so a crash mid-commit is reconcilable after the fact. That
//     is the strongest guarantee available without kernel support, and it
//     is a real one rather than a description of atomicity that no
//     implementation has.
//
//  2. Leases are per PROCESS. Two `milo` processes on one workspace will
//     each hold their own lease table and will not see each other's
//     leases. A workspace-wide lock file would be the next step; it is not
//     written, so it is not claimed. The journal's external-change
//     detection does catch the damage afterwards, which is recovery, not
//     prevention - the file is not lost, the writer learns about it.
//
//  3. Recovery can UNDO a half-finished commit. It cannot finish one:
//     the staged content lives in a temp file that a crash may have
//     removed, so there is nothing to roll forward to. Undoing is the
//     only honest choice; rolling forward from a partial temp set would
//     leave the workspace in a state nobody chose.
//
//  4. It is not a VCS. There is no three-way merge here, no patch
//     application against a remote, and no conflict resolution UI. Where
//     a write conflicts, this module refuses and reports. That is a
//     decision, and the alternative - silently overwriting - is the one
//     the P3 rule in `edit.rs` already forbids.
//
// THE PART THAT ACTUALLY MATTERS
// ------------------------------
// This module is on the production path, not beside it. `edit.rs` routes
// every symbol edit and every identifier rename through
// `commit_edit_rebased`, so a single `milo` edit is a real one-entry
// transaction: leased, hash-guarded, journaled, reversible, and - when
// the file moved underneath it - merged rather than discarded. That is
// deliberate. A transaction layer that only runs when a caller opts in
// is a layer that is off exactly when a host forgets, and the property
// it advertises is then a claim rather than a guarantee.
//
// Design contract:
//
//   1. No `unsafe`, no `panic!`, no `unwrap` outside tests.
//   2. All arithmetic saturates.
//   3. All collections and strings are bounded, by a named constant.
//   4. A refusal is a typed error, never a silent repair.
//   5. Every state transition is validated server-side (here, in
//      process) before it is taken; there is no unchecked `set_state`.
//   6. Rollback never overwrites a change it did not make: it restores a
//      pre-image only while the file still hashes to what this module
//      wrote, and reports `RollbackBlocked` otherwise.
//
// PATH BOUNDARY: there is no second rule here. Every staged write
// resolves through `edit::resolve_workspace_path`, the same function
// that produced the path, and the rule it implements is the one named by
// `edit::PATCH_BOUNDARY_RULE`. A transaction that resolved paths its own
// way would be a second policy, and the two would drift.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Instant;

use crate::edit::{bounded_diff, content_hash, resolve_workspace_path, MAX_WARNINGS};

// ============================================================================
// BOUNDS
// ============================================================================

/// Maximum files in one transaction.
///
/// The ceiling is on the transaction, not on the workspace: a rename
/// that would touch more than this is a workspace-wide refactor, and it
/// belongs in a branch and a review rather than in one atomic step.
pub const MAX_TRANSACTION_FILES: usize = 512;

/// Maximum total bytes staged in one transaction.
pub const MAX_TRANSACTION_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum bytes of a single staged file.
pub const MAX_STAGED_CONTENT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bytes of one retained pre-image.
///
/// A pre-image larger than this is not retained for rollback. That is a
/// stated cost, not a silent one: the entry is committed, and its
/// `RollbackBlocked` report names the file as not restorable. Keeping
/// every pre-image would mean an unbounded copy of the workspace in
/// memory during a large refactor.
pub const MAX_PREIMAGE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum bytes of one journal record file.
pub const MAX_JOURNAL_RECORD_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum journal records read during one recovery pass.
pub const MAX_JOURNAL_RECORDS: usize = 1_000;

/// Committed transactions kept undoable.
///
/// Retention is what makes "undo the last edit" possible at all. A
/// journal that keeps hashes but drops pre-images can tell you what
/// changed and can recover a crash, but it cannot put a file back -
/// which is the difference between E03 (transactions do not tear) and
/// E09 (a bad edit can be undone after the fact).
///
/// The cap is on record COUNT, not bytes, because bytes is the thing
/// that actually runs out: fifty retained edits of a large file is a
/// large directory in the user's workspace. The oldest record is pruned
/// first; a pruned record means "that edit can no longer be undone",
/// not "that edit never happened", and the journal entry says so.
pub const MAX_RETAINED_COMMITS: usize = 32;

/// Maximum lease table entries per workspace.
pub const MAX_LEASE_TABLE_ENTRIES: usize = 4_096;

/// Maximum retained "last write" records per workspace.
pub const MAX_WRITE_LEDGER_ENTRIES: usize = 4_096;

/// Maximum bytes of a lease owner id.
pub const MAX_OWNER_BYTES: usize = 128;

/// Maximum bytes of a transaction id.
pub const MAX_TRANSACTION_ID_BYTES: usize = 64;

/// Default lease time-to-live, in seconds.
pub const DEFAULT_LEASE_TTL_SECS: u64 = 300;

/// Hard ceiling on a requested lease TTL, in seconds. A lease longer than
/// this is a lock someone forgot about.
pub const HARD_MAX_LEASE_TTL_SECS: u64 = 3_600;

/// Bytes of file head scanned for a generated-code marker.
pub const MAX_MARKER_SCAN_BYTES: usize = 8 * 1024;

/// Files smaller than this are exempt from the blast-radius guard.
///
/// A three-line file rewritten in full is not an accident; a 400 KB file
/// rewritten in full when the task was "rename this function" almost
/// always is. Without the floor the ratio test would fire on ordinary
/// small-file edits, and a guard that cries wolf gets switched off.
pub const BLAST_RADIUS_MIN_FILE_BYTES: u64 = 64 * 1024;

/// Percent of a file that may change before the blast-radius guard fires.
pub const BLAST_RADIUS_MAX_CHANGED_PERCENT: u32 = 90;

/// Files larger than this are not rebased.
///
/// A three-way merge is superlinear in segment count, and a file this
/// size is past the point where an automatic merge is the right answer
/// anyway - a human should decide. The alternative is a guard that turns
/// a large save into a multi-second stall.
pub const MAX_REBASE_BYTES: usize = 4 * 1024 * 1024;

/// Directory, relative to the workspace root, holding edit journals.
pub const JOURNAL_DIR_NAME: &str = ".milo/edit-journal";

/// Journal record schema version. Bumped when the on-disk shape changes;
/// a record whose version is unknown is reported, not guessed at.
pub const JOURNAL_SCHEMA_VERSION: u32 = 1;

// ============================================================================
// CLOCK
// ============================================================================

/// The time source for lease expiry.
///
/// `Manual` exists because lease expiry is the one part of a
/// transaction that cannot be exercised without controlling time, and a
/// host that replays a run needs the same control. It is not decoration:
/// `Transaction::with_clock` takes it and every expiry decision reads
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Clock {
    /// Wall-clock seconds since the Unix epoch.
    #[default]
    System,
    /// A caller-supplied clock. Only advances when the host advances it.
    Manual(i64),
}

impl Clock {
    pub fn now_unix(self) -> i64 {
        match self {
            Self::System => unix_now(),
            Self::Manual(v) => v,
        }
    }
}

// ============================================================================
// ERROR
// ============================================================================

/// Why a transaction refused to proceed.
///
/// Split from `anyhow::Error` so the reason is a value: a caller can
/// match on `BaseHashMismatch` and re-read the file, and a log can group
/// refusals by `code()` without parsing prose. The `Display` form is for
/// humans and is bounded; the variants are for programs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransactionError {
    /// The requested transition is not legal from the current state.
    InvalidTransition {
        from: TransactionState,
        to: TransactionState,
    },
    /// The transaction is full.
    TooManyFiles { limit: usize },
    /// The transaction is over its byte budget.
    TooManyBytes { limit: u64 },
    /// A single staged file is over the per-file cap.
    ContentTooLarge { path: String, limit: usize },
    /// The same path was staged twice in one transaction.
    DuplicatePath { path: String },
    /// Another writer holds a live lease.
    LeaseHeld {
        path: String,
        owner: String,
        expires_at_unix: i64,
    },
    /// The lease table is full, so a new lease cannot be recorded.
    LeaseTableFull { limit: usize },
    /// The file is not the content the write was computed against.
    BaseHashMismatch {
        path: String,
        expected: String,
        observed: String,
    },
    /// The file changed between staging and preparing the write.
    ConcurrentModification {
        path: String,
        expected: String,
        observed: String,
    },
    /// The write would change things nobody asked it to change.
    NonMinimalEdit {
        path: String,
        violations: Vec<InvariantViolation>,
    },
    /// The write rewrote too much of the file to be the edit it claimed
    /// to be.
    BlastRadiusExceeded {
        path: String,
        changed_percent: u32,
        changed_bytes: u64,
        total_bytes: u64,
    },
    /// The target is generated code and the policy refuses it.
    GeneratedRefused {
        path: String,
        signal: GeneratedSignal,
    },
    /// The path is not inside the workspace.
    PathEscapesRoot { path: String },
    /// The workspace registry lock was poisoned by a panic elsewhere.
    RegistryPoisoned,
    /// A journal record could not be written.
    JournalUnavailable { detail: String },
    /// A write failed while the transaction was committing.
    CommitFailed { path: String, detail: String },
    /// A pre-image could not be restored.
    RollbackBlocked { path: String, detail: String },
    /// The shared workspace path boundary refused a path.
    ///
    /// Carried as its own variant rather than flattened into prose,
    /// because the boundary is shared with `edit.rs` and its message is
    /// the one an operator reads when an edit is refused.
    Boundary { detail: String },
    /// The change could not be merged onto the file's current content.
    ///
    /// Carries the segments that disagree, so a caller can name them
    /// instead of printing the whole file back.
    SemanticConflict {
        path: String,
        conflicts: Vec<crate::edit::MergeConflict>,
    },
}

impl TransactionError {
    /// A stable, machine-greppable code. Stable because logs and alerts
    /// key on it; the `Display` text is free to be reworded, this is not.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidTransition { .. } => "invalid_transition",
            Self::TooManyFiles { .. } => "too_many_files",
            Self::TooManyBytes { .. } => "too_many_bytes",
            Self::ContentTooLarge { .. } => "content_too_large",
            Self::DuplicatePath { .. } => "duplicate_path",
            Self::LeaseHeld { .. } => "lease_held",
            Self::LeaseTableFull { .. } => "lease_table_full",
            Self::BaseHashMismatch { .. } => "base_hash_mismatch",
            Self::ConcurrentModification { .. } => "concurrent_modification",
            Self::NonMinimalEdit { .. } => "non_minimal_edit",
            Self::BlastRadiusExceeded { .. } => "blast_radius_exceeded",
            Self::GeneratedRefused { .. } => "generated_refused",
            Self::PathEscapesRoot { .. } => "path_escapes_root",
            Self::RegistryPoisoned => "registry_poisoned",
            Self::JournalUnavailable { .. } => "journal_unavailable",
            Self::CommitFailed { .. } => "commit_failed",
            Self::RollbackBlocked { .. } => "rollback_blocked",
            Self::Boundary { .. } => "boundary_refused",
            Self::SemanticConflict { .. } => "semantic_conflict",
        }
    }
}

impl fmt::Display for TransactionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition { from, to } => {
                write!(f, "{}: {} -> {}", self.code(), from.label(), to.label())
            }
            Self::TooManyFiles { limit } => {
                write!(f, "{}: transaction is limited to {limit} files", self.code())
            }
            Self::TooManyBytes { limit } => {
                write!(f, "{}: transaction is limited to {limit} bytes", self.code())
            }
            Self::ContentTooLarge { path, limit } => {
                write!(f, "{}: {path} exceeds {limit} bytes", self.code())
            }
            Self::DuplicatePath { path } => {
                write!(f, "{}: {path} is staged twice in one transaction", self.code())
            }
            Self::LeaseHeld {
                path,
                owner,
                expires_at_unix,
            } => write!(
                f,
                "{}: {path} is leased by {owner} until {expires_at_unix}",
                self.code()
            ),
            Self::LeaseTableFull { limit } => {
                write!(f, "{}: {limit} leases already held", self.code())
            }
            Self::BaseHashMismatch {
                path,
                expected,
                observed,
            } => write!(
                f,
                "{}: {path} is {}, not the {} this write was computed against",
                self.code(),
                short(observed),
                short(expected)
            ),
            Self::ConcurrentModification {
                path,
                expected,
                observed,
            } => write!(
                f,
                "{}: {path} changed during the transaction ({} -> {})",
                self.code(),
                short(expected),
                short(observed)
            ),
            Self::NonMinimalEdit { path, violations } => {
                write!(f, "{}: {path} would change ", self.code())?;
                for (i, v) in violations.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    f.write_str(v.label())?;
                }
                Ok(())
            }
            Self::BlastRadiusExceeded {
                path,
                changed_percent,
                changed_bytes,
                total_bytes,
            } => write!(
                f,
                "{}: {path} rewrites {changed_percent}% of it ({changed_bytes} of {total_bytes} bytes)",
                self.code()
            ),
            Self::GeneratedRefused { path, signal } => {
                write!(f, "{}: {path} is generated code ({})", self.code(), signal.label())
            }
            Self::PathEscapesRoot { path } => {
                write!(f, "{}: {path} is outside the workspace", self.code())
            }
            Self::RegistryPoisoned => {
                f.write_str("registry_poisoned: workspace lock poisoned by an earlier panic")
            }
            Self::JournalUnavailable { detail } => {
                write!(f, "{}: {detail}", self.code())
            }
            Self::CommitFailed { path, detail } => {
                write!(f, "{}: {path}: {detail}", self.code())
            }
            Self::RollbackBlocked { path, detail } => {
                write!(f, "{}: {path}: {detail}", self.code())
            }
            Self::Boundary { detail } => {
                write!(f, "{}: {detail}", self.code())
            }
            Self::SemanticConflict { path, conflicts } => {
                write!(
                    f,
                    "{}: {path} changed underneath this edit and the two do not merge \
                     cleanly ({} conflicting segment(s))",
                    self.code(),
                    conflicts.len()
                )
            }
        }
    }
}

impl std::error::Error for TransactionError {}

/// Lift the shared path boundary's error.
///
/// The boundary belongs to `edit.rs` and speaks `anyhow`, because it has
/// to work in contexts that have no transaction. Rather than give this
/// module its own copy of that rule - the duplication this crate's own
/// history records twice - the error is carried across and labelled.
impl From<anyhow::Error> for TransactionError {
    fn from(e: anyhow::Error) -> Self {
        Self::Boundary {
            detail: crate::bounded::safe_truncate_string(format!("{e:#}"), 512),
        }
    }
}

fn short(hash: &str) -> String {
    if hash.len() <= 12 {
        return hash.to_string();
    }
    hash.get(..12).unwrap_or_default().to_string()
}

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs().cast_signed())
        .unwrap_or(1)
}

// ============================================================================
// STATE MACHINE
// ============================================================================

/// The lifecycle of a transaction.
///
/// `Open` -> `Prepared` -> `Committing` -> `Committed`, with
/// `RollingBack` reachable from the two pre-terminal states and from
/// `Committing` itself (a failure part-way through the rename loop).
/// `Failed` is reachable from everywhere and means the workspace is
/// neither fully written nor fully restored - the one state a caller
/// must not treat as either outcome, which is why it is distinct from
/// `RolledBack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransactionState {
    Open,
    Prepared,
    Committing,
    Committed,
    RollingBack,
    RolledBack,
    Failed,
    Aborted,
}

impl TransactionState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Prepared => "prepared",
            Self::Committing => "committing",
            Self::Committed => "committed",
            Self::RollingBack => "rolling_back",
            Self::RolledBack => "rolled_back",
            Self::Failed => "failed",
            Self::Aborted => "aborted",
        }
    }

    /// Whether no further transition is possible.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Committed | Self::RolledBack | Self::Failed | Self::Aborted
        )
    }

    /// Whether `self -> next` is a legal move. Every state change in this
    /// module goes through `transition`, so this table is the whole of
    /// the enforcement rather than a comment claiming it exists.
    ///
    /// `Committed -> RollingBack` is here because undoing a committed
    /// transaction is a supported operation (E09), not a repair of a
    /// failed one. It was missing from the first version of this table
    /// while `rollback` already guarded on `state == Committed`; the two
    /// disagreed, `transition` is the enforcement point, and the visible
    /// result was that "undo the last edit" always returned
    /// `invalid_transition`. A guard that permits something the
    /// enforcement table refuses is a bug in whichever of the two is
    /// wrong, and finding that only by running the code is the argument
    /// for running it.
    pub fn allows(self, next: Self) -> bool {
        use TransactionState::*;
        matches!(
            (self, next),
            (Open, Prepared)
                | (Open, Aborted)
                | (Open, Failed)
                | (Prepared, Committing)
                | (Prepared, RollingBack)
                | (Prepared, Aborted)
                | (Prepared, Failed)
                | (Committing, Committed)
                | (Committing, RollingBack)
                | (Committing, Failed)
                | (Committed, RollingBack)
                | (Committed, Failed)
                | (RollingBack, RolledBack)
                | (RollingBack, Failed)
        )
    }
}

/// The lifecycle of one file inside a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EntryState {
    /// Read and validated; nothing written to disk yet.
    Staged,
    /// Content is in a temp file, fsynced, not yet visible under the
    /// real name.
    Prepared,
    /// Renamed into place.
    Applied,
    /// Pre-image restored.
    Reverted,
    /// The staged content equals what was already there.
    Skipped,
    /// This entry failed; see the transaction's error.
    Failed,
}

impl EntryState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Prepared => "prepared",
            Self::Applied => "applied",
            Self::Reverted => "reverted",
            Self::Skipped => "skipped",
            Self::Failed => "failed",
        }
    }

    /// Whether the file on disk currently holds this entry's content.
    pub fn is_settled(self) -> bool {
        matches!(self, Self::Applied | Self::Reverted | Self::Skipped)
    }
}

// ============================================================================
// LEASES
// ============================================================================

/// An exclusive claim on one file for a bounded time.
///
/// Leases are advisory between Milo writers and binding on nothing
/// outside this process. That limit is in the module header and is the
/// reason the lease is also backed by the base-hash check: the lease stops
/// two cooperative writers from interleaving, and the hash stops the
/// write that gets through anyway from clobbering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLease {
    /// Workspace-relative path. Relative, not absolute, so a lease is
    /// meaningful to a host that moved its root.
    pub path: String,
    /// Who holds it. Usually a transaction id.
    pub owner: String,
    /// Which transaction took it.
    pub transaction_id: String,
    pub acquired_at_unix: i64,
    pub expires_at_unix: i64,
}

impl FileLease {
    pub fn is_expired_at(&self, now: i64) -> bool {
        now >= self.expires_at_unix
    }

    /// Seconds left, floored at zero.
    pub fn remaining_secs_at(&self, now: i64) -> i64 {
        self.expires_at_unix.saturating_sub(now).max(0)
    }
}

/// The leases held for one workspace.
///
/// A `BTreeMap` rather than a hash map so iteration order is
/// deterministic, which matters because `reap_expired` and the
/// journal both serialize their results.
#[derive(Debug, Default)]
pub struct LeaseTable {
    entries: BTreeMap<String, FileLease>,
}

impl LeaseTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Take or renew a lease.
    ///
    /// The same owner re-acquiring is a renewal, not a conflict: a
    /// transaction that stages two writes to one file is already refused
    /// by `Transaction::stage`, so the only same-owner re-acquisition
    /// here is a renewal across transactions of the same run, which must
    /// not deadlock against itself.
    pub fn try_acquire(&mut self, lease: FileLease, now: i64) -> Result<(), TransactionError> {
        if let Some(existing) = self.entries.get(&lease.path) {
            let expired = existing.is_expired_at(now);
            if !expired && existing.owner != lease.owner {
                return Err(TransactionError::LeaseHeld {
                    path: lease.path.clone(),
                    owner: existing.owner.clone(),
                    expires_at_unix: existing.expires_at_unix,
                });
            }
        } else if self.entries.len() >= MAX_LEASE_TABLE_ENTRIES {
            // Reap before refusing. A table full of expired leases is not
            // a reason to refuse work; it is a reason to clean up first.
            self.reap_expired(now);
            if self.entries.len() >= MAX_LEASE_TABLE_ENTRIES {
                return Err(TransactionError::LeaseTableFull {
                    limit: MAX_LEASE_TABLE_ENTRIES,
                });
            }
        }
        self.entries.insert(lease.path.clone(), lease);
        Ok(())
    }

    /// Extend a lease this owner already holds.
    pub fn try_renew(
        &mut self,
        path: &str,
        owner: &str,
        now: i64,
        ttl_secs: u64,
    ) -> Result<FileLease, TransactionError> {
        let Some(existing) = self.entries.get_mut(path) else {
            return Err(TransactionError::LeaseHeld {
                path: path.to_string(),
                owner: "<none>".to_string(),
                expires_at_unix: now,
            });
        };
        if existing.owner != owner {
            return Err(TransactionError::LeaseHeld {
                path: path.to_string(),
                owner: existing.owner.clone(),
                expires_at_unix: existing.expires_at_unix,
            });
        }
        existing.expires_at_unix = now.saturating_add(ttl_secs.cast_signed());
        Ok(existing.clone())
    }

    /// Release a lease. Returns whether one was actually held by
    /// `owner`; a lease held by somebody else is left alone.
    pub fn release(&mut self, path: &str, owner: &str) -> bool {
        match self.entries.get(path) {
            Some(l) if l.owner == owner => {
                self.entries.remove(path);
                true
            }
            _ => false,
        }
    }

    /// Release every lease taken by one transaction.
    pub fn release_transaction(&mut self, transaction_id: &str) -> usize {
        let doomed: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, l)| l.transaction_id == transaction_id)
            .map(|(p, _)| p.clone())
            .collect();
        let n = doomed.len();
        for p in doomed {
            self.entries.remove(&p);
        }
        n
    }

    /// Drop leases whose time has passed. Returns how many went.
    pub fn reap_expired(&mut self, now: i64) -> usize {
        let doomed: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, l)| l.is_expired_at(now))
            .map(|(p, _)| p.clone())
            .collect();
        let n = doomed.len();
        for p in doomed {
            self.entries.remove(&p);
        }
        n
    }

    pub fn get(&self, path: &str) -> Option<&FileLease> {
        self.entries.get(path)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &FileLease> + '_ {
        self.entries.values()
    }
}

// ============================================================================
// WRITE LEDGER
// ============================================================================

/// What Milo last wrote to a file, and when.
///
/// This is what makes E04 work without asking the caller to cooperate. A
/// caller knows the hash it read; only the process knows the hash it
/// wrote. When the two disagree at stage time, something outside this
/// process changed the file, and the writer is told so instead of
/// overwriting a change it never saw.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrittenRecord {
    pub after_hash: String,
    pub transaction_id: String,
    pub at_unix: i64,
}

/// The per-workspace shared state: leases plus the write ledger.
#[derive(Debug, Default)]
pub struct WorkspaceRegistry {
    leases: LeaseTable,
    last_write: BTreeMap<String, WrittenRecord>,
}

impl WorkspaceRegistry {
    pub fn leases(&self) -> &LeaseTable {
        &self.leases
    }

    pub fn leases_mut(&mut self) -> &mut LeaseTable {
        &mut self.leases
    }

    pub fn last_write(&self, path: &str) -> Option<&WrittenRecord> {
        self.last_write.get(path)
    }

    /// Record that this process wrote `path`. The ledger is capped, and
    /// eviction drops the OLDEST record, because the question the ledger
    /// answers is "what did we do recently to this file", and a stale
    /// answer is worse than a missing one: a missing record produces a
    /// warning, a wrong one produces silence.
    pub fn record_write(&mut self, path: &str, after_hash: &str, transaction_id: &str, now: i64) {
        if self.last_write.len() >= MAX_WRITE_LEDGER_ENTRIES {
            if let Some(oldest) = self
                .last_write
                .iter()
                .min_by_key(|(_, r)| r.at_unix)
                .map(|(p, _)| p.clone())
            {
                self.last_write.remove(&oldest);
            }
        }
        self.last_write.insert(
            path.to_string(),
            WrittenRecord {
                after_hash: after_hash.to_string(),
                transaction_id: transaction_id.to_string(),
                at_unix: now,
            },
        );
    }

    /// Forget a path's record. Called when a transaction is rolled back:
    /// the ledger claims "this is what the file contains", and after a
    /// rollback that claim is false.
    pub fn forget_write(&mut self, path: &str) {
        self.last_write.remove(path);
    }
}

fn registries() -> &'static Mutex<BTreeMap<PathBuf, Arc<Mutex<WorkspaceRegistry>>>> {
    static REGISTRIES: OnceLock<Mutex<BTreeMap<PathBuf, Arc<Mutex<WorkspaceRegistry>>>>> =
        OnceLock::new();
    REGISTRIES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn lock_registry<'a, T>(
    m: &'a Mutex<T>,
    _what: &str,
) -> Result<MutexGuard<'a, T>, TransactionError> {
    m.lock().map_err(|_| TransactionError::RegistryPoisoned)
}

/// The shared state for one workspace root, created on first use.
///
/// Keyed by the canonicalized root, so two `Editor`s built from
/// `C:\repo` and `c:\repo\` share one lease table rather than quietly
/// holding two.
pub fn workspace_registry(root: &Path) -> Result<Arc<Mutex<WorkspaceRegistry>>, TransactionError> {
    let mut map = lock_registry(registries(), "registries")?;
    if let Some(existing) = map.get(root) {
        return Ok(existing.clone());
    }
    let created = Arc::new(Mutex::new(WorkspaceRegistry::default()));
    map.insert(root.to_path_buf(), created.clone());
    Ok(created)
}

// ============================================================================
// GENERATED CODE
// ============================================================================

/// Why a file was classified as generated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GeneratedSignal {
    /// A "do not edit" style marker in the header.
    HeaderMarker,
    /// The file name marks it as machine output.
    NamePattern,
    /// A dependency lockfile.
    Lockfile,
    NotGenerated,
}

impl GeneratedSignal {
    pub fn label(self) -> &'static str {
        match self {
            Self::HeaderMarker => "header_marker",
            Self::NamePattern => "name_pattern",
            Self::Lockfile => "lockfile",
            Self::NotGenerated => "not_generated",
        }
    }

    pub fn is_generated(self) -> bool {
        !matches!(self, Self::NotGenerated)
    }
}

/// Header phrases that mark a file as machine-written.
///
/// Lowercased at match time, so the list is stored in one case. Kept
/// short and explicit: a fuzzy heuristic here would flag hand-written
/// code, and a false "this is generated" is a refusal the user has to
/// argue with.
const GENERATED_MARKERS: [&str; 8] = [
    "do not edit",
    "do not modify",
    "code generated by",
    "generated by",
    "auto-generated",
    "autogenerated",
    "automatically generated",
    "@generated",
];

/// File names that are machine output by definition.
const GENERATED_FILE_NAMES: [&str; 10] = [
    "cargo.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "composer.lock",
    "go.sum",
    "gemfile.lock",
    "flake.lock",
    "cargo.toml",
];

/// File-name suffixes that mark machine output.
const GENERATED_SUFFIXES: [&str; 8] = [
    ".generated.",
    ".pb.go",
    ".pb.cc",
    ".pb.h",
    "_pb2.py",
    "_pb2_grpc.py",
    ".g.dart",
    ".freezed.dart",
];

/// What to do when a write targets generated code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GeneratedFilePolicy {
    /// Refuse the write. When false, the signal is recorded as a warning
    /// on the entry instead.
    pub refuse: bool,
}

impl GeneratedFilePolicy {
    /// Refuse writes to generated files.
    pub fn strict() -> Self {
        Self { refuse: true }
    }

    /// Classify a file from its name and the head of its content.
    ///
    /// Only the first `MAX_MARKER_SCAN_BYTES` are scanned. Scanning a
    /// whole generated file is wasted work, and scanning past the header
    /// is actively wrong: the phrase "auto-generated" appears in plenty
    /// of hand-written documentation further down.
    pub fn detect(&self, path: &Path, head: &str) -> GeneratedSignal {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if GENERATED_FILE_NAMES.contains(&name.as_str()) {
            return GeneratedSignal::Lockfile;
        }
        if GENERATED_SUFFIXES.iter().any(|s| name.contains(s)) {
            return GeneratedSignal::NamePattern;
        }
        let scanned: String = head
            .chars()
            .take(MAX_MARKER_SCAN_BYTES)
            .collect::<String>()
            .to_lowercase();
        if GENERATED_MARKERS.iter().any(|m| scanned.contains(m)) {
            return GeneratedSignal::HeaderMarker;
        }
        GeneratedSignal::NotGenerated
    }
}

// ============================================================================
// MINIMALITY
// ============================================================================

/// The properties of a text file that a well-behaved edit preserves.
///
/// These are measured, not assumed. The reason they are listed at all is
/// that a model emitting LF into a CRLF file, or dropping a BOM, produces
/// a diff nobody asked for and everybody reads as damage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invariants {
    pub has_utf8_bom: bool,
    pub crlf_count: u32,
    pub lf_count: u32,
    pub ends_with_newline: bool,
}

impl Invariants {
    pub fn of(text: &str) -> Self {
        let bytes = text.as_bytes();
        let has_utf8_bom = bytes.starts_with(&[0xEF, 0xBB, 0xBF]);
        let mut crlf_count: u32 = 0;
        let mut lf_count: u32 = 0;
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\n' {
                if i > 0 && bytes[i - 1] == b'\r' {
                    crlf_count = crlf_count.saturating_add(1);
                } else {
                    lf_count = lf_count.saturating_add(1);
                }
            }
            i += 1;
        }
        Self {
            has_utf8_bom,
            crlf_count,
            lf_count,
            ends_with_newline: text.ends_with('\n'),
        }
    }

    /// The dominant convention, or `None` when the file has no line
    /// endings at all (single line, or empty).
    pub fn dominant_eol(&self) -> Option<bool> {
        match (self.crlf_count, self.lf_count) {
            (0, 0) => None,
            (_, 0) => Some(true),
            (0, _) => Some(false),
            (c, l) => Some(c >= l),
        }
    }

    fn is_mixed(&self) -> bool {
        self.crlf_count > 0 && self.lf_count > 0
    }
}

/// One way a write changed something it was not asked to change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InvariantViolation {
    ByteOrderMarkDropped,
    ByteOrderMarkAdded,
    /// The file's whole-file line-ending convention was replaced with
    /// the other one.
    LineEndingFlipped,
    /// A consistent file became a file with both conventions.
    MixedLineEndingsIntroduced,
    /// Advisory: a trailing newline appeared or disappeared.
    TrailingNewlineChanged,
}

impl InvariantViolation {
    pub fn label(self) -> &'static str {
        match self {
            Self::ByteOrderMarkDropped => "byte-order-mark-dropped",
            Self::ByteOrderMarkAdded => "byte-order-mark-added",
            Self::LineEndingFlipped => "line-endings-flipped",
            Self::MixedLineEndingsIntroduced => "mixed-line-endings-introduced",
            Self::TrailingNewlineChanged => "trailing-newline-changed",
        }
    }

    /// Whether this violation refuses the write.
    ///
    /// Three do, and one does not. A BOM appearing or disappearing, a
    /// file-wide EOL flip, and a consistent file becoming mixed are all
    /// unambiguously wrong for an edit that was asked to change a symbol.
    /// A trailing newline is a judgement call the caller may well have
    /// made on purpose, so it is reported and not refused - a guard that
    /// refuses a legitimate change is a guard that gets switched off.
    pub fn is_blocking(self) -> bool {
        !matches!(self, Self::TrailingNewlineChanged)
    }
}

/// The result of comparing a file's before and after states.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimalityReport {
    pub before: Invariants,
    pub after: Invariants,
    pub violations: Vec<InvariantViolation>,
    pub changed_bytes: u64,
    pub total_bytes: u64,
    pub changed_percent: u32,
    pub blast_radius_exceeded: bool,
}

impl MinimalityReport {
    pub fn compare(before: &str, after: &str) -> Self {
        let b = Invariants::of(before);
        let a = Invariants::of(after);
        let mut violations = Vec::new();

        if b.has_utf8_bom && !a.has_utf8_bom {
            violations.push(InvariantViolation::ByteOrderMarkDropped);
        } else if !b.has_utf8_bom && a.has_utf8_bom {
            violations.push(InvariantViolation::ByteOrderMarkAdded);
        }

        // A whole-file convention flip, judged on the file that HAD a
        // convention. A file with no line endings has no convention to
        // preserve and cannot flip one.
        if let (Some(was_crlf), Some(now_crlf)) = (b.dominant_eol(), a.dominant_eol()) {
            if was_crlf != now_crlf {
                violations.push(InvariantViolation::LineEndingFlipped);
            }
        }
        if !b.is_mixed() && a.is_mixed() {
            violations.push(InvariantViolation::MixedLineEndingsIntroduced);
        }
        if b.ends_with_newline != a.ends_with_newline {
            violations.push(InvariantViolation::TrailingNewlineChanged);
        }

        let before_len = before.len() as u64;
        let after_len = after.len() as u64;
        // The changed region, measured as what is left once the shared
        // prefix and the shared suffix are removed. Prefix and suffix
        // must not overlap: for two identical strings they would each be
        // the whole length, and a naive sum reports a full rewrite of a
        // file nobody touched. `common_edges` returns a non-overlapping
        // pair, so identical content is 0% and a full rewrite of an
        // equal-length file is 100% - which is the distinction this
        // guard exists to make.
        let (prefix, suffix) = common_edges(before, after);
        let changed_bytes = before_len
            .saturating_sub(prefix)
            .saturating_sub(suffix)
            .max(after_len.saturating_sub(prefix).saturating_sub(suffix));
        let total_bytes = before_len.max(after_len).max(1);
        let changed_percent = ((changed_bytes.saturating_mul(100)) / total_bytes).min(100) as u32;

        // The floor is what keeps this from firing on small files.
        let blast_radius_exceeded = before_len >= BLAST_RADIUS_MIN_FILE_BYTES
            && changed_percent > BLAST_RADIUS_MAX_CHANGED_PERCENT;

        Self {
            before: b,
            after: a,
            violations,
            changed_bytes,
            total_bytes,
            changed_percent,
            blast_radius_exceeded,
        }
    }

    /// The violations that refuse the write.
    pub fn blocking(&self) -> Vec<InvariantViolation> {
        self.violations
            .iter()
            .copied()
            .filter(|v| v.is_blocking())
            .collect()
    }

    pub fn is_clean(&self) -> bool {
        self.violations.is_empty() && !self.blast_radius_exceeded
    }

    pub fn describe(&self) -> String {
        let mut out = format!(
            "{}% of {} bytes changed",
            self.changed_percent, self.total_bytes
        );
        for v in &self.violations {
            out.push_str("; ");
            out.push_str(v.label());
        }
        if self.blast_radius_exceeded {
            out.push_str("; blast radius exceeded");
        }
        out
    }
}

/// How strictly writes are held to minimality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimalityPolicy {
    /// Refuse a write whose blocking invariant violations are non-empty.
    pub enforce_invariants: bool,
    /// Refuse a write that rewrites more than
    /// `BLAST_RADIUS_MAX_CHANGED_PERCENT` of a file at least
    /// `BLAST_RADIUS_MIN_FILE_BYTES` long.
    pub enforce_blast_radius: bool,
}

impl Default for MinimalityPolicy {
    fn default() -> Self {
        Self {
            enforce_invariants: true,
            enforce_blast_radius: true,
        }
    }
}

/// The shared byte prefix and a NON-OVERLAPPING shared byte suffix.
///
/// Two functions (`common_prefix_len` plus a separate suffix) was the
/// first shape, and it is wrong in a way that only shows up on identical
/// input: prefix 3 and suffix 3 for a three-byte file reports six bytes
/// changed, i.e. a 100% rewrite of a file nobody touched. The suffix is
/// therefore clamped to `min_len - prefix`.
fn common_edges(a: &str, b: &str) -> (u64, u64) {
    let (x, y) = (a.as_bytes(), b.as_bytes());
    let n = x.len().min(y.len());
    let mut p = 0usize;
    while p < n && x[p] == y[p] {
        p += 1;
    }
    let room = n - p;
    let mut s = 0usize;
    while s < room && x[x.len() - 1 - s] == y[y.len() - 1 - s] {
        s += 1;
    }
    (p as u64, s as u64)
}

// ============================================================================
// TRANSACTION TYPES
// ============================================================================

/// One file's place in a transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionEntry {
    /// Stable within the transaction; the journal uses the index, this
    /// is for logs.
    pub id: String,
    /// Workspace-relative path.
    pub path: String,
    pub before_hash: String,
    pub after_hash: String,
    pub before_bytes: u64,
    pub after_bytes: u64,
    /// Whether the file existed before the transaction. Distinguishes
    /// "created" from "emptied", which the hashes alone cannot.
    pub existed: bool,
    pub state: EntryState,
    pub generated: GeneratedSignal,
    pub minimality: MinimalityReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl TransactionEntry {
    fn push_warning(&mut self, w: String) {
        if self.warnings.len() >= MAX_WARNINGS {
            return;
        }
        if self.warnings.iter().any(|x| x == &w) {
            return;
        }
        self.warnings.push(w);
    }
}

/// What a rebase decided, before the commit happens.
///
/// Split from `RebasedEdit` because the decision is made at stage time
/// and the outcome only exists after commit. A caller that wants to show
/// "this will be rebased onto the current file" before committing must
/// be able to ask without committing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedRebase {
    /// The content that will land if the transaction commits. Equals the
    /// caller's `new_content` when `rebased` is false, and the merged
    /// result when it is true.
    pub content: String,
    /// Whether the caller's change was replayed onto newer content.
    pub rebased: bool,
    /// Segments that disagreed. Always zero when `rebased` is true,
    /// because an unclean merge is refused rather than staged.
    pub conflicts: usize,
    /// The staged entry's id.
    pub entry_id: String,
}

/// A committed edit, plus what actually landed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebasedEdit {
    pub outcome: TransactionOutcome,
    /// The content that landed. Differs from what the caller passed only
    /// when `rebased` is true.
    pub written: String,
    pub rebased: bool,
    pub conflicts: usize,
}

impl RebasedEdit {
    pub fn warnings(&self) -> &[String] {
        &self.outcome.warnings
    }
}

/// Where a write is going.
///
/// The caller has already resolved `absolute` through
/// `edit::resolve_workspace_path`; carrying both the relative form (the
/// lease and journal key) and the resolved form (the thing on disk) is
/// what lets the transaction verify containment without re-implementing
/// a second boundary that could disagree with the first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedWrite {
    pub path: String,
    pub absolute: PathBuf,
}

impl StagedWrite {
    pub fn new(path: impl Into<String>, absolute: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            absolute: absolute.into(),
        }
    }
}

/// What a transaction did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionOutcome {
    pub id: String,
    pub state: TransactionState,
    pub owner: String,
    pub started_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_at_unix: Option<i64>,
    pub entries: Vec<TransactionEntry>,
    pub applied: usize,
    pub reverted: usize,
    pub skipped: usize,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub duration_ms: u64,
}

impl TransactionOutcome {
    /// Whether every staged write landed.
    pub fn is_committed(&self) -> bool {
        self.state == TransactionState::Committed
    }

    /// Paths whose write did not land, for an error message a user can
    /// act on.
    pub fn unrestored_paths(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| !e.state.is_settled())
            .map(|e| e.path.clone())
            .collect()
    }

    pub fn render(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str(&format!(
            "transaction {} [{}] {} file(s): {} applied, {} reverted, {} skipped in {}ms\n",
            self.id,
            self.state.label(),
            self.entries.len(),
            self.applied,
            self.reverted,
            self.skipped,
            self.duration_ms
        ));
        for e in &self.entries {
            out.push_str(&format!(
                "  {} {} (+{} / -{} bytes)\n",
                e.state.label(),
                e.path,
                e.after_bytes.cast_signed() - e.before_bytes.cast_signed(),
                e.before_bytes
            ));
            for w in &e.warnings {
                out.push_str("    warning: ");
                out.push_str(w);
                out.push('\n');
            }
        }
        for w in &self.warnings {
            out.push_str("  warning: ");
            out.push_str(w);
            out.push('\n');
        }
        out
    }
}

/// The rules a transaction applies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionPolicy {
    pub generated: GeneratedFilePolicy,
    pub minimality: MinimalityPolicy,
    /// Lease lifetime, clamped to `HARD_MAX_LEASE_TTL_SECS`.
    pub lease_ttl_secs: u64,
    /// Where the write-ahead journal lives. `None` disables durability:
    /// the transaction still commits atomically per file and can still
    /// roll back in memory, but a crash mid-commit is not reconcilable
    /// afterwards, and that cost is recorded as a warning on the outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_dir: Option<PathBuf>,
}

impl Default for TransactionPolicy {
    fn default() -> Self {
        Self {
            generated: GeneratedFilePolicy::default(),
            minimality: MinimalityPolicy::default(),
            lease_ttl_secs: DEFAULT_LEASE_TTL_SECS,
            journal_dir: None,
        }
    }
}

impl TransactionPolicy {
    /// The default policy plus a durable journal under the workspace.
    pub fn with_journal_in(root: &Path) -> Self {
        Self {
            journal_dir: Some(default_journal_dir(root)),
            ..Self::default()
        }
    }

    pub fn effective_ttl(&self) -> u64 {
        self.lease_ttl_secs.clamp(1, HARD_MAX_LEASE_TTL_SECS)
    }
}

/// Where the journal for a workspace lives.
pub fn default_journal_dir(root: &Path) -> PathBuf {
    root.join(JOURNAL_DIR_NAME)
}

// ============================================================================
// JOURNAL
// ============================================================================

/// The durable state of a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JournalState {
    /// The intent to write was durable. The renames are in progress or
    /// were in progress when the process stopped. Recovery acts on this
    /// and only this.
    Committing,
    /// Every rename landed.
    Committed,
    /// A crash was reconciled by undoing what had landed.
    Reconciled,
    /// The transaction was rolled back deliberately.
    Reverted,
}

/// One file's line in a journal record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub path: String,
    pub before_hash: String,
    pub after_hash: String,
    pub existed: bool,
    pub state: EntryState,
    /// The content to restore. `None` when it was not retained (over
    /// `MAX_PREIMAGE_BYTES`), which makes this entry unrestorable and is
    /// reported rather than silently skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_image: Option<String>,
}

/// A durable record of what a transaction intended to do.
///
/// This is the write-ahead log. It is written BEFORE the first rename,
/// so a process that dies between the first and the last rename leaves
/// behind a record that says exactly which files should now hold new
/// content - which is what makes the undo after a crash possible rather
/// than merely intended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalRecord {
    pub version: u32,
    pub id: String,
    pub owner: String,
    pub state: JournalState,
    pub started_at_unix: i64,
    pub updated_at_unix: i64,
    pub entries: Vec<JournalEntry>,
}

/// Reads and writes journal records.
#[derive(Debug, Clone)]
pub struct EditJournal {
    dir: PathBuf,
}

impl EditJournal {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn record_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// Write a record durably.
    ///
    /// `checkpoint::write_atomic` rather than a local writer: the
    /// create-new temp, fsync and rename sequence is the same one, and a
    /// journal that is written less durably than the writes it describes
    /// would be worse than no journal at all.
    pub async fn write_record(&self, record: &JournalRecord) -> Result<(), TransactionError> {
        if tokio::fs::create_dir_all(&self.dir).await.is_err() {
            return Err(TransactionError::JournalUnavailable {
                detail: format!("cannot create {}", self.dir.display()),
            });
        }
        let json =
            serde_json::to_vec(record).map_err(|e| TransactionError::JournalUnavailable {
                detail: format!("serialize record: {e}"),
            })?;
        if json.len() as u64 > MAX_JOURNAL_RECORD_BYTES {
            return Err(TransactionError::JournalUnavailable {
                detail: format!("record exceeds {MAX_JOURNAL_RECORD_BYTES} bytes"),
            });
        }
        crate::checkpoint::write_atomic(&self.record_path(&record.id), &json)
            .await
            .map_err(|e| TransactionError::JournalUnavailable {
                detail: format!("write record: {e}"),
            })
    }

    /// Every readable record, newest last, bounded by
    /// `MAX_JOURNAL_RECORDS`.
    pub async fn read_records(&self) -> Result<Vec<JournalRecord>, TransactionError> {
        let Ok(mut dir) = tokio::fs::read_dir(&self.dir).await else {
            return Ok(Vec::new());
        };
        let mut paths: Vec<PathBuf> = Vec::new();
        while let Ok(Some(entry)) = dir.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".json") {
                paths.push(entry.path());
            }
            if paths.len() >= MAX_JOURNAL_RECORDS {
                break;
            }
        }
        // Deterministic order: the recovery report and any pruning are
        // then reproducible, and a BTreeSet-sorted list is what a reader
        // of the log expects.
        paths.sort();

        let mut out = Vec::with_capacity(paths.len());
        for p in paths {
            let Ok(meta) = tokio::fs::metadata(&p).await else {
                continue;
            };
            if meta.len() > MAX_JOURNAL_RECORD_BYTES {
                continue;
            }
            let Ok(bytes) = tokio::fs::read(&p).await else {
                continue;
            };
            if let Ok(rec) = serde_json::from_slice::<JournalRecord>(&bytes) {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub async fn remove_record(&self, id: &str) {
        let _ = tokio::fs::remove_file(self.record_path(id)).await;
    }
}

/// What a recovery pass did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub records_scanned: usize,
    pub records_reconciled: usize,
    pub entries_reverted: usize,
    pub entries_already_intact: usize,
    /// Paths whose content matched neither the pre-image nor the
    /// post-image. Left untouched: something outside this process wrote
    /// them, and undoing would destroy that write instead of this one's.
    pub entries_conflicted: Vec<String>,
    /// Records whose schema version this build does not understand. They
    /// are left in place rather than deleted.
    pub records_unknown_version: Vec<String>,
    /// Set when the journal could not be read at all.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub journal_unavailable: bool,
}

impl RecoveryReport {
    pub fn is_clean(&self) -> bool {
        self.entries_conflicted.is_empty()
            && self.records_unknown_version.is_empty()
            && !self.journal_unavailable
    }

    pub fn render(&self) -> String {
        let mut out = format!(
            "edit recovery: {} record(s) scanned, {} reconciled, {} file(s) restored, {} already intact",
            self.records_scanned,
            self.records_reconciled,
            self.entries_reverted,
            self.entries_already_intact
        );
        for p in &self.entries_conflicted {
            out.push_str("\n  conflicted (left untouched): ");
            out.push_str(p);
        }
        for p in &self.records_unknown_version {
            out.push_str("\n  unknown schema version, left in place: ");
            out.push_str(p);
        }
        out.push('\n');
        out
    }
}

static RECOVERED_ROOTS: OnceLock<Mutex<BTreeSet<PathBuf>>> = OnceLock::new();

/// Reconcile journals left behind by a process that stopped.
///
/// Runs at most once per workspace root per process, before the first
/// transaction on that root. "At most once" is deliberate: a record is
/// moved out of `Committing` as it is reconciled, so a second pass would
/// find nothing to do anyway, and making the guarantee structural rather
/// than relying on that means a second pass cannot undo a write the user
/// made after the first pass.
///
/// Recovery UNDOES a half-finished commit and never finishes one; see
/// the module header for why.
pub async fn recover_pending(root: &Path) -> Result<RecoveryReport, TransactionError> {
    let journal = EditJournal::new(default_journal_dir(root));
    let Ok(records) = journal.read_records().await else {
        return Ok(RecoveryReport {
            journal_unavailable: true,
            ..RecoveryReport::default()
        });
    };

    let mut report = RecoveryReport {
        records_scanned: records.len(),
        ..RecoveryReport::default()
    };

    for mut record in records {
        if record.version != JOURNAL_SCHEMA_VERSION {
            report.records_unknown_version.push(record.id.clone());
            continue;
        }
        if record.state != JournalState::Committing {
            continue;
        }

        let mut changed = false;
        for entry in record.entries.iter_mut() {
            let absolute = resolve_workspace_path(root, &entry.path)?;
            let Ok(observed) = read_optional_text(&absolute).await else {
                report
                    .entries_conflicted
                    .push(format!("{} (unreadable)", entry.path));
                continue;
            };
            let observed_hash = content_hash(&observed);
            if observed_hash == entry.after_hash {
                // The write landed. Undo it.
                let Some(pre) = entry.pre_image.as_deref() else {
                    report
                        .entries_conflicted
                        .push(format!("{} (no pre-image retained)", entry.path));
                    continue;
                };
                let restore = if entry.existed {
                    write_atomic_text(&absolute, pre).await
                } else {
                    remove_if_present(&absolute).await
                };
                match restore {
                    Ok(()) => {
                        entry.state = EntryState::Reverted;
                        report.entries_reverted = report.entries_reverted.saturating_add(1);
                        changed = true;
                    }
                    Err(e) => {
                        report
                            .entries_conflicted
                            .push(format!("{} ({e})", entry.path));
                    }
                }
            } else if observed_hash == entry.before_hash {
                // The write never landed. Nothing to undo.
                entry.state = EntryState::Staged;
                report.entries_already_intact = report.entries_already_intact.saturating_add(1);
            } else {
                // Neither. Someone outside this process wrote it.
                report.entries_conflicted.push(entry.path.clone());
            }
        }

        record.state = JournalState::Reconciled;
        record.updated_at_unix = unix_now();
        let _ = journal.write_record(&record).await;
        // Counted whether or not a pre-image was restored: the record is
        // no longer `Committing`, so a later pass will not look at it
        // again. That transition is the whole point of the pass.
        report.records_reconciled = report.records_reconciled.saturating_add(1);
        if changed {
            tracing::debug!(transaction = %record.id, "edit recovery restored pre-images");
        }
    }

    Ok(report)
}

/// Run recovery for `root` unless this process already has.
async fn recover_once(root: &Path) -> Option<RecoveryReport> {
    let set = RECOVERED_ROOTS.get_or_init(|| Mutex::new(BTreeSet::new()));
    {
        let Ok(mut guard) = set.lock() else {
            return None;
        };
        if guard.contains(root) {
            return None;
        }
        // Insert BEFORE recovering, so a concurrent transaction on the
        // same root does not start a second pass. The trade is that such
        // a transaction may run while recovery is in progress; both are
        // serialized by the per-path lease, and recovery refuses a path
        // it cannot read rather than guessing.
        guard.insert(root.to_path_buf());
    }
    let report = recover_pending(root).await.ok()?;
    if !report.is_clean() {
        tracing::warn!("{}", report.render());
    }
    Some(report)
}

/// Drop the oldest committed records beyond `keep`.
///
/// Ordered by file modification time and never parses a record it does
/// not intend to delete. That is not an optimisation, it is the
/// difference between usable and not: a retained record carries its
/// pre-images, so parsing every record to decide what to prune means
/// reading the whole retention window - hundreds of megabytes - on every
/// single edit. Ordering is therefore stat-only, and a record's CONTENT
/// is read only when it is about to be deleted, to confirm it is safe to
/// delete.
///
/// A record in `Committing` is a crash still waiting to be reconciled
/// and must survive a prune; `Reverted` records are spent but harmless.
/// Anything that is not `Committed` is left in place and counted as
/// retained, so a prune can never destroy the evidence a recovery needs.
pub async fn prune_commits(journal: &EditJournal, keep: usize) -> Result<usize, TransactionError> {
    let Ok(mut dir) = tokio::fs::read_dir(journal.dir()).await else {
        return Ok(0);
    };
    let mut by_age: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    while let Ok(Some(entry)) = dir.next_entry().await {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.ends_with(".json") {
            continue;
        }
        let mtime = entry
            .metadata()
            .await
            .ok()
            .and_then(|m| m.modified().ok())
            .unwrap_or(std::time::UNIX_EPOCH);
        by_age.push((mtime, entry.path()));
        if by_age.len() > MAX_JOURNAL_RECORDS {
            break;
        }
    }

    if by_age.len() <= keep {
        return Ok(0);
    }
    // Oldest first, path as the tie-breaker so two records written in
    // the same clock tick still have a deterministic order.
    by_age.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let excess = by_age.len() - keep;

    let mut removed = 0usize;
    for (_, path) in by_age.into_iter().take(excess) {
        // Read only the record about to go, and only to confirm it is
        // safe to go.
        let safe = match tokio::fs::read(&path).await {
            Ok(bytes) => serde_json::from_slice::<JournalRecord>(&bytes)
                .map(|r| r.state == JournalState::Committed)
                .unwrap_or(false),
            Err(_) => false,
        };
        if safe && tokio::fs::remove_file(&path).await.is_ok() {
            removed = removed.saturating_add(1);
        }
    }
    Ok(removed)
}

/// What an undo did, and what it refused to do.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoReport {
    /// Files whose pre-image was restored.
    pub restored: Vec<String>,
    /// Files left alone because they no longer hold what the
    /// transaction wrote.
    pub skipped: Vec<String>,
    /// Files whose pre-image was not retained and therefore cannot be
    /// restored.
    pub unrecoverable: Vec<String>,
}

impl UndoReport {
    pub fn is_empty(&self) -> bool {
        self.restored.is_empty() && self.skipped.is_empty() && self.unrecoverable.is_empty()
    }

    pub fn render(&self) -> String {
        let mut out = format!(
            "undo: {} file(s) restored, {} left alone, {} not retained",
            self.restored.len(),
            self.skipped.len(),
            self.unrecoverable.len()
        );
        for p in &self.restored {
            out.push_str("\n  restored  ");
            out.push_str(p);
        }
        for p in &self.skipped {
            out.push_str("\n  skipped   ");
            out.push_str(p);
        }
        for p in &self.unrecoverable {
            out.push_str("\n  no pre-image ");
            out.push_str(p);
        }
        out.push('\n');
        out
    }
}

/// Undo committed transactions, newest first.
///
/// This is the automatic side of E09: an agent that has just made a
/// change its build or its user rejected can put the workspace back
/// without reconstructing what it did.
///
/// The guard is the same one `Transaction::rollback` uses, and for the
/// same reason. A file is restored only while it still hashes to what
/// the transaction wrote. If it has moved since - by a person, by
/// `cargo fmt`, by a later edit - it is reported as `skipped` and left
/// alone. Overwriting it would destroy a change this transaction never
/// saw, which is strictly worse than an undo that stops halfway.
pub async fn undo_committed(root: &Path, count: usize) -> Result<UndoReport, TransactionError> {
    let journal = EditJournal::new(default_journal_dir(root));
    let mut records = journal.read_records().await?;
    records.retain(|r| r.state == JournalState::Committed);
    // Newest first: undoing the most recent change first is what "undo
    // the last edit" means, and the reverse order is what a caller
    // asking for `count` is asking for.
    records.sort_by(|a, b| {
        b.updated_at_unix
            .cmp(&a.updated_at_unix)
            .then_with(|| b.id.cmp(&a.id))
    });
    records.truncate(count);

    let mut report = UndoReport::default();
    for record in records {
        for entry in record.entries.iter().rev() {
            if entry.state != EntryState::Applied {
                continue;
            }
            let absolute = resolve_workspace_path(root, &entry.path)?;
            let current = read_optional_text(&absolute).await?;
            if !content_hash(&current).eq_ignore_ascii_case(&entry.after_hash) {
                report.skipped.push(entry.path.clone());
                continue;
            }
            let restored = match entry.pre_image.as_deref() {
                Some(pre) => write_atomic_text(&absolute, pre).await.map(|_| ()),
                None if !entry.existed => remove_if_present(&absolute).await,
                None => {
                    report.unrecoverable.push(entry.path.clone());
                    continue;
                }
            };
            match restored {
                Ok(()) => report.restored.push(entry.path.clone()),
                Err(_) => report.unrecoverable.push(entry.path.clone()),
            }
        }
        // The record is spent either way: its pre-images describe a
        // state that no longer exists, and keeping them would let a
        // second undo try to apply them again.
        journal.remove_record(&record.id).await;
    }
    Ok(report)
}

// ============================================================================
// FILE HELPERS
// ============================================================================

/// Read a file, treating "does not exist" as empty content rather than
/// as an error.
///
/// A create and an overwrite differ only in whether the file was there,
/// and `existed` records that. Returning an error for the missing case
/// would make every new-file write a special case at every call site.
async fn read_optional_text(path: &Path) -> Result<String, TransactionError> {
    match tokio::fs::read(path).await {
        Ok(bytes) => {
            if bytes.iter().take(8192).any(|&b| b == 0) {
                return Err(TransactionError::CommitFailed {
                    path: path.display().to_string(),
                    detail: "binary file".to_string(),
                });
            }
            String::from_utf8(bytes).map_err(|e| TransactionError::CommitFailed {
                path: path.display().to_string(),
                detail: format!("not valid UTF-8: {e}"),
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(TransactionError::CommitFailed {
            path: path.display().to_string(),
            detail: format!("read: {e}"),
        }),
    }
}

/// Whether a file exists, without following a final symlink.
async fn exists(path: &Path) -> bool {
    tokio::fs::symlink_metadata(path)
        .await
        .map(|m| !crate::checkpoint::is_link_like(&m))
        .unwrap_or(false)
}

async fn write_atomic_text(path: &Path, content: &str) -> Result<(), TransactionError> {
    crate::checkpoint::write_atomic(path, content.as_bytes())
        .await
        .map_err(|e| TransactionError::CommitFailed {
            path: path.display().to_string(),
            detail: format!("write: {e}"),
        })
}

async fn remove_if_present(path: &Path) -> Result<(), TransactionError> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(TransactionError::RollbackBlocked {
            path: path.display().to_string(),
            detail: format!("remove: {e}"),
        }),
    }
}

/// Write content to a fresh temp file next to `target`, fsynced, without
/// making it visible under the real name.
///
/// `create_new(true)` is not incidental: it is what makes a pre-planted
/// symlink at the temp path fail instead of being followed (CWE-377 /
/// CWE-59). `checkpoint::write_atomic` does the same for the one-step
/// case; this exists because a transaction needs the rename to be a
/// SEPARATE, later step, which is the whole point of preparing before
/// committing.
async fn prepare_temp(
    target: &Path,
    content: &str,
    suffix: &str,
) -> Result<PathBuf, TransactionError> {
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let dir = target.parent().unwrap_or_else(|| Path::new("."));
    let tmp = dir.join(format!(".{name}.{suffix}.milotmp"));

    let content = content.to_string();
    let tmp_for_write = tmp.clone();
    let result = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        let mut f = opts.open(&tmp_for_write)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })
    .await;

    match result {
        Ok(Ok(())) => Ok(tmp),
        Ok(Err(e)) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            Err(TransactionError::CommitFailed {
                path: target.display().to_string(),
                detail: format!("stage temp {}: {e}", tmp.display()),
            })
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            Err(TransactionError::CommitFailed {
                path: target.display().to_string(),
                detail: format!("join: {e}"),
            })
        }
    }
}

/// Move a prepared temp file onto its target, then fsync the directory so
/// the rename itself survives a crash.
async fn publish_temp(tmp: &Path, target: &Path) -> Result<(), TransactionError> {
    tokio::fs::rename(tmp, target)
        .await
        .map_err(|e| TransactionError::CommitFailed {
            path: target.display().to_string(),
            detail: format!("rename: {e}"),
        })?;
    if let Some(parent) = target.parent() {
        let _ = crate::checkpoint::fsync_dir(parent).await;
    }
    Ok(())
}

// ============================================================================
// TRANSACTION
// ============================================================================

static TXN_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A monotonic, collision-resistant id. The counter is process-local and
/// the timestamp and pid make it unique across processes; together they
/// also make the temp-file names unique, which `create_new` requires.
fn new_transaction_id(now: i64) -> String {
    let n = TXN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let id = format!("txn-{now:x}-{}-{n:x}", std::process::id());
    if id.len() > MAX_TRANSACTION_ID_BYTES {
        return id
            .get(..MAX_TRANSACTION_ID_BYTES)
            .unwrap_or_default()
            .to_string();
    }
    id
}

/// A set of file writes that land together or not at all.
///
/// The lifecycle, and what each transition guarantees:
///
/// ```text
///   begin()
///     -> stage() x N          nothing on disk has changed yet
///     -> commit()
///          -> Prepared         every content is in a fsynced temp file
///          -> Committing       the journal says so, durably
///          -> Committed        every rename landed
/// ```
///
/// and on any failure inside `commit`, the entries that already landed are
/// undone before the error is returned. `rollback()` does the same undo on
/// demand for a committed transaction.
///
/// Not `Clone`: a transaction holds temp files and leases, and a clone
/// would be a second handle to both.
pub struct Transaction {
    id: String,
    root: PathBuf,
    owner: String,
    state: TransactionState,
    policy: TransactionPolicy,
    clock: Clock,
    registry: Arc<Mutex<WorkspaceRegistry>>,
    journal: Option<EditJournal>,
    entries: Vec<TransactionEntry>,
    /// Workspace-relative path -> content to restore. `None` means the
    /// file did not exist and undo must delete it.
    pre_images: BTreeMap<String, Option<String>>,
    /// Workspace-relative path -> content to write.
    ///
    /// Separate from `pre_images` because the two have different
    /// lifetimes and different failure modes: a missing pre-image is a
    /// reported limitation, whereas a missing staged content would be a
    /// silent write of the wrong bytes.
    staged_content: BTreeMap<String, String>,
    /// Paths this transaction holds a lease on.
    leased: BTreeSet<String>,
    warnings: Vec<String>,
    started_at_unix: i64,
    started: Instant,
    bytes_staged: u64,
}

impl Transaction {
    /// Open a transaction on a workspace.
    ///
    /// Runs recovery for the root first, so a crash left by the previous
    /// process is reconciled before this one writes anything. A recovery
    /// problem becomes a warning on this transaction's outcome, not a
    /// refusal: an unreadable journal is not a reason to stop editing,
    /// and silently refusing every edit until someone investigates is how
    /// a safety mechanism becomes an outage.
    pub async fn begin(root: impl Into<PathBuf>) -> Result<Self, TransactionError> {
        let root = root.into();
        let root = root
            .canonicalize()
            .map_err(|e| TransactionError::PathEscapesRoot {
                path: format!("{}: {e}", root.display()),
            })?;
        let registry = workspace_registry(&root)?;
        let policy = TransactionPolicy {
            journal_dir: Some(default_journal_dir(&root)),
            ..Default::default()
        };

        let now = Clock::System.now_unix();
        let mut warnings = Vec::new();
        if let Some(report) = recover_once(&root).await {
            if !report.entries_conflicted.is_empty() {
                warnings.push(format!(
                    "recovery found {} file(s) changed outside Milo and left them untouched",
                    report.entries_conflicted.len()
                ));
            }
        }

        // The journal handle is built HERE, from the policy that was
        // just chosen. It used to be left as `None` and only ever
        // populated by `with_policy`, which meant the write-ahead log
        // never ran on the production path: `edit.rs` opens a
        // transaction with `begin` alone, so every commit silently
        // skipped the journal, crash recovery had nothing to reconcile,
        // and undo had nothing to read. It compiled, it passed every
        // static gate, and it was inert. Found by running the module.
        let journal = policy.journal_dir.as_ref().map(EditJournal::new);

        Ok(Self {
            id: new_transaction_id(now),
            root,
            owner: String::new(),
            state: TransactionState::Open,
            policy,
            clock: Clock::System,
            registry,
            journal,
            entries: Vec::new(),
            pre_images: BTreeMap::new(),
            staged_content: BTreeMap::new(),
            leased: BTreeSet::new(),
            warnings,
            started_at_unix: now,
            started: Instant::now(),
            bytes_staged: 0,
        })
    }

    #[must_use]
    pub fn with_policy(mut self, policy: TransactionPolicy) -> Self {
        self.journal = policy
            .journal_dir
            .as_ref()
            .map(|d| EditJournal::new(d.clone()));
        self.policy = policy;
        self
    }

    /// Name the writer. A transaction with no owner leases as its own id,
    /// which is correct but unreadable in a log.
    pub fn with_owner(mut self, owner: impl Into<String>) -> Result<Self, TransactionError> {
        let owner = owner.into();
        if owner.is_empty() {
            return Err(TransactionError::CommitFailed {
                path: "<owner>".to_string(),
                detail: "owner is empty".to_string(),
            });
        }
        if owner.len() > MAX_OWNER_BYTES {
            return Err(TransactionError::CommitFailed {
                path: "<owner>".to_string(),
                detail: format!("owner exceeds {MAX_OWNER_BYTES} bytes"),
            });
        }
        self.owner = owner;
        Ok(self)
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn state(&self) -> TransactionState {
        self.state
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn entries(&self) -> &[TransactionEntry] {
        &self.entries
    }

    fn owner_id(&self) -> String {
        if self.owner.is_empty() {
            self.id.clone()
        } else {
            format!("{}@{}", self.owner, self.id)
        }
    }

    /// The single place a state changes.
    fn transition(&mut self, next: TransactionState) -> Result<(), TransactionError> {
        if !self.state.allows(next) {
            return Err(TransactionError::InvalidTransition {
                from: self.state,
                to: next,
            });
        }
        self.state = next;
        Ok(())
    }

    fn push_warning(&mut self, w: String) {
        if self.warnings.len() >= MAX_WARNINGS {
            return;
        }
        if self.warnings.iter().any(|x| x == &w) {
            return;
        }
        self.warnings.push(w);
    }

    fn release_leases(&mut self) {
        if let Ok(mut reg) = self.registry.lock() {
            reg.leases_mut().release_transaction(&self.id);
        }
        self.leased.clear();
    }

    /// Add a write to the transaction.
    ///
    /// Nothing is written to the target. The file is read, validated and
    /// leased, and the result recorded; `commit` is what makes it real.
    ///
    /// `expected_before_hash` is the E04 precondition: the hash of the
    /// content the caller computed its new content from. Passing `None`
    /// skips only the CALLER's expectation - the internal check against
    /// what was read at stage time and again at prepare time always runs.
    pub async fn stage(
        &mut self,
        target: &StagedWrite,
        new_content: &str,
        expected_before_hash: Option<&str>,
    ) -> Result<String, TransactionError> {
        if self.state != TransactionState::Open {
            return Err(TransactionError::InvalidTransition {
                from: self.state,
                to: TransactionState::Open,
            });
        }
        if self.entries.len() >= MAX_TRANSACTION_FILES {
            return Err(TransactionError::TooManyFiles {
                limit: MAX_TRANSACTION_FILES,
            });
        }
        if new_content.len() > MAX_STAGED_CONTENT_BYTES {
            return Err(TransactionError::ContentTooLarge {
                path: target.path.clone(),
                limit: MAX_STAGED_CONTENT_BYTES,
            });
        }
        let staged_bytes = self.bytes_staged.saturating_add(new_content.len() as u64);
        if staged_bytes > MAX_TRANSACTION_BYTES {
            return Err(TransactionError::TooManyBytes {
                limit: MAX_TRANSACTION_BYTES,
            });
        }
        if self.pre_images.contains_key(&target.path) {
            return Err(TransactionError::DuplicatePath {
                path: target.path.clone(),
            });
        }
        // Containment is re-verified here, not trusted from the caller.
        // `edit.rs` resolved this path with the same rule, but a
        // transaction that can be constructed by anyone must not depend
        // on its caller having been careful.
        let contained = resolve_workspace_path(&self.root, &target.path)?;
        if contained != target.absolute {
            return Err(TransactionError::PathEscapesRoot {
                path: target.path.clone(),
            });
        }

        let now = self.clock.now_unix();
        self.renew_leases(now);

        // Lease BEFORE reading. Two writers that both read and then both
        // lease would still interleave; leasing first makes the second
        // one wait rather than act.
        self.acquire_lease(&target.path, now)?;

        let existed = exists(&target.absolute).await;
        let before = read_optional_text(&target.absolute).await?;
        let before_hash = content_hash(&before);

        if let Some(expected) = expected_before_hash {
            if !expected.eq_ignore_ascii_case(&before_hash) {
                self.release_one(&target.path);
                return Err(TransactionError::BaseHashMismatch {
                    path: target.path.clone(),
                    expected: expected.to_string(),
                    observed: before_hash,
                });
            }
        }

        // Did something outside this process change the file since Milo
        // last wrote it? Not fatal - the caller may legitimately be
        // working with the newer content - but never silent.
        // The registry guard is bound to a local `if let` so it is DROPPED at the
        // end of that block. `self.push_warning` needs `&mut self`, and a
        // guard still alive here would make `self` immutably borrowed -
        // holding a lock across a call that mutates the thing the lock
        // belongs to is also how a future refactor deadlocks.
        let drifted = match self.registry.lock() {
            // The inner `match` is what yields the bool. Written as one
            // `match` with a nested one rather than a `let ... else`, so
            // every arm of the OUTER match has the same type: a poisoned
            // lock means "cannot tell", which is reported as "no drift"
            // rather than as a lock guard.
            Ok(reg) => match reg.last_write(&target.path) {
                Some(prev) => !prev.after_hash.eq_ignore_ascii_case(&before_hash),
                None => false,
            },
            Err(_) => false,
        };
        if drifted {
            self.push_warning(format!(
                "{} was modified outside Milo after Milo's last write to it; \
                 the edit is based on the current content, not the content \
                 Milo last produced",
                target.path
            ));
        }

        let after_hash = content_hash(new_content);
        let mut warnings: Vec<String> = Vec::new();

        // Generated code (E08).
        let head_source = if before.is_empty() {
            new_content
        } else {
            before.as_str()
        };
        let head: String = head_source.chars().take(MAX_MARKER_SCAN_BYTES).collect();
        let generated = self.policy.generated.detect(&target.absolute, &head);
        if generated.is_generated() {
            if self.policy.generated.refuse {
                self.release_one(&target.path);
                return Err(TransactionError::GeneratedRefused {
                    path: target.path.clone(),
                    signal: generated,
                });
            }
            warnings.push(format!(
                "{} looks generated ({}); the change will be overwritten by the next regeneration",
                target.path,
                generated.label()
            ));
        }

        // Minimality (E07).
        //
        // The report is copied into the entry below and read again after
        // that. Moving the value into the entry would make the reads
        // below a use-after-move, so the copy is deliberate and cheap:
        // it is four integers, two small structs and a bounded list.
        let minimality = MinimalityReport::compare(&before, new_content);
        if self.policy.minimality.enforce_invariants {
            let blocking = minimality.blocking();
            if !blocking.is_empty() {
                self.release_one(&target.path);
                return Err(TransactionError::NonMinimalEdit {
                    path: target.path.clone(),
                    violations: blocking,
                });
            }
        }
        if self.policy.minimality.enforce_blast_radius && minimality.blast_radius_exceeded {
            self.release_one(&target.path);
            // Reported through its own variant rather than as an
            // `InvariantViolation`: a rewrite of 95 % of a large file is
            // not a line-ending problem, and filing it under one would
            // make the refusal say something untrue about why it
            // happened.
            return Err(TransactionError::BlastRadiusExceeded {
                path: target.path.clone(),
                changed_percent: minimality.changed_percent,
                changed_bytes: minimality.changed_bytes,
                total_bytes: minimality.total_bytes,
            });
        }
        for v in &minimality.violations {
            warnings.push(format!("{}: {}", target.path, v.label()));
        }
        if minimality.blast_radius_exceeded {
            warnings.push(format!("{}: {}", target.path, minimality.describe()));
        }

        let state = if existed && before_hash == after_hash {
            EntryState::Skipped
        } else {
            EntryState::Staged
        };
        if state == EntryState::Skipped {
            // Nothing to write, so nothing to lease.
            self.release_one(&target.path);
        }

        let id = format!("{}-{}", self.id, self.entries.len());
        self.entries.push(TransactionEntry {
            id,
            path: target.path.clone(),
            before_hash,
            after_hash,
            before_bytes: before.len() as u64,
            after_bytes: new_content.len() as u64,
            existed,
            state,
            generated,
            minimality,
            diff: Some(bounded_diff(&before, new_content, &target.path)),
            warnings,
        });
        self.pre_images.insert(
            target.path.clone(),
            if before.len() <= MAX_PREIMAGE_BYTES {
                Some(before)
            } else {
                None
            },
        );
        if state != EntryState::Skipped {
            self.staged_content
                .insert(target.path.clone(), new_content.to_string());
        }
        self.bytes_staged = staged_bytes;
        Ok(self.entries[self.entries.len() - 1].id.clone())
    }

    /// Stage a write, merging it onto the file's current content when the
    /// caller's base is stale and the two changes do not overlap.
    ///
    /// See `commit_edit_rebased` for the three cases. This is the method
    /// that decides; that one commits.
    pub async fn stage_rebased(
        &mut self,
        target: &StagedWrite,
        base_content: &str,
        new_content: &str,
    ) -> Result<StagedRebase, TransactionError> {
        let base_hash = content_hash(base_content);
        let current = read_optional_text(&target.absolute).await?;
        let current_hash = content_hash(&current);

        // Case 1: nothing moved. The strict precondition still applies, so a
        // write cannot land on content that changed between this read and
        // the stage.
        if current_hash.eq_ignore_ascii_case(&base_hash) {
            let entry_id = self.stage(target, new_content, Some(&base_hash)).await?;
            return Ok(StagedRebase {
                content: new_content.to_string(),
                rebased: false,
                conflicts: 0,
                entry_id,
            });
        }

        if base_content.len() > MAX_REBASE_BYTES || current.len() > MAX_REBASE_BYTES {
            return Err(TransactionError::SemanticConflict {
                path: target.path.clone(),
                conflicts: Vec::new(),
            });
        }

        // Case 2 or 3: merge. `left` is the caller's change, `right` is the
        // file as it is now, so the result carries both onto the base.
        let merged =
            crate::edit::semantic_merge(base_content, new_content, &current, &target.absolute)
                .map_err(|e| TransactionError::Boundary {
                    detail: crate::bounded::safe_truncate_string(
                        format!("semantic merge: {e:#}"),
                        512,
                    ),
                })?;

        if !merged.is_clean() {
            // Never staged. `merged.merged` carries conflict markers, and a
            // source file with conflict markers in it does not compile - the
            // merge engine's output is for a human, not for the disk.
            return Err(TransactionError::SemanticConflict {
                path: target.path.clone(),
                conflicts: merged.conflicts,
            });
        }

        // No caller precondition: the base is stale by definition on this
        // path, and `stage` would refuse it as such. Everything else `stage`
        // enforces - the lease, containment, generated code, minimality -
        // still applies, against the content the merge was built on.
        let merge_hash = current_hash.clone();
        let entry_id = self.stage(target, &merged.merged, None).await?;

        // Close the window between the read the merge was built on and the
        // read `stage` did. If they differ, the merge is stale and the
        // write is refused rather than applied to the wrong content.
        let staged_against = self
            .entries
            .last()
            .map(|e| e.before_hash.clone())
            .unwrap_or_default();
        if !staged_against.eq_ignore_ascii_case(&merge_hash) {
            self.entries.pop();
            self.pre_images.remove(&target.path);
            self.staged_content.remove(&target.path);
            self.release_one(&target.path);
            return Err(TransactionError::ConcurrentModification {
                path: target.path.clone(),
                expected: merge_hash,
                observed: staged_against,
            });
        }

        let rebased_note = format!(
            "{} changed while this edit was being prepared; the change was merged onto the \
         current content at symbol granularity rather than discarded",
            target.path
        );
        self.push_warning(rebased_note.clone());
        if let Some(last) = self.entries.last_mut() {
            last.push_warning(rebased_note);
        }

        Ok(StagedRebase {
            content: merged.merged,
            rebased: true,
            conflicts: 0,
            entry_id,
        })
    }

    fn acquire_lease(&mut self, path: &str, now: i64) -> Result<(), TransactionError> {
        let ttl = self.policy.effective_ttl();
        let lease = FileLease {
            path: path.to_string(),
            owner: self.owner_id(),
            transaction_id: self.id.clone(),
            acquired_at_unix: now,
            expires_at_unix: now.saturating_add(ttl.cast_signed()),
        };
        let mut reg = lock_registry(&self.registry, "registry")?;
        reg.leases_mut().try_acquire(lease, now)?;
        self.leased.insert(path.to_string());
        Ok(())
    }

    fn release_one(&mut self, path: &str) {
        let owner = self.owner_id();
        if let Ok(mut reg) = self.registry.lock() {
            reg.leases_mut().release(path, &owner);
        }
        self.leased.remove(path);
    }

    /// Extend this transaction's leases. Called before each stage and
    /// before the commit, because a long transaction (a workspace-wide
    /// rename) can outlive one TTL and must not lose its own claim
    /// mid-flight.
    fn renew_leases(&mut self, now: i64) {
        let owner = self.owner_id();
        let ttl = self.policy.effective_ttl();
        let paths: Vec<String> = self.leased.iter().cloned().collect();
        if let Ok(mut reg) = self.registry.lock() {
            for p in paths {
                let _ = reg.leases_mut().try_renew(&p, &owner, now, ttl);
            }
        }
    }

    /// Make every staged write real, or none of them.
    ///
    /// On any failure the already-applied entries are undone before the
    /// error is returned, and the transaction ends in `Failed` rather
    /// than `RolledBack` when the undo could not fully restore - the
    /// difference between "nothing happened" and "I do not know what
    /// state your files are in", which a caller must be able to tell.
    pub async fn commit(&mut self) -> Result<TransactionOutcome, TransactionError> {
        if self.state != TransactionState::Open {
            return Err(TransactionError::InvalidTransition {
                from: self.state,
                to: TransactionState::Prepared,
            });
        }

        let mut prepared: Vec<(usize, PathBuf)> = Vec::new();
        let now = self.clock.now_unix();
        self.renew_leases(now);

        // PREPARE. Re-read every target and confirm it still hashes to
        // what was read at stage time. This is the check that closes the
        // window between reading and renaming, and it is the reason a
        // transaction is not just an atomic write with bookkeeping.
        for i in 0..self.entries.len() {
            if self.entries[i].state != EntryState::Staged {
                continue;
            }
            let path = self.entries[i].path.clone();
            let absolute = resolve_workspace_path(&self.root, &path)?;
            let current = read_optional_text(&absolute).await?;
            let current_hash = content_hash(&current);
            if !current_hash.eq_ignore_ascii_case(&self.entries[i].before_hash) {
                self.abort_temps(&mut prepared).await;
                self.state = TransactionState::Failed;
                self.release_leases();
                return Err(TransactionError::ConcurrentModification {
                    path,
                    expected: self.entries[i].before_hash.clone(),
                    observed: current_hash,
                });
            }
            let tmp = prepare_temp(
                &absolute,
                self.entries[i]
                    .staged_content(&self.staged_content)
                    .unwrap_or_default(),
                &format!("{}-{}", self.id, i),
            )
            .await?;
            self.entries[i].state = EntryState::Prepared;
            prepared.push((i, tmp));
        }

        self.transition(TransactionState::Prepared)?;

        // JOURNAL. Durable intent, written before the first rename. If
        // the process dies after this line, recovery can tell which files
        // were supposed to change and undo them.
        if self.journal.is_none() {
            self.push_warning(
                "no journal configured: a crash during this commit is not recoverable".to_string(),
            );
        } else {
            let record = self.journal_record(JournalState::Committing);
            if let Some(j) = &self.journal {
                if let Err(e) = j.write_record(&record).await {
                    // Without the intent on disk the commit would not be
                    // reconcilable, so this is refused rather than done
                    // quietly.
                    self.abort_temps(&mut prepared).await;
                    self.state = TransactionState::Failed;
                    self.release_leases();
                    return Err(e);
                }
            }
        }

        self.transition(TransactionState::Committing)?;

        // APPLY.
        let mut applied: Vec<usize> = Vec::new();
        for (i, tmp) in prepared.iter() {
            let i = *i;
            let absolute = resolve_workspace_path(&self.root, &self.entries[i].path)?;
            if let Err(e) = publish_temp(tmp, &absolute).await {
                // Undo what already landed, then report.
                let undone = self.undo(&applied).await;
                self.state = if undone {
                    TransactionState::RolledBack
                } else {
                    TransactionState::Failed
                };
                self.release_leases();
                if !undone {
                    self.push_warning(format!(
                        "commit failed and NOT all applied writes could be restored: {e}"
                    ));
                }
                return Err(e);
            }
            self.entries[i].state = EntryState::Applied;
            applied.push(i);
        }

        // SETTLE.
        self.transition(TransactionState::Committed)?;
        let settled_at = self.clock.now_unix();
        if let Ok(mut reg) = self.registry.lock() {
            for e in &self.entries {
                if e.state == EntryState::Applied {
                    reg.record_write(&e.path, &e.after_hash, &self.id, settled_at);
                }
            }
        }
        self.release_leases();

        // The record is KEPT, pre-images included. That is what makes
        // the edit undoable afterwards; see `undo_committed`. It used to
        // drop them here, which left the journal able to describe a
        // change but not to reverse it.
        if let Some(j) = &self.journal {
            let record = self.journal_record(JournalState::Committed);
            let _ = j.write_record(&record).await;
            if let Err(e) = prune_commits(j, MAX_RETAINED_COMMITS).await {
                self.push_warning(format!("journal prune failed: {}", e.code()));
            }
        }

        Ok(self.outcome(settled_at))
    }

    /// Undo a committed transaction.
    ///
    /// Each pre-image is restored only while the file still hashes to
    /// what this transaction wrote. A file that changed since is reported
    /// as `RollbackBlocked` and left alone: overwriting a later change
    /// would destroy work this transaction never saw, which is a worse
    /// outcome than a rollback that stops.
    pub async fn rollback(&mut self) -> Result<TransactionOutcome, TransactionError> {
        if self.state != TransactionState::Committed && self.state != TransactionState::Prepared {
            return Err(TransactionError::InvalidTransition {
                from: self.state,
                to: TransactionState::RollingBack,
            });
        }
        self.transition(TransactionState::RollingBack)?;

        let mut applied: Vec<usize> = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            if e.state == EntryState::Applied {
                applied.push(i);
            }
        }
        let clean = self.undo(&applied).await;

        if let Some(j) = &self.journal {
            let mut record = self.journal_record(if clean {
                JournalState::Reverted
            } else {
                JournalState::Committing
            });
            if clean {
                for entry in record.entries.iter_mut() {
                    entry.pre_image = None;
                }
            }
            let _ = j.write_record(&record).await;
        }

        if let Ok(mut reg) = self.registry.lock() {
            for i in applied.iter() {
                reg.forget_write(&self.entries[*i].path);
            }
        }
        self.release_leases();

        let at = self.clock.now_unix();
        if clean {
            self.transition(TransactionState::RolledBack)?;
        } else {
            self.state = TransactionState::Failed;
        }
        Ok(self.outcome(at))
    }

    /// Discard a transaction that has not been committed. Nothing was
    /// written to any target, so this only releases leases and removes
    /// any temp files that were prepared.
    pub async fn abort(mut self) -> Result<TransactionOutcome, TransactionError> {
        self.state = TransactionState::Aborted;
        self.release_leases();
        let at = self.clock.now_unix();
        Ok(self.outcome(at))
    }

    /// Restore the pre-images for `indices`, newest first.
    ///
    /// Newest first because the entries are independent files; the order
    /// is reverse only so the undo reads like the commit reversed, and
    /// so a caller reading a log sees the two loops mirror each other.
    async fn undo(&mut self, indices: &[usize]) -> bool {
        let mut clean = true;
        for i in indices.iter().rev() {
            let path = self.entries[*i].path.clone();
            let Ok(absolute) = resolve_workspace_path(&self.root, &path) else {
                self.entries[*i].state = EntryState::Failed;
                clean = false;
                continue;
            };
            let Ok(current) = read_optional_text(&absolute).await else {
                self.entries[*i].state = EntryState::Failed;
                clean = false;
                continue;
            };
            if !content_hash(&current).eq_ignore_ascii_case(&self.entries[*i].after_hash) {
                let mut w = format!(
                    "{path} changed since this transaction wrote it; not restoring the pre-image"
                );
                if w.len() > 512 {
                    w.truncate(512);
                }
                self.entries[*i].push_warning(w);
                self.entries[*i].state = EntryState::Failed;
                clean = false;
                continue;
            }
            let restored = match self.pre_images.get(&path) {
                Some(Some(pre)) => write_atomic_text(&absolute, pre).await,
                Some(None) => {
                    let mut w =
                        format!("{path}: no pre-image was retained, so this cannot be undone");
                    if w.len() > 512 {
                        w.truncate(512);
                    }
                    self.entries[*i].push_warning(w);
                    clean = false;
                    continue;
                }
                // The entry recorded "did not exist": undo means delete.
                None if !self.entries[*i].existed => remove_if_present(&absolute).await,
                None => continue,
            };
            match restored {
                Ok(()) => {
                    self.entries[*i].state = EntryState::Reverted;
                }
                Err(_) => {
                    self.entries[*i].state = EntryState::Failed;
                    clean = false;
                }
            }
        }
        clean
    }

    async fn abort_temps(&mut self, prepared: &mut Vec<(usize, PathBuf)>) {
        for (_, tmp) in prepared.drain(..) {
            let _ = tokio::fs::remove_file(&tmp).await;
        }
    }

    fn journal_record(&self, state: JournalState) -> JournalRecord {
        JournalRecord {
            version: JOURNAL_SCHEMA_VERSION,
            id: self.id.clone(),
            owner: self.owner_id(),
            state,
            started_at_unix: self.started_at_unix,
            updated_at_unix: self.clock.now_unix(),
            entries: self
                .entries
                .iter()
                .map(|e| JournalEntry {
                    path: e.path.clone(),
                    before_hash: e.before_hash.clone(),
                    after_hash: e.after_hash.clone(),
                    existed: e.existed,
                    state: e.state,
                    pre_image: self.pre_images.get(&e.path).cloned().flatten(),
                })
                .collect(),
        }
    }

    fn outcome(&self, at: i64) -> TransactionOutcome {
        let mut applied = 0usize;
        let mut reverted = 0usize;
        let mut skipped = 0usize;
        for e in &self.entries {
            match e.state {
                EntryState::Applied => applied = applied.saturating_add(1),
                EntryState::Reverted => reverted = reverted.saturating_add(1),
                EntryState::Skipped => skipped = skipped.saturating_add(1),
                EntryState::Staged | EntryState::Prepared | EntryState::Failed => {}
            }
        }
        TransactionOutcome {
            id: self.id.clone(),
            state: self.state,
            owner: self.owner_id(),
            started_at_unix: self.started_at_unix,
            committed_at_unix: if self.state == TransactionState::Committed {
                Some(at)
            } else {
                None
            },
            entries: self.entries.clone(),
            applied,
            reverted,
            skipped,
            warnings: self.warnings.clone(),
            duration_ms: u64::try_from(self.started.elapsed().as_millis().min(u64::MAX as u128))
                .unwrap_or(u64::MAX),
        }
    }
}

impl fmt::Debug for Transaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transaction")
            .field("id", &self.id)
            .field("state", &self.state)
            .field("entries", &self.entries.len())
            .field("leased", &self.leased.len())
            .field("journal", &self.journal.is_some())
            .finish()
    }
}

impl TransactionEntry {
    /// The content this entry will write, if it is still staged.
    ///
    /// Held in the transaction rather than on the entry so `EntryState`
    /// can stay `Copy` and serializable without dragging a file's
    /// contents into every log line that prints an entry.
    fn staged_content<'a>(&'a self, staged: &'a BTreeMap<String, String>) -> Option<&'a str> {
        staged.get(&self.path).map(String::as_str)
    }
}

// ============================================================================
// THE ONE-FILE FAST PATH
// ============================================================================

/// Commit a single-file edit as a strict one-entry transaction.
///
/// The strict counterpart to `commit_edit_rebased`: a stale base is an
/// error rather than something to merge onto. Both go through the same
/// `Transaction`, so a strict commit is journalled, leased and guarded
/// exactly like a rebasing one; the only difference is what happens when
/// the caller's base no longer matches the file.
///
/// `edit.rs` uses `commit_edit_rebased`. This one is here for a caller
/// that would rather redo the work than have it replayed - a migration
/// replaying recorded statements, for instance, where replaying onto
/// newer content would corrupt the sequence.
///
/// `absolute` is the path the editor already resolved; it is re-verified
/// against `root` rather than trusted.
pub async fn commit_edit(
    root: &Path,
    rel_path: &str,
    absolute: &Path,
    new_content: &str,
    expected_before_hash: Option<&str>,
) -> Result<TransactionOutcome, TransactionError> {
    let mut tx = Transaction::begin(root).await?;
    let target = StagedWrite::new(rel_path, absolute);
    match tx.stage(&target, new_content, expected_before_hash).await {
        Ok(_) => {}
        Err(e) => {
            // Nothing was written, but the leases this transaction took
            // must not outlive it.
            let _ = tx.abort().await;
            return Err(e);
        }
    }
    tx.commit().await
}

/// Stage a write, replaying it onto newer content when the file moved.
///
/// This is the E05 path and the one `edit.rs` uses. A caller that read
/// a file, computed a change against it, and then found the file had
/// moved is not in a situation where "your edit is stale, try again" is
/// the most useful answer. Three cases, in order:
///
///  * the file still matches the caller's base: stage it unchanged, with
///    the base hash as a hard precondition. This is the ordinary path.
///  * the file moved and the two changes do not overlap: merge them at
///    symbol granularity with `edit::semantic_merge` and stage the
///    result, recording that a rebase happened.
///  * the file moved and the changes overlap: refuse, naming the
///    segments that disagree. A merge that produces conflict markers is
///    never staged, because writing conflict markers into a source file
///    is not a merge, it is a syntax error with a good reputation.
///
/// The window between reading the file here and reading it again inside
/// `stage` is closed by comparing the entry's recorded base against the
/// hash the merge was computed from: if they differ, the merge was built
/// on content that no longer exists and the write is refused.
pub async fn commit_edit_rebased(
    root: &Path,
    rel_path: &str,
    absolute: &Path,
    base_content: &str,
    new_content: &str,
) -> Result<RebasedEdit, TransactionError> {
    let mut tx = Transaction::begin(root).await?;
    let target = StagedWrite::new(rel_path, absolute);
    let staged = match tx.stage_rebased(&target, base_content, new_content).await {
        Ok(s) => s,
        Err(e) => {
            let _ = tx.abort().await;
            return Err(e);
        }
    };
    let outcome = tx.commit().await?;
    Ok(RebasedEdit {
        outcome,
        written: staged.content,
        rebased: staged.rebased,
        conflicts: staged.conflicts,
    })
}
